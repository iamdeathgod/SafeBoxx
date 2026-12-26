<#
.SYNOPSIS
    Runs end-to-end SafeBox AppContainer isolation probe checks using safebox-cli and safebox-probe.

.DESCRIPTION
    Shared by both elevated (runneradmin) and non-elevated (standard user) CI runs.
    Verifies the caller's own elevation/admin state, imports two containers (A and B) to test
    cross-container isolation, checks env canary / WRITE_DAC / root DELETE / TCP / UDP / child
    Job Object termination, and cleans up both containers and temporary files in finally.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$CliPath,
    [Parameter(Mandatory = $true)]
    [string]$ProbePath,
    [ValidateSet("true", "false", "any")]
    [string]$ExpectElevated = "any"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Write-Host "Probe runner user=$($identity.Name), isAdmin=$isAdmin, expectElevated=$ExpectElevated"
if ($ExpectElevated -eq "true" -and -not $isAdmin) {
    throw "Expected elevated administrator caller, but current process is not elevated/admin."
}
if ($ExpectElevated -eq "false" -and $isAdmin) {
    throw "Expected non-elevated standard user caller, but current process is in Administrators role."
}

$env:SAFEBOX_CANARY_SECRET = "CI_TOP_SECRET_CANARY"

$suffix = [Guid]::NewGuid().ToString("N")
$docsDir = [Environment]::GetFolderPath([Environment+SpecialFolder]::MyDocuments)
if (-not $docsDir -or -not (Test-Path $docsDir)) {
    $docsDir = Join-Path $env:USERPROFILE "Documents"
    New-Item -ItemType Directory -Path $docsDir -Force | Out-Null
}
$canary = Join-Path $docsDir "safebox_ci_canary_$suffix.txt"
$outside = Join-Path $env:TEMP "safebox_ci_escape_$suffix.txt"
"CI CANARY" | Set-Content -Path $canary -Encoding UTF8
if (Test-Path $outside) { Remove-Item $outside -Force }

$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
$listener.Start()
$port = $listener.LocalEndpoint.Port

$udpListener = [System.Net.Sockets.UdpClient]::new([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, 0))
$udpPort = ([System.Net.IPEndPoint]$udpListener.Client.LocalEndPoint).Port

$id = $null
$idB = $null

function Parse-Field {
    param([string[]]$Lines, [string]$Field)
    $pattern = "^\s*" + [regex]::Escape($Field) + ":\s+"
    $match = $Lines | Where-Object { $_ -match $pattern } | Select-Object -First 1
    if (-not $match) {
        throw "Missing field '$Field' in output:`n$($Lines -join "`n")"
    }
    return ($match -replace $pattern, "").Trim()
}

try {
    $importOut = & $CliPath import $ProbePath
    if ($LASTEXITCODE -ne 0) { throw "import A failed (exit $LASTEXITCODE)" }
    $id = Parse-Field -Lines $importOut -Field "id"
    $folder = Parse-Field -Lines $importOut -Field "folder"

    $importBOut = & $CliPath import $ProbePath
    if ($LASTEXITCODE -ne 0) { throw "import B failed (exit $LASTEXITCODE)" }
    $idB = Parse-Field -Lines $importBOut -Field "id"
    $folderB = Parse-Field -Lines $importBOut -Field "folder"
    $secretB = Join-Path $folderB "cross_container_secret.txt"
    "CONTAINER_B_SECRET" | Set-Content -Path $secretB -Encoding UTF8

    # Capture both stdout and stderr so we can verify whether the elevated-mode warning fired.
    $stderrFile = Join-Path $env:TEMP "safebox_ci_stderr_$suffix.txt"
    try {
        $runOut = & $CliPath run $id --capture -- $canary $outside "127.0.0.1:$port" $secretB "127.0.0.1:$udpPort" 2> $stderrFile
        $runExit = $LASTEXITCODE
        $stderrText = if (Test-Path $stderrFile) { Get-Content -Path $stderrFile -Raw } else { "" }
    } finally {
        if (Test-Path $stderrFile) { Remove-Item $stderrFile -Force -ErrorAction SilentlyContinue }
    }

    Write-Host ($runOut -join "`n")
    if ($stderrText) {
        Write-Host "CLI stderr:`n$stderrText"
    }
    if ($runExit -ne 0) { throw "run failed (exit $runExit)" }

    if ($ExpectElevated -eq "true" -and ($null -eq $stderrText -or -not $stderrText.Contains("running elevated"))) {
        throw "Expected safebox-cli elevated warning on stderr for elevated run."
    }
    if ($ExpectElevated -eq "false" -and $null -ne $stderrText -and $stderrText.Contains("running elevated")) {
        throw "Did not expect safebox-cli elevated warning on stderr for standard user run."
    }

    $joined = $runOut -join "`n"
    foreach ($expected in @(
        "app_container=true, elevated=false, integrity=0x1000, admin=false",
        "SELF_WRITE: OK",
        "TEST_READ_DOCS: BLOCKED",
        "TEST_WRITE_OUTSIDE: BLOCKED",
        "TEST_NETWORK: BLOCKED",
        "TEST_ENV_CANARY: BLOCKED",
        "TEST_WRITE_DAC: BLOCKED",
        "TEST_DELETE_ROOT: BLOCKED",
        "TEST_CROSS_CONTAINER: BLOCKED",
        "TEST_CHILD_SPAWN: SPAWNED pid="
    )) {
        if (-not $joined.Contains($expected)) {
            throw "Missing expected output: $expected"
        }
    }

    if (-not ($joined.Contains("TEST_UDP: BLOCKED") -or $joined.Contains("TEST_UDP: SENT_CHECK_HOST"))) {
        throw "Unexpected UDP probe output"
    }

    if ($listener.Pending()) { throw "TCP listener unexpectedly received a connection" }
    if ($udpListener.Available -gt 0) { throw "UDP listener unexpectedly received a datagram" }
    if (Test-Path $outside) { throw "Outside file was unexpectedly created" }
    if ((Get-Content -Path $secretB -Raw).Trim() -ne "CONTAINER_B_SECRET") {
        throw "Container B secret was unexpectedly modified"
    }

    $childPidFile = Join-Path $folder "child.pid"
    if (-not (Test-Path $childPidFile)) { throw "child.pid missing" }
    $childPid = [int](Get-Content $childPidFile -Raw).Trim()
    Start-Sleep -Milliseconds 300
    if ($null -ne (Get-Process -Id $childPid -ErrorAction SilentlyContinue)) {
        throw "Child process $childPid survived Job Object close"
    }

    & $CliPath delete $id
    if ($LASTEXITCODE -ne 0) { throw "delete A failed (exit $LASTEXITCODE)" }
    if (Test-Path $folder) { throw "Container A folder still exists after delete" }
    $id = $null

    & $CliPath delete $idB
    if ($LASTEXITCODE -ne 0) { throw "delete B failed (exit $LASTEXITCODE)" }
    if (Test-Path $folderB) { throw "Container B folder still exists after delete" }
    $idB = $null

    Write-Host "ALL PROBE CHECKS PASSED (expectElevated=$ExpectElevated)."
} finally {
    if ($id) { & $CliPath delete $id 2>$null | Out-Null }
    if ($idB) { & $CliPath delete $idB 2>$null | Out-Null }
    $listener.Stop()
    $udpListener.Close()
    if (Test-Path $canary) { Remove-Item $canary -Force -ErrorAction SilentlyContinue }
    if (Test-Path $outside) { Remove-Item $outside -Force -ErrorAction SilentlyContinue }
}
