<#
.SYNOPSIS
    Signs Windows executables and/or compiles and signs the SafeBox Inno Setup installer
    using Authenticode (SHA-256 + RFC 3161 timestamp).

.DESCRIPTION
    Temporarily imports the PFX into Cert:\CurrentUser\My using a SecureString (keeping the
    PFX password off signtool.exe's command line), signs all target files by SHA-1 thumbprint,
    optionally invokes ISCC.exe with SignTool + SignedUninstaller enabled so the embedded
    uninstaller and setup executable are both signed, verifies every signature, and removes
    the certificate from the store in a finally block.
#>
[CmdletBinding()]
param(
    [string[]]$Files = @(),
    [Parameter(Mandatory = $true)]
    [string]$PfxPath,
    [string]$PfxPassword = $env:WINDOWS_CERT_PASSWORD,
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [string]$IsccPath = "",
    [string]$IssFile = "",
    [string]$InstallerOutputDir = "dist",
    [switch]$NoTimestamp,
    [switch]$AllowUntrusted
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Find-SignTool {
    $kitRoots = @(
        "${env:ProgramFiles(x86)}\Windows Kits\10\bin",
        "${env:ProgramFiles}\Windows Kits\10\bin"
    )
    $candidates = @()
    foreach ($root in $kitRoots) {
        if (-not (Test-Path $root)) { continue }
        $versions = Get-ChildItem -Path $root -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^\d+(\.\d+)+$' } |
            Sort-Object {
                try { [version]$_.Name } catch { [version]"0.0.0.0" }
            } -Descending
        foreach ($ver in $versions) {
            $exe = Join-Path $ver.FullName "x64\signtool.exe"
            if (Test-Path $exe) {
                $candidates += $exe
            }
        }
    }
    if ($candidates.Count -gt 0) {
        return $candidates[0]
    }
    $onPath = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($onPath) {
        Write-Warning "Using signtool.exe from PATH ($($onPath.Source)); Windows SDK x64 kit not found."
        return $onPath.Source
    }
    throw "signtool.exe not found in Windows SDK bin directories or PATH."
}

function Invoke-SignFile {
    param(
        [string]$SignTool,
        [string]$Thumbprint,
        [string]$FilePath
    )
    if (-not (Test-Path $FilePath -PathType Leaf)) {
        throw "File to sign not found: $FilePath"
    }
    $signArgs = @(
        "sign",
        "/s", "My",
        "/sha1", $Thumbprint,
        "/fd", "SHA256"
    )
    if (-not $NoTimestamp) {
        if (-not $TimestampUrl) {
            throw "TimestampUrl must be non-empty unless -NoTimestamp is specified."
        }
        $signArgs += @("/tr", $TimestampUrl, "/td", "SHA256")
    }
    $signArgs += @(
        "/d", "SafeBox",
        "/du", "https://github.com/iamdeathgod/SafeBoxx",
        $FilePath
    )
    Write-Host "Signing $FilePath ..."
    & $SignTool @signArgs
    if ($LASTEXITCODE -ne 0) {
        throw "signtool sign failed for $FilePath (exit code $LASTEXITCODE)"
    }
}

function Invoke-VerifyFile {
    param(
        [string]$SignTool,
        [string]$Thumbprint,
        [string]$FilePath
    )
    Write-Host "Verifying signature on $FilePath ..."
    if ($AllowUntrusted) {
        $sig = Get-AuthenticodeSignature -FilePath $FilePath
        if ($null -eq $sig.SignerCertificate) {
            throw "Verification failed for ${FilePath}: missing SignerCertificate (status=$($sig.Status))"
        }
        if ($sig.SignerCertificate.Thumbprint -ne $Thumbprint) {
            throw "Verification failed for ${FilePath}: thumbprint mismatch (got $($sig.SignerCertificate.Thumbprint), expected $Thumbprint)"
        }
        if ($sig.Status -in @("NotSigned", "HashMismatch", "NotSupportedFileFormat")) {
            throw "Verification failed for ${FilePath}: invalid signature status $($sig.Status)"
        }
        Write-Host "  OK (AllowUntrusted): status=$($sig.Status), thumbprint=$($sig.SignerCertificate.Thumbprint)"
    } else {
        & $SignTool verify /pa /all /v $FilePath
        if ($LASTEXITCODE -ne 0) {
            throw "signtool verify failed for $FilePath (exit code $LASTEXITCODE)"
        }
    }
}

if (-not (Test-Path $PfxPath -PathType Leaf)) {
    throw "PFX file not found: $PfxPath"
}
if ([string]::IsNullOrEmpty($PfxPassword)) {
    throw "PFX password is required (pass -PfxPassword or set WINDOWS_CERT_PASSWORD)."
}

$signtool = Find-SignTool
Write-Host "Using signtool: $signtool"

$securePassword = ConvertTo-SecureString -String $PfxPassword -AsPlainText -Force
$cert = $null
$thumbprint = $null
$signedFiles = @()

try {
    $cert = Import-PfxCertificate -FilePath $PfxPath -CertStoreLocation "Cert:\CurrentUser\My" -Password $securePassword
    $thumbprint = $cert.Thumbprint
    if (-not $thumbprint) {
        throw "Imported certificate has an empty thumbprint."
    }
    Write-Host "Imported signing certificate: subject='$($cert.Subject)', thumbprint='$thumbprint', notAfter='$($cert.NotAfter.ToString('u'))'"

    foreach ($file in $Files) {
        Invoke-SignFile -SignTool $signtool -Thumbprint $thumbprint -FilePath $file
        Invoke-VerifyFile -SignTool $signtool -Thumbprint $thumbprint -FilePath $file
        $signedFiles += $file
    }

    if ($IssFile) {
        if (-not $IsccPath) {
            $IsccPath = (Get-Command ISCC.exe -ErrorAction SilentlyContinue).Source
        }
        if (-not $IsccPath -or -not (Test-Path $IsccPath -PathType Leaf)) {
            throw "ISCC.exe not found; provide -IsccPath."
        }
        if (-not (Test-Path $IssFile -PathType Leaf)) {
            throw "Inno Setup script not found: $IssFile"
        }

        $signToolSpec = "`$q$signtool`$q sign /s My /sha1 $thumbprint /fd SHA256"
        if (-not $NoTimestamp) {
            $signToolSpec += " /tr `$q$TimestampUrl`$q /td SHA256"
        }
        $signToolSpec += " /d `$qSafeBox`$q /du `$qhttps://github.com/iamdeathgod/SafeBoxx`$q `$f"

        Write-Host "Compiling and signing installer via $IsccPath ..."
        & $IsccPath /DUseSignTool "/Ssafebox=$signToolSpec" $IssFile
        if ($LASTEXITCODE -ne 0) {
            throw "ISCC failed (exit code $LASTEXITCODE)"
        }

        $installers = Get-ChildItem -Path $InstallerOutputDir -Filter "SafeBox-Setup-*.exe" -File -ErrorAction SilentlyContinue
        if (-not $installers -or $installers.Count -eq 0) {
            throw "No SafeBox-Setup-*.exe found in $InstallerOutputDir after ISCC."
        }
        foreach ($installer in $installers) {
            Invoke-VerifyFile -SignTool $signtool -Thumbprint $thumbprint -FilePath $installer.FullName
            $signedFiles += $installer.FullName
        }
    }

    if ($env:GITHUB_STEP_SUMMARY) {
        @(
            "### Authenticode Code Signing",
            "- Status: **Signed**",
            "- Subject: ``$($cert.Subject)``",
            "- Thumbprint: ``$thumbprint``",
            "- Expires: ``$($cert.NotAfter.ToString('u'))``",
            "- Timestamped: ``$(-not $NoTimestamp)``",
            "- Signed files: $($signedFiles.Count)"
        ) | Add-Content -Path $env:GITHUB_STEP_SUMMARY -Encoding UTF8
    }
} finally {
    if ($thumbprint) {
        $storePath = "Cert:\CurrentUser\My\$thumbprint"
        if (Test-Path $storePath) {
            Remove-Item -Path $storePath -Force -ErrorAction SilentlyContinue
            Write-Host "Removed temporary signing certificate from Cert:\CurrentUser\My."
        }
    }
    $securePassword.Dispose()
}
