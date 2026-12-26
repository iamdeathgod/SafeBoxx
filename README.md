<p align="center">
  <img src="assets/safebox.png" alt="SafeBox icon" width="96" />
</p>

<h1 align="center">SafeBox</h1>

<p align="center">
  <a href="https://github.com/iamdeathgod/SafeBoxx/actions/workflows/ci.yml"><img src="https://github.com/iamdeathgod/SafeBoxx/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/iamdeathgod/SafeBoxx/releases"><img src="https://img.shields.io/github/v/release/iamdeathgod/SafeBoxx" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
</p>

> **Security notice:** SafeBox **reduces risk** when running untrusted Windows programs, but it does **not** make malware safe. Do not rely on it as a substitute for a full virtual machine or disposable hardware when handling confirmed or high-risk malware.

SafeBox is a small, open-source Windows 10/11 application written in Rust that runs untrusted executables inside an isolated **Windows AppContainer** with zero capabilities and a **Job Object** configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. It is implemented directly against Windows APIs via the `windows` crate—no Sandboxie code and no kernel driver.

## How it works

Each imported app gets:
- Its own **AppContainer profile** (`SafeBox.<id>`), created with `CreateAppContainerProfile` and **zero capabilities** (no network access, no private library access).
- Its own **container folder** (`%LOCALAPPDATA%\SafeBox\containers\<id>\`).
- Container metadata stored **outside** the container folder (`%LOCALAPPDATA%\SafeBox\meta\<id>.json`) so the sandboxed process cannot modify its own configuration.
- Explicit read/write/execute/delete permissions (`FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE | FILE_DELETE_CHILD`, inheriting to children) granted **only** to that container's SID on its own folder. `WRITE_DAC` and `WRITE_OWNER` are intentionally omitted, and no permissions are loosened anywhere else.

When launching a container, SafeBox fails closed:
1. Validates that neither the container folder nor the entry executable traverses a reparse point (symlink or junction).
2. Creates a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
3. Launches the process **suspended** (`CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT`) with both `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` (container SID, zero capabilities) and `PROC_THREAD_ATTRIBUTE_JOB_LIST` (attaching the Job Object atomically at creation time).
   - When SafeBox runs as a standard (non-elevated) user, it calls `CreateProcessW` directly.
   - If SafeBox itself happens to be launched elevated (e.g., as an administrator account), it derives a restricted non-admin token with `CreateRestrictedToken(LUA_TOKEN | DISABLE_MAX_PRIVILEGE)` (disabling `BUILTIN\Administrators`) and calls `CreateProcessAsUserW` so the target **never** runs as administrator.
4. Actively verifies the suspended process is inside the Job Object (`IsProcessInJob`).
5. Inspects the child process token before resuming and **aborts (terminating the suspended process)** unless:
   - `TokenIsAppContainer` is true,
   - `TokenElevation` is 0 (not elevated),
   - `TokenIntegrityLevel` is Low (`0x1000`) or lower, and
   - `BUILTIN\Administrators` is not enabled (`CheckTokenMembershipEx` with `CTMF_INCLUDE_APPCONTAINER`).
6. Calls `ResumeThread` only after every check succeeds.

Both `safebox-cli.exe` and `safebox-gui.exe` embed an `asInvoker` application manifest so Windows never prompts for elevation.

Deleting a container stops any running process tree, removes the container folder via Win32 `GetFileAttributesW` / `FindFirstFileW` checking `FILE_ATTRIBUTE_REPARSE_POINT` first (so symlinks and junctions are unlinked directly and **never** followed), calls `DeleteAppContainerProfile`, and removes the metadata JSON only after cleanup succeeds. Importing a file or folder also rejects reparse points.

## Workspace layout

- `crates/safebox-core`: AppContainer profile management, folder DACL helper, Job Object wrapper, token verifier, reparse-point-safe copy/delete, and fail-closed launcher.
- `crates/safebox-cli`: Command-line interface (`import`, `list`, `run`, `delete`).
- `crates/safebox-gui`: Single-window `egui` / `eframe` UI with drag-and-drop import, `Run`, `Stop`, and `Delete` (with confirmation dialog).
- `crates/safebox-probe`: Harmless test executable that checks its own token and attempts to write inside its folder, read a canary file in `Documents`, write outside its folder, open an outbound TCP connection, and leave a sleeping child process running.

## Build steps

Requirements:
- Windows 10 or 11
- Rust toolchain (MSVC target) and Visual Studio Build Tools

```powershell
# Build all crates and run automated unit + integration tests (including the AppContainer probe)
cargo build -p safebox-probe
cargo test --workspace

# Release build (GUI hides the console window)
cargo build --workspace --release

# Build the Windows installer (requires Inno Setup 6)
ISCC.exe installer\safebox.iss

# Optional: Authenticode-sign binaries and compile+sign the installer & uninstaller
$env:WINDOWS_CERT_PASSWORD = "<certificate password>"
.\scripts\sign-windows.ps1 `
  -Files target\release\safebox-gui.exe, target\release\safebox-cli.exe `
  -PfxPath path\to\codesign.pfx `
  -IssFile installer\safebox.iss
```

### Release code signing (GitHub Actions)
To Authenticode-sign release builds automatically in `.github/workflows/release.yml`, configure these repository secrets:
- `WINDOWS_CERT_PFX_BASE64`: base64-encoded `.pfx` code-signing certificate
- `WINDOWS_CERT_PASSWORD`: password for the `.pfx` file
- `WINDOWS_TIMESTAMP_URL` *(optional)*: RFC 3161 timestamp server URL (defaults to `http://timestamp.digicert.com`)

When both required secrets are set, the workflow signs `safebox-gui.exe`, `safebox-cli.exe`, the Inno Setup uninstaller, and `SafeBox-Setup-<version>.exe`, verifies every signature with `signtool.exe verify /pa /all`, and removes the temporary certificate and PFX file afterward. If neither secret is set, releases are built unsigned with a workflow notice; if only one is set, the build fails closed.

## Usage

### GUI
```powershell
cargo run -p safebox-gui
```
1. Drag and drop an `.exe` file or an app folder into the window — or click **Add .exe...** / **Add folder...**. Files are copied into a new container folder on a background thread.
2. Select the container in the list (if a folder contains multiple `.exe` files, pick the entry executable from the dropdown; optional command-line arguments can be saved per container).
3. Use **Run**, **Stop**, **Open Folder**, and **Delete** (`Delete` prompts for confirmation).

The Windows installer (`dist\SafeBox-Setup-0.6.0.exe`) installs per-user by default (no admin prompt), embeds the SafeBox icon on both executables, and offers a Desktop shortcut (checked by default).

### CLI
```powershell
cargo run -p safebox-cli -- import path\to\app.exe
cargo run -p safebox-cli -- list
cargo run -p safebox-cli -- run <id> --capture -- <optional args>
cargo run -p safebox-cli -- delete <id>
```

## Running the isolation probe

Import `safebox-probe.exe` and run it inside a container with a canary file in `Documents`, an outside write path, and a local TCP listener:

```powershell
$canary = Join-Path $env:USERPROFILE "Documents\safebox_test_canary.txt"
$outside = Join-Path $env:TEMP "safebox_escape_write_test.txt"
"SECRET" | Set-Content $canary

$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
$listener.Start()
$port = $listener.LocalEndpoint.Port

$out = .\target\debug\safebox-cli.exe import .\target\debug\safebox-probe.exe
$id = (($out | Where-Object { $_ -match "^\s*id:\s+(\S+)" } | Select-Object -First 1) -replace "^\s*id:\s+", "").Trim()
.\target\debug\safebox-cli.exe run $id --capture -- $canary $outside "127.0.0.1:$port"

$listener.Stop()
Remove-Item $canary -Force
.\target\debug\safebox-cli.exe delete $id
```

Expected output:
- `TOKEN: app_container=true, elevated=false, integrity_rid=0x1000`
- `SELF_WRITE: OK`
- `TEST_READ_DOCS: BLOCKED (Access is denied. (os error 5))`
- `TEST_WRITE_OUTSIDE: BLOCKED (Access is denied. (os error 5))`
- `TEST_NETWORK: BLOCKED (...)` (and the TCP listener sees zero incoming connections)
- `TEST_CHILD_SPAWN: SPAWNED pid=<N>` (and PID `<N>` is terminated when `safebox-cli run` exits and closes the Job Object)

## Limitations

- **Not malware-proof:** Windows AppContainer shares the host OS kernel. Kernel exploits, CPU side channels, UI/clipboard/input interactions, or apps granted OS-wide read access via `ALL APPLICATION PACKAGES` can still expose risk.
- **No registry/filesystem virtualization:** This is standard AppContainer isolation without a kernel minifilter driver. Programs that require writing to arbitrary paths (e.g., `Program Files` or shared `%APPDATA%` locations) may fail to run.
- **No network:** Zero capabilities means outbound and loopback network connections are blocked by design.
- **Windows version requirement:** `PROC_THREAD_ATTRIBUTE_JOB_LIST` requires Windows 10 version 1703 or newer (including Windows 11).
- **Elevated host nuance:** When SafeBox is run from an elevated account, `CreateProcessW` alone inherits `TokenElevation = 1` and `BUILTIN\Administrators`. SafeBox handles this by deriving a restricted `LUA_TOKEN` and launching via `CreateProcessAsUserW` with `DETACHED_PROCESS` when capturing stdio (since `CREATE_NO_WINDOW` triggers `0xC0000142` under `LUA_TOKEN` + AppContainer). Running SafeBox as a standard non-elevated user is still recommended.
- **App compatibility:** Some Windows console/GUI apps fail under AppContainer or strict `LUA_TOKEN` restrictions if they depend on resources unavailable to a zero-capability container.
- **GUI renderer:** `safebox-gui` uses `eframe`'s OpenGL (`glow`) backend instead of `wgpu` because the default `wgpu` Vulkan backend crashed inside Intel UHD Graphics 620's `igvk64.dll` driver (`0xC0000005`).
- **Metadata outside container:** Because container files live under `%LOCALAPPDATA%\SafeBox\containers\<id>`, the container's own AppContainer SID can still modify or delete everything inside its own folder.

## License

MIT
