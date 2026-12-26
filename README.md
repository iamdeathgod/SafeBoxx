<p align="center">
  <img src="assets/safebox.png" alt="SafeBox icon" width="104" />
</p>

<h1 align="center">SafeBox</h1>

<p align="center">
  <strong>Lightweight, zero-driver Windows application sandboxing built on native AppContainers and Job Objects.</strong>
</p>

<p align="center">
  <a href="https://github.com/iamdeathgod/SafeBoxx/actions/workflows/ci.yml"><img src="https://github.com/iamdeathgod/SafeBoxx/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/iamdeathgod/SafeBoxx/releases/latest"><img src="https://img.shields.io/github/v/release/iamdeathgod/SafeBoxx?label=release" alt="Latest Release" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6?logo=windows&logoColor=white" alt="Windows 10/11 x64" />
  <img src="https://img.shields.io/badge/built%20with-Rust-B7410E?logo=rust&logoColor=white" alt="Built with Rust" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
</p>

<p align="center">
  <a href="#why-safebox">Why SafeBox</a> &bull;
  <a href="#install">Install</a> &bull;
  <a href="#container-modes">Container Modes</a> &bull;
  <a href="#how-isolation-works">How It Works</a> &bull;
  <a href="#usage">Usage</a> &bull;
  <a href="#build--verify">Build</a> &bull;
  <a href="#limitations">Limitations</a>
</p>

---

> [!IMPORTANT]
> **Security notice:** SafeBox **reduces risk** when running untrusted Windows programs, but it does **not** make malware safe. It shares the host Windows kernel and is **not** a substitute for a dedicated virtual machine or disposable hardware when handling confirmed or high-risk malware. See [`SECURITY.md`](SECURITY.md) for the threat model and reporting instructions.

## Why SafeBox

SafeBox is a small, open-source Windows 10/11 sandbox written in Rust directly against the Win32 API (`windows` crate) — **no Sandboxie code, no kernel driver, and no background service**.

- **Zero-capability AppContainer by default** — outbound networking, loopback connections, clipboard access, and access to private user folders (`Documents`, `Desktop`, `Downloads`, etc.) are blocked unless explicitly opted in.
- **Instant 12 GB+ app & game support** — mount large folders **in-place, read-only** (`InPlaceReadOnly`) with zero copying and zero extra disk usage; SafeBox grants only an inheriting Read & Execute ACE and revokes it cleanly on delete.
- **Fail-closed process launch** — processes start suspended with `SECURITY_CAPABILITIES`, `JOB_LIST`, and mitigation policies attached atomically, and are terminated before resuming if *any* token or Job Object check fails.
- **Disposable ephemeral runs** — run an executable once with `run-once` (or **Run Once** in the GUI) and automatically delete the container profile, scratch folder, and any in-place ACE on exit.
- **Built-in inspection & diffing** — zero-dependency SHA-256 hashing, PE header inspection (architecture, subsystem, signature directory), live sanitized stdout/stderr viewer, and fast `mtime`-based post-run file change diffs.
- **Per-container resource policies** — configurable RAM cap, active process limit, capture timeout, clipboard toggle, outbound `internetClient` toggle, and a one-click **Game Preset** (`16 GiB RAM / 128 processes`).

---

## Install

Download the latest release from [GitHub Releases](https://github.com/iamdeathgod/SafeBoxx/releases/latest):

| Artifact | Description |
| :--- | :--- |
| **`SafeBox-Setup-0.6.0.exe`** | Per-user Inno Setup installer (no admin prompt by default). Bundles `safebox-gui.exe` and `safebox-cli.exe` with embedded icons, optional Desktop shortcut, and an optional (unchecked by default) `.exe` right-click menu entry: **Run in SafeBox (Ephemeral)**. |
| **`SafeBox-v0.6.0-windows-x64.zip`** | Portable archive containing `safebox-gui.exe`, `safebox-cli.exe`, `README.md`, `LICENSE`, and `SECURITY.md`. |
| **`SHA256SUMS.txt`** | SHA-256 checksums for verifying downloaded release artifacts. |

> [!NOTE]
> Release binaries are currently **unsigned** (Authenticode signing is wired into CI via `scripts/sign-windows.ps1` and activates automatically when signing secrets are configured). Verify downloads against `SHA256SUMS.txt`:
> ```powershell
> Get-FileHash .\SafeBox-Setup-0.6.0.exe -Algorithm SHA256
> Get-Content .\SHA256SUMS.txt
> ```

**Requirements:** Windows 10 version 1703 or newer (or Windows 11), x64.

---

## Container Modes

SafeBox supports two modes for running executables so both small untrusted binaries and multi-gigabyte apps or games work cleanly:

| | **Copy** *(default)* | **In-Place Read-Only** (`[RO]`) |
| :--- | :--- | :--- |
| **Best for** | Standalone `.exe` files and small apps | 12 GB+ apps, games, and large asset trees |
| **Import speed** | Copies files (1 MiB streaming buffer) | **Instant** (zero file copying) |
| **Extra disk usage** | Full copy of source folder | **Near zero** (tiny scratch folder only) |
| **Copy safety limits** | Max 2 GiB, 10,000 files, depth 32 | No copy limits (source stays in place) |
| **Source folder ACL** | Untouched | Single inheriting `(RX)` ACE merged into existing DACL; revoked on delete |
| **App write access** | Container folder (`containers\<id>\`) | Read-only on source; writable only in AppContainer `AC\Temp` & `SAFEBOX_SCRATCH` |
| **Reset behavior** | Re-copies clean state from original source | Wipes & recreates scratch folder (source untouched) |
| **Delete behavior** | Deletes container copy & profile | Revokes `(RX)` ACE & deletes scratch/profile (source files preserved) |

---

## How Isolation Works

### Fail-Closed Launch Pipeline

```mermaid
flowchart TD
    A["Validate metadata, policy bounds & reparse points"] --> B["Acquire exclusive cross-process ContainerLock"]
    B --> C["Create Job Object (KILL_ON_JOB_CLOSE, RAM/proc caps, UI restrictions)"]
    C --> D["Ensure AppContainer Temp dir & build sanitized env block"]
    D --> E["CreateProcess suspended (SECURITY_CAPABILITIES + JOB_LIST + MITIGATION_POLICY)"]
    E --> F{"Running elevated?"}
    F -- "Yes" --> G["CreateRestrictedToken (LUA_TOKEN | DISABLE_MAX_PRIVILEGE) -> CreateProcessAsUserW"]
    F -- "No (standard user)" --> H["CreateProcessW directly"]
    G --> I["Verify IsProcessInJob + TokenIsAppContainer + Low IL (<= 0x1000) + non-admin + exact capabilities"]
    H --> I
    I -- "Any check fails" --> J["Terminate suspended process & return error"]
    I -- "All checks pass" --> K["ResumeThread"]
```

### Defense-in-Depth Layers

| Layer | Implementation |
| :--- | :--- |
| **Identity & Network** | Dedicated AppContainer profile (`SafeBox.<id>`) created via `CreateAppContainerProfile` with **zero capabilities** by default. Outbound internet (`internetClient` / `S-1-15-3-1`) is strictly opt-in per container and verified exactly in the child token before resuming. |
| **Process Containment** | Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION`, active process cap (`1..=1024`, default `64`), memory cap (`16..=32768 MiB`, default `4096` on 64-bit), and UI restrictions (`SYSTEMPARAMETERS`, `DISPLAYSETTINGS`, `GLOBALATOMS`, `EXITWINDOWS`, `DESKTOP`, plus clipboard read/write unless opted in). |
| **Exploit Mitigations** | Attached atomically at process creation via `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`: `HEAP_TERMINATE_ALWAYS_ON`, `EXTENSION_POINT_DISABLE_ALWAYS_ON`, and `IMAGE_LOAD_NO_REMOTE_ALWAYS_ON`. |
| **Elevation Guard** | Both binaries embed an `asInvoker` manifest. If SafeBox is launched elevated anyway, it derives a restricted `LUA_TOKEN` (disabling `BUILTIN\Administrators`) before spawning so the target **never** runs as administrator. |
| **Filesystem ACLs** | **Copy** mode applies a **protected, explicit DACL** via an open handle (`FILE_FLAG_OPEN_REPARSE_POINT`), granting the container SID R/W/X + `FILE_DELETE_CHILD` on root (plus `DELETE` on children), omitting `WRITE_DAC` and `WRITE_OWNER`. **In-Place Read-Only** mode merges only `FILE_GENERIC_READ \| FILE_GENERIC_EXECUTE` into the existing DACL (fails closed on NULL DACL; never sets `PROTECTED_DACL_SECURITY_INFORMATION`) and revokes it with `REVOKE_ACCESS` on delete or rollback. |
| **In-Place Source Guards** | `validate_in_place_source` refuses drive/UNC roots, reparse points or symlinked ancestors, SafeBox's own data directory tree, `WINDIR`/`SystemRoot`, `Users`, `USERPROFILE`, `LOCALAPPDATA`, `APPDATA`, `ProgramData`, `ProgramFiles`/`ProgramFiles(x86)`, user libraries (`Documents`, `Desktop`, `Downloads`, `Pictures`, `Videos`, `Music`), and credential directories (`.ssh`, `.gnupg`, `.aws`). |
| **Reparse & Import Safety** | Imports, exports, deletes, and Temp creation open handles with `FILE_FLAG_OPEN_REPARSE_POINT` to prevent TOCTOU races, unlink symlinks/junctions without recursing, reject hardlinked files inside folders (while allowing a top-level hardlinked `.exe`), and stream only the default data stream (stripping NTFS Alternate Data Streams). |
| **Environment & Stdio** | Child processes receive a minimal, sorted Unicode environment block (no host secrets leaked). SafeBox passes the unsandboxed base `LOCALAPPDATA` so Windows cleanly redirects `LOCALAPPDATA`/`TEMP`/`TMP` to `%LOCALAPPDATA%\Packages\SafeBox.<id>\AC[\Temp]` without path doubling, and exposes `SAFEBOX_SCRATCH` for SafeBox's owned writable folder. Captured stdout/stderr is bounded (1 MiB cap, configurable timeout) and ANSI-stripped. |
| **External Metadata & Locking** | Container config lives outside the sandbox at `%LOCALAPPDATA%\SafeBox\meta\<id>.json` (atomic temp + `fsync` + rename) with exclusive cross-process locks in `%LOCALAPPDATA%\SafeBox\locks\<id>.lock`. |

### Storage Layout

```text
%LOCALAPPDATA%\SafeBox\
├── containers\<id>\    # Writable container folder (Copy) or scratch folder (In-Place RO)
├── meta\<id>.json      # Container metadata, notes, run history & policy (outside sandbox)
└── locks\<id>.lock     # Cross-process exclusive lock file (auto-released by OS on exit)
```

---

## Usage

### Desktop GUI (`safebox-gui`)

Launch from the Start Menu / Desktop shortcut, or build and run locally:

```powershell
cargo run -p safebox-gui
```

- **Import apps:** Drag and drop an `.exe` file or folder onto the window, or use **Add .exe...**, **Add folder...**, or **Link Folder (RO)...** (if a copied folder exceeds copy limits, SafeBox prompts to link it in-place read-only instead).
- **Manage & inspect:** Filter containers with the search box, toggle Light/Dark theme, edit inline **Name** and **Notes**, pick the entry `.exe` from the dropdown, view disk usage and run history, and inspect static PE metadata and SHA-256 hash (**Copy Hash**).
- **Sandbox Policy:** Configure RAM limit, process limit, capture timeout, clipboard access, and outbound internet access — or apply **Game Preset (16 GiB / 128 procs)** — then click **Save Limits**.
- **Run & inspect output:** Use **Run**, **Run Once** (ephemeral), **Stop**, **Open Folder**, **Reset**, **Delete**, **Add File...**, and **Export File...**. View live sanitized stdout/stderr (**Copy** / **Clear**) and post-run **File Changes** diffs.
- **Keyboard shortcuts:** `Ctrl+R` (Run), `Ctrl+Shift+S` (Stop), `Delete` (Delete selected container with confirmation).

### Command-Line Interface (`safebox-cli`)

```powershell
# Import a small app (Copy mode) or mount a large app/game (In-Place Read-Only + Game Preset)
safebox-cli import path\to\app.exe
safebox-cli import --in-place --game-preset D:\Games\MyGame --entry Bin\Game.exe

# Disposable run (imports, executes, and deletes container + revokes ACL on exit)
safebox-cli run-once path\to\untrusted.exe --capture --timeout 30 -- --arg1 val1

# Run an existing container with captured, sanitized output
safebox-cli run <id> --capture -- <optional args>

# Inspect, list, reset, transfer files, prune orphans, and delete
safebox-cli list --json
safebox-cli info <id> --json
safebox-cli add-file <id> path\to\input.dat
safebox-cli export-file <id> output\report.txt C:\Users\You\Desktop\report.txt
safebox-cli reset <id>
safebox-cli prune --json
safebox-cli delete <id>
```

#### Subcommands

| Command | Purpose |
| :--- | :--- |
| `import <path> [--entry <rel>] [--in-place] [policy]` | Import an `.exe` or folder into a new container (or link in-place read-only). |
| `run-once <path> [--entry <rel>] [--in-place] [--capture] [--timeout <s>] [policy] [-- args...]` | Ephemeral import, run, and guaranteed cleanup on exit. |
| `run <id> [--capture] [--timeout <s>] [-- args...]` | Launch a container inside its AppContainer and Job Object. |
| `list [--json]` | List all containers with mode/policy badges (`[RO]`, `[NET]`, `[CLIP]`). |
| `info <id> [--json]` | Show metadata, policy, disk usage, and static PE inspection + SHA-256. |
| `reset <id>` | Reset container to a clean copy of source (or wipe scratch dir in `[RO]` mode). |
| `add-file <id> <source>` | Safely copy an extra file into an existing container folder. |
| `export-file <id> <rel_path> <dest>` | Safely export one file out (rejects traversal, reparse points, existing destination). |
| `prune [--json]` | Remove orphaned container folders and stale unlocked lock files. |
| `delete <id>` | Stop process tree, revoke any `[RO]` ACE, delete folder & profile, remove metadata. |

#### Policy Flags (`import` and `run-once`)

| Flag | Range / Effect | Default |
| :--- | :--- | :--- |
| `--game-preset` | Sets `16384` MiB RAM & `128` processes (network/clipboard stay opt-in) | Off |
| `--max-memory-mb <MB>` | Job Object commit limit (`16..=32768`) | `4096` (64-bit) / `1024` (32-bit) |
| `--max-processes <N>` | Job Object active process limit (`1..=1024`) | `64` |
| `--timeout-secs <S>` | Default capture timeout (`1..=86400`) | `120` |
| `--allow-clipboard` | Permit clipboard read/write inside Job Object | Blocked |
| `--allow-internet` | Grant `internetClient` (`S-1-15-3-1`) capability | Blocked |

---

## Repository Structure

| Path | Description |
| :--- | :--- |
| `crates/safebox-core/src/acl.rs` | Handle-based protected DACL setup, surgical `(RX)` grant, and `REVOKE_ACCESS` cleanup. |
| `crates/safebox-core/src/appcontainer.rs` | AppContainer profile lifecycle, SID derivation, `GetAppContainerFolderPath`, bidi-safe text sanitization. |
| `crates/safebox-core/src/job.rs` | Job Object wrapper (`KILL_ON_JOB_CLOSE`, memory/process limits, UI restrictions). |
| `crates/safebox-core/src/token.rs` | `LUA_TOKEN` creation and pre-resume AppContainer/IL/admin/capability verifier. |
| `crates/safebox-core/src/storage.rs` | Container modes, `validate_in_place_source`, reparse-safe copy/delete, locking, metadata, reset, prune. |
| `crates/safebox-core/src/inspect.rs` | Zero-dependency FIPS 180-4 SHA-256, PE parser, `dir_stats`, and fast `mtime`-based directory diffs. |
| `crates/safebox-core/src/launch.rs` | Fail-closed launcher, mitigation policies, sanitized env builder, bounded ANSI-stripped output capture. |
| `crates/safebox-cli/` | CLI binary (`safebox-cli`) and end-to-end Windows AppContainer integration tests (`tests/isolation.rs`). |
| `crates/safebox-gui/` | Single-window `egui` / `eframe` desktop UI (`glow` OpenGL backend). |
| `crates/safebox-probe/` | Self-test executable that verifies token isolation, filesystem/network blocks, env sanitization, and Job cleanup. |
| `installer/safebox.iss` | Inno Setup 6 installer script (per-user, optional right-click ephemeral task, conditional signing). |
| `scripts/` | `sync-version.py`, `sign-windows.ps1`, and `run-probe-check.ps1` (shared elevated + standard-user CI probe). |

---

## Build & Verify

### Prerequisites
- Windows 10 (1703+) or Windows 11, x64
- Rust toolchain (MSVC target) and Visual Studio Build Tools
- *(Optional)* [Inno Setup 6](https://jrsoftware.org/isinfo.php) for building the installer
- *(Optional)* Python 3 for version sync checks (`scripts/sync-version.py`)

### Commands

```powershell
# Build probe binary and run all unit + integration tests (including AppContainer isolation tests)
cargo build -p safebox-probe
cargo test --workspace

# Check formatting, lints, and version synchronization
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
python scripts/sync-version.py --check

# Release build (GUI hides console window)
cargo build --workspace --release

# Build the Windows installer (outputs dist\SafeBox-Setup-0.6.0.exe)
ISCC.exe installer\safebox.iss
```

<details>
<summary><strong>Authenticode Code Signing (Optional)</strong></summary>

Local signing with `scripts/sign-windows.ps1`:

```powershell
$env:WINDOWS_CERT_PASSWORD = "<certificate password>"
.\scripts\sign-windows.ps1 `
  -Files target\release\safebox-gui.exe, target\release\safebox-cli.exe `
  -PfxPath path\to\codesign.pfx `
  -IssFile installer\safebox.iss
```

In GitHub Actions (`.github/workflows/release.yml`), set these repository secrets to sign binaries, the uninstaller, and the setup executable automatically:

| Secret | Required | Description |
| :--- | :---: | :--- |
| `WINDOWS_CERT_PFX_BASE64` | Yes | Base64-encoded `.pfx` code-signing certificate |
| `WINDOWS_CERT_PASSWORD` | Yes | Password for the `.pfx` file |
| `WINDOWS_TIMESTAMP_URL` | No | RFC 3161 timestamp URL (defaults to `http://timestamp.digicert.com`) |

The workflow verifies every signature with `signtool.exe verify /pa /all` and cleans up temporary key material afterward. If neither required secret is set, releases build unsigned with a notice; if only one is set, the build fails closed.

</details>

### Running the Isolation Probe Manually

```powershell
$canary  = Join-Path $env:USERPROFILE "Documents\safebox_test_canary.txt"
$outside = Join-Path $env:TEMP "safebox_escape_write_test.txt"
"SECRET" | Set-Content $canary

$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
$listener.Start()
$port = $listener.LocalEndpoint.Port

$out = .\target\debug\safebox-cli.exe import .\target\debug\safebox-probe.exe
$id  = (($out | Where-Object { $_ -match "^\s*id:\s+(\S+)" } | Select-Object -First 1) -replace "^\s*id:\s+", "").Trim()
.\target\debug\safebox-cli.exe run $id --capture -- $canary $outside "127.0.0.1:$port"

$listener.Stop()
Remove-Item $canary -Force
.\target\debug\safebox-cli.exe delete $id
```

Expected probe results:
- `TOKEN: app_container=true, elevated=false, integrity_rid=0x1000`
- `SELF_WRITE: OK` *(in Copy mode; `FAIL (Access is denied)` in In-Place Read-Only mode)*
- `TEST_TEMP_WRITE: OK` and `TEST_SCRATCH_WRITE: OK`
- `TEST_READ_DOCS: BLOCKED (Access is denied. (os error 5))`
- `TEST_WRITE_OUTSIDE: BLOCKED (Access is denied. (os error 5))`
- `TEST_NETWORK: BLOCKED (...)` *(TCP listener receives zero connections)*
- `TEST_ENV_CANARY: BLOCKED (not present in environment)`
- `TEST_WRITE_DAC: BLOCKED` and `TEST_DELETE_ROOT: BLOCKED`
- `TEST_CHILD_SPAWN: SPAWNED pid=<N>` *(terminated when the Job Object closes on exit)*

CI runs this probe suite under **both** the elevated runner and a temporary standard non-elevated user account on every PR and push.

---

## Limitations

- **Not malware-proof:** AppContainer shares the host OS kernel. Kernel exploits, driver vulnerabilities, CPU side channels, and resources readable by `ALL APPLICATION PACKAGES` remain outside the boundary.
- **No registry/filesystem virtualization:** SafeBox does not use a kernel minifilter driver. Apps that hardcode writes to protected paths (e.g., `Program Files` or unsandboxed shared `%APPDATA%` paths) may fail to run.
- **In-place read-only trade-off:** In `[RO]` mode, the sandboxed app can read the linked folder contents (which is why sensitive system/user/credential directories are blocked), and games that insist on writing saves or config files directly next to their `.exe` may fail unless redirected to `%LOCALAPPDATA%` or `%TEMP%`.
- **Network off by default:** Zero capabilities block outbound and loopback connections unless `--allow-internet` is explicitly enabled.
- **Windows version:** `PROC_THREAD_ATTRIBUTE_JOB_LIST` requires Windows 10 1703+ (including Windows 11).
- **Elevated host nuance:** When SafeBox itself is launched elevated, it derives a restricted `LUA_TOKEN` and uses `DETACHED_PROCESS` for captured stdio (since `CREATE_NO_WINDOW` triggers `0xC0000142` under `LUA_TOKEN` + AppContainer). Running SafeBox as a standard non-elevated user is still recommended.
- **GUI renderer:** `safebox-gui` uses `eframe`'s OpenGL (`glow`) backend instead of `wgpu` to avoid a driver crash (`0xC0000005`) seen with `wgpu` Vulkan on Intel UHD Graphics 620 (`igvk64.dll`).
- **Self-writable container folder:** In Copy mode, the container's AppContainer SID can modify or delete files inside its own `%LOCALAPPDATA%\SafeBox\containers\<id>\` directory (metadata and locks stay outside).

---

## Contributing & Security

- Contributions are welcome — see [`CONTRIBUTING.md`](CONTRIBUTING.md).
- Please report security vulnerabilities privately via GitHub Security Advisories as described in [`SECURITY.md`](SECURITY.md).
- Licensed under the [MIT License](LICENSE).
