# Security Policy

## Scope & Threat Model

SafeBox runs untrusted Windows 10/11 executables inside a **zero-capability Windows AppContainer** and a **Job Object** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).

> **SafeBox reduces risk, but it does not make malware safe.**
> Do not use SafeBox as a substitute for a dedicated virtual machine or disposable hardware when handling confirmed or high-risk malware.

### Expected protections
- No network access (zero capabilities).
- No access to the user's private folders (e.g., `Documents`, `Desktop`, `Downloads`) unless explicitly granted elsewhere on the OS.
- Read/write/execute/delete access granted only to that container's SID on its own folder (`%LOCALAPPDATA%\SafeBox\containers\<id>\`), without `WRITE_DAC` or `WRITE_OWNER`.
- Child processes are terminated when the Job Object closes or the user clicks **Stop**.
- Target processes are verified to run inside an AppContainer at Low integrity (`<= 0x1000`), non-elevated, and without `BUILTIN\Administrators` enabled before resuming.
- Imports and deletes check `FILE_ATTRIBUTE_REPARSE_POINT` and never follow symlinks or junctions.

### Known out-of-scope / residual risks
- **Shared OS kernel:** Kernel exploits and driver vulnerabilities can bypass AppContainer.
- **Side channels & UI interactions:** CPU side channels, windowing/display interactions, or clipboard behavior are not fully virtualized.
- **OS-wide readable resources:** Files and registry keys readable by `ALL APPLICATION PACKAGES` remain readable.
- **Host compromise / tampered files:** If an attacker already has arbitrary code execution outside the container, SafeBox cannot protect against it.
- **Elevated host nuance:** Running SafeBox itself as an elevated administrator increases risk; running as a standard user is recommended.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities (especially AppContainer escapes, ACL loosening, reparse-point traversal, or privilege escalation).

Instead, report vulnerabilities privately through **GitHub Security Advisories** ("Report a vulnerability" in the repository's **Security** tab), including:
- A clear description of the issue and impact.
- Steps or a harmless proof of concept to reproduce it.
- Your Windows version (e.g., Windows 11 24H2) and whether SafeBox was run elevated or as a standard user.

Please allow reasonable time for investigation and a fix before public disclosure.
