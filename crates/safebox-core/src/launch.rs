use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    ERROR_BROKEN_PIPE, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
    WAIT_OBJECT_0,
};
use windows::Win32::Security::{
    PSID, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES,
};
use windows::Win32::Storage::FileSystem::ReadFile;
use windows::Win32::System::Pipes::{CreatePipe, PeekNamedPipe};
use windows::Win32::System::Threading::{
    CREATE_NEW_CONSOLE, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
    CreateProcessW, DETACHED_PROCESS, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    GetExitCodeProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows::core::{PCWSTR, PWSTR};

use crate::appcontainer::{
    OwnedHandle, appcontainer_local_appdata_path, derive_sid, system_windows_dir, try_to_wide_null,
};
use crate::error::{Result, SafeBoxError};
use crate::job::JobObject;
use crate::storage::{
    ContainerLock, ContainerMeta, ContainerMode, ensure_ancestors_no_reparse_points,
    ensure_no_reparse_points, is_reparse_point, validate_in_place_source, validate_meta,
};
use crate::token::{
    SE_GROUP_ENABLED, TokenStatus, create_non_admin_token, internet_client_capability_sid,
    is_current_process_elevated, verify_isolated_token,
};

// Standard Win32 mitigation policy flags from winbase.h / processthreadsapi.h (all supported on
// Windows 10 1703+ and Windows 11).
const PROCESS_CREATION_MITIGATION_POLICY_HEAP_TERMINATE_ALWAYS_ON: u64 = 0x0000_0001u64 << 12;
const PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON: u64 =
    0x0000_0001u64 << 32;
const PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON: u64 = 0x0000_0001u64 << 52;

const BASELINE_MITIGATION_POLICY: u64 = PROCESS_CREATION_MITIGATION_POLICY_HEAP_TERMINATE_ALWAYS_ON
    | PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON
    | PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON;

/// Strips ANSI CSI/OSC escape sequences and C0/C1 control characters (preserving `\n`, `\r`,
/// and `\t`) so untrusted child stdout/stderr cannot manipulate the host terminal.
pub fn sanitize_terminal_output(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                // CSI sequence: ESC [ ... final_byte (0x40..=0x7E)
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                // OSC sequence: ESC ] ... (BEL or ST = ESC \)
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                // Other 2-byte ESC sequence
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if ch.is_control() && ch != '\n' && ch != '\r' && ch != '\t' {
            continue;
        }
        out.push(ch);
    }
    out
}

/// Output captured from a sandboxed process via `read_output_bounded`.
#[derive(Debug, Clone)]
pub struct CaptureResult {
    pub output: String,
    pub truncated: bool,
    pub timed_out: bool,
}

/// RAII wrapper for a PROC_THREAD_ATTRIBUTE_LIST buffer (8-byte aligned).
struct ProcThreadAttrList {
    buffer: Vec<u64>,
    initialized: bool,
}

impl ProcThreadAttrList {
    fn new(attribute_count: u32) -> Result<Self> {
        let mut size: usize = 0;
        let _ =
            unsafe { InitializeProcThreadAttributeList(None, attribute_count, Some(0), &mut size) };
        if size == 0 {
            return Err(SafeBoxError::IsolationFailed(
                "InitializeProcThreadAttributeList returned size 0".into(),
            ));
        }

        let words = size.div_ceil(std::mem::size_of::<u64>());
        let mut buffer = vec![0u64; words];
        let ptr = LPPROC_THREAD_ATTRIBUTE_LIST(buffer.as_mut_ptr().cast());
        unsafe {
            InitializeProcThreadAttributeList(Some(ptr), attribute_count, Some(0), &mut size)
        }
        .map_err(|e| SafeBoxError::win32("InitializeProcThreadAttributeList", e))?;

        Ok(Self {
            buffer,
            initialized: true,
        })
    }

    fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        LPPROC_THREAD_ATTRIBUTE_LIST(self.buffer.as_mut_ptr().cast())
    }

    fn update(&mut self, attribute: usize, value: *const c_void, size: usize) -> Result<()> {
        let ptr = self.as_ptr();
        unsafe { UpdateProcThreadAttribute(ptr, 0, attribute, Some(value), size, None, None) }
            .map_err(|e| SafeBoxError::win32("UpdateProcThreadAttribute", e))?;
        Ok(())
    }
}

impl Drop for ProcThreadAttrList {
    fn drop(&mut self) {
        if self.initialized {
            unsafe {
                DeleteProcThreadAttributeList(self.as_ptr());
            }
        }
    }
}

/// Fail-closed guard: terminates the newly created suspended process on Drop unless disarmed.
struct SuspendedProcessGuard {
    process: OwnedHandle,
    thread: OwnedHandle,
    armed: bool,
}

impl SuspendedProcessGuard {
    fn disarm(mut self) -> (OwnedHandle, OwnedHandle) {
        self.armed = false;
        let process = std::mem::replace(&mut self.process, OwnedHandle::new(HANDLE::default()));
        let thread = std::mem::replace(&mut self.thread, OwnedHandle::new(HANDLE::default()));
        (process, thread)
    }
}

impl Drop for SuspendedProcessGuard {
    fn drop(&mut self) {
        if self.armed && !self.process.raw().is_invalid() {
            unsafe {
                let _ = TerminateProcess(self.process.raw(), 1);
            }
        }
    }
}

/// Represents a running isolated container process bound to a Job Object (KILL_ON_JOB_CLOSE)
/// and holding the cross-process `ContainerLock` for the lifetime of the run.
pub struct RunningProcess {
    pub pid: u32,
    pub token_status: TokenStatus,
    pub job: JobObject,
    process: OwnedHandle,
    _thread: OwnedHandle,
    stdout_reader: Option<OwnedHandle>,
    _lock: ContainerLock,
}

impl RunningProcess {
    /// Returns true if the root process is still alive.
    pub fn is_running(&self) -> bool {
        let res = unsafe { WaitForSingleObject(self.process.raw(), 0) };
        res != WAIT_OBJECT_0
    }

    /// Waits for the root process to exit and returns its exit code.
    pub fn wait(&self) -> Result<u32> {
        unsafe {
            WaitForSingleObject(self.process.raw(), u32::MAX);
        }
        let mut code: u32 = 0;
        unsafe { GetExitCodeProcess(self.process.raw(), &mut code) }
            .map_err(|e| SafeBoxError::win32("GetExitCodeProcess", e))?;
        Ok(code)
    }

    /// Reads captured stdout/stderr non-blockingly with a byte cap and timeout so a noisy child,
    /// invalid UTF-8 output, or a grandchild holding the pipe handle open cannot hang or OOM the
    /// host CLI process.
    pub fn read_output_bounded(
        &mut self,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<CaptureResult> {
        let Some(reader) = self.stdout_reader.take() else {
            return Ok(CaptureResult {
                output: String::new(),
                truncated: false,
                timed_out: false,
            });
        };

        let start = Instant::now();
        let mut buf: Vec<u8> = Vec::new();
        let mut truncated = false;
        let mut timed_out = false;
        let mut chunk = [0u8; 4096];
        let mut exited_at: Option<Instant> = None;

        loop {
            let mut avail: u32 = 0;
            match unsafe { PeekNamedPipe(reader.raw(), None, 0, None, Some(&mut avail), None) } {
                Ok(()) if avail > 0 => {
                    let to_read = (avail as usize).min(chunk.len()) as u32;
                    let mut read: u32 = 0;
                    match unsafe {
                        ReadFile(
                            reader.raw(),
                            Some(&mut chunk[..to_read as usize]),
                            Some(&mut read),
                            None,
                        )
                    } {
                        Ok(()) if read > 0 => {
                            let remaining = max_bytes.saturating_sub(buf.len());
                            if remaining > 0 {
                                let take = remaining.min(read as usize);
                                buf.extend_from_slice(&chunk[..take]);
                                if (read as usize) > remaining {
                                    truncated = true;
                                }
                            } else {
                                truncated = true;
                            }
                            continue;
                        }
                        Ok(()) => {}
                        Err(err) if err.code() == ERROR_BROKEN_PIPE.to_hresult() => break,
                        Err(err) => return Err(SafeBoxError::win32("ReadFile(stdout)", err)),
                    }
                }
                Ok(()) => {}
                Err(err) if err.code() == ERROR_BROKEN_PIPE.to_hresult() => break,
                Err(err) => return Err(SafeBoxError::win32("PeekNamedPipe", err)),
            }

            if !self.is_running() {
                let first_exit = exited_at.get_or_insert_with(Instant::now);
                // Short grace period to drain any trailing buffered output even if a descendant
                // process still keeps the inherited write end of the pipe open.
                if first_exit.elapsed() >= Duration::from_millis(200) {
                    break;
                }
            }

            if start.elapsed() >= timeout {
                timed_out = true;
                break;
            }

            let wait_ms = 25u32;
            unsafe {
                WaitForSingleObject(self.process.raw(), wait_ms);
            }
        }

        Ok(CaptureResult {
            output: String::from_utf8_lossy(&buf).into_owned(),
            truncated,
            timed_out,
        })
    }

    /// Reads any immediately available captured stdout/stderr bytes without blocking.
    /// Returns `(bytes, eof_or_closed)`.
    pub fn drain_output_chunk(&mut self, max_bytes: usize) -> (Vec<u8>, bool) {
        let Some(reader) = self.stdout_reader.as_ref() else {
            return (Vec::new(), true);
        };
        let mut out = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut closed = false;

        loop {
            if out.len() >= max_bytes {
                break;
            }
            let mut avail: u32 = 0;
            match unsafe { PeekNamedPipe(reader.raw(), None, 0, None, Some(&mut avail), None) } {
                Ok(()) if avail > 0 => {
                    let remaining = max_bytes.saturating_sub(out.len());
                    let to_read = (avail as usize).min(chunk.len()).min(remaining) as u32;
                    let mut read: u32 = 0;
                    match unsafe {
                        ReadFile(
                            reader.raw(),
                            Some(&mut chunk[..to_read as usize]),
                            Some(&mut read),
                            None,
                        )
                    } {
                        Ok(()) if read > 0 => out.extend_from_slice(&chunk[..read as usize]),
                        Ok(()) => break,
                        Err(err) if err.code() == ERROR_BROKEN_PIPE.to_hresult() => {
                            closed = true;
                            break;
                        }
                        Err(_) => {
                            closed = true;
                            break;
                        }
                    }
                }
                Ok(()) => break,
                Err(_) => {
                    closed = true;
                    break;
                }
            }
        }
        if closed {
            self.stdout_reader = None;
        }
        (out, closed)
    }

    /// Terminates the entire Job Object process tree.
    pub fn stop(&self) -> Result<()> {
        self.job.terminate(1)
    }

    /// Terminates the Job Object process tree and waits up to `timeout` for the root process to
    /// exit (preventing delete-vs-exit races).
    pub fn stop_and_wait(&self, timeout: Duration) -> Result<bool> {
        self.job.terminate(1)?;
        let ms = timeout.as_millis().min(u32::MAX as u128) as u32;
        let res = unsafe { WaitForSingleObject(self.process.raw(), ms) };
        Ok(res == WAIT_OBJECT_0)
    }
}

#[derive(Debug, Clone, Default)]
pub struct LaunchOptions {
    pub args: Vec<String>,
    pub capture_output: bool,
}

fn format_cmdline(exe: &std::path::Path, args: &[String]) -> String {
    let mut cmd = format!("\"{}\"", exe.display());
    for arg in args {
        cmd.push(' ');
        if arg.contains(' ') || arg.contains('\t') || arg.contains('"') || arg.is_empty() {
            cmd.push('"');
            let mut backslashes = 0;
            for ch in arg.chars() {
                if ch == '\\' {
                    backslashes += 1;
                } else if ch == '"' {
                    for _ in 0..(backslashes * 2 + 1) {
                        cmd.push('\\');
                    }
                    cmd.push('"');
                    backslashes = 0;
                } else {
                    for _ in 0..backslashes {
                        cmd.push('\\');
                    }
                    backslashes = 0;
                    cmd.push(ch);
                }
            }
            for _ in 0..(backslashes * 2) {
                cmd.push('\\');
            }
            cmd.push('"');
        } else {
            cmd.push_str(arg);
        }
    }
    cmd
}

/// Ensures the AppContainer profile's `Temp` directory exists without following any symlink or
/// junction, since Windows `CreateProcess*` with `SECURITY_CAPABILITIES` unconditionally redirects
/// `TEMP`/`TMP` to `<AppContainerFolderPath>\Temp` and `CreateAppContainerProfile` does not always
/// pre-create `Temp`.
fn ensure_appcontainer_temp_dir(ac_local_appdata: &Path) -> Result<std::path::PathBuf> {
    let ac_temp = ac_local_appdata.join("Temp");
    let abs = std::path::absolute(&ac_temp).unwrap_or_else(|_| ac_temp.clone());
    let mut cur = std::path::PathBuf::new();
    for comp in abs.components() {
        cur.push(comp);
        if matches!(comp, std::path::Component::Normal(_)) {
            match is_reparse_point(&cur) {
                Ok(true) => {
                    return Err(SafeBoxError::ReparsePointRejected(
                        cur.display().to_string(),
                    ));
                }
                Ok(false) => {}
                Err(_) if !cur.exists() => std::fs::create_dir(&cur)?,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(ac_temp)
}

/// Builds a minimal, sorted Unicode environment block (`KEY=VALUE\0...\0`) so host secrets and
/// user-profile paths never leak into the untrusted AppContainer process.
fn build_sanitized_environment(
    container_dir: &Path,
    app_container_sid: windows::Win32::Security::PSID,
) -> Result<Vec<u16>> {
    let win_dir = system_windows_dir()?;
    let win_str = win_dir.to_string_lossy();
    let sys32 = win_dir.join("System32");
    let sys32_str = sys32.to_string_lossy();
    let comspec = sys32.join("cmd.exe");
    let container_str = container_dir.to_string_lossy();
    let ac_local_appdata = appcontainer_local_appdata_path(app_container_sid)?;
    let ac_temp = ensure_appcontainer_temp_dir(&ac_local_appdata)?;
    let ac_temp_str = ac_temp.to_string_lossy().into_owned();

    // Windows `CreateProcess*` with `SECURITY_CAPABILITIES` reads `LOCALAPPDATA` from
    // `lpEnvironment` as the *unsandboxed* base directory and appends `\Packages\<moniker>\AC`
    // (and `\Temp` for `TEMP`/`TMP`). Passing the already-redirected `ac_local_appdata` causes
    // Windows to double-append `\Packages\<moniker>\AC\Packages\<moniker>\AC`.
    let base_local_appdata = ac_local_appdata
        .parent()
        .and_then(|pkg_dir| pkg_dir.parent())
        .filter(|pkgs| {
            pkgs.file_name()
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("Packages"))
        })
        .and_then(|pkgs| pkgs.parent())
        .map(|base| base.to_path_buf())
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(std::path::PathBuf::from))
        .ok_or(SafeBoxError::MissingEnv("LOCALAPPDATA"))?;

    let mut vars: Vec<(&str, String)> = vec![
        ("ComSpec", comspec.to_string_lossy().into_owned()),
        (
            "LOCALAPPDATA",
            base_local_appdata.to_string_lossy().into_owned(),
        ),
        ("PATH", format!("{sys32_str};{win_str}")),
        ("PATHEXT", ".COM;.EXE;.BAT;.CMD".to_string()),
        ("SAFEBOX_SCRATCH", container_str.into_owned()),
        ("SystemRoot", win_str.clone().into_owned()),
        ("TEMP", ac_temp_str.clone()),
        ("TMP", ac_temp_str),
        ("WINDIR", win_str.into_owned()),
    ];

    if let Some(drive) = win_dir.to_string_lossy().get(..2)
        && drive.as_bytes().get(1) == Some(&b':')
    {
        vars.push(("SystemDrive", drive.to_string()));
    }

    // Windows requires Unicode environment blocks passed to CreateProcess* to be sorted
    // case-insensitively by variable name.
    vars.sort_by_key(|(k, _)| k.to_ascii_uppercase());

    let mut block = Vec::new();
    for (key, value) in vars {
        if key.contains('\0') || value.contains('\0') {
            return Err(SafeBoxError::InvalidPath(
                "environment entry contains an embedded NUL character".into(),
            ));
        }
        block.extend(key.encode_utf16());
        block.push(b'=' as u16);
        block.extend(std::ffi::OsStr::new(&value).encode_wide());
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

/// Launches the container's executable inside its zero-capability AppContainer and Job Object.
/// Fail-closed: if ANY isolation step fails, the target process is terminated (or never created)
/// and an error is returned.
pub fn launch_container(meta: &ContainerMeta, opts: &LaunchOptions) -> Result<RunningProcess> {
    validate_meta(meta, None)?;
    let lock = ContainerLock::acquire(&meta.id)?;
    let container_dir = meta.folder_path()?;
    let exe_path = meta.exe_path()?;

    if !container_dir.is_dir() {
        return Err(SafeBoxError::InvalidPath(format!(
            "container folder missing: {}",
            container_dir.display()
        )));
    }
    if !exe_path.is_file() {
        return Err(SafeBoxError::InvalidPath(format!(
            "entry executable missing: {}",
            exe_path.display()
        )));
    }

    // Refuse to launch if any ancestor, container scratch folder, or exe path traverses a reparse point.
    ensure_ancestors_no_reparse_points(&container_dir)?;
    let launch_cwd = match meta.mode {
        ContainerMode::Copy => {
            ensure_no_reparse_points(&container_dir, &exe_path)?;
            container_dir.clone()
        }
        ContainerMode::InPlaceReadOnly => {
            let source_dir = std::path::PathBuf::from(&meta.source_path);
            validate_in_place_source(&source_dir)?;
            ensure_no_reparse_points(&source_dir, &exe_path)?;
            source_dir
        }
    };

    // 1. Derive AppContainer SID (must correspond to the container's dedicated profile).
    let sid = derive_sid(&meta.profile_name)?;

    // 2. Create Job Object with KILL_ON_JOB_CLOSE, policy resource caps, and UI restrictions.
    let job = JobObject::new_with_policy(&meta.policy)?;

    // 3. Configure SECURITY_CAPABILITIES (zero capabilities by default; opt-in internetClient only).
    let mut cap_sid_bufs: Vec<Vec<u64>> = Vec::new();
    let mut expected_cap_psids: Vec<PSID> = Vec::new();
    let mut cap_attrs: Vec<SID_AND_ATTRIBUTES> = Vec::new();
    if meta.policy.allow_internet {
        let mut sid_buf = internet_client_capability_sid()?;
        let psid = PSID(sid_buf.as_mut_ptr().cast());
        cap_sid_bufs.push(sid_buf);
        expected_cap_psids.push(psid);
        cap_attrs.push(SID_AND_ATTRIBUTES {
            Sid: psid,
            Attributes: SE_GROUP_ENABLED,
        });
    }
    let sec_caps = SECURITY_CAPABILITIES {
        AppContainerSid: sid.as_psid(),
        Capabilities: if cap_attrs.is_empty() {
            std::ptr::null_mut()
        } else {
            cap_attrs.as_mut_ptr()
        },
        CapabilityCount: cap_attrs.len() as u32,
        Reserved: 0,
    };

    // Optional stdout/stderr pipe when requested (e.g. CLI / probe test runs).
    let mut read_pipe: Option<OwnedHandle> = None;
    let mut write_pipe: Option<OwnedHandle> = None;
    let mut inherit_handles_list: [HANDLE; 1] = [HANDLE::default()];
    let job_handles_list: [HANDLE; 1] = [job.raw_handle()];
    let mitigation_policy: u64 = BASELINE_MITIGATION_POLICY;

    // Attach SECURITY_CAPABILITIES, JOB_LIST, and MITIGATION_POLICY atomically at process creation
    // time (eliminating race windows before the child runs its first instruction).
    let attr_count = if opts.capture_output { 4 } else { 3 };
    let mut attr_list = ProcThreadAttrList::new(attr_count)?;

    attr_list.update(
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
        (&sec_caps as *const SECURITY_CAPABILITIES).cast(),
        std::mem::size_of::<SECURITY_CAPABILITIES>(),
    )?;
    attr_list.update(
        PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
        job_handles_list.as_ptr().cast(),
        std::mem::size_of_val(&job_handles_list),
    )?;
    attr_list.update(
        PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY as usize,
        (&mitigation_policy as *const u64).cast(),
        std::mem::size_of::<u64>(),
    )?;

    if opts.capture_output {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: true.into(),
        };
        let mut r = HANDLE::default();
        let mut w = HANDLE::default();
        unsafe { CreatePipe(&mut r, &mut w, Some(&sa), 0) }
            .map_err(|e| SafeBoxError::win32("CreatePipe", e))?;
        let r_guard = OwnedHandle::new(r);
        let w_guard = OwnedHandle::new(w);

        // Only the write end is inherited by the child process.
        unsafe { SetHandleInformation(r_guard.raw(), HANDLE_FLAG_INHERIT.0, Default::default()) }
            .map_err(|e| SafeBoxError::win32("SetHandleInformation", e))?;

        inherit_handles_list[0] = w_guard.raw();
        attr_list.update(
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            inherit_handles_list.as_ptr().cast(),
            std::mem::size_of_val(&inherit_handles_list),
        )?;

        read_pipe = Some(r_guard);
        write_pipe = Some(w_guard);
    }

    let mut desktop_w = try_to_wide_null("winsta0\\default")?;
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.lpDesktop = PWSTR(desktop_w.as_mut_ptr());
    startup.lpAttributeList = attr_list.as_ptr();

    let mut creation_flags =
        EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;
    let inherit_handles = if opts.capture_output {
        // Use DETACHED_PROCESS (not CREATE_NO_WINDOW): CREATE_NO_WINDOW triggers 0xC0000142
        // (STATUS_DLL_INIT_FAILED) when paired with a restricted LUA_TOKEN + AppContainer.
        creation_flags |= DETACHED_PROCESS;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        let wh = write_pipe.as_ref().unwrap().raw();
        startup.StartupInfo.hStdOutput = wh;
        startup.StartupInfo.hStdError = wh;
        startup.StartupInfo.hStdInput = INVALID_HANDLE_VALUE;
        true
    } else {
        creation_flags |= CREATE_NEW_CONSOLE;
        false
    };

    let exe_w = try_to_wide_null(&exe_path)?;
    let mut cmd_w = try_to_wide_null(format_cmdline(&exe_path, &opts.args))?;
    let cwd_w = try_to_wide_null(&launch_cwd)?;
    let env_block = build_sanitized_environment(&container_dir, sid.as_psid())?;

    let mut pi = PROCESS_INFORMATION::default();
    if is_current_process_elevated()? {
        // SafeBox itself is elevated: strip admin/elevation with CreateRestrictedToken(LUA_TOKEN)
        // before spawning into the zero-capability AppContainer so the target NEVER runs as admin.
        let non_admin = create_non_admin_token()?;
        unsafe {
            CreateProcessAsUserW(
                Some(non_admin.raw()),
                PCWSTR(exe_w.as_ptr()),
                Some(PWSTR(cmd_w.as_mut_ptr())),
                None,
                None,
                inherit_handles,
                creation_flags,
                Some(env_block.as_ptr().cast()),
                PCWSTR(cwd_w.as_ptr()),
                &startup.StartupInfo,
                &mut pi,
            )
        }
        .map_err(|e| SafeBoxError::win32("CreateProcessAsUserW", e))?;
    } else {
        unsafe {
            CreateProcessW(
                PCWSTR(exe_w.as_ptr()),
                Some(PWSTR(cmd_w.as_mut_ptr())),
                None,
                None,
                inherit_handles,
                creation_flags,
                Some(env_block.as_ptr().cast()),
                PCWSTR(cwd_w.as_ptr()),
                &startup.StartupInfo,
                &mut pi,
            )
        }
        .map_err(|e| SafeBoxError::win32("CreateProcessW", e))?;
    }

    // Drop the parent's copy of the pipe write end so EOF arrives when the child exits.
    drop(write_pipe);

    // Fail-closed guard: terminates the suspended process if ANY subsequent step fails.
    let guard = SuspendedProcessGuard {
        process: OwnedHandle::new(pi.hProcess),
        thread: OwnedHandle::new(pi.hThread),
        armed: true,
    };

    // 4. Verify the suspended process is inside the Job Object (attached via JOB_LIST).
    if !job.contains_process(guard.process.raw())? {
        return Err(SafeBoxError::IsolationFailed(
            "target process is not assigned to the SafeBox Job Object".into(),
        ));
    }

    // 5. Verify child token is AppContainer, matches container SID, matches expected capabilities
    //    (zero by default), is Low integrity, non-elevated, non-admin, and has no dangerous
    //    privileges enabled.
    let token_status =
        verify_isolated_token(guard.process.raw(), sid.as_psid(), &expected_cap_psids)?;
    drop(cap_attrs);
    drop(cap_sid_bufs);

    // 6. Only now resume the main thread.
    let suspend_count = unsafe { ResumeThread(guard.thread.raw()) };
    if suspend_count == u32::MAX {
        let err = windows::core::Error::from_thread();
        return Err(SafeBoxError::win32("ResumeThread", err));
    }

    let (process, thread) = guard.disarm();

    Ok(RunningProcess {
        pid: pi.dwProcessId,
        token_status,
        job,
        process,
        _thread: thread,
        stdout_reader: read_pipe,
        _lock: lock,
    })
}

#[cfg(test)]
mod tests {
    use super::sanitize_terminal_output;

    #[test]
    fn strips_ansi_and_control_sequences() {
        let raw =
            "hello \x1b[31mred\x1b[0m\x1b]52;c;ZXZpbA==\x07\x1b]0;title\x1b\\!\x08\nnext\tline";
        assert_eq!(sanitize_terminal_output(raw), "hello red!\nnext\tline");
    }
}
