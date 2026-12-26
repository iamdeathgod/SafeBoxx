use std::ffi::c_void;
use std::io::Read;
use std::os::windows::io::FromRawHandle;

use windows::Win32::Foundation::{
    HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_OBJECT_0,
};
use windows::Win32::Security::{SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::{
    CREATE_NEW_CONSOLE, CREATE_SUSPENDED, CreateProcessAsUserW, CreateProcessW, DETACHED_PROCESS,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, ResumeThread,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject,
};
use windows::core::{PCWSTR, PWSTR};

use crate::appcontainer::{OwnedHandle, derive_sid, to_wide_null};
use crate::error::{Result, SafeBoxError};
use crate::job::JobObject;
use crate::storage::{ContainerMeta, ensure_no_reparse_points};
use crate::token::{
    TokenStatus, create_non_admin_token, is_current_process_elevated, verify_isolated_token,
};

/// RAII wrapper for a PROC_THREAD_ATTRIBUTE_LIST buffer.
struct ProcThreadAttrList {
    buffer: Vec<u8>,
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

        let mut buffer = vec![0u8; size];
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

/// Represents a running isolated container process bound to a Job Object (KILL_ON_JOB_CLOSE).
pub struct RunningProcess {
    pub pid: u32,
    pub token_status: TokenStatus,
    pub job: JobObject,
    process: OwnedHandle,
    _thread: OwnedHandle,
    stdout_reader: Option<std::fs::File>,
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

    /// Reads all captured stdout/stderr bytes (only available when launched with `capture_output = true`).
    pub fn read_output(&mut self) -> Result<String> {
        let Some(mut reader) = self.stdout_reader.take() else {
            return Ok(String::new());
        };
        let mut buf = String::new();
        reader.read_to_string(&mut buf)?;
        Ok(buf)
    }

    /// Terminates the entire Job Object process tree.
    pub fn stop(&self) -> Result<()> {
        self.job.terminate(1)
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

/// Launches the container's executable inside its zero-capability AppContainer and Job Object.
/// Fail-closed: if ANY isolation step fails, the target process is terminated (or never created)
/// and an error is returned.
pub fn launch_container(meta: &ContainerMeta, opts: &LaunchOptions) -> Result<RunningProcess> {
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

    // Refuse to launch if container folder or exe path traverses any reparse point.
    ensure_no_reparse_points(&container_dir, &exe_path)?;

    // 1. Derive AppContainer SID (must correspond to the container's dedicated profile).
    let sid = derive_sid(&meta.profile_name)?;

    // 2. Create Job Object with KILL_ON_JOB_CLOSE before spawning the process.
    let job = JobObject::new_kill_on_close()?;

    // 3. Configure SECURITY_CAPABILITIES with ZERO capabilities (no network, no private docs, etc.).
    let sec_caps = SECURITY_CAPABILITIES {
        AppContainerSid: sid.as_psid(),
        Capabilities: std::ptr::null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };

    // Optional stdout/stderr pipe when requested (e.g. CLI / probe test runs).
    let mut read_pipe: Option<OwnedHandle> = None;
    let mut write_pipe: Option<OwnedHandle> = None;
    let mut inherit_handles_list: [HANDLE; 1] = [HANDLE::default()];
    let job_handles_list: [HANDLE; 1] = [job.raw_handle()];

    // Always attach both SECURITY_CAPABILITIES and JOB_LIST atomically at process creation time
    // (eliminating the race window before AssignProcessToJobObject).
    let attr_count = if opts.capture_output { 3 } else { 2 };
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

    let mut desktop_w = to_wide_null("winsta0\\default");
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.lpDesktop = PWSTR(desktop_w.as_mut_ptr());
    startup.lpAttributeList = attr_list.as_ptr();

    let mut creation_flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED;
    let inherit_handles = if opts.capture_output {
        // Use DETACHED_PROCESS (not CREATE_NO_WINDOW): CREATE_NO_WINDOW triggers 0xC0000142
        // (STATUS_DLL_INIT_FAILED) when paired with a restricted LUA_TOKEN + AppContainer.
        creation_flags |= DETACHED_PROCESS;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        let wh = write_pipe.as_ref().unwrap().raw();
        startup.StartupInfo.hStdOutput = wh;
        startup.StartupInfo.hStdError = wh;
        startup.StartupInfo.hStdInput = HANDLE::default();
        true
    } else {
        creation_flags |= CREATE_NEW_CONSOLE;
        false
    };

    let exe_w = to_wide_null(&exe_path);
    let mut cmd_w = to_wide_null(format_cmdline(&exe_path, &opts.args));
    let cwd_w = to_wide_null(&container_dir);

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
                None,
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
                None,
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

    // 5. Verify child token is AppContainer, Low integrity, non-elevated, non-admin.
    let token_status = verify_isolated_token(guard.process.raw())?;

    // 6. Only now resume the main thread.
    let suspend_count = unsafe { ResumeThread(guard.thread.raw()) };
    if suspend_count == u32::MAX {
        let err = windows::core::Error::from_thread();
        return Err(SafeBoxError::win32("ResumeThread", err));
    }

    let (process, thread) = guard.disarm();
    let stdout_reader = read_pipe.map(|h| {
        let raw = h.raw().0;
        std::mem::forget(h);
        unsafe { std::fs::File::from_raw_handle(raw) }
    });

    Ok(RunningProcess {
        pid: pi.dwProcessId,
        token_status,
        job,
        process,
        _thread: thread,
        stdout_reader,
    })
}
