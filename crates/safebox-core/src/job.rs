use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::JobObjects::{
    CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_JOB_MEMORY,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject,
};
use windows::core::BOOL;

use crate::appcontainer::OwnedHandle;
use crate::error::{Result, SafeBoxError};
use crate::storage::{ContainerPolicy, validate_policy};

const DEFAULT_ACTIVE_PROCESS_LIMIT: u32 = 64;
#[cfg(target_pointer_width = "64")]
const DEFAULT_JOB_MEMORY_LIMIT: usize = 4 * 1024 * 1024 * 1024;
#[cfg(target_pointer_width = "32")]
const DEFAULT_JOB_MEMORY_LIMIT: usize = 1024 * 1024 * 1024;

/// RAII wrapper around a Windows Job Object configured with KILL_ON_JOB_CLOSE,
/// conservative resource limits, and session UI restrictions.
pub struct JobObject {
    handle: OwnedHandle,
}

impl JobObject {
    pub fn new_kill_on_close() -> Result<Self> {
        Self::new_with_policy(&ContainerPolicy::default())
    }

    pub fn new_with_policy(policy: &ContainerPolicy) -> Result<Self> {
        validate_policy(policy)?;

        let handle = unsafe { CreateJobObjectW(None, None) }
            .map_err(|e| SafeBoxError::win32("CreateJobObjectW", e))?;
        let owned = OwnedHandle::new(handle);

        let memory_limit = match policy.max_memory_mb {
            Some(mb) => {
                let bytes = (mb as u64).saturating_mul(1024 * 1024);
                bytes.min(usize::MAX as u64) as usize
            }
            None => DEFAULT_JOB_MEMORY_LIMIT,
        };
        let process_limit = policy.max_processes.unwrap_or(DEFAULT_ACTIVE_PROCESS_LIMIT);

        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_JOB_MEMORY;
        info.BasicLimitInformation.ActiveProcessLimit = process_limit;
        info.JobMemoryLimit = memory_limit;

        unsafe {
            SetInformationJobObject(
                owned.raw(),
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        }
        .map_err(|e| SafeBoxError::win32("SetInformationJobObject(ExtendedLimit)", e))?;

        let mut ui_flags = JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_EXITWINDOWS
            | JOB_OBJECT_UILIMIT_DESKTOP;
        if !policy.allow_clipboard {
            ui_flags |= JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_WRITECLIPBOARD;
        }
        let ui_limits = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: ui_flags,
        };

        unsafe {
            SetInformationJobObject(
                owned.raw(),
                JobObjectBasicUIRestrictions,
                (&ui_limits as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
                std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            )
        }
        .map_err(|e| SafeBoxError::win32("SetInformationJobObject(BasicUIRestrictions)", e))?;

        Ok(Self { handle: owned })
    }

    pub fn raw_handle(&self) -> HANDLE {
        self.handle.raw()
    }

    /// Returns true if `process` is assigned to this Job Object.
    pub fn contains_process(&self, process: HANDLE) -> Result<bool> {
        let mut in_job = BOOL::default();
        unsafe { IsProcessInJob(process, Some(self.handle.raw()), &mut in_job) }
            .map_err(|e| SafeBoxError::win32("IsProcessInJob", e))?;
        Ok(in_job.as_bool())
    }

    pub fn terminate(&self, exit_code: u32) -> Result<()> {
        unsafe { TerminateJobObject(self.handle.raw(), exit_code) }
            .map_err(|e| SafeBoxError::win32("TerminateJobObject", e))?;
        Ok(())
    }
}
