use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::JobObjects::{
    CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows::core::BOOL;

use crate::appcontainer::OwnedHandle;
use crate::error::{Result, SafeBoxError};

/// RAII wrapper around a Windows Job Object configured with KILL_ON_JOB_CLOSE.
pub struct JobObject {
    handle: OwnedHandle,
}

impl JobObject {
    pub fn new_kill_on_close() -> Result<Self> {
        let handle = unsafe { CreateJobObjectW(None, None) }
            .map_err(|e| SafeBoxError::win32("CreateJobObjectW", e))?;

        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        }
        .map_err(|e| SafeBoxError::win32("SetInformationJobObject", e))?;

        Ok(Self {
            handle: OwnedHandle::new(handle),
        })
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
