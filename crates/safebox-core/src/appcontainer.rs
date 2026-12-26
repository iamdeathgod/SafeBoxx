use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, HANDLE};
use windows::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows::Win32::Security::{FreeSid, PSID};
use windows::core::PCWSTR;

use crate::error::{Result, SafeBoxError};

pub fn to_wide_null(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// RAII wrapper for a Windows HANDLE closed via CloseHandle.
pub struct OwnedHandle(pub HANDLE);

unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    pub fn new(handle: HANDLE) -> Self {
        Self(handle)
    }

    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// RAII wrapper for an AppContainer SID freed via FreeSid.
pub struct AppContainerSid {
    sid: PSID,
}

unsafe impl Send for AppContainerSid {}
unsafe impl Sync for AppContainerSid {}

impl AppContainerSid {
    pub fn as_psid(&self) -> PSID {
        self.sid
    }
}

impl Drop for AppContainerSid {
    fn drop(&mut self) {
        if !self.sid.is_invalid() {
            unsafe {
                let _ = FreeSid(self.sid);
            }
        }
    }
}

/// Creates a new AppContainer profile with zero capabilities.
/// If the profile already exists, derives its SID instead.
pub fn create_or_open_profile(profile_name: &str, display_name: &str) -> Result<AppContainerSid> {
    let name_w = to_wide_null(profile_name);
    let display_w = to_wide_null(display_name);
    let desc_w = to_wide_null("SafeBox isolated application container");

    let hr = unsafe {
        CreateAppContainerProfile(
            PCWSTR(name_w.as_ptr()),
            PCWSTR(display_w.as_ptr()),
            PCWSTR(desc_w.as_ptr()),
            None,
        )
    };

    match hr {
        Ok(sid) => {
            if sid.is_invalid() {
                return Err(SafeBoxError::IsolationFailed(
                    "CreateAppContainerProfile returned an invalid SID".into(),
                ));
            }
            Ok(AppContainerSid { sid })
        }
        Err(err) => {
            let already_exists = ERROR_ALREADY_EXISTS.to_hresult();
            if err.code() == already_exists {
                derive_sid(profile_name)
            } else {
                Err(SafeBoxError::win32("CreateAppContainerProfile", err))
            }
        }
    }
}

/// Derives the AppContainer SID from its profile name.
pub fn derive_sid(profile_name: &str) -> Result<AppContainerSid> {
    let name_w = to_wide_null(profile_name);
    let sid = unsafe { DeriveAppContainerSidFromAppContainerName(PCWSTR(name_w.as_ptr())) }
        .map_err(|e| SafeBoxError::win32("DeriveAppContainerSidFromAppContainerName", e))?;

    if sid.is_invalid() {
        return Err(SafeBoxError::IsolationFailed(
            "DeriveAppContainerSidFromAppContainerName returned an invalid SID".into(),
        ));
    }

    Ok(AppContainerSid { sid })
}

/// Deletes an AppContainer profile. Call only after closing handles and stopping processes.
pub fn delete_profile(profile_name: &str) -> Result<()> {
    let name_w = to_wide_null(profile_name);
    unsafe { DeleteAppContainerProfile(PCWSTR(name_w.as_ptr())) }
        .map_err(|e| SafeBoxError::win32("DeleteAppContainerProfile", e))?;
    Ok(())
}
