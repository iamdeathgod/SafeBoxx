use std::ffi::OsStr;
use std::mem::ManuallyDrop;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile,
    DeriveAppContainerSidFromAppContainerName, GetAppContainerFolderPath,
};
use windows::Win32::Security::{FreeSid, PSID};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows::core::{PCWSTR, PWSTR};

use crate::error::{Result, SafeBoxError};

pub fn to_wide_null(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// Converts a string/path to a null-terminated UTF-16 buffer, rejecting embedded NUL characters
/// that would otherwise silently truncate values passed to Win32 APIs.
pub fn try_to_wide_null(s: impl AsRef<OsStr>) -> Result<Vec<u16>> {
    let wide: Vec<u16> = s.as_ref().encode_wide().collect();
    if wide.contains(&0) {
        return Err(SafeBoxError::InvalidPath(
            "value contains an embedded NUL character".into(),
        ));
    }
    let mut out = Vec::with_capacity(wide.len() + 1);
    out.extend_from_slice(&wide);
    out.push(0);
    Ok(out)
}

/// Resolves the OS Windows directory via `GetSystemWindowsDirectoryW` (never trusting `PATH` or
/// caller-modifiable environment variables).
pub fn system_windows_dir() -> Result<PathBuf> {
    let mut buf = vec![0u16; 260];
    let len = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) } as usize;
    if len == 0 {
        return Err(SafeBoxError::win32(
            "GetSystemWindowsDirectoryW",
            windows::core::Error::from_thread(),
        ));
    }
    if len >= buf.len() {
        buf.resize(len + 1, 0);
        let len2 = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) } as usize;
        if len2 == 0 || len2 >= buf.len() {
            return Err(SafeBoxError::IsolationFailed(
                "GetSystemWindowsDirectoryW returned unexpected buffer length".into(),
            ));
        }
        return Ok(PathBuf::from(std::ffi::OsString::from_wide(&buf[..len2])));
    }
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&buf[..len])))
}

/// RAII wrapper for a Windows HANDLE closed via CloseHandle.
pub struct OwnedHandle(HANDLE);

unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    pub fn new(handle: HANDLE) -> Self {
        Self(handle)
    }

    pub fn raw(&self) -> HANDLE {
        self.0
    }

    /// Consumes the wrapper and returns the raw handle without closing it.
    pub fn into_raw(self) -> HANDLE {
        let this = ManuallyDrop::new(self);
        this.0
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

/// Strips Unicode bidirectional overrides/isolates and control characters from untrusted display
/// strings (such as imported filenames) to prevent UI spoofing.
pub fn sanitize_display_text(input: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_chars));
    for ch in input.chars() {
        if out.chars().count() >= max_chars {
            break;
        }
        let is_bidi = matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        );
        if ch.is_control() || is_bidi {
            continue;
        }
        out.push(ch);
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        "App".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Creates a brand-new AppContainer profile with zero capabilities.
/// Fails closed if a profile with the same name already exists (preventing reuse of a profile
/// whose capabilities or state are unknown).
pub fn create_new_profile(profile_name: &str, display_name: &str) -> Result<AppContainerSid> {
    let name_w = try_to_wide_null(profile_name)?;
    let safe_display = sanitize_display_text(display_name, 128);
    let display_w = try_to_wide_null(safe_display)?;
    let desc_w = to_wide_null("SafeBox isolated application container");

    let sid = unsafe {
        CreateAppContainerProfile(
            PCWSTR(name_w.as_ptr()),
            PCWSTR(display_w.as_ptr()),
            PCWSTR(desc_w.as_ptr()),
            None,
        )
    }
    .map_err(|e| {
        if e.code() == ERROR_ALREADY_EXISTS.to_hresult() {
            SafeBoxError::IsolationFailed(format!(
                "AppContainer profile '{profile_name}' already exists"
            ))
        } else {
            SafeBoxError::win32("CreateAppContainerProfile", e)
        }
    })?;

    if sid.is_invalid() {
        return Err(SafeBoxError::IsolationFailed(
            "CreateAppContainerProfile returned an invalid SID".into(),
        ));
    }
    Ok(AppContainerSid { sid })
}

/// Creates a new AppContainer profile with zero capabilities.
/// If the profile already exists, derives its SID instead.
pub fn create_or_open_profile(profile_name: &str, display_name: &str) -> Result<AppContainerSid> {
    let name_w = try_to_wide_null(profile_name)?;
    let safe_display = sanitize_display_text(display_name, 128);
    let display_w = try_to_wide_null(safe_display)?;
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
    let name_w = try_to_wide_null(profile_name)?;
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
/// Treats an already-missing profile as success so metadata cleanup cannot get permanently stuck.
pub fn delete_profile(profile_name: &str) -> Result<()> {
    let name_w = try_to_wide_null(profile_name)?;
    match unsafe { DeleteAppContainerProfile(PCWSTR(name_w.as_ptr())) } {
        Ok(()) => Ok(()),
        Err(err) => {
            let not_found = windows::Win32::Foundation::ERROR_FILE_NOT_FOUND.to_hresult();
            let path_not_found = windows::Win32::Foundation::ERROR_PATH_NOT_FOUND.to_hresult();
            if err.code() == not_found || err.code() == path_not_found {
                Ok(())
            } else {
                Err(SafeBoxError::win32("DeleteAppContainerProfile", err))
            }
        }
    }
}

struct LocalFreeGuard(HLOCAL);
impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = LocalFree(Some(self.0));
            }
        }
    }
}

struct CoTaskMemGuard(*mut core::ffi::c_void);
impl Drop for CoTaskMemGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CoTaskMemFree(Some(self.0));
            }
        }
    }
}

/// Resolves the AppContainer's dedicated local app data folder via `GetAppContainerFolderPath`
/// (required in custom `lpEnvironment` blocks so `CreateProcess*` succeeds instead of failing
/// with `ERROR_ENVVAR_NOT_FOUND` / 203).
pub fn appcontainer_local_appdata_path(sid: PSID) -> Result<PathBuf> {
    let mut sid_str = PWSTR::null();
    unsafe { ConvertSidToStringSidW(sid, &mut sid_str) }
        .map_err(|e| SafeBoxError::win32("ConvertSidToStringSidW", e))?;
    let _sid_guard = LocalFreeGuard(HLOCAL(sid_str.0.cast()));

    let folder_ptr = unsafe { GetAppContainerFolderPath(PCWSTR(sid_str.0)) }
        .map_err(|e| SafeBoxError::win32("GetAppContainerFolderPath", e))?;
    let _folder_guard = CoTaskMemGuard(folder_ptr.0.cast());

    let mut len = 0usize;
    while unsafe { *folder_ptr.0.add(len) } != 0 {
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(folder_ptr.0, len) };
    Ok(PathBuf::from(std::ffi::OsString::from_wide(slice)))
}

#[cfg(test)]
mod tests {
    use super::sanitize_display_text;

    #[test]
    fn strips_bidi_and_control_chars_from_display_text() {
        let spoofed = "invoice\u{202E}fdp.exe\x07\n";
        assert_eq!(sanitize_display_text(spoofed, 128), "invoicefdp.exe");
        assert_eq!(sanitize_display_text("\u{202E}\u{200F}\x00", 128), "App");
        assert_eq!(sanitize_display_text("abcdef", 3), "abc");
    }
}
