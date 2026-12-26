use std::mem::size_of;
use std::path::Path;

use windows::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ACCESS_MODE, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, REVOKE_ACCESS, SE_FILE_OBJECT,
    SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows::Win32::Security::{
    ACE_FLAGS, ACL, CONTAINER_INHERIT_ACE, CreateWellKnownSid, DACL_SECURITY_INFORMATION,
    GetTokenInformation, INHERIT_ONLY_ACE, IsValidSid, OBJECT_INHERIT_ACE,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_MAX_SID_SIZE,
    TOKEN_QUERY, TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{PCWSTR, PWSTR};

use crate::appcontainer::{OwnedHandle, try_to_wide_null};
use crate::error::{Result, SafeBoxError};
use crate::storage::to_extended_path;

struct LocalAllocGuard(HLOCAL);

impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = LocalFree(Some(self.0));
            }
        }
    }
}

fn current_user_sid_buf() -> Result<Vec<u64>> {
    let mut raw_token = windows::Win32::Foundation::HANDLE::default();
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) }
        .map_err(|e| SafeBoxError::win32("OpenProcessToken(self, TOKEN_QUERY)", e))?;
    let token = OwnedHandle::new(raw_token);

    let mut ret_len: u32 = 0;
    let _ = unsafe { GetTokenInformation(token.raw(), TokenUser, None, 0, &mut ret_len) };
    if ret_len < size_of::<TOKEN_USER>() as u32 {
        return Err(SafeBoxError::IsolationFailed(
            "failed to query TokenUser buffer size".into(),
        ));
    }

    let words = (ret_len as usize).div_ceil(size_of::<u64>());
    let mut buf = vec![0u64; words];
    let buf_bytes = buf.len() * size_of::<u64>();
    let mut actual_len: u32 = 0;
    unsafe {
        GetTokenInformation(
            token.raw(),
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            buf_bytes as u32,
            &mut actual_len,
        )
    }
    .map_err(|e| SafeBoxError::win32("GetTokenInformation(TokenUser)", e))?;

    if (actual_len as usize) < size_of::<TOKEN_USER>() {
        return Err(SafeBoxError::IsolationFailed(
            "TokenUser buffer too small".into(),
        ));
    }
    let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    if user.User.Sid.is_invalid() || !unsafe { IsValidSid(user.User.Sid) }.as_bool() {
        return Err(SafeBoxError::IsolationFailed(
            "TokenUser returned an invalid SID".into(),
        ));
    }
    Ok(buf)
}

fn well_known_sid_buf(sid_type: windows::Win32::Security::WELL_KNOWN_SID_TYPE) -> Result<Vec<u64>> {
    let mut buf = vec![0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<u64>())];
    let mut size = (buf.len() * size_of::<u64>()) as u32;
    unsafe {
        CreateWellKnownSid(
            sid_type,
            None,
            Some(PSID(buf.as_mut_ptr().cast())),
            &mut size,
        )
    }
    .map_err(|e| SafeBoxError::win32("CreateWellKnownSid", e))?;
    Ok(buf)
}

fn sid_entry(
    sid: PSID,
    mode: ACCESS_MODE,
    permissions: u32,
    inheritance: ACE_FLAGS,
) -> EXPLICIT_ACCESS_W {
    EXPLICIT_ACCESS_W {
        grfAccessPermissions: permissions,
        grfAccessMode: mode,
        grfInheritance: inheritance,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: Default::default(),
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: PWSTR(sid.0.cast::<u16>()),
        },
    }
}

fn grant_entry(sid: PSID, permissions: u32, inheritance: ACE_FLAGS) -> EXPLICIT_ACCESS_W {
    sid_entry(sid, GRANT_ACCESS, permissions, inheritance)
}

fn open_dir_no_reparse(dir: &Path, label: &'static str) -> Result<OwnedHandle> {
    let ext = to_extended_path(dir);
    let path_w = try_to_wide_null(&ext)?;

    let raw_handle = unsafe {
        CreateFileW(
            PCWSTR(path_w.as_ptr()),
            (READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    }
    .map_err(|e| SafeBoxError::win32(label, e))?;
    let handle = OwnedHandle::new(raw_handle);

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(handle.raw(), &mut info) }
        .map_err(|e| SafeBoxError::win32("GetFileInformationByHandle(dir ACL)", e))?;

    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
        return Err(SafeBoxError::ReparsePointRejected(
            dir.display().to_string(),
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) == 0 {
        return Err(SafeBoxError::InvalidPath(format!(
            "path is not a directory: {}",
            dir.display()
        )));
    }
    Ok(handle)
}

fn validate_sid(sid: PSID, label: &'static str) -> Result<()> {
    if sid.is_invalid() || !unsafe { IsValidSid(sid) }.as_bool() {
        return Err(SafeBoxError::IsolationFailed(format!(
            "invalid AppContainer SID passed to {label}"
        )));
    }
    Ok(())
}

/// Applies a **protected, explicit** DACL on `container_dir` via an open handle (opened with
/// `FILE_FLAG_OPEN_REPARSE_POINT`) so:
/// - No path-based TOCTOU race exists between reparse verification and DACL assignment.
/// - Unexpected inherited ACEs (e.g. `ALL APPLICATION PACKAGES`, `Users`, `Everyone`) are stripped.
/// - `SYSTEM`, `BUILTIN\Administrators`, and the current user retain full control.
/// - The container's own AppContainer SID gets R/W/X + `FILE_DELETE_CHILD` on the container root
///   (omitting `DELETE`, `WRITE_DAC`, and `WRITE_OWNER`), and R/W/X + `DELETE` + `FILE_DELETE_CHILD`
///   inherited to child files/subdirectories (still omitting `WRITE_DAC` and `WRITE_OWNER`).
pub fn grant_container_folder_access(container_dir: &Path, app_container_sid: PSID) -> Result<()> {
    validate_sid(app_container_sid, "grant_container_folder_access")?;
    let handle = open_dir_no_reparse(container_dir, "CreateFileW(container_dir ACL)")?;

    let system_buf = well_known_sid_buf(WinLocalSystemSid)?;
    let admins_buf = well_known_sid_buf(WinBuiltinAdministratorsSid)?;
    let user_buf = current_user_sid_buf()?;
    let user_sid = unsafe { &*(user_buf.as_ptr() as *const TOKEN_USER) }
        .User
        .Sid;

    let inherit_all = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
    let ac_root_mask =
        FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0 | FILE_GENERIC_EXECUTE.0 | FILE_DELETE_CHILD.0;
    let ac_child_mask = ac_root_mask | DELETE.0;

    let entries = [
        grant_entry(
            PSID(system_buf.as_ptr() as *mut _),
            FILE_ALL_ACCESS.0,
            inherit_all,
        ),
        grant_entry(
            PSID(admins_buf.as_ptr() as *mut _),
            FILE_ALL_ACCESS.0,
            inherit_all,
        ),
        grant_entry(user_sid, FILE_ALL_ACCESS.0, inherit_all),
        grant_entry(app_container_sid, ac_root_mask, ACE_FLAGS(0)),
        grant_entry(
            app_container_sid,
            ac_child_mask,
            inherit_all | INHERIT_ONLY_ACE,
        ),
    ];

    let mut new_dacl: *mut ACL = std::ptr::null_mut();
    let status = unsafe { SetEntriesInAclW(Some(&entries), None, &mut new_dacl) };
    if status != ERROR_SUCCESS {
        return Err(SafeBoxError::win32_code("SetEntriesInAclW", status.0));
    }
    let _acl_guard = LocalAllocGuard(HLOCAL(new_dacl.cast()));

    let status = unsafe {
        SetSecurityInfo(
            handle.raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(new_dacl as *const ACL),
            None,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(SafeBoxError::win32_code("SetSecurityInfo", status.0));
    }

    Ok(())
}

/// Merges a **read-only, execute-allowed** (`FILE_GENERIC_READ | FILE_GENERIC_EXECUTE`, inheriting)
/// ACE for `app_container_sid` into `source_dir`'s existing DACL without setting
/// `PROTECTED_DACL_SECURITY_INFORMATION`, preserving all existing user/admin permissions.
/// Opened via handle with `FILE_FLAG_OPEN_REPARSE_POINT` to prevent symlink/junction attacks.
pub fn grant_readonly_in_place_access(source_dir: &Path, app_container_sid: PSID) -> Result<()> {
    validate_sid(app_container_sid, "grant_readonly_in_place_access")?;
    modify_existing_dacl(
        source_dir,
        "CreateFileW(in-place RX ACL)",
        sid_entry(
            app_container_sid,
            GRANT_ACCESS,
            FILE_GENERIC_READ.0 | FILE_GENERIC_EXECUTE.0,
            OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
        ),
    )
}

/// Revokes all explicit ACEs belonging to `app_container_sid` from `source_dir`'s existing DACL.
/// Used on container deletion and rollback so in-place mounts leave the source folder clean.
pub fn revoke_sid_access(source_dir: &Path, app_container_sid: PSID) -> Result<()> {
    validate_sid(app_container_sid, "revoke_sid_access")?;
    modify_existing_dacl(
        source_dir,
        "CreateFileW(in-place revoke ACL)",
        sid_entry(app_container_sid, REVOKE_ACCESS, 0, ACE_FLAGS(0)),
    )
}

fn modify_existing_dacl(dir: &Path, label: &'static str, entry: EXPLICIT_ACCESS_W) -> Result<()> {
    let handle = open_dir_no_reparse(dir, label)?;

    let mut old_dacl: *mut ACL = std::ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let status = unsafe {
        GetSecurityInfo(
            handle.raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut old_dacl),
            None,
            Some(&mut sd),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(SafeBoxError::win32_code("GetSecurityInfo", status.0));
    }
    let _sd_guard = LocalAllocGuard(HLOCAL(sd.0));

    if old_dacl.is_null() {
        return Err(SafeBoxError::IsolationFailed(format!(
            "refusing to modify NULL DACL on {}",
            dir.display()
        )));
    }

    let entries = [entry];
    let mut new_dacl: *mut ACL = std::ptr::null_mut();
    let status = unsafe { SetEntriesInAclW(Some(&entries), Some(old_dacl), &mut new_dacl) };
    if status != ERROR_SUCCESS {
        return Err(SafeBoxError::win32_code(
            "SetEntriesInAclW(in-place)",
            status.0,
        ));
    }
    let _acl_guard = LocalAllocGuard(HLOCAL(new_dacl.cast()));

    let status = unsafe {
        SetSecurityInfo(
            handle.raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(new_dacl as *const ACL),
            None,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(SafeBoxError::win32_code(
            "SetSecurityInfo(in-place)",
            status.0,
        ));
    }
    Ok(())
}
