use std::path::Path;
use windows::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, SE_FILE_OBJECT, SetEntriesInAclW,
    SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows::Win32::Security::{
    ACL, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE,
    PSECURITY_DESCRIPTOR, PSID,
};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};
use windows::core::{PCWSTR, PWSTR};

use crate::appcontainer::to_wide_null;
use crate::error::{Result, SafeBoxError};
use crate::storage::is_reparse_point;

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

/// Grants the given AppContainer SID read/write/execute/delete access (inheriting to children)
/// on `container_dir` ONLY. Intentionally omits WRITE_DAC and WRITE_OWNER so the sandboxed
/// app cannot alter its own ACL or take ownership.
pub fn grant_container_folder_access(container_dir: &Path, app_container_sid: PSID) -> Result<()> {
    if !container_dir.is_dir() {
        return Err(SafeBoxError::InvalidPath(format!(
            "container directory does not exist: {}",
            container_dir.display()
        )));
    }

    if is_reparse_point(container_dir)? {
        return Err(SafeBoxError::ReparsePointRejected(
            container_dir.display().to_string(),
        ));
    }

    let path_w = to_wide_null(container_dir);
    let mut old_dacl: *mut windows::Win32::Security::ACL = std::ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR::default();

    let status = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(path_w.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut old_dacl),
            None,
            &mut sd,
        )
    };

    if status != ERROR_SUCCESS {
        return Err(SafeBoxError::win32_code("GetNamedSecurityInfoW", status.0));
    }
    let _sd_guard = LocalAllocGuard(HLOCAL(sd.0));

    let access_mask = FILE_GENERIC_READ.0
        | FILE_GENERIC_WRITE.0
        | FILE_GENERIC_EXECUTE.0
        | DELETE.0
        | FILE_DELETE_CHILD.0;

    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: access_mask,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: Default::default(),
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: PWSTR(app_container_sid.0.cast::<u16>()),
        },
    };

    let mut new_dacl: *mut ACL = std::ptr::null_mut();
    let status = unsafe {
        SetEntriesInAclW(
            Some(&[ea]),
            if old_dacl.is_null() {
                None
            } else {
                Some(old_dacl as *const ACL)
            },
            &mut new_dacl,
        )
    };

    if status != ERROR_SUCCESS {
        return Err(SafeBoxError::win32_code("SetEntriesInAclW", status.0));
    }
    let _acl_guard = LocalAllocGuard(HLOCAL(new_dacl.cast()));

    let status = unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(path_w.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(new_dacl as *const ACL),
            None,
        )
    };

    if status != ERROR_SUCCESS {
        return Err(SafeBoxError::win32_code("SetNamedSecurityInfoW", status.0));
    }

    Ok(())
}
