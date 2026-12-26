use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::{
    CheckTokenMembershipEx, CreateRestrictedToken, CreateWellKnownSid, DISABLE_MAX_PRIVILEGE,
    DuplicateToken, GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, LUA_TOKEN,
    PSID, SECURITY_MAX_SID_SIZE, SID_AND_ATTRIBUTES, SecurityIdentification, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_ELEVATION, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenElevation,
    TokenIntegrityLevel, TokenIsAppContainer, WinBuiltinAdministratorsSid,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::BOOL;

use crate::appcontainer::OwnedHandle;
use crate::error::{Result, SafeBoxError};

pub const SECURITY_MANDATORY_LOW_RID: u32 = 0x1000;
/// `CTMF_INCLUDE_APPCONTAINER` from `securitybaseapi.h`.
const CTMF_INCLUDE_APPCONTAINER: u32 = 0x0000_0001;

#[derive(Debug, Clone)]
pub struct TokenStatus {
    pub is_app_container: bool,
    pub is_elevated: bool,
    pub integrity_rid: u32,
    pub is_admin_member: bool,
}

/// Inspects a process token and returns its isolation properties.
pub fn inspect_process_token(process_handle: HANDLE) -> Result<TokenStatus> {
    let mut raw_token = HANDLE::default();
    unsafe {
        OpenProcessToken(
            process_handle,
            TOKEN_QUERY | TOKEN_DUPLICATE,
            &mut raw_token,
        )
    }
    .map_err(|e| SafeBoxError::win32("OpenProcessToken", e))?;
    let token = OwnedHandle::new(raw_token);

    let is_app_container = query_is_app_container(token.raw())?;
    let is_elevated = query_is_elevated(token.raw())?;
    let integrity_rid = query_integrity_rid(token.raw())?;
    let is_admin_member = query_is_admin_member(token.raw())?;

    Ok(TokenStatus {
        is_app_container,
        is_elevated,
        integrity_rid,
        is_admin_member,
    })
}

/// Verifies that the target process token is strictly isolated:
/// - AppContainer token
/// - Not elevated
/// - Low integrity or lower (<= 0x1000)
/// - Not an active member of BUILTIN\Administrators
pub fn verify_isolated_token(process_handle: HANDLE) -> Result<TokenStatus> {
    let status = inspect_process_token(process_handle)?;

    if !status.is_app_container {
        return Err(SafeBoxError::IsolationFailed(format!(
            "target process token is NOT an AppContainer ({status:?})"
        )));
    }
    if status.is_elevated {
        return Err(SafeBoxError::IsolationFailed(format!(
            "target process token is elevated ({status:?})"
        )));
    }
    if status.integrity_rid > SECURITY_MANDATORY_LOW_RID {
        return Err(SafeBoxError::IsolationFailed(format!(
            "target process integrity level 0x{:X} exceeds Low (0x{:X}) ({status:?})",
            status.integrity_rid, SECURITY_MANDATORY_LOW_RID
        )));
    }
    if status.is_admin_member {
        return Err(SafeBoxError::IsolationFailed(format!(
            "target process token has BUILTIN\\Administrators enabled ({status:?})"
        )));
    }

    Ok(status)
}

fn query_is_app_container(token: HANDLE) -> Result<bool> {
    let mut val: u32 = 0;
    let mut ret_len: u32 = 0;
    unsafe {
        GetTokenInformation(
            token,
            TokenIsAppContainer,
            Some((&mut val as *mut u32).cast()),
            std::mem::size_of::<u32>() as u32,
            &mut ret_len,
        )
    }
    .map_err(|e| SafeBoxError::win32("GetTokenInformation(TokenIsAppContainer)", e))?;
    Ok(val != 0)
}

fn query_is_elevated(token: HANDLE) -> Result<bool> {
    let mut elev = TOKEN_ELEVATION::default();
    let mut ret_len: u32 = 0;
    unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut elev as *mut TOKEN_ELEVATION).cast()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    }
    .map_err(|e| SafeBoxError::win32("GetTokenInformation(TokenElevation)", e))?;
    Ok(elev.TokenIsElevated != 0)
}

fn query_integrity_rid(token: HANDLE) -> Result<u32> {
    let mut ret_len: u32 = 0;
    let _ = unsafe { GetTokenInformation(token, TokenIntegrityLevel, None, 0, &mut ret_len) };
    if ret_len == 0 {
        return Err(SafeBoxError::IsolationFailed(
            "failed to query TokenIntegrityLevel buffer size".into(),
        ));
    }

    let mut buf = vec![0u8; ret_len as usize];
    unsafe {
        GetTokenInformation(
            token,
            TokenIntegrityLevel,
            Some(buf.as_mut_ptr().cast()),
            ret_len,
            &mut ret_len,
        )
    }
    .map_err(|e| SafeBoxError::win32("GetTokenInformation(TokenIntegrityLevel)", e))?;

    let label = unsafe { &*(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL) };
    let sid = label.Label.Sid;
    let count = unsafe { *GetSidSubAuthorityCount(sid) } as u32;
    if count == 0 {
        return Err(SafeBoxError::IsolationFailed(
            "integrity SID has zero sub-authorities".into(),
        ));
    }
    let rid = unsafe { *GetSidSubAuthority(sid, count - 1) };
    Ok(rid)
}

fn query_is_admin_member(token: HANDLE) -> Result<bool> {
    // CheckTokenMembershipEx expects an impersonation token; duplicate at SecurityIdentification.
    let mut raw_imp = HANDLE::default();
    unsafe { DuplicateToken(token, SecurityIdentification, &mut raw_imp) }
        .map_err(|e| SafeBoxError::win32("DuplicateToken(SecurityIdentification)", e))?;
    let imp_token = OwnedHandle::new(raw_imp);

    let mut sid_buf = vec![0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut sid_size = sid_buf.len() as u32;
    unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            None,
            Some(windows::Win32::Security::PSID(sid_buf.as_mut_ptr().cast())),
            &mut sid_size,
        )
    }
    .map_err(|e| SafeBoxError::win32("CreateWellKnownSid(Administrators)", e))?;

    let mut is_member = BOOL::default();
    unsafe {
        CheckTokenMembershipEx(
            Some(imp_token.raw()),
            PSID(sid_buf.as_mut_ptr().cast()),
            CTMF_INCLUDE_APPCONTAINER,
            &mut is_member,
        )
    }
    .map_err(|e| SafeBoxError::win32("CheckTokenMembershipEx", e))?;

    Ok(is_member.as_bool())
}

/// Returns true if the current SafeBox process itself is elevated or has Administrators enabled.
pub fn is_current_process_elevated() -> Result<bool> {
    let status = inspect_process_token(unsafe { GetCurrentProcess() })?;
    Ok(status.is_elevated || status.is_admin_member)
}

/// Derives a non-admin, non-elevated LUA restricted primary token from the current process token.
/// Used when SafeBox itself is launched elevated so the target process NEVER runs as administrator.
pub fn create_non_admin_token() -> Result<OwnedHandle> {
    let mut raw_self = HANDLE::default();
    unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY,
            &mut raw_self,
        )
    }
    .map_err(|e| SafeBoxError::win32("OpenProcessToken(self)", e))?;
    let self_token = OwnedHandle::new(raw_self);

    let mut admins_sid_buf = vec![0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut sid_size = admins_sid_buf.len() as u32;
    unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            None,
            Some(PSID(admins_sid_buf.as_mut_ptr().cast())),
            &mut sid_size,
        )
    }
    .map_err(|e| SafeBoxError::win32("CreateWellKnownSid(Administrators)", e))?;

    let disable = [SID_AND_ATTRIBUTES {
        Sid: PSID(admins_sid_buf.as_mut_ptr().cast()),
        Attributes: 0,
    }];

    let mut raw_restricted = HANDLE::default();
    unsafe {
        CreateRestrictedToken(
            self_token.raw(),
            LUA_TOKEN | DISABLE_MAX_PRIVILEGE,
            Some(&disable),
            None,
            None,
            &mut raw_restricted,
        )
    }
    .map_err(|e| SafeBoxError::win32("CreateRestrictedToken", e))?;

    Ok(OwnedHandle::new(raw_restricted))
}
