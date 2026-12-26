use std::mem::{offset_of, size_of};

use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::{
    CheckTokenMembershipEx, CreateRestrictedToken, CreateWellKnownSid, DISABLE_MAX_PRIVILEGE,
    DuplicateToken, EqualSid, GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation,
    IsValidSid, LUA_TOKEN, LUID_AND_ATTRIBUTES, LookupPrivilegeNameW, PSID, SE_PRIVILEGE_ENABLED,
    SECURITY_MAX_SID_SIZE, SID_AND_ATTRIBUTES, SecurityIdentification, TOKEN_ACCESS_MASK,
    TOKEN_APPCONTAINER_INFORMATION, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_ELEVATION,
    TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_PRIVILEGES, TOKEN_QUERY,
    TokenAppContainerSid, TokenCapabilities, TokenElevation, TokenIntegrityLevel,
    TokenIsAppContainer, TokenPrivileges, WinBuiltinAdministratorsSid,
    WinCapabilityInternetClientSid,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{BOOL, PWSTR};

use crate::appcontainer::OwnedHandle;
use crate::error::{Result, SafeBoxError};

pub const SECURITY_MANDATORY_LOW_RID: u32 = 0x1000;
/// `CTMF_INCLUDE_APPCONTAINER` from `securitybaseapi.h`.
const CTMF_INCLUDE_APPCONTAINER: u32 = 0x0000_0001;
/// `SE_GROUP_ENABLED` from `winnt.h`.
pub const SE_GROUP_ENABLED: u32 = 0x0000_0004;

const DANGEROUS_PRIVILEGES: &[&str] = &[
    "SeAssignPrimaryTokenPrivilege",
    "SeBackupPrivilege",
    "SeCreateGlobalPrivilege",
    "SeCreatePagefilePrivilege",
    "SeCreatePermanentPrivilege",
    "SeCreateSymbolicLinkPrivilege",
    "SeCreateTokenPrivilege",
    "SeDebugPrivilege",
    "SeEnableDelegationPrivilege",
    "SeImpersonatePrivilege",
    "SeIncreaseBasePriorityPrivilege",
    "SeIncreaseQuotaPrivilege",
    "SeLoadDriverPrivilege",
    "SeLockMemoryPrivilege",
    "SeManageVolumePrivilege",
    "SeProfileSingleProcessPrivilege",
    "SeRelabelPrivilege",
    "SeRemoteShutdownPrivilege",
    "SeRestorePrivilege",
    "SeSecurityPrivilege",
    "SeShutdownPrivilege",
    "SeSyncAgentPrivilege",
    "SeSystemEnvironmentPrivilege",
    "SeSystemProfilePrivilege",
    "SeSystemtimePrivilege",
    "SeTakeOwnershipPrivilege",
    "SeTcbPrivilege",
    "SeTrustedCredManAccessPrivilege",
];

#[derive(Debug, Clone)]
pub struct TokenStatus {
    pub is_app_container: bool,
    pub is_elevated: bool,
    pub integrity_rid: u32,
    pub is_admin_member: bool,
}

fn open_token(process_handle: HANDLE, access: TOKEN_ACCESS_MASK) -> Result<OwnedHandle> {
    let mut raw_token = HANDLE::default();
    unsafe { OpenProcessToken(process_handle, access, &mut raw_token) }
        .map_err(|e| SafeBoxError::win32("OpenProcessToken", e))?;
    Ok(OwnedHandle::new(raw_token))
}

/// Queries variable-length token information into an 8-byte-aligned buffer (`Vec<u64>`) so
/// casting to Win32 structs containing pointers (`PSID`, `LUID`) is always properly aligned.
fn query_token_info_aligned(
    token: HANDLE,
    class: TOKEN_INFORMATION_CLASS,
    api_label: &'static str,
) -> Result<(Vec<u64>, usize)> {
    let mut ret_len: u32 = 0;
    let _ = unsafe { GetTokenInformation(token, class, None, 0, &mut ret_len) };
    if ret_len == 0 {
        return Err(SafeBoxError::IsolationFailed(format!(
            "failed to query {api_label} buffer size"
        )));
    }

    let words = (ret_len as usize).div_ceil(size_of::<u64>());
    let mut buf = vec![0u64; words];
    let buf_bytes = buf.len() * size_of::<u64>();
    let mut actual_len: u32 = 0;
    unsafe {
        GetTokenInformation(
            token,
            class,
            Some(buf.as_mut_ptr().cast()),
            buf_bytes as u32,
            &mut actual_len,
        )
    }
    .map_err(|e| SafeBoxError::win32(api_label, e))?;

    Ok((buf, (actual_len as usize).min(buf_bytes)))
}

/// Inspects a process token and returns its isolation properties.
pub fn inspect_process_token(process_handle: HANDLE) -> Result<TokenStatus> {
    let token = open_token(process_handle, TOKEN_QUERY | TOKEN_DUPLICATE)?;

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
/// - TokenAppContainerSid matches `expected_appcontainer_sid`
/// - TokenCapabilities matches `expected_capabilities` exactly (zero by default)
/// - Not elevated
/// - Low integrity or lower (<= 0x1000)
/// - Not an active member of BUILTIN\Administrators
/// - No dangerous privileges enabled
pub fn verify_isolated_token(
    process_handle: HANDLE,
    expected_appcontainer_sid: PSID,
    expected_capabilities: &[PSID],
) -> Result<TokenStatus> {
    let token = open_token(process_handle, TOKEN_QUERY | TOKEN_DUPLICATE)?;

    let status = TokenStatus {
        is_app_container: query_is_app_container(token.raw())?,
        is_elevated: query_is_elevated(token.raw())?,
        integrity_rid: query_integrity_rid(token.raw())?,
        is_admin_member: query_is_admin_member(token.raw())?,
    };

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

    verify_app_container_sid(token.raw(), expected_appcontainer_sid)?;
    verify_expected_capabilities(token.raw(), expected_capabilities)?;
    verify_no_dangerous_privileges(token.raw())?;

    Ok(status)
}

/// Builds the well-known `internetClient` AppContainer capability SID (`S-1-15-3-1`) in an
/// 8-byte-aligned buffer.
pub fn internet_client_capability_sid() -> Result<Vec<u64>> {
    let mut sid_buf = vec![0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<u64>())];
    let mut sid_size = (sid_buf.len() * size_of::<u64>()) as u32;
    unsafe {
        CreateWellKnownSid(
            WinCapabilityInternetClientSid,
            None,
            Some(PSID(sid_buf.as_mut_ptr().cast())),
            &mut sid_size,
        )
    }
    .map_err(|e| SafeBoxError::win32("CreateWellKnownSid(internetClient)", e))?;
    Ok(sid_buf)
}

fn verify_app_container_sid(token: HANDLE, expected_sid: PSID) -> Result<()> {
    let (buf, len) = query_token_info_aligned(
        token,
        TokenAppContainerSid,
        "GetTokenInformation(TokenAppContainerSid)",
    )?;
    if len < size_of::<TOKEN_APPCONTAINER_INFORMATION>() {
        return Err(SafeBoxError::IsolationFailed(
            "TokenAppContainerSid buffer too small".into(),
        ));
    }

    let info = unsafe { &*(buf.as_ptr() as *const TOKEN_APPCONTAINER_INFORMATION) };
    let actual_sid = info.TokenAppContainer;
    if actual_sid.is_invalid() || !unsafe { IsValidSid(actual_sid) }.as_bool() {
        return Err(SafeBoxError::IsolationFailed(
            "TokenAppContainerSid returned an invalid SID".into(),
        ));
    }
    if expected_sid.is_invalid() || !unsafe { IsValidSid(expected_sid) }.as_bool() {
        return Err(SafeBoxError::IsolationFailed(
            "expected AppContainer SID is invalid".into(),
        ));
    }

    unsafe { EqualSid(actual_sid, expected_sid) }.map_err(|_| {
        SafeBoxError::IsolationFailed(
            "target process AppContainer SID does not match container profile SID".into(),
        )
    })
}

fn verify_expected_capabilities(token: HANDLE, expected_capabilities: &[PSID]) -> Result<()> {
    let (buf, len) = query_token_info_aligned(
        token,
        TokenCapabilities,
        "GetTokenInformation(TokenCapabilities)",
    )?;
    if len < size_of::<u32>() {
        return Err(SafeBoxError::IsolationFailed(
            "TokenCapabilities buffer too small".into(),
        ));
    }

    let groups = unsafe { &*(buf.as_ptr() as *const TOKEN_GROUPS) };
    let count = groups.GroupCount as usize;
    if count != expected_capabilities.len() {
        return Err(SafeBoxError::IsolationFailed(format!(
            "target process token has {count} AppContainer capability group(s), expected {}",
            expected_capabilities.len()
        )));
    }
    if count == 0 {
        return Ok(());
    }

    let array_offset = offset_of!(TOKEN_GROUPS, Groups);
    let required = count
        .checked_mul(size_of::<SID_AND_ATTRIBUTES>())
        .and_then(|n| n.checked_add(array_offset))
        .ok_or_else(|| SafeBoxError::IsolationFailed("TokenCapabilities count overflow".into()))?;
    if required > len {
        return Err(SafeBoxError::IsolationFailed(
            "TokenCapabilities buffer smaller than declared GroupCount".into(),
        ));
    }

    let entries = unsafe { std::slice::from_raw_parts(groups.Groups.as_ptr(), count) };
    let mut matched = vec![false; expected_capabilities.len()];
    for entry in entries {
        let actual_sid = entry.Sid;
        if actual_sid.is_invalid() || !unsafe { IsValidSid(actual_sid) }.as_bool() {
            return Err(SafeBoxError::IsolationFailed(
                "TokenCapabilities contains an invalid SID".into(),
            ));
        }
        let mut found = false;
        for (idx, expected_sid) in expected_capabilities.iter().enumerate() {
            if !matched[idx] && unsafe { EqualSid(actual_sid, *expected_sid) }.is_ok() {
                matched[idx] = true;
                found = true;
                break;
            }
        }
        if !found {
            return Err(SafeBoxError::IsolationFailed(
                "target process token contains an unexpected AppContainer capability".into(),
            ));
        }
    }
    Ok(())
}

fn verify_no_dangerous_privileges(token: HANDLE) -> Result<()> {
    let (buf, len) = query_token_info_aligned(
        token,
        TokenPrivileges,
        "GetTokenInformation(TokenPrivileges)",
    )?;
    if len < size_of::<u32>() {
        return Err(SafeBoxError::IsolationFailed(
            "TokenPrivileges buffer too small".into(),
        ));
    }

    let privs = unsafe { &*(buf.as_ptr() as *const TOKEN_PRIVILEGES) };
    let count = privs.PrivilegeCount as usize;
    let array_offset = offset_of!(TOKEN_PRIVILEGES, Privileges);
    let required = count
        .checked_mul(size_of::<LUID_AND_ATTRIBUTES>())
        .and_then(|n| n.checked_add(array_offset))
        .ok_or_else(|| SafeBoxError::IsolationFailed("TokenPrivileges count overflow".into()))?;
    if required > len {
        return Err(SafeBoxError::IsolationFailed(
            "TokenPrivileges buffer smaller than declared PrivilegeCount".into(),
        ));
    }

    let entries = unsafe { std::slice::from_raw_parts(privs.Privileges.as_ptr(), count) };
    for entry in entries {
        if (entry.Attributes.0 & SE_PRIVILEGE_ENABLED.0) == 0 {
            continue;
        }
        let mut name_buf = vec![0u16; 128];
        let mut name_len = name_buf.len() as u32;
        if unsafe {
            LookupPrivilegeNameW(
                None,
                &entry.Luid,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &mut name_len,
            )
        }
        .is_ok()
        {
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            if DANGEROUS_PRIVILEGES
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&name))
            {
                return Err(SafeBoxError::IsolationFailed(format!(
                    "target process token has dangerous privilege enabled: {name}"
                )));
            }
        } else {
            return Err(SafeBoxError::IsolationFailed(
                "failed to resolve enabled privilege name in target process token".into(),
            ));
        }
    }

    Ok(())
}

fn query_is_app_container(token: HANDLE) -> Result<bool> {
    let mut val: u32 = 0;
    let mut ret_len: u32 = 0;
    unsafe {
        GetTokenInformation(
            token,
            TokenIsAppContainer,
            Some((&mut val as *mut u32).cast()),
            size_of::<u32>() as u32,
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
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    }
    .map_err(|e| SafeBoxError::win32("GetTokenInformation(TokenElevation)", e))?;
    Ok(elev.TokenIsElevated != 0)
}

fn query_integrity_rid(token: HANDLE) -> Result<u32> {
    let (buf, len) = query_token_info_aligned(
        token,
        TokenIntegrityLevel,
        "GetTokenInformation(TokenIntegrityLevel)",
    )?;
    if len < size_of::<TOKEN_MANDATORY_LABEL>() {
        return Err(SafeBoxError::IsolationFailed(
            "TokenIntegrityLevel buffer too small".into(),
        ));
    }

    let label = unsafe { &*(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL) };
    let sid = label.Label.Sid;
    if sid.is_invalid() || !unsafe { IsValidSid(sid) }.as_bool() {
        return Err(SafeBoxError::IsolationFailed(
            "integrity SID is invalid".into(),
        ));
    }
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

    let mut sid_buf = vec![0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<u64>())];
    let mut sid_size = (sid_buf.len() * size_of::<u64>()) as u32;
    unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            None,
            Some(PSID(sid_buf.as_mut_ptr().cast())),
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
    let self_token = open_token(
        unsafe { GetCurrentProcess() },
        TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY,
    )?;

    let mut admins_sid_buf =
        vec![0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<u64>())];
    let mut sid_size = (admins_sid_buf.len() * size_of::<u64>()) as u32;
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
