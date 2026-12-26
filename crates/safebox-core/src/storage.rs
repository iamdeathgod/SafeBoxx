use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::io::FromRawHandle;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_LOCK_VIOLATION, ERROR_NO_MORE_FILES,
    ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE,
};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO,
    FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_NONE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES,
    FileBasicInfo, FileDispositionInfo, FileDispositionInfoEx, FindClose, FindFirstFileW,
    FindNextFileW, GetFileAttributesW, GetFileInformationByHandle, INVALID_FILE_ATTRIBUTES,
    OPEN_ALWAYS, OPEN_EXISTING, SetFileInformationByHandle, WIN32_FIND_DATAW,
};
use windows::core::PCWSTR;

use crate::acl::{
    grant_container_folder_access, grant_readonly_in_place_access, revoke_sid_access,
};
use crate::appcontainer::{
    OwnedHandle, create_new_profile, delete_profile, derive_sid, sanitize_display_text,
    to_wide_null, try_to_wide_null,
};
use crate::error::{Result, SafeBoxError};

const MAX_COPY_DEPTH: usize = 32;
const MAX_COPY_FILES: usize = 10_000;
const MAX_COPY_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const COPY_BUF_BYTES: usize = 1024 * 1024;

pub const MIN_MEMORY_LIMIT_MB: u32 = 16;
pub const MAX_MEMORY_LIMIT_MB: u32 = 32 * 1024;
pub const MIN_PROCESS_LIMIT: u32 = 1;
pub const MAX_PROCESS_LIMIT: u32 = 1024;
pub const MIN_TIMEOUT_SECS: u64 = 1;
pub const MAX_TIMEOUT_SECS: u64 = 86_400;

/// Preset RAM/process limits suited for large apps and games (network/clipboard remain opt-in).
pub const GAME_PRESET_MEMORY_MB: u32 = 16 * 1024;
pub const GAME_PRESET_PROCESSES: u32 = 128;

/// How a container accesses its application files.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerMode {
    /// Files are copied into SafeBox's isolated container folder (default for small apps).
    #[default]
    Copy,
    /// Source folder is mounted in-place with Read & Execute only (instant, zero extra disk).
    /// Writes go only to SafeBox's small scratch folder (`LOCALAPPDATA`, `TEMP`, `TMP`).
    InPlaceReadOnly,
}

/// Per-container sandbox policy overrides. The default matches SafeBox's strict zero-capability
/// baseline with clipboard blocked and conservative memory/process caps.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerPolicy {
    /// Optional Job Object memory cap in MiB (None = 4096 MiB on 64-bit / 1024 MiB on 32-bit).
    #[serde(default)]
    pub max_memory_mb: Option<u32>,
    /// Optional Job Object active process limit (None = 64).
    #[serde(default)]
    pub max_processes: Option<u32>,
    /// Opt-in clipboard read/write access (default false: blocked via Job UI restrictions).
    #[serde(default)]
    pub allow_clipboard: bool,
    /// Opt-in outbound internet capability (`internetClient`, S-1-15-3-1). Default false.
    #[serde(default)]
    pub allow_internet: bool,
    /// Optional default capture timeout in seconds (None = 120s).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerMeta {
    pub id: String,
    pub name: String,
    pub profile_name: String,
    /// Relative path to the entry executable inside the container/source folder.
    pub entry_exe: String,
    pub source_path: String,
    /// How application files are mounted (`copy` vs `in_place_read_only`).
    #[serde(default)]
    pub mode: ContainerMode,
    /// Optional command-line arguments passed when launching from the GUI.
    #[serde(default)]
    pub args: String,
    /// Optional per-container sandbox policy overrides.
    #[serde(default)]
    pub policy: ContainerPolicy,
    /// Optional user notes for this container.
    #[serde(default)]
    pub notes: String,
    /// Unix timestamp (seconds) of the last completed run.
    #[serde(default)]
    pub last_run_unix: Option<u64>,
    /// Exit code of the last completed run.
    #[serde(default)]
    pub last_exit_code: Option<u32>,
}

impl ContainerMeta {
    /// Returns SafeBox's owned writable container/scratch directory under `%LOCALAPPDATA%\SafeBox\containers\<id>`.
    pub fn folder_path(&self) -> Result<PathBuf> {
        if !is_safe_id(&self.id) {
            return Err(SafeBoxError::InvalidPath(format!(
                "invalid container id: {}",
                self.id
            )));
        }
        Ok(containers_root()?.join(&self.id))
    }

    pub fn exe_path(&self) -> Result<PathBuf> {
        let rel = Path::new(&self.entry_exe);
        validate_relative_safe_path(rel)?;
        let base = match self.mode {
            ContainerMode::Copy => self.folder_path()?,
            ContainerMode::InPlaceReadOnly => PathBuf::from(&self.source_path),
        };
        Ok(base.join(rel))
    }
}

pub fn safebox_root() -> Result<PathBuf> {
    let local = std::env::var_os("LOCALAPPDATA").ok_or(SafeBoxError::MissingEnv("LOCALAPPDATA"))?;
    Ok(PathBuf::from(local).join("SafeBox"))
}

pub fn containers_root() -> Result<PathBuf> {
    Ok(safebox_root()?.join("containers"))
}

pub fn meta_root() -> Result<PathBuf> {
    Ok(safebox_root()?.join("meta"))
}

pub fn locks_root() -> Result<PathBuf> {
    Ok(safebox_root()?.join("locks"))
}

fn lock_file(id: &str) -> Result<PathBuf> {
    if !is_safe_id(id) {
        return Err(SafeBoxError::InvalidPath(format!(
            "invalid container id: {id}"
        )));
    }
    Ok(locks_root()?.join(format!("{id}.lock")))
}

/// Exclusive, cross-process, thread-agnostic lock for a container stored outside the container
/// folder (`%LOCALAPPDATA%\SafeBox\locks\<id>.lock`). Automatically released by the OS kernel
/// if the owning SafeBox process exits or crashes.
pub struct ContainerLock {
    _handle: OwnedHandle,
    path: PathBuf,
}

impl ContainerLock {
    pub fn acquire(id: &str) -> Result<Self> {
        let l_root = locks_root()?;
        fs::create_dir_all(&l_root)?;
        ensure_ancestors_no_reparse_points(&l_root)?;

        let path = lock_file(id)?;
        let ext = to_extended_path(&path);
        let path_w = try_to_wide_null(&ext)?;

        let raw = unsafe {
            CreateFileW(
                PCWSTR(path_w.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_ALWAYS,
                FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        }
        .map_err(|e| {
            let code = e.code();
            if code == ERROR_SHARING_VIOLATION.to_hresult()
                || code == ERROR_LOCK_VIOLATION.to_hresult()
            {
                SafeBoxError::IsolationFailed(format!(
                    "container '{id}' is currently in use by another SafeBox process"
                ))
            } else {
                SafeBoxError::win32("CreateFileW(ContainerLock)", e)
            }
        })?;
        let handle = OwnedHandle::new(raw);

        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        unsafe { GetFileInformationByHandle(handle.raw(), &mut info) }
            .map_err(|e| SafeBoxError::win32("GetFileInformationByHandle(lock)", e))?;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
            return Err(SafeBoxError::ReparsePointRejected(
                path.display().to_string(),
            ));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
            return Err(SafeBoxError::InvalidPath(format!(
                "lock path is a directory: {}",
                path.display()
            )));
        }

        Ok(Self {
            _handle: handle,
            path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn meta_file(id: &str) -> Result<PathBuf> {
    if !is_safe_id(id) {
        return Err(SafeBoxError::InvalidPath(format!(
            "invalid container id: {id}"
        )));
    }
    Ok(meta_root()?.join(format!("{id}.json")))
}

fn is_safe_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn expected_profile_name(id: &str) -> String {
    format!("SafeBox.{id}")
}

/// Validates per-container policy overrides so tampered JSON cannot set zero/overflowing limits.
pub fn validate_policy(policy: &ContainerPolicy) -> Result<()> {
    if let Some(mb) = policy.max_memory_mb
        && !(MIN_MEMORY_LIMIT_MB..=MAX_MEMORY_LIMIT_MB).contains(&mb)
    {
        return Err(SafeBoxError::InvalidPath(format!(
            "policy max_memory_mb {mb} out of allowed range ({MIN_MEMORY_LIMIT_MB}..={MAX_MEMORY_LIMIT_MB})"
        )));
    }
    if let Some(procs) = policy.max_processes
        && !(MIN_PROCESS_LIMIT..=MAX_PROCESS_LIMIT).contains(&procs)
    {
        return Err(SafeBoxError::InvalidPath(format!(
            "policy max_processes {procs} out of allowed range ({MIN_PROCESS_LIMIT}..={MAX_PROCESS_LIMIT})"
        )));
    }
    if let Some(secs) = policy.timeout_secs
        && !(MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS).contains(&secs)
    {
        return Err(SafeBoxError::InvalidPath(format!(
            "policy timeout_secs {secs} out of allowed range ({MIN_TIMEOUT_SECS}..={MAX_TIMEOUT_SECS})"
        )));
    }
    Ok(())
}

/// Validates container metadata invariants so tampered JSON cannot redirect SafeBox to a
/// different container folder, AppContainer profile SID, or executable path.
pub fn validate_meta(meta: &ContainerMeta, expected_id: Option<&str>) -> Result<()> {
    if !is_safe_id(&meta.id) {
        return Err(SafeBoxError::InvalidPath(format!(
            "invalid container id: {}",
            meta.id
        )));
    }
    if let Some(eid) = expected_id
        && meta.id != eid
    {
        return Err(SafeBoxError::IsolationFailed(format!(
            "metadata id '{}' does not match expected container id '{eid}'",
            meta.id
        )));
    }
    let expected_profile = expected_profile_name(&meta.id);
    if meta.profile_name != expected_profile {
        return Err(SafeBoxError::IsolationFailed(format!(
            "metadata profile_name '{}' does not match expected '{expected_profile}'",
            meta.profile_name
        )));
    }
    if meta.name.contains('\0')
        || meta.args.contains('\0')
        || meta.notes.contains('\0')
        || meta.entry_exe.contains('\0')
        || meta.profile_name.contains('\0')
        || meta.source_path.contains('\0')
    {
        return Err(SafeBoxError::InvalidPath(
            "metadata field contains an embedded NUL character".into(),
        ));
    }
    if meta.mode == ContainerMode::InPlaceReadOnly && meta.source_path.trim().is_empty() {
        return Err(SafeBoxError::InvalidPath(
            "in_place_read_only container must have a non-empty source_path".into(),
        ));
    }
    validate_relative_safe_path(Path::new(&meta.entry_exe))?;
    validate_policy(&meta.policy)?;
    Ok(())
}

/// Validates that `dir` is safe to mount in-place with Read & Execute ACE for an AppContainer SID.
/// Rejects drive/UNC roots, reparse points, SafeBox's own data directory, Windows directories,
/// broad user/program roots (and their ancestors), and credential directories (`.ssh`, `.gnupg`, `.aws`).
pub fn validate_in_place_source(dir: &Path) -> Result<()> {
    if dir.as_os_str().is_empty() {
        return Err(SafeBoxError::InvalidPath(
            "in-place source directory must not be empty".into(),
        ));
    }
    if dir.to_string_lossy().contains('\0') {
        return Err(SafeBoxError::InvalidPath(
            "in-place source directory contains an embedded NUL character".into(),
        ));
    }
    if !dir.is_dir() {
        return Err(SafeBoxError::InvalidPath(format!(
            "in-place source must be an existing directory: {}",
            dir.display()
        )));
    }
    if is_reparse_point(dir)? {
        return Err(SafeBoxError::ReparsePointRejected(
            dir.display().to_string(),
        ));
    }
    ensure_ancestors_no_reparse_points(dir)?;

    let norm = normalize_win_path(dir);
    // Reject drive root (e.g. "c:\") or UNC share root (e.g. "\\server\share").
    let is_drive_root = norm.len() <= 3 && norm.as_bytes().get(1) == Some(&b':');
    let is_unc_root =
        norm.starts_with(r"\\") && norm.trim_start_matches('\\').matches('\\').count() <= 1;
    if is_drive_root || is_unc_root {
        return Err(SafeBoxError::InvalidPath(format!(
            "refusing to mount drive or share root in-place: {}",
            dir.display()
        )));
    }

    let sb_root = safebox_root()?;
    if is_same_or_ancestor(dir, &sb_root) || is_same_or_ancestor(&sb_root, dir) {
        return Err(SafeBoxError::InvalidPath(format!(
            "refusing to mount SafeBox data directory or ancestor in-place: {}",
            dir.display()
        )));
    }

    let mut exact_or_ancestor_blocked: Vec<PathBuf> = Vec::new();
    let mut subtree_blocked: Vec<PathBuf> = Vec::new();

    for var in ["WINDIR", "SystemRoot"] {
        if let Some(v) = std::env::var_os(var) {
            subtree_blocked.push(PathBuf::from(v));
        }
    }
    if let Some(sys_drive) = std::env::var_os("SystemDrive") {
        let users = PathBuf::from(format!("{}\\Users", sys_drive.to_string_lossy()));
        exact_or_ancestor_blocked.push(users);
    }
    for var in [
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "ProgramData",
        "ProgramFiles",
        "ProgramFiles(x86)",
    ] {
        if let Some(v) = std::env::var_os(var) {
            exact_or_ancestor_blocked.push(PathBuf::from(v));
        }
    }
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        let p = PathBuf::from(profile);
        for folder in [
            "Documents",
            "Desktop",
            "Downloads",
            "Pictures",
            "Videos",
            "Music",
        ] {
            exact_or_ancestor_blocked.push(p.join(folder));
        }
        for secret in [".ssh", ".gnupg", ".aws"] {
            subtree_blocked.push(p.join(secret));
        }
    }

    for blocked in &subtree_blocked {
        if is_same_or_ancestor(dir, blocked) || is_same_or_ancestor(blocked, dir) {
            return Err(SafeBoxError::InvalidPath(format!(
                "refusing to mount protected OS or credential directory in-place: {}",
                dir.display()
            )));
        }
    }
    for blocked in &exact_or_ancestor_blocked {
        if is_same_or_ancestor(dir, blocked) {
            return Err(SafeBoxError::InvalidPath(format!(
                "refusing to mount broad root directory in-place (select an app subfolder instead): {}",
                dir.display()
            )));
        }
    }

    Ok(())
}

fn is_reserved_windows_name(component: &str) -> bool {
    let base = component.split('.').next().unwrap_or(component);
    let trimmed = base.trim_end_matches(' ');
    let upper = trimmed.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "CLOCK$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn validate_relative_safe_path(rel: &Path) -> Result<()> {
    if rel.as_os_str().is_empty() {
        return Err(SafeBoxError::InvalidPath(
            "entry executable path must not be empty".into(),
        ));
    }
    if rel.to_string_lossy().contains('\0') {
        return Err(SafeBoxError::InvalidPath(
            "entry executable path contains an embedded NUL character".into(),
        ));
    }
    if rel.is_absolute() {
        return Err(SafeBoxError::InvalidPath(format!(
            "entry executable must be relative: {}",
            rel.display()
        )));
    }
    let mut saw_normal = false;
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.contains(':') {
                    return Err(SafeBoxError::InvalidPath(format!(
                        "disallowed ':' (alternate data stream) in: {}",
                        rel.display()
                    )));
                }
                if is_reserved_windows_name(&s) {
                    return Err(SafeBoxError::InvalidPath(format!(
                        "reserved Windows device name in: {}",
                        rel.display()
                    )));
                }
                saw_normal = true;
            }
            Component::CurDir => {}
            _ => {
                return Err(SafeBoxError::InvalidPath(format!(
                    "disallowed path component in: {}",
                    rel.display()
                )));
            }
        }
    }
    if !saw_normal {
        return Err(SafeBoxError::InvalidPath(format!(
            "entry executable path has no filename: {}",
            rel.display()
        )));
    }
    Ok(())
}

/// Converts a Windows path to an extended-length (`\\?\` / `\\?\UNC\`) path so Win32
/// file APIs can safely handle paths longer than `MAX_PATH` (260 characters).
pub fn to_extended_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\?\") {
        return path.to_path_buf();
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
    };
    let abs_str = abs.to_string_lossy();
    if abs_str.starts_with(r"\\?\") {
        abs
    } else if let Some(unc_rest) = abs_str.strip_prefix(r"\\") {
        PathBuf::from(format!(r"\\?\UNC\{unc_rest}"))
    } else {
        PathBuf::from(format!(r"\\?\{abs_str}"))
    }
}

/// Ensures `candidate` is strictly a direct child directory entry of `expected_parent`.
fn verify_direct_child_of(expected_parent: &Path, candidate: &Path) -> Result<()> {
    let Some(parent) = candidate.parent() else {
        return Err(SafeBoxError::InvalidPath(format!(
            "candidate has no parent directory: {}",
            candidate.display()
        )));
    };
    let parent_norm = std::path::absolute(parent).unwrap_or_else(|_| parent.to_path_buf());
    let expected_norm =
        std::path::absolute(expected_parent).unwrap_or_else(|_| expected_parent.to_path_buf());
    if !parent_norm
        .to_string_lossy()
        .eq_ignore_ascii_case(&expected_norm.to_string_lossy())
    {
        return Err(SafeBoxError::InvalidPath(format!(
            "refusing to delete '{}' outside containers root '{}'",
            candidate.display(),
            expected_parent.display()
        )));
    }
    Ok(())
}

/// Checks via Win32 GetFileAttributesW whether `path` is a reparse point
/// (symlink, junction, mount point, etc.).
pub fn is_reparse_point(path: &Path) -> Result<bool> {
    let ext = to_extended_path(path);
    let w = try_to_wide_null(&ext)?;
    let attrs = unsafe { GetFileAttributesW(PCWSTR(w.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err(SafeBoxError::InvalidPath(format!(
            "GetFileAttributesW failed for {}",
            path.display()
        )));
    }
    Ok((attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0)
}

/// Checks every directory component from the root prefix down to `dir` for reparse points.
pub fn ensure_ancestors_no_reparse_points(dir: &Path) -> Result<()> {
    let abs = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
    let mut cur = PathBuf::new();
    for comp in abs.components() {
        cur.push(comp);
        if matches!(comp, Component::Normal(_)) && is_reparse_point(&cur)? {
            return Err(SafeBoxError::ReparsePointRejected(
                cur.display().to_string(),
            ));
        }
    }
    Ok(())
}

/// Checks that no ancestor directory of `container_dir`, `container_dir` itself, nor any path
/// segment from `container_dir` to `target` is a reparse point.
pub fn ensure_no_reparse_points(container_dir: &Path, target: &Path) -> Result<()> {
    ensure_ancestors_no_reparse_points(container_dir)?;
    let rel = target.strip_prefix(container_dir).map_err(|_| {
        SafeBoxError::InvalidPath(format!(
            "target {} is outside container {}",
            target.display(),
            container_dir.display()
        ))
    })?;
    let mut cur = container_dir.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if is_reparse_point(&cur)? {
            return Err(SafeBoxError::ReparsePointRejected(
                cur.display().to_string(),
            ));
        }
    }
    Ok(())
}

struct FindGuard(windows::Win32::Foundation::HANDLE);

impl Drop for FindGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = FindClose(self.0);
        }
    }
}

fn find_data_name(data: &WIN32_FIND_DATAW) -> String {
    let len = data
        .cFileName
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(data.cFileName.len());
    String::from_utf16_lossy(&data.cFileName[..len])
}

fn open_no_follow_for_delete(
    ext: &Path,
) -> Result<Option<(OwnedHandle, BY_HANDLE_FILE_INFORMATION)>> {
    let path_w = try_to_wide_null(ext)?;
    let flags = FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS;
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

    let mut raw = unsafe {
        CreateFileW(
            PCWSTR(path_w.as_ptr()),
            (DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES).0,
            share,
            None,
            OPEN_EXISTING,
            flags,
            None,
        )
    };
    if let Err(ref err) = raw {
        let code = err.code();
        if code == ERROR_FILE_NOT_FOUND.to_hresult() || code == ERROR_PATH_NOT_FOUND.to_hresult() {
            return Ok(None);
        }
        // Fallback when caller lacks FILE_WRITE_ATTRIBUTES (FileDispositionInfoEx handles readonly).
        if code == ERROR_ACCESS_DENIED.to_hresult() {
            raw = unsafe {
                CreateFileW(
                    PCWSTR(path_w.as_ptr()),
                    (DELETE | FILE_READ_ATTRIBUTES).0,
                    share,
                    None,
                    OPEN_EXISTING,
                    flags,
                    None,
                )
            };
        }
    }

    let raw_handle = match raw {
        Ok(h) => h,
        Err(err) => {
            let code = err.code();
            if code == ERROR_FILE_NOT_FOUND.to_hresult()
                || code == ERROR_PATH_NOT_FOUND.to_hresult()
            {
                return Ok(None);
            }
            return Err(SafeBoxError::win32("CreateFileW(delete)", err));
        }
    };
    let handle = OwnedHandle::new(raw_handle);

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(handle.raw(), &mut info) }
        .map_err(|e| SafeBoxError::win32("GetFileInformationByHandle(delete)", e))?;
    Ok(Some((handle, info)))
}

fn mark_handle_for_delete(handle: &OwnedHandle, attrs: u32) -> Result<()> {
    let disp_ex = FILE_DISPOSITION_INFO_EX {
        Flags: windows::Win32::Storage::FileSystem::FILE_DISPOSITION_INFO_EX_FLAGS(
            FILE_DISPOSITION_FLAG_DELETE.0
                | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0
                | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE.0,
        ),
    };
    let res = unsafe {
        SetFileInformationByHandle(
            handle.raw(),
            FileDispositionInfoEx,
            (&disp_ex as *const FILE_DISPOSITION_INFO_EX).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if res.is_ok() {
        return Ok(());
    }

    // Fallback for Windows 10 1703/1709/1803 where FileDispositionInfoEx flags may be unavailable.
    if (attrs & FILE_ATTRIBUTE_READONLY.0) != 0 {
        let basic = FILE_BASIC_INFO {
            FileAttributes: FILE_ATTRIBUTE_NORMAL.0,
            ..Default::default()
        };
        let _ = unsafe {
            SetFileInformationByHandle(
                handle.raw(),
                FileBasicInfo,
                (&basic as *const FILE_BASIC_INFO).cast(),
                std::mem::size_of::<FILE_BASIC_INFO>() as u32,
            )
        };
    }

    let disp = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    unsafe {
        SetFileInformationByHandle(
            handle.raw(),
            FileDispositionInfo,
            (&disp as *const FILE_DISPOSITION_INFO).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    }
    .map_err(|e| SafeBoxError::win32("SetFileInformationByHandle(FileDispositionInfo)", e))
}

/// Recursively deletes a file or directory using handle-based `FILE_FLAG_OPEN_REPARSE_POINT`
/// checks and `SetFileInformationByHandle`, eliminating TOCTOU races and never following symlinks
/// or junctions.
pub fn remove_no_follow(path: &Path) -> Result<()> {
    remove_no_follow_rec(path, 0)
}

fn remove_no_follow_rec(path: &Path, depth: usize) -> Result<()> {
    if depth > MAX_COPY_DEPTH + 16 {
        return Err(SafeBoxError::InvalidPath(format!(
            "directory nesting too deep while deleting: {}",
            path.display()
        )));
    }

    let ext = to_extended_path(path);
    let Some((handle, info)) = open_no_follow_for_delete(&ext)? else {
        return Ok(());
    };

    let attrs = info.dwFileAttributes;
    let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0;
    let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0;

    // ALWAYS unlink reparse points via the opened handle without ever recursing!
    if is_reparse || !is_dir {
        return mark_handle_for_delete(&handle, attrs);
    }

    // Real directory: iterate children and delete recursively without following links.
    let pattern = ext.join("*");
    let pattern_w = to_wide_null(pattern);
    let mut find_data = WIN32_FIND_DATAW::default();
    if let Ok(h) = unsafe { FindFirstFileW(PCWSTR(pattern_w.as_ptr()), &mut find_data) } {
        let _guard = FindGuard(h);
        loop {
            let name = find_data_name(&find_data);
            if name != "." && name != ".." {
                let child = ext.join(name);
                remove_no_follow_rec(&child, depth + 1)?;
            }
            if let Err(err) = unsafe { FindNextFileW(h, &mut find_data) } {
                if err.code() == ERROR_NO_MORE_FILES.to_hresult() {
                    break;
                }
                return Err(SafeBoxError::win32("FindNextFileW", err));
            }
        }
    }

    mark_handle_for_delete(&handle, attrs)
}

struct CopyBudget {
    files_copied: usize,
    bytes_copied: u64,
}

impl CopyBudget {
    fn new() -> Self {
        Self {
            files_copied: 0,
            bytes_copied: 0,
        }
    }
}

fn normalize_win_path(path: &Path) -> String {
    let raw = std::path::absolute(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .to_ascii_lowercase();
    let stripped = if let Some(rest) = raw.strip_prefix(r"\\?\unc\") {
        format!(r"\\{rest}")
    } else {
        raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string()
    };
    stripped.trim_end_matches('\\').to_string()
}

fn is_same_or_ancestor(ancestor: &Path, candidate: &Path) -> bool {
    let anc_clean = normalize_win_path(ancestor);
    let cand_clean = normalize_win_path(candidate);
    cand_clean == anc_clean
        || cand_clean
            .strip_prefix(&anc_clean)
            .is_some_and(|rest| rest.starts_with('\\'))
}

/// Copies a file or directory into `dst`, using handle-based `FILE_FLAG_OPEN_REPARSE_POINT`
/// reads (eliminating TOCTOU races and automatically stripping NTFS Alternate Data Streams),
/// rejecting hardlinks, and enforcing depth/file-count/byte limits.
fn copy_no_follow(src: &Path, dst: &Path, depth: usize, budget: &mut CopyBudget) -> Result<()> {
    if depth > MAX_COPY_DEPTH {
        return Err(SafeBoxError::InvalidPath(format!(
            "source directory nesting exceeds limit ({MAX_COPY_DEPTH}): {}",
            src.display()
        )));
    }

    let src_ext = to_extended_path(src);
    let dst_ext = to_extended_path(dst);
    let src_w = try_to_wide_null(&src_ext)?;

    let raw = unsafe {
        CreateFileW(
            PCWSTR(src_w.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    }
    .map_err(|e| SafeBoxError::win32("CreateFileW(copy source)", e))?;
    let src_handle = OwnedHandle::new(raw);

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(src_handle.raw(), &mut info) }
        .map_err(|e| SafeBoxError::win32("GetFileInformationByHandle(copy source)", e))?;

    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
        return Err(SafeBoxError::ReparsePointRejected(
            src.display().to_string(),
        ));
    }

    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) == 0 {
        // Reject hardlinks inside imported directories so an untrusted folder cannot smuggle a
        // hardlink to a sensitive host file into the container. Allow a top-level user-selected
        // `.exe` (depth == 0), because toolchains like Cargo hardlink `target/<profile>/<bin>.exe`
        // to `target/<profile>/deps/<bin>-<hash>.exe`.
        if depth > 0 && info.nNumberOfLinks > 1 {
            return Err(SafeBoxError::InvalidPath(format!(
                "refusing to import hardlinked file (links={}): {}",
                info.nNumberOfLinks,
                src.display()
            )));
        }

        budget.files_copied += 1;
        if budget.files_copied > MAX_COPY_FILES {
            return Err(SafeBoxError::InvalidPath(format!(
                "import exceeds maximum file count ({MAX_COPY_FILES})"
            )));
        }

        let declared_size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
        if budget.bytes_copied.saturating_add(declared_size) > MAX_COPY_BYTES {
            return Err(SafeBoxError::InvalidPath(format!(
                "import exceeds maximum total size ({} MiB)",
                MAX_COPY_BYTES / (1024 * 1024)
            )));
        }

        if let Some(parent) = dst_ext.parent() {
            fs::create_dir_all(parent)?;
        }

        // Stream only the default unnamed data stream from the already-opened handle so ADS
        // payloads are never copied and no path-based TOCTOU race can occur.
        let mut reader = unsafe { fs::File::from_raw_handle(src_handle.into_raw().0) };
        let mut writer = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dst_ext)?;

        let remaining = MAX_COPY_BYTES.saturating_sub(budget.bytes_copied);
        let mut copy_buf = vec![0u8; COPY_BUF_BYTES];
        let mut copied: u64 = 0;
        loop {
            match reader.read(&mut copy_buf) {
                Ok(0) => break,
                Ok(n) => {
                    copied = copied.saturating_add(n as u64);
                    if copied > remaining {
                        return Err(SafeBoxError::InvalidPath(format!(
                            "import exceeds maximum total size ({} MiB)",
                            MAX_COPY_BYTES / (1024 * 1024)
                        )));
                    }
                    writer.write_all(&copy_buf[..n])?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(SafeBoxError::Io(e)),
            }
        }
        budget.bytes_copied += copied;
        writer.flush()?;
        return Ok(());
    }

    // Real directory: create destination and recurse.
    drop(src_handle);
    fs::create_dir_all(&dst_ext)?;
    let pattern = src_ext.join("*");
    let pattern_w = try_to_wide_null(pattern)?;
    let mut find_data = WIN32_FIND_DATAW::default();
    let handle = unsafe { FindFirstFileW(PCWSTR(pattern_w.as_ptr()), &mut find_data) }
        .map_err(|e| SafeBoxError::win32("FindFirstFileW", e))?;
    let _guard = FindGuard(handle);

    loop {
        let name = find_data_name(&find_data);
        if name != "." && name != ".." {
            let child_src = src_ext.join(&name);
            let child_dst = dst_ext.join(&name);
            if (find_data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
                return Err(SafeBoxError::ReparsePointRejected(
                    child_src.display().to_string(),
                ));
            }
            copy_no_follow(&child_src, &child_dst, depth + 1, budget)?;
        }
        if let Err(err) = unsafe { FindNextFileW(handle, &mut find_data) } {
            if err.code() == ERROR_NO_MORE_FILES.to_hresult() {
                break;
            }
            return Err(SafeBoxError::win32("FindNextFileW", err));
        }
    }
    Ok(())
}

/// Lists all `.exe` files inside `dir` (relative paths) without following reparse points.
pub fn find_executables(root: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    find_exes_rec(root, root, 0, &mut out)?;
    out.sort();
    Ok(out)
}

fn find_exes_rec(root: &Path, dir: &Path, depth: usize, out: &mut Vec<String>) -> Result<()> {
    if depth > MAX_COPY_DEPTH || out.len() >= MAX_COPY_FILES {
        return Ok(());
    }
    if is_reparse_point(dir)? {
        return Ok(());
    }
    let pattern = dir.join("*");
    let pattern_w = try_to_wide_null(pattern)?;
    let mut find_data = WIN32_FIND_DATAW::default();
    let Ok(handle) = (unsafe { FindFirstFileW(PCWSTR(pattern_w.as_ptr()), &mut find_data) }) else {
        return Ok(());
    };
    let _guard = FindGuard(handle);

    loop {
        let name = find_data_name(&find_data);
        if name != "."
            && name != ".."
            && (find_data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) == 0
        {
            let child = dir.join(&name);
            if (find_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
                find_exes_rec(root, &child, depth + 1, out)?;
            } else if name.to_ascii_lowercase().ends_with(".exe")
                && let Ok(rel) = child.strip_prefix(root)
            {
                out.push(rel.to_string_lossy().into_owned());
                if out.len() >= MAX_COPY_FILES {
                    break;
                }
            }
        }
        if let Err(err) = unsafe { FindNextFileW(handle, &mut find_data) } {
            if err.code() == ERROR_NO_MORE_FILES.to_hresult() {
                break;
            }
            return Err(SafeBoxError::win32("FindNextFileW", err));
        }
    }
    Ok(())
}

/// Imports an `.exe` file or app folder into a fresh isolated container:
/// 1. Validates source (exists, not a reparse point, not an ancestor of SafeBox root).
/// 2. Creates container folder & brand-new AppContainer profile (zero capabilities).
/// 3. Applies a protected explicit DACL via an open handle.
/// 4. Copies the file or folder via handle-based reads (rejecting reparse points & hardlinks,
///    stripping ADS, enforcing depth/count/size limits).
/// 5. Atomically writes metadata JSON outside the container folder.
///
/// On any failure, rolls back the created folder and profile.
pub fn import_app(source: &Path, preferred_entry: Option<&str>) -> Result<ContainerMeta> {
    if !source.exists() {
        return Err(SafeBoxError::InvalidPath(format!(
            "source does not exist: {}",
            source.display()
        )));
    }
    if is_reparse_point(source)? {
        return Err(SafeBoxError::ReparsePointRejected(
            source.display().to_string(),
        ));
    }

    let c_root = containers_root()?;
    let m_root = meta_root()?;
    let sb_root = safebox_root()?;
    if is_same_or_ancestor(source, &sb_root) {
        return Err(SafeBoxError::InvalidPath(format!(
            "refusing to import SafeBox data directory or ancestor: {}",
            source.display()
        )));
    }

    if source.is_file() {
        let file_name = source
            .file_name()
            .ok_or_else(|| SafeBoxError::InvalidPath("source has no file name".into()))?;
        validate_relative_safe_path(Path::new(file_name))?;
        let ext = source
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if ext != "exe" {
            return Err(SafeBoxError::InvalidPath(format!(
                "expected an .exe file or folder, got: {}",
                source.display()
            )));
        }
    }

    if let Some(pref) = preferred_entry {
        validate_relative_safe_path(Path::new(pref))?;
    }

    let id = Uuid::new_v4().simple().to_string();
    let profile_name = expected_profile_name(&id);
    let raw_name = source
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "App".to_string());
    let display_name = sanitize_display_text(&raw_name, 128);

    fs::create_dir_all(&c_root)?;
    fs::create_dir_all(&m_root)?;
    ensure_ancestors_no_reparse_points(&c_root)?;
    ensure_ancestors_no_reparse_points(&m_root)?;

    let container_dir = c_root.join(&id);
    fs::create_dir(&container_dir)?;

    let setup = (|| -> Result<ContainerMeta> {
        let sid = create_new_profile(&profile_name, &display_name)?;
        grant_container_folder_access(&container_dir, sid.as_psid())?;

        let mut budget = CopyBudget::new();
        let entry_exe = if source.is_file() {
            let file_name = source
                .file_name()
                .ok_or_else(|| SafeBoxError::InvalidPath("source has no file name".into()))?;
            let dst = container_dir.join(file_name);
            copy_no_follow(source, &dst, 0, &mut budget)?;
            file_name.to_string_lossy().into_owned()
        } else {
            copy_no_follow(source, &container_dir, 0, &mut budget)?;
            let exes = find_executables(&container_dir)?;
            if let Some(pref) = preferred_entry {
                let candidate = container_dir.join(pref);
                if !candidate.is_file() {
                    return Err(SafeBoxError::InvalidPath(format!(
                        "entry executable '{}' not found in copied folder",
                        pref
                    )));
                }
                if is_reparse_point(&candidate)? {
                    return Err(SafeBoxError::ReparsePointRejected(
                        candidate.display().to_string(),
                    ));
                }
                if !pref.to_ascii_lowercase().ends_with(".exe") {
                    return Err(SafeBoxError::InvalidPath(format!(
                        "entry executable must have an .exe extension: {pref}"
                    )));
                }
                pref.to_string()
            } else if !exes.is_empty() {
                exes[0].clone()
            } else {
                return Err(SafeBoxError::InvalidPath(
                    "no .exe file found inside dropped folder".into(),
                ));
            }
        };

        let meta = ContainerMeta {
            id: id.clone(),
            name: display_name,
            profile_name: profile_name.clone(),
            entry_exe,
            source_path: source.display().to_string(),
            mode: ContainerMode::Copy,
            args: String::new(),
            policy: ContainerPolicy::default(),
            notes: String::new(),
            last_run_unix: None,
            last_exit_code: None,
        };

        save_meta(&meta)?;
        Ok(meta)
    })();

    if let Err(err) = setup {
        // Best-effort rollback so failed imports do not leave stale profiles or folders.
        let _ = delete_profile(&profile_name);
        let _ = remove_no_follow(&container_dir);
        let _ = fs::remove_file(m_root.join(format!("{id}.json")));
        return Err(err);
    }

    setup
}

/// Mounts an existing application/game folder **in-place with Read & Execute only** (zero copy,
/// zero extra disk space). Writes from the sandboxed app go only to SafeBox's small scratch folder
/// (`%LOCALAPPDATA%\SafeBox\containers\<id>`). Revokes the added ACE cleanly on delete or rollback.
pub fn import_in_place(folder: &Path, preferred_entry: Option<&str>) -> Result<ContainerMeta> {
    validate_in_place_source(folder)?;

    let entry_exe = if let Some(pref) = preferred_entry {
        validate_relative_safe_path(Path::new(pref))?;
        let candidate = folder.join(pref);
        ensure_no_reparse_points(folder, &candidate)?;
        if !candidate.is_file() {
            return Err(SafeBoxError::InvalidPath(format!(
                "entry executable '{}' not found in source folder",
                pref
            )));
        }
        if !pref.to_ascii_lowercase().ends_with(".exe") {
            return Err(SafeBoxError::InvalidPath(format!(
                "entry executable must have an .exe extension: {pref}"
            )));
        }
        pref.to_string()
    } else {
        let exes = find_executables(folder)?;
        if exes.is_empty() {
            return Err(SafeBoxError::InvalidPath(
                "no .exe file found inside source folder".into(),
            ));
        }
        exes[0].clone()
    };

    let c_root = containers_root()?;
    let m_root = meta_root()?;
    fs::create_dir_all(&c_root)?;
    fs::create_dir_all(&m_root)?;
    ensure_ancestors_no_reparse_points(&c_root)?;
    ensure_ancestors_no_reparse_points(&m_root)?;

    let id = Uuid::new_v4().simple().to_string();
    let profile_name = expected_profile_name(&id);
    let raw_name = folder
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "App".to_string());
    let display_name = sanitize_display_text(&raw_name, 128);

    let scratch_dir = c_root.join(&id);
    fs::create_dir(&scratch_dir)?;

    let mut granted_source_ace = false;
    let setup = (|| -> Result<ContainerMeta> {
        let sid = create_new_profile(&profile_name, &display_name)?;
        grant_container_folder_access(&scratch_dir, sid.as_psid())?;
        grant_readonly_in_place_access(folder, sid.as_psid())?;
        granted_source_ace = true;

        let meta = ContainerMeta {
            id: id.clone(),
            name: display_name,
            profile_name: profile_name.clone(),
            entry_exe,
            source_path: folder.display().to_string(),
            mode: ContainerMode::InPlaceReadOnly,
            args: String::new(),
            policy: ContainerPolicy::default(),
            notes: String::new(),
            last_run_unix: None,
            last_exit_code: None,
        };
        save_meta(&meta)?;
        Ok(meta)
    })();

    if let Err(err) = setup {
        if granted_source_ace && let Ok(sid) = derive_sid(&profile_name) {
            let _ = revoke_sid_access(folder, sid.as_psid());
        }
        let _ = delete_profile(&profile_name);
        let _ = remove_no_follow(&scratch_dir);
        let _ = fs::remove_file(m_root.join(format!("{id}.json")));
        return Err(err);
    }

    setup
}

/// Atomically writes container metadata via temp file + `fsync` + rename so crashes cannot leave
/// truncated or corrupted metadata JSON files.
pub fn save_meta(meta: &ContainerMeta) -> Result<()> {
    validate_meta(meta, None)?;
    let path = meta_file(&meta.id)?;
    let m_root = meta_root()?;
    fs::create_dir_all(&m_root)?;
    ensure_ancestors_no_reparse_points(&m_root)?;

    let bytes = serde_json::to_vec_pretty(meta)?;
    let tmp_path = m_root.join(format!("{}.json.{}.tmp", meta.id, Uuid::new_v4().simple()));
    let write_res = (|| -> Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, &path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

pub fn load_meta(id: &str) -> Result<ContainerMeta> {
    let path = meta_file(id)?;
    if !path.is_file() {
        return Err(SafeBoxError::ContainerNotFound(id.to_string()));
    }
    let bytes = fs::read(path)?;
    let meta: ContainerMeta = serde_json::from_slice(&bytes)?;
    validate_meta(&meta, Some(id))?;
    Ok(meta)
}

/// Lists valid containers along with warnings for any corrupted or tampered metadata files found
/// in `%LOCALAPPDATA%\SafeBox\meta`.
pub fn list_containers_with_warnings() -> Result<(Vec<ContainerMeta>, Vec<String>)> {
    let m_root = meta_root()?;
    if !m_root.is_dir() {
        return Ok((Vec::new(), Vec::new()));
    }
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    for entry in fs::read_dir(m_root)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            let expected_id = path.file_stem().and_then(|s| s.to_str());
            let file_label = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            let bytes = match fs::read(&path) {
                Ok(b) => b,
                Err(e) => {
                    warnings.push(format!("Skipped unreadable metadata '{file_label}': {e}"));
                    continue;
                }
            };
            match serde_json::from_slice::<ContainerMeta>(&bytes) {
                Ok(meta) => match validate_meta(&meta, expected_id) {
                    Ok(()) => items.push(meta),
                    Err(e) => {
                        warnings.push(format!("Skipped invalid metadata '{file_label}': {e}"))
                    }
                },
                Err(e) => {
                    warnings.push(format!("Skipped corrupted metadata '{file_label}': {e}"));
                }
            }
        }
    }
    items.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then(a.id.cmp(&b.id))
    });
    Ok((items, warnings))
}

pub fn list_containers() -> Result<Vec<ContainerMeta>> {
    Ok(list_containers_with_warnings()?.0)
}

/// Removes a container's AppContainer profile, its folder (never following symlinks or
/// junctions), and its metadata JSON (only removed if profile and folder deletion succeed).
/// Acquires the cross-process `ContainerLock` first so deletion cannot race an active run.
pub fn delete_container(id: &str) -> Result<()> {
    let lock = ContainerLock::acquire(id)?;
    let meta = load_meta(id)?;
    let root = containers_root()?;
    ensure_ancestors_no_reparse_points(&root)?;
    let folder = meta.folder_path()?;

    // Defense in depth: verify deletion target is strictly a direct child of containers_root.
    verify_direct_child_of(&root, &folder)?;

    // For in-place read-only mounts, revoke our AppContainer SID ACE from the original folder
    // (never deleting the user's source files and never following a reparse point if swapped).
    if meta.mode == ContainerMode::InPlaceReadOnly {
        let source = PathBuf::from(&meta.source_path);
        if source.is_dir()
            && !is_reparse_point(&source).unwrap_or(true)
            && let Ok(sid) = derive_sid(&meta.profile_name)
        {
            let _ = revoke_sid_access(&source, sid.as_psid());
        }
    }

    if folder.exists() || is_reparse_point(&folder).unwrap_or(false) {
        remove_no_follow(&folder)?;
    }

    delete_profile(&meta.profile_name)?;

    fs::remove_file(meta_file(id)?)?;

    let lock_path = lock.path().to_path_buf();
    drop(lock);
    let _ = fs::remove_file(lock_path);
    Ok(())
}

/// Records the timestamp and exit code of a completed run and persists metadata atomically.
pub fn record_run_result(meta: &mut ContainerMeta, exit_code: u32) -> Result<()> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    meta.last_run_unix = Some(secs);
    meta.last_exit_code = Some(exit_code);
    save_meta(meta)
}

/// Safely copies a single extra file into an existing container folder without following
/// reparse points or hardlinks inside directories.
pub fn import_extra_file(id: &str, source_file: &Path) -> Result<PathBuf> {
    let _lock = ContainerLock::acquire(id)?;
    let meta = load_meta(id)?;
    if !source_file.is_file() {
        return Err(SafeBoxError::InvalidPath(format!(
            "source file does not exist: {}",
            source_file.display()
        )));
    }
    if is_reparse_point(source_file)? {
        return Err(SafeBoxError::ReparsePointRejected(
            source_file.display().to_string(),
        ));
    }
    let sb_root = safebox_root()?;
    if is_same_or_ancestor(source_file, &sb_root) {
        return Err(SafeBoxError::InvalidPath(format!(
            "refusing to import file from SafeBox data directory: {}",
            source_file.display()
        )));
    }
    let file_name = source_file
        .file_name()
        .ok_or_else(|| SafeBoxError::InvalidPath("source has no file name".into()))?;
    validate_relative_safe_path(Path::new(file_name))?;

    let container_dir = meta.folder_path()?;
    ensure_ancestors_no_reparse_points(&container_dir)?;
    let dst = container_dir.join(file_name);
    if dst.exists() || is_reparse_point(&dst).unwrap_or(false) {
        remove_no_follow(&dst)?;
    }

    let mut budget = CopyBudget::new();
    copy_no_follow(source_file, &dst, 0, &mut budget)?;
    Ok(dst)
}

/// Safely exports a single file out of a container folder, rejecting path traversal, reparse
/// points, and NTFS alternate data streams.
pub fn export_container_file(id: &str, rel_path: &str, dest_file: &Path) -> Result<()> {
    let _lock = ContainerLock::acquire(id)?;
    let meta = load_meta(id)?;
    validate_relative_safe_path(Path::new(rel_path))?;

    let container_dir = meta.folder_path()?;
    let src = container_dir.join(rel_path);
    ensure_no_reparse_points(&container_dir, &src)?;
    if !src.is_file() {
        return Err(SafeBoxError::InvalidPath(format!(
            "file not found in container: {rel_path}"
        )));
    }
    let sb_root = safebox_root()?;
    if is_same_or_ancestor(dest_file, &sb_root) {
        return Err(SafeBoxError::InvalidPath(format!(
            "refusing to export directly into SafeBox data directory: {}",
            dest_file.display()
        )));
    }
    if dest_file.exists() || is_reparse_point(dest_file).unwrap_or(false) {
        return Err(SafeBoxError::InvalidPath(format!(
            "destination already exists: {}",
            dest_file.display()
        )));
    }
    if let Some(parent) = dest_file.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_ancestors_no_reparse_points(parent)?;
    }

    let mut budget = CopyBudget::new();
    // Copy strictly via handle-based streaming (strips ADS, never follows symlinks).
    copy_no_follow(&src, dest_file, 1, &mut budget)?;
    Ok(())
}

/// Resets a container's folder back to a clean copy of its original `source_path`, preserving its
/// ID, AppContainer profile, args, notes, and policy.
pub fn reset_container(id: &str) -> Result<ContainerMeta> {
    let _lock = ContainerLock::acquire(id)?;
    let meta = load_meta(id)?;
    let source = PathBuf::from(&meta.source_path);
    if !source.exists() {
        return Err(SafeBoxError::InvalidPath(format!(
            "original source path no longer exists: {}",
            source.display()
        )));
    }
    if is_reparse_point(&source)? {
        return Err(SafeBoxError::ReparsePointRejected(
            source.display().to_string(),
        ));
    }
    let sb_root = safebox_root()?;
    if is_same_or_ancestor(&source, &sb_root) {
        return Err(SafeBoxError::InvalidPath(format!(
            "refusing to reset from SafeBox data directory: {}",
            source.display()
        )));
    }

    let root = containers_root()?;
    ensure_ancestors_no_reparse_points(&root)?;
    let container_dir = meta.folder_path()?;
    verify_direct_child_of(&root, &container_dir)?;

    if meta.mode == ContainerMode::InPlaceReadOnly {
        if container_dir.exists() || is_reparse_point(&container_dir).unwrap_or(false) {
            remove_no_follow(&container_dir)?;
        }
        fs::create_dir(&container_dir)?;
        let sid = derive_sid(&meta.profile_name)?;
        grant_container_folder_access(&container_dir, sid.as_psid())?;
        return Ok(meta);
    }

    if container_dir.exists() || is_reparse_point(&container_dir).unwrap_or(false) {
        remove_no_follow(&container_dir)?;
    }
    fs::create_dir(&container_dir)?;

    let sid = derive_sid(&meta.profile_name)?;
    grant_container_folder_access(&container_dir, sid.as_psid())?;

    let mut budget = CopyBudget::new();
    if source.is_file() {
        let file_name = source
            .file_name()
            .ok_or_else(|| SafeBoxError::InvalidPath("source has no file name".into()))?;
        validate_relative_safe_path(Path::new(file_name))?;
        copy_no_follow(&source, &container_dir.join(file_name), 0, &mut budget)?;
    } else {
        copy_no_follow(&source, &container_dir, 0, &mut budget)?;
    }
    Ok(meta)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PruneReport {
    pub removed_folders: Vec<String>,
    pub removed_profiles: Vec<String>,
    pub removed_locks: Vec<String>,
    pub skipped_active: Vec<String>,
}

/// Removes orphaned container folders and stale unlocked lock files left behind after crashes.
/// Never touches containers that have valid metadata or an active `ContainerLock`.
pub fn prune_orphans() -> Result<PruneReport> {
    let mut report = PruneReport::default();
    let c_root = containers_root()?;
    let m_root = meta_root()?;
    let l_root = locks_root()?;

    if c_root.is_dir() {
        ensure_ancestors_no_reparse_points(&c_root)?;
        for entry in fs::read_dir(&c_root)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !is_safe_id(name) {
                continue;
            }
            if m_root.join(format!("{name}.json")).is_file() {
                continue;
            }
            let Ok(lock) = ContainerLock::acquire(name) else {
                report.skipped_active.push(name.to_string());
                continue;
            };
            verify_direct_child_of(&c_root, &path)?;
            remove_no_follow(&path)?;
            report.removed_folders.push(name.to_string());

            let profile = expected_profile_name(name);
            if delete_profile(&profile).is_ok() {
                report.removed_profiles.push(profile);
            }
            let lock_path = lock.path().to_path_buf();
            drop(lock);
            let _ = fs::remove_file(lock_path);
        }
    }

    if l_root.is_dir() {
        ensure_ancestors_no_reparse_points(&l_root)?;
        for entry in fs::read_dir(&l_root)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("lock") {
                continue;
            }
            let Some(id) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if !is_safe_id(id) {
                continue;
            }
            if m_root.join(format!("{id}.json")).is_file() {
                continue;
            }
            if let Ok(lock) = ContainerLock::acquire(id) {
                let lock_path = lock.path().to_path_buf();
                drop(lock);
                if fs::remove_file(&lock_path).is_ok() {
                    report.removed_locks.push(id.to_string());
                }
            }
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_relative_safe_paths() {
        assert!(validate_relative_safe_path(Path::new("app.exe")).is_ok());
        assert!(validate_relative_safe_path(Path::new(r"bin\app.exe")).is_ok());
        assert!(validate_relative_safe_path(Path::new(r".\app.exe")).is_ok());

        assert!(validate_relative_safe_path(Path::new("")).is_err());
        assert!(validate_relative_safe_path(Path::new(".")).is_err());
        assert!(validate_relative_safe_path(Path::new(r"..\evil.exe")).is_err());
        assert!(validate_relative_safe_path(Path::new(r"sub\..\..\evil.exe")).is_err());
        assert!(validate_relative_safe_path(Path::new(r"C:\Windows\cmd.exe")).is_err());
        assert!(validate_relative_safe_path(Path::new("app.exe:stream")).is_err());
        assert!(validate_relative_safe_path(Path::new("app\0.exe")).is_err());
        assert!(validate_relative_safe_path(Path::new("CON")).is_err());
        assert!(validate_relative_safe_path(Path::new("CON .exe")).is_err());
        assert!(validate_relative_safe_path(Path::new("CONIN$")).is_err());
        assert!(validate_relative_safe_path(Path::new("nul.exe")).is_err());
        assert!(validate_relative_safe_path(Path::new(r"sub\COM1.txt")).is_err());
    }

    #[test]
    fn validates_safe_ids() {
        assert!(is_safe_id("0123456789abcdef0123456789abcdef"));
        assert!(!is_safe_id(""));
        assert!(!is_safe_id("0123456789abcdef"));
        assert!(!is_safe_id("0123456789ABCDEF0123456789ABCDEF"));
        assert!(!is_safe_id("../foo"));
        assert!(!is_safe_id("abc-def"));
    }

    #[test]
    fn validates_meta_invariants() {
        let id = "0123456789abcdef0123456789abcdef";
        let valid = ContainerMeta {
            id: id.to_string(),
            name: "app.exe".to_string(),
            profile_name: expected_profile_name(id),
            entry_exe: "app.exe".to_string(),
            source_path: r"C:\Temp\app.exe".to_string(),
            mode: ContainerMode::Copy,
            args: String::new(),
            policy: ContainerPolicy::default(),
            notes: String::new(),
            last_run_unix: None,
            last_exit_code: None,
        };
        assert!(validate_meta(&valid, Some(id)).is_ok());

        let mut bad_inplace = valid.clone();
        bad_inplace.mode = ContainerMode::InPlaceReadOnly;
        bad_inplace.source_path = String::new();
        assert!(validate_meta(&bad_inplace, Some(id)).is_err());

        let mut ok_inplace = valid.clone();
        ok_inplace.mode = ContainerMode::InPlaceReadOnly;
        ok_inplace.source_path = r"D:\Games\BigGame".to_string();
        assert!(validate_meta(&ok_inplace, Some(id)).is_ok());

        let mut bad_mem = valid.clone();
        bad_mem.policy.max_memory_mb = Some(4);
        assert!(validate_meta(&bad_mem, Some(id)).is_err());

        let mut bad_procs = valid.clone();
        bad_procs.policy.max_processes = Some(0);
        assert!(validate_meta(&bad_procs, Some(id)).is_err());

        let mut bad_timeout = valid.clone();
        bad_timeout.policy.timeout_secs = Some(0);
        assert!(validate_meta(&bad_timeout, Some(id)).is_err());

        let mut ok_policy = valid.clone();
        ok_policy.policy = ContainerPolicy {
            max_memory_mb: Some(512),
            max_processes: Some(16),
            allow_clipboard: true,
            allow_internet: true,
            timeout_secs: Some(30),
        };
        assert!(validate_meta(&ok_policy, Some(id)).is_ok());

        // Legacy metadata JSON without `policy` field must deserialize with strict defaults.
        let legacy_json = format!(
            r#"{{"id":"{id}","name":"app.exe","profile_name":"SafeBox.{id}","entry_exe":"app.exe","source_path":"C:\\Temp\\app.exe"}}"#
        );
        let legacy: ContainerMeta = serde_json::from_str(&legacy_json).unwrap();
        assert_eq!(legacy.policy, ContainerPolicy::default());
        assert!(!legacy.policy.allow_internet);
        assert!(!legacy.policy.allow_clipboard);
        assert!(validate_meta(&legacy, Some(id)).is_ok());

        let other_id = "fedcba9876543210fedcba9876543210";
        assert!(validate_meta(&valid, Some(other_id)).is_err());

        let mut wrong_profile = valid.clone();
        wrong_profile.profile_name = "Microsoft.Windows.OtherApp".to_string();
        assert!(validate_meta(&wrong_profile, Some(id)).is_err());

        let mut nul_args = valid.clone();
        nul_args.args = "ok\0evil".to_string();
        assert!(validate_meta(&nul_args, Some(id)).is_err());

        let mut bad_exe = valid;
        bad_exe.entry_exe = r"..\evil.exe".to_string();
        assert!(validate_meta(&bad_exe, Some(id)).is_err());
    }

    #[test]
    fn converts_extended_paths() {
        let regular = to_extended_path(Path::new(r"C:\Temp\foo"));
        assert_eq!(regular, PathBuf::from(r"\\?\C:\Temp\foo"));

        let already = to_extended_path(Path::new(r"\\?\C:\Temp\foo"));
        assert_eq!(already, PathBuf::from(r"\\?\C:\Temp\foo"));

        let unc = to_extended_path(Path::new(r"\\server\share\dir"));
        assert_eq!(unc, PathBuf::from(r"\\?\UNC\server\share\dir"));
    }

    #[test]
    fn checks_direct_child_of_parent() {
        let parent = Path::new(r"C:\SafeBox\containers");
        assert!(verify_direct_child_of(parent, Path::new(r"C:\SafeBox\containers\abc123")).is_ok());
        assert!(verify_direct_child_of(parent, Path::new(r"c:\safebox\containers\abc123")).is_ok());
        assert!(verify_direct_child_of(parent, Path::new(r"C:\SafeBox\other\abc123")).is_err());
        assert!(verify_direct_child_of(parent, Path::new(r"C:\SafeBox\containers\a\b")).is_err());
    }

    #[test]
    fn remove_no_follow_deletes_junction_without_touching_target() {
        let base = std::env::temp_dir().join(format!("safebox_ut_{}", Uuid::new_v4().simple()));
        let box_dir = base.join("box");
        let target_dir = base.join("target");
        fs::create_dir_all(&box_dir).unwrap();
        fs::create_dir_all(&target_dir).unwrap();
        let marker = target_dir.join("keep.txt");
        fs::write(&marker, b"safe").unwrap();

        let junction = box_dir.join("link");
        let status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &target_dir.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");

        remove_no_follow(&box_dir).unwrap();
        assert!(!box_dir.exists());
        assert!(marker.exists());
        assert_eq!(fs::read(&marker).unwrap(), b"safe");

        let _ = fs::remove_dir_all(&base);
    }
}
