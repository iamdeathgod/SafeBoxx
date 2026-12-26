use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use windows::Win32::Foundation::ERROR_NO_MORE_FILES;
use windows::Win32::Storage::FileSystem::{
    DeleteFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_REPARSE_POINT, FindClose, FindFirstFileW, FindNextFileW, GetFileAttributesW,
    INVALID_FILE_ATTRIBUTES, RemoveDirectoryW, SetFileAttributesW, WIN32_FIND_DATAW,
};
use windows::core::PCWSTR;

use crate::acl::grant_container_folder_access;
use crate::appcontainer::{create_or_open_profile, delete_profile, to_wide_null};
use crate::error::{Result, SafeBoxError};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerMeta {
    pub id: String,
    pub name: String,
    pub profile_name: String,
    /// Relative path to the entry executable inside the container folder.
    pub entry_exe: String,
    pub source_path: String,
    /// Optional command-line arguments passed when launching from the GUI.
    #[serde(default)]
    pub args: String,
}

impl ContainerMeta {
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
        let folder = self.folder_path()?;
        let rel = Path::new(&self.entry_exe);
        validate_relative_safe_path(rel)?;
        Ok(folder.join(rel))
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
        || meta.entry_exe.contains('\0')
        || meta.profile_name.contains('\0')
    {
        return Err(SafeBoxError::InvalidPath(
            "metadata field contains an embedded NUL character".into(),
        ));
    }
    validate_relative_safe_path(Path::new(&meta.entry_exe))?;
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
    let w = to_wide_null(&ext);
    let attrs = unsafe { GetFileAttributesW(PCWSTR(w.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err(SafeBoxError::InvalidPath(format!(
            "GetFileAttributesW failed for {}",
            path.display()
        )));
    }
    Ok((attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0)
}

/// Checks that neither `container_dir` nor any path segment from `container_dir` to `target`
/// is a reparse point.
pub fn ensure_no_reparse_points(container_dir: &Path, target: &Path) -> Result<()> {
    if is_reparse_point(container_dir)? {
        return Err(SafeBoxError::ReparsePointRejected(
            container_dir.display().to_string(),
        ));
    }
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

/// Recursively deletes a file or directory WITHOUT ever following symlinks or junctions.
pub fn remove_no_follow(path: &Path) -> Result<()> {
    let ext = to_extended_path(path);
    let path_w = to_wide_null(&ext);
    let attrs = unsafe { GetFileAttributesW(PCWSTR(path_w.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        // Already removed / does not exist.
        return Ok(());
    }

    let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0;
    let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0;

    // ALWAYS check reparse point before recursing!
    if is_reparse {
        if is_dir {
            unsafe { RemoveDirectoryW(PCWSTR(path_w.as_ptr())) }
                .map_err(|e| SafeBoxError::win32("RemoveDirectoryW(reparse)", e))?;
        } else {
            unsafe { DeleteFileW(PCWSTR(path_w.as_ptr())) }
                .map_err(|e| SafeBoxError::win32("DeleteFileW(reparse)", e))?;
        }
        return Ok(());
    }

    if !is_dir {
        if (attrs & FILE_ATTRIBUTE_READONLY.0) != 0 {
            let _ = unsafe { SetFileAttributesW(PCWSTR(path_w.as_ptr()), FILE_ATTRIBUTE_NORMAL) };
        }
        unsafe { DeleteFileW(PCWSTR(path_w.as_ptr())) }
            .map_err(|e| SafeBoxError::win32("DeleteFileW", e))?;
        return Ok(());
    }

    // Real directory: iterate children and delete recursively without following links.
    let pattern = ext.join("*");
    let pattern_w = to_wide_null(pattern);
    let mut find_data = WIN32_FIND_DATAW::default();
    let handle = unsafe { FindFirstFileW(PCWSTR(pattern_w.as_ptr()), &mut find_data) };
    if let Ok(h) = handle {
        let _guard = FindGuard(h);
        loop {
            let name = find_data_name(&find_data);
            if name != "." && name != ".." {
                let child = ext.join(name);
                remove_no_follow(&child)?;
            }
            if let Err(err) = unsafe { FindNextFileW(h, &mut find_data) } {
                if err.code() == ERROR_NO_MORE_FILES.to_hresult() {
                    break;
                }
                return Err(SafeBoxError::win32("FindNextFileW", err));
            }
        }
    }

    if (attrs & FILE_ATTRIBUTE_READONLY.0) != 0 {
        let _ = unsafe { SetFileAttributesW(PCWSTR(path_w.as_ptr()), FILE_ATTRIBUTE_NORMAL) };
    }
    unsafe { RemoveDirectoryW(PCWSTR(path_w.as_ptr())) }
        .map_err(|e| SafeBoxError::win32("RemoveDirectoryW", e))?;
    Ok(())
}

/// Copies a file or directory into `dst_dir`, refusing/skipping any reparse points.
fn copy_no_follow(src: &Path, dst: &Path) -> Result<()> {
    let src_ext = to_extended_path(src);
    let dst_ext = to_extended_path(dst);
    if is_reparse_point(&src_ext)? {
        return Err(SafeBoxError::ReparsePointRejected(
            src.display().to_string(),
        ));
    }

    let meta = fs::symlink_metadata(&src_ext)?;
    if meta.is_file() {
        if let Some(parent) = dst_ext.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&src_ext, &dst_ext)?;
        return Ok(());
    }

    if meta.is_dir() {
        fs::create_dir_all(&dst_ext)?;
        let pattern = src_ext.join("*");
        let pattern_w = to_wide_null(pattern);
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
                    // Never follow junctions or symlinks when importing untrusted folders.
                    return Err(SafeBoxError::ReparsePointRejected(
                        child_src.display().to_string(),
                    ));
                }
                copy_no_follow(&child_src, &child_dst)?;
            }
            if let Err(err) = unsafe { FindNextFileW(handle, &mut find_data) } {
                if err.code() == ERROR_NO_MORE_FILES.to_hresult() {
                    break;
                }
                return Err(SafeBoxError::win32("FindNextFileW", err));
            }
        }
        return Ok(());
    }

    Err(SafeBoxError::InvalidPath(format!(
        "unsupported source type: {}",
        src.display()
    )))
}

/// Lists all `.exe` files inside `dir` (relative paths) without following reparse points.
pub fn find_executables(root: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    find_exes_rec(root, root, &mut out)?;
    out.sort();
    Ok(out)
}

fn find_exes_rec(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<()> {
    if is_reparse_point(dir)? {
        return Ok(());
    }
    let pattern = dir.join("*");
    let pattern_w = to_wide_null(pattern);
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
                find_exes_rec(root, &child, out)?;
            } else if name.to_ascii_lowercase().ends_with(".exe")
                && let Ok(rel) = child.strip_prefix(root)
            {
                out.push(rel.to_string_lossy().into_owned());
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
/// 1. Creates container folder & AppContainer profile (zero capabilities).
/// 2. Grants container SID R/W/X/D access ONLY on the container folder.
/// 3. Copies the file or folder into the container folder (rejecting reparse points).
/// 4. Writes metadata JSON outside the container folder.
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

    let id = Uuid::new_v4().simple().to_string();
    let profile_name = format!("SafeBox.{id}");
    let display_name = source
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "App".to_string());

    let c_root = containers_root()?;
    let m_root = meta_root()?;
    fs::create_dir_all(&c_root)?;
    fs::create_dir_all(&m_root)?;

    let container_dir = c_root.join(&id);
    fs::create_dir(&container_dir)?;

    let setup = (|| -> Result<ContainerMeta> {
        let sid = create_or_open_profile(&profile_name, &display_name)?;
        grant_container_folder_access(&container_dir, sid.as_psid())?;

        let entry_exe = if source.is_file() {
            let file_name = source
                .file_name()
                .ok_or_else(|| SafeBoxError::InvalidPath("source has no file name".into()))?;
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
            let dst = container_dir.join(file_name);
            copy_no_follow(source, &dst)?;
            file_name.to_string_lossy().into_owned()
        } else {
            copy_no_follow(source, &container_dir)?;
            let exes = find_executables(&container_dir)?;
            if let Some(pref) = preferred_entry {
                validate_relative_safe_path(Path::new(pref))?;
                if !container_dir.join(pref).is_file() {
                    return Err(SafeBoxError::InvalidPath(format!(
                        "entry executable '{}' not found in copied folder",
                        pref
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
            args: String::new(),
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

pub fn save_meta(meta: &ContainerMeta) -> Result<()> {
    validate_meta(meta, None)?;
    let path = meta_file(&meta.id)?;
    let bytes = serde_json::to_vec_pretty(meta)?;
    fs::write(path, bytes)?;
    Ok(())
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

pub fn list_containers() -> Result<Vec<ContainerMeta>> {
    let m_root = meta_root()?;
    if !m_root.is_dir() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    for entry in fs::read_dir(m_root)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            let expected_id = path.file_stem().and_then(|s| s.to_str());
            let bytes = fs::read(&path)?;
            if let Ok(meta) = serde_json::from_slice::<ContainerMeta>(&bytes)
                && validate_meta(&meta, expected_id).is_ok()
            {
                items.push(meta);
            }
        }
    }
    items.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then(a.id.cmp(&b.id))
    });
    Ok(items)
}

/// Removes a container's AppContainer profile, its folder (never following symlinks or
/// junctions), and its metadata JSON (only removed if profile and folder deletion succeed).
pub fn delete_container(id: &str) -> Result<()> {
    let meta = load_meta(id)?;
    let root = containers_root()?;
    let folder = meta.folder_path()?;

    // Defense in depth: verify deletion target is strictly a direct child of containers_root.
    verify_direct_child_of(&root, &folder)?;

    // Remove the folder first (without following any reparse points) and remove the profile.
    // Note: callers must stop any running process in the container before calling delete.
    if folder.exists() || is_reparse_point(&folder).unwrap_or(false) {
        remove_no_follow(&folder)?;
    }

    delete_profile(&meta.profile_name)?;

    fs::remove_file(meta_file(id)?)?;
    Ok(())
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
            args: String::new(),
        };
        assert!(validate_meta(&valid, Some(id)).is_ok());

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
