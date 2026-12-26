use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Result, SafeBoxError};
use crate::storage::{is_reparse_point, to_extended_path};

const MAX_SNAPSHOT_DEPTH: usize = 32;
const MAX_SNAPSHOT_FILES: usize = 10_000;
const MAX_HASH_BYTES: u64 = 256 * 1024 * 1024;

/// FIPS 180-4 SHA-256 initial hash values and round constants.
const SHA256_H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];
const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Minimal zero-dependency streaming SHA-256 hasher (FIPS 180-4).
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: SHA256_H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bits = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn finalize_hex(self) -> String {
        to_hex(&self.finalize())
    }
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn hash_file_sha256(path: &Path) -> Result<(u64, String)> {
    let ext = to_extended_path(path);
    if is_reparse_point(path)? {
        return Err(SafeBoxError::InvalidPath(format!(
            "refusing to hash reparse point: {}",
            path.display()
        )));
    }
    let mut file = File::open(&ext)?;
    let meta = file.metadata()?;
    let size = meta.len();
    if size > MAX_HASH_BYTES {
        return Ok((size, "<skipped: >256 MiB>".to_string()));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(SafeBoxError::Io(e)),
        }
    }
    Ok((size, hasher.finalize_hex()))
}

/// Static PE inspection metadata read from the container copy of an executable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExeInspection {
    pub size_bytes: u64,
    pub sha256: String,
    pub pe_arch: String,
    pub pe_subsystem: String,
    pub has_embedded_signature: bool,
}

pub fn parse_pe_summary(data: &[u8]) -> (String, String, bool) {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return ("Non-PE / Unknown".into(), "Unknown".into(), false);
    }
    let pe_offset = u32::from_le_bytes([data[0x3c], data[0x3d], data[0x3e], data[0x3f]]) as usize;
    if pe_offset.checked_add(24).is_none_or(|end| end > data.len())
        || &data[pe_offset..pe_offset + 4] != b"PE\0\0"
    {
        return ("Invalid PE".into(), "Unknown".into(), false);
    }

    let coff = pe_offset + 4;
    let machine = u16::from_le_bytes([data[coff], data[coff + 1]]);
    let arch = match machine {
        0x8664 => "x64 (AMD64)",
        0x014c => "x86 (i386)",
        0xaa64 => "ARM64",
        0x01c4 => "ARM",
        _ => "Other",
    };

    let opt_size = u16::from_le_bytes([data[coff + 16], data[coff + 17]]) as usize;
    let opt = coff + 20;
    if opt.checked_add(opt_size).is_none_or(|end| end > data.len()) || opt_size < 72 {
        return (arch.into(), "Unknown".into(), false);
    }

    let magic = u16::from_le_bytes([data[opt], data[opt + 1]]);
    let subsystem_code = u16::from_le_bytes([data[opt + 68], data[opt + 69]]);
    let subsystem = match subsystem_code {
        1 => "Native",
        2 => "Windows GUI",
        3 => "Windows Console",
        9 => "Windows CE GUI",
        _ => "Other",
    };

    // IMAGE_DIRECTORY_ENTRY_SECURITY is data directory index 4 (offset +32 from data dirs start).
    // PE32 (0x10b): data dirs start at opt+96, count at opt+92.
    // PE32+ (0x20b): data dirs start at opt+112, count at opt+108.
    let (count_off, dir_off) = match magic {
        0x10b => (opt + 92, opt + 96 + 4 * 8),
        0x20b => (opt + 108, opt + 112 + 4 * 8),
        _ => return (arch.into(), subsystem.into(), false),
    };
    let has_sig = if count_off + 4 <= opt + opt_size && dir_off + 8 <= opt + opt_size {
        let num_dirs = u32::from_le_bytes([
            data[count_off],
            data[count_off + 1],
            data[count_off + 2],
            data[count_off + 3],
        ]);
        if num_dirs > 4 {
            let sec_va = u32::from_le_bytes([
                data[dir_off],
                data[dir_off + 1],
                data[dir_off + 2],
                data[dir_off + 3],
            ]);
            let sec_size = u32::from_le_bytes([
                data[dir_off + 4],
                data[dir_off + 5],
                data[dir_off + 6],
                data[dir_off + 7],
            ]);
            sec_va != 0 && sec_size != 0
        } else {
            false
        }
    } else {
        false
    };

    (arch.into(), subsystem.into(), has_sig)
}

pub fn inspect_executable(path: &Path) -> Result<ExeInspection> {
    let (size_bytes, sha256) = hash_file_sha256(path)?;
    let ext = to_extended_path(path);
    let mut file = File::open(&ext)?;
    let mut header = vec![0u8; 4096.min(size_bytes as usize)];
    let mut filled = 0;
    while filled < header.len() {
        match file.read(&mut header[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(SafeBoxError::Io(e)),
        }
    }
    header.truncate(filled);
    let (pe_arch, pe_subsystem, has_embedded_signature) = parse_pe_summary(&header);
    Ok(ExeInspection {
        size_bytes,
        sha256,
        pe_arch,
        pe_subsystem,
        has_embedded_signature,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDigest {
    pub size: u64,
    pub sha256: String,
    #[serde(default)]
    pub mtime_ns: u64,
}

pub type DirectorySnapshot = BTreeMap<String, FileDigest>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChange {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityDiff {
    pub created: Vec<FileChange>,
    pub modified: Vec<FileChange>,
    pub deleted: Vec<FileChange>,
}

impl ActivityDiff {
    pub fn is_empty(&self) -> bool {
        self.created.is_empty() && self.modified.is_empty() && self.deleted.is_empty()
    }
}

fn file_mtime_ns(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| {
            (d.as_secs())
                .saturating_mul(1_000_000_000)
                .saturating_add(d.subsec_nanos() as u64)
        })
        .unwrap_or(0)
}

/// Full directory snapshot hashing every file (strict, best for small folders).
pub fn snapshot_directory(root: &Path) -> Result<DirectorySnapshot> {
    let mut out = DirectorySnapshot::new();
    snapshot_inner(root, root, 0, true, &mut out)?;
    Ok(out)
}

/// Fast metadata-only snapshot recording `(size, mtime)` without hashing every file.
pub fn snapshot_directory_fast(root: &Path) -> Result<DirectorySnapshot> {
    let mut out = DirectorySnapshot::new();
    snapshot_inner(root, root, 0, false, &mut out)?;
    Ok(out)
}

fn snapshot_inner(
    root: &Path,
    cur: &Path,
    depth: usize,
    compute_hash: bool,
    out: &mut DirectorySnapshot,
) -> Result<()> {
    if depth > MAX_SNAPSHOT_DEPTH || out.len() >= MAX_SNAPSHOT_FILES {
        return Ok(());
    }
    if is_reparse_point(cur)? {
        return Ok(());
    }
    let ext = to_extended_path(cur);
    let entries = match fs::read_dir(&ext) {
        Ok(e) => e,
        Err(_) => return Ok(()),
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_SNAPSHOT_FILES {
            break;
        }
        let path = cur.join(entry.file_name());
        if is_reparse_point(&path).unwrap_or(true) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            snapshot_inner(root, &path, depth + 1, compute_hash, out)?;
        } else if ft.is_file()
            && let Ok(rel) = path.strip_prefix(root)
            && let Ok(meta) = entry.metadata()
        {
            let mtime_ns = file_mtime_ns(&meta);
            let (size, sha256) = if compute_hash {
                match hash_file_sha256(&path) {
                    Ok(res) => res,
                    Err(_) => continue,
                }
            } else {
                (meta.len(), String::new())
            };
            out.insert(
                rel.to_string_lossy().replace('/', "\\"),
                FileDigest {
                    size,
                    sha256,
                    mtime_ns,
                },
            );
        }
    }
    Ok(())
}

pub fn diff_snapshots(before: &DirectorySnapshot, after: &DirectorySnapshot) -> ActivityDiff {
    let mut diff = ActivityDiff::default();
    for (path, after_d) in after {
        match before.get(path) {
            None => diff.created.push(FileChange {
                path: path.clone(),
                size: after_d.size,
                sha256: after_d.sha256.clone(),
            }),
            Some(before_d) if before_d != after_d => diff.modified.push(FileChange {
                path: path.clone(),
                size: after_d.size,
                sha256: after_d.sha256.clone(),
            }),
            Some(_) => {}
        }
    }
    for (path, before_d) in before {
        if !after.contains_key(path) {
            diff.deleted.push(FileChange {
                path: path.clone(),
                size: before_d.size,
                sha256: before_d.sha256.clone(),
            });
        }
    }
    diff
}

/// Diffs two fast `(size, mtime)` snapshots and computes SHA-256 lazily ONLY for created or
/// modified files inside `root`, making post-run diffs fast even on large containers.
pub fn diff_snapshots_lazy(
    root: &Path,
    before: &DirectorySnapshot,
    after: &DirectorySnapshot,
) -> ActivityDiff {
    let mut diff = diff_snapshots(before, after);
    for entry in diff.created.iter_mut().chain(diff.modified.iter_mut()) {
        if entry.sha256.is_empty()
            && let Ok((_, sha)) = hash_file_sha256(&root.join(&entry.path))
        {
            entry.sha256 = sha;
        }
    }
    diff
}

/// Computes `(total_bytes, file_count)` without following reparse points.
pub fn dir_stats(root: &Path) -> (u64, usize) {
    let mut bytes = 0u64;
    let mut files = 0usize;
    dir_stats_inner(root, 0, &mut bytes, &mut files);
    (bytes, files)
}

fn dir_stats_inner(cur: &Path, depth: usize, bytes: &mut u64, files: &mut usize) {
    if depth > MAX_SNAPSHOT_DEPTH || *files >= MAX_SNAPSHOT_FILES {
        return;
    }
    if is_reparse_point(cur).unwrap_or(true) {
        return;
    }
    let ext = to_extended_path(cur);
    let Ok(entries) = fs::read_dir(&ext) else {
        return;
    };
    for entry in entries.flatten() {
        if *files >= MAX_SNAPSHOT_FILES {
            break;
        }
        let path = cur.join(entry.file_name());
        if is_reparse_point(&path).unwrap_or(true) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            dir_stats_inner(&path, depth + 1, bytes, files);
        } else if ft.is_file() {
            *files += 1;
            if let Ok(m) = entry.metadata() {
                *bytes = bytes.saturating_add(m.len());
            }
        }
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DirectorySnapshot, FileDigest, Sha256, diff_snapshots, format_bytes, parse_pe_summary,
    };

    #[test]
    fn sha256_matches_nist_vectors() {
        let h_empty = Sha256::new().finalize_hex();
        assert_eq!(
            h_empty,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let mut h_abc = Sha256::new();
        h_abc.update(b"abc");
        assert_eq!(
            h_abc.finalize_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let mut h_long = Sha256::new();
        h_long.update(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        assert_eq!(
            h_long.finalize_hex(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn diffs_snapshots_accurately() {
        let mut before = DirectorySnapshot::new();
        before.insert(
            "unchanged.txt".into(),
            FileDigest {
                size: 10,
                sha256: "aaa".into(),
                mtime_ns: 1,
            },
        );
        before.insert(
            "modified.txt".into(),
            FileDigest {
                size: 5,
                sha256: "bbb".into(),
                mtime_ns: 1,
            },
        );
        before.insert(
            "deleted.txt".into(),
            FileDigest {
                size: 3,
                sha256: "ccc".into(),
                mtime_ns: 1,
            },
        );

        let mut after = DirectorySnapshot::new();
        after.insert(
            "unchanged.txt".into(),
            FileDigest {
                size: 10,
                sha256: "aaa".into(),
                mtime_ns: 1,
            },
        );
        after.insert(
            "modified.txt".into(),
            FileDigest {
                size: 9,
                sha256: "bbb2".into(),
                mtime_ns: 2,
            },
        );
        after.insert(
            "created.txt".into(),
            FileDigest {
                size: 7,
                sha256: "ddd".into(),
                mtime_ns: 2,
            },
        );

        let diff = diff_snapshots(&before, &after);
        assert_eq!(diff.created.len(), 1);
        assert_eq!(diff.created[0].path, "created.txt");
        assert_eq!(diff.modified.len(), 1);
        assert_eq!(diff.modified[0].path, "modified.txt");
        assert_eq!(diff.deleted.len(), 1);
        assert_eq!(diff.deleted[0].path, "deleted.txt");
    }

    #[test]
    fn parses_pe32_plus_header() {
        let mut buf = vec![0u8; 512];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        buf[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        buf[0x84 + 16..0x84 + 18].copy_from_slice(&240u16.to_le_bytes()); // opt header size
        let opt = 0x84 + 20;
        buf[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
        buf[opt + 68..opt + 70].copy_from_slice(&2u16.to_le_bytes()); // Windows GUI
        buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // data dir count
        buf[opt + 112 + 32..opt + 112 + 36].copy_from_slice(&0x4000u32.to_le_bytes()); // sec VA
        buf[opt + 112 + 36..opt + 112 + 40].copy_from_slice(&0x1200u32.to_le_bytes()); // sec size

        let (arch, sub, has_sig) = parse_pe_summary(&buf);
        assert_eq!(arch, "x64 (AMD64)");
        assert_eq!(sub, "Windows GUI");
        assert!(has_sig);

        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KiB");
    }
}
