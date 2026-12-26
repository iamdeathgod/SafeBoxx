use std::path::{Path, PathBuf};
use std::process::Command;

fn parse_sdk_version(path: &Path) -> Option<Vec<u32>> {
    let name = path.parent()?.parent()?.file_name()?.to_str()?;
    let parts: Option<Vec<u32>> = name.split('.').map(|p| p.parse::<u32>().ok()).collect();
    parts
}

fn find_rc_exe() -> Option<PathBuf> {
    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if kits_bin.is_dir()
        && let Ok(entries) = std::fs::read_dir(kits_bin)
    {
        let mut versions: Vec<(Vec<u32>, PathBuf)> = entries
            .filter_map(|e| {
                let rc = e.ok()?.path().join("x64").join("rc.exe");
                if !rc.is_file() {
                    return None;
                }
                let ver = parse_sdk_version(&rc)?;
                Some((ver, rc))
            })
            .collect();
        versions.sort_by(|a, b| a.0.cmp(&b.0));
        if let Some((_, latest)) = versions.pop() {
            return Some(latest);
        }
    }
    println!(
        "cargo:warning=Windows SDK rc.exe not found under Program Files; falling back to PATH"
    );
    Some(PathBuf::from("rc.exe"))
}

fn main() {
    let assets = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("assets");
    let manifest = assets.join("safebox.manifest");
    let rc_file = assets.join("safebox_cli.rc");
    let icon = assets.join("safebox.ico");

    println!("cargo:rerun-if-changed={}", manifest.display());
    println!("cargo:rerun-if-changed={}", rc_file.display());
    println!("cargo:rerun-if-changed={}", icon.display());

    if cfg!(target_env = "msvc") {
        println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}",
            manifest.display()
        );

        let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
        let res_file = out_dir.join("safebox_cli.res");
        let rc = find_rc_exe().expect("rc.exe not found");
        let status = Command::new(&rc)
            .args([
                "/nologo",
                "/fo",
                &res_file.to_string_lossy(),
                &rc_file.to_string_lossy(),
            ])
            .status()
            .unwrap_or_else(|e| panic!("failed to invoke {}: {e}", rc.display()));
        assert!(status.success(), "rc.exe failed for {}", rc_file.display());
        println!("cargo:rustc-link-arg-bins={}", res_file.display());
    }
}
