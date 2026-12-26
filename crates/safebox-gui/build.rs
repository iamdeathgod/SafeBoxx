use std::path::{Path, PathBuf};
use std::process::Command;

fn find_rc_exe() -> Option<PathBuf> {
    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if kits_bin.is_dir()
        && let Ok(entries) = std::fs::read_dir(kits_bin)
    {
        let mut versions: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path().join("x64").join("rc.exe")))
            .filter(|p| p.is_file())
            .collect();
        versions.sort();
        if let Some(latest) = versions.pop() {
            return Some(latest);
        }
    }
    Some(PathBuf::from("rc.exe"))
}

fn main() {
    let assets = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("assets");
    let manifest = assets.join("safebox.manifest");
    let rc_file = assets.join("safebox_gui.rc");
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
        let res_file = out_dir.join("safebox_gui.res");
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
