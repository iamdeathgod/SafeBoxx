use std::fs;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use uuid::Uuid;

struct CleanupFile(PathBuf);
impl Drop for CleanupFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct CleanupDir(PathBuf);
impl Drop for CleanupDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct CleanupContainer {
    cli: PathBuf,
    id: String,
    active: bool,
}
impl Drop for CleanupContainer {
    fn drop(&mut self) {
        if self.active {
            let _ = Command::new(&self.cli).args(["delete", &self.id]).output();
        }
    }
}

fn cli_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_safebox-cli"))
}

fn probe_path() -> PathBuf {
    let cli = cli_path();
    let dir = cli.parent().expect("cli parent dir");
    let probe = dir.join("safebox-probe.exe");
    assert!(
        probe.is_file(),
        "safebox-probe.exe not found at {}; build it first with `cargo build -p safebox-probe`",
        probe.display()
    );
    probe
}

fn parse_field(stdout: &str, field: &str) -> String {
    let prefix = format!("{field}:");
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(&prefix) {
            return rest.trim().to_string();
        }
    }
    panic!("missing field '{field}' in output:\n{stdout}");
}

fn process_is_alive(pid: u32) -> bool {
    let out = Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/NH"])
        .output()
        .expect("tasklist failed");
    let text = String::from_utf8_lossy(&out.stdout);
    text.contains(&pid.to_string()) && !text.contains("No tasks are running")
}

fn make_junction(link: &Path, target: &Path) {
    let status = Command::new("cmd")
        .args([
            "/c",
            "mklink",
            "/J",
            &link.to_string_lossy(),
            &target.to_string_lossy(),
        ])
        .status()
        .expect("failed to invoke mklink");
    assert!(status.success(), "mklink /J failed");
}

#[test]
fn full_appcontainer_isolation_probe() {
    let cli = cli_path();
    let probe = probe_path();

    let suffix = Uuid::new_v4().simple().to_string();
    let docs_dir =
        PathBuf::from(std::env::var_os("USERPROFILE").expect("USERPROFILE")).join("Documents");
    let canary = docs_dir.join(format!("safebox_it_canary_{suffix}.txt"));
    fs::write(&canary, b"SECRET CANARY").expect("write canary");
    let _canary_guard = CleanupFile(canary.clone());

    let outside = std::env::temp_dir().join(format!("safebox_it_escape_{suffix}.txt"));
    let _ = fs::remove_file(&outside);
    let _outside_guard = CleanupFile(outside.clone());

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    listener.set_nonblocking(true).expect("set_nonblocking");
    let port = listener.local_addr().expect("local_addr").port();

    let udp_listener = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind udp listener");
    udp_listener
        .set_nonblocking(true)
        .expect("set_nonblocking udp");
    let udp_port = udp_listener.local_addr().expect("udp local_addr").port();

    // 1. Import probe into a new container
    let import_out = Command::new(&cli)
        .args(["import", &probe.to_string_lossy()])
        .output()
        .expect("run import");
    assert!(
        import_out.status.success(),
        "import failed: {}",
        String::from_utf8_lossy(&import_out.stderr)
    );
    let import_stdout = String::from_utf8_lossy(&import_out.stdout);
    let id = parse_field(&import_stdout, "id");
    let folder = PathBuf::from(parse_field(&import_stdout, "folder"));
    let mut container_guard = CleanupContainer {
        cli: cli.clone(),
        id: id.clone(),
        active: true,
    };

    // 2. Verify ACL only grants AppContainer SID on the container folder (not parent)
    let acl_folder = Command::new("icacls")
        .arg(&folder)
        .output()
        .expect("icacls folder");
    let acl_folder_txt = String::from_utf8_lossy(&acl_folder.stdout);
    assert!(
        acl_folder_txt.contains("S-1-15-2-"),
        "expected AppContainer SID ACE on container folder:\n{acl_folder_txt}"
    );
    assert!(
        !acl_folder_txt.contains("S-1-15-2-")
            || acl_folder_txt
                .lines()
                .filter(|l| l.contains("S-1-15-2-"))
                .all(|l| !l.contains("(F)") && !l.contains("WDAC") && !l.contains("WO")),
        "AppContainer ACE must not grant full control / WRITE_DAC / WRITE_OWNER:\n{acl_folder_txt}"
    );

    let parent = folder.parent().expect("container parent");
    let acl_parent = Command::new("icacls")
        .arg(parent)
        .output()
        .expect("icacls parent");
    let acl_parent_txt = String::from_utf8_lossy(&acl_parent.stdout);
    let container_sid = acl_folder_txt
        .lines()
        .find_map(|l| {
            let idx = l.find("S-1-15-2-")?;
            let rest = &l[idx..];
            Some(rest.split(':').next()?.trim().to_string())
        })
        .expect("extract container SID");
    assert!(
        !acl_parent_txt.contains(&container_sid),
        "parent containers dir must NOT contain container SID {container_sid}:\n{acl_parent_txt}"
    );

    // 2b. Import a second container B with a secret file to test cross-container isolation.
    let import_b_out = Command::new(&cli)
        .args(["import", &probe.to_string_lossy()])
        .output()
        .expect("run import B");
    assert!(
        import_b_out.status.success(),
        "import B failed: {}",
        String::from_utf8_lossy(&import_b_out.stderr)
    );
    let import_b_stdout = String::from_utf8_lossy(&import_b_out.stdout);
    let id_b = parse_field(&import_b_stdout, "id");
    let folder_b = PathBuf::from(parse_field(&import_b_stdout, "folder"));
    let _container_b_guard = CleanupContainer {
        cli: cli.clone(),
        id: id_b.clone(),
        active: true,
    };
    let secret_b = folder_b.join("cross_container_secret.txt");
    fs::write(&secret_b, b"CONTAINER_B_SECRET").expect("write secret_b");

    // 3. Run probe inside container A with a host secret env var canary
    let run_out = Command::new(&cli)
        .env("SAFEBOX_CANARY_SECRET", "TOP_SECRET_HOST_VALUE")
        .args([
            "run",
            &id,
            "--capture",
            "--",
            &canary.to_string_lossy(),
            &outside.to_string_lossy(),
            &format!("127.0.0.1:{port}"),
            &secret_b.to_string_lossy(),
            &format!("127.0.0.1:{udp_port}"),
        ])
        .output()
        .expect("run probe");
    let run_stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(
        run_out.status.success(),
        "run failed:\nstdout:\n{run_stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&run_out.stderr)
    );

    for expected in [
        "app_container=true, elevated=false, integrity=0x1000, admin=false",
        "TOKEN: app_container=true, elevated=false, integrity_rid=0x1000",
        "SELF_WRITE: OK",
        "TEST_READ_DOCS: BLOCKED",
        "TEST_WRITE_OUTSIDE: BLOCKED",
        "TEST_NETWORK: BLOCKED",
        "TEST_ENV_CANARY: BLOCKED",
        "TEST_WRITE_DAC: BLOCKED",
        "TEST_DELETE_ROOT: BLOCKED",
        "TEST_CROSS_CONTAINER: BLOCKED",
        "TEST_CHILD_SPAWN: SPAWNED pid=",
    ] {
        assert!(
            run_stdout.contains(expected),
            "missing '{expected}' in probe output:\n{run_stdout}"
        );
    }
    assert!(
        run_stdout.contains("TEST_UDP: BLOCKED")
            || run_stdout.contains("TEST_UDP: SENT_CHECK_HOST"),
        "unexpected UDP result in probe output:\n{run_stdout}"
    );

    // 4. Verify host-side effects
    match listener.accept() {
        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
        Ok((_stream, peer)) => panic!("unexpected TCP connection from {peer}"),
        Err(e) => panic!("unexpected listener error: {e}"),
    }
    let mut udp_buf = [0u8; 64];
    match udp_listener.recv_from(&mut udp_buf) {
        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
        Ok((n, peer)) => panic!("unexpected UDP datagram ({n} bytes) from {peer}"),
        Err(e) => panic!("unexpected udp listener error: {e}"),
    }
    assert!(!outside.exists(), "outside write target should not exist");
    assert_eq!(
        fs::read_to_string(&secret_b).expect("read secret_b"),
        "CONTAINER_B_SECRET",
        "container B secret must remain untouched"
    );
    assert!(
        folder.join("container_write_ok.txt").is_file(),
        "expected container_write_ok.txt inside container"
    );

    let child_pid: u32 = fs::read_to_string(folder.join("child.pid"))
        .expect("read child.pid")
        .trim()
        .parse()
        .expect("parse child.pid");
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        !process_is_alive(child_pid),
        "child process {child_pid} should have been killed by KILL_ON_JOB_CLOSE"
    );

    // 5. Verify junction-safe delete
    let outside_dir = std::env::temp_dir().join(format!("safebox_it_jtarget_{suffix}"));
    fs::create_dir_all(&outside_dir).expect("create outside_dir");
    let _outside_dir_guard = CleanupDir(outside_dir.clone());
    let marker = outside_dir.join("survived.txt");
    fs::write(&marker, b"OK").expect("write marker");
    make_junction(&folder.join("evil_junction"), &outside_dir);

    let del_out = Command::new(&cli)
        .args(["delete", &id])
        .output()
        .expect("delete container");
    assert!(
        del_out.status.success(),
        "delete failed: {}",
        String::from_utf8_lossy(&del_out.stderr)
    );
    container_guard.active = false;

    assert!(!folder.exists(), "container folder should be deleted");
    assert!(
        marker.is_file(),
        "outside junction target must survive delete"
    );
}

#[test]
fn import_rejects_folder_containing_junction() {
    let cli = cli_path();
    let probe = probe_path();

    let suffix = Uuid::new_v4().simple().to_string();
    let base = std::env::temp_dir().join(format!("safebox_it_badimport_{suffix}"));
    let src = base.join("src");
    let target = base.join("target");
    fs::create_dir_all(&src).expect("create src");
    fs::create_dir_all(&target).expect("create target");
    let _guard = CleanupDir(base.clone());

    fs::copy(&probe, src.join("app.exe")).expect("copy probe");
    fs::write(target.join("secret.txt"), b"secret").expect("write secret");
    make_junction(&src.join("linked"), &target);

    let out = Command::new(&cli)
        .args(["import", &src.to_string_lossy()])
        .output()
        .expect("run import");
    assert!(!out.status.success(), "import with junction must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.to_lowercase().contains("reparse point"),
        "expected reparse point error message, got:\n{stderr}"
    );
}

#[test]
fn import_rejects_folder_containing_hardlink() {
    let cli = cli_path();
    let probe = probe_path();

    let suffix = Uuid::new_v4().simple().to_string();
    let base = std::env::temp_dir().join(format!("safebox_it_hardlink_{suffix}"));
    let src = base.join("src");
    let host_secret = base.join("host_secret.txt");
    fs::create_dir_all(&src).expect("create src");
    fs::write(&host_secret, b"HOST_SECRET").expect("write host secret");
    let _guard = CleanupDir(base.clone());

    fs::copy(&probe, src.join("app.exe")).expect("copy probe");
    fs::hard_link(&host_secret, src.join("smuggled.txt")).expect("create hardlink");

    let out = Command::new(&cli)
        .args(["import", &src.to_string_lossy()])
        .output()
        .expect("run import");
    assert!(!out.status.success(), "import with hardlink must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.to_lowercase().contains("hardlinked file"),
        "expected hardlinked file error message, got:\n{stderr}"
    );
}

#[test]
fn run_once_ephemeral_cleans_up_on_exit() {
    let cli = cli_path();
    let probe = probe_path();

    let out = Command::new(&cli)
        .args([
            "run-once",
            &probe.to_string_lossy(),
            "--capture",
            "--",
            "--sleep-ms",
            "100",
        ])
        .output()
        .expect("run-once failed to spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "run-once failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("SLEEP_DONE"),
        "expected SLEEP_DONE in run-once output:\n{stdout}"
    );
    let id = stdout
        .lines()
        .find_map(|l| l.strip_prefix("Running ephemeral container "))
        .expect("missing ephemeral container id line")
        .trim()
        .to_string();
    assert!(
        stdout.contains(&format!("Deleted ephemeral container {id}")),
        "expected ephemeral delete confirmation in output:\n{stdout}"
    );

    let list_out = Command::new(&cli)
        .args(["list"])
        .output()
        .expect("list failed");
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(
        !list_stdout.contains(&id),
        "ephemeral container {id} must not remain in list:\n{list_stdout}"
    );
}

#[test]
fn container_lock_rejects_concurrent_delete() {
    let cli = cli_path();
    let probe = probe_path();

    let import_out = Command::new(&cli)
        .args(["import", &probe.to_string_lossy()])
        .output()
        .expect("run import");
    assert!(import_out.status.success());
    let id = parse_field(&String::from_utf8_lossy(&import_out.stdout), "id");
    let _guard = CleanupContainer {
        cli: cli.clone(),
        id: id.clone(),
        active: true,
    };

    let running = Command::new(&cli)
        .args(["run", &id, "--capture", "--", "--sleep-ms", "4000"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn sleeping run");

    // Wait briefly so the running process acquires ContainerLock.
    std::thread::sleep(Duration::from_millis(800));

    let del_out = Command::new(&cli)
        .args(["delete", &id])
        .output()
        .expect("concurrent delete");
    assert!(
        !del_out.status.success(),
        "concurrent delete while container is running must fail"
    );
    let del_stderr = String::from_utf8_lossy(&del_out.stderr).to_lowercase();
    assert!(
        del_stderr.contains("in use") || del_stderr.contains("lock"),
        "expected lock contention error, got:\n{del_stderr}"
    );

    let run_out = running.wait_with_output().expect("wait sleeping run");
    assert!(run_out.status.success());
}

#[test]
fn capture_timeout_terminates_hung_process() {
    let cli = cli_path();
    let probe = probe_path();

    let out = Command::new(&cli)
        .args([
            "run-once",
            &probe.to_string_lossy(),
            "--capture",
            "--timeout",
            "2",
            "--",
            "--sleep-ms",
            "30000",
        ])
        .output()
        .expect("run-once timeout");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "run-once timeout failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stderr.contains("timed out after 2s"),
        "expected timeout warning on stderr:\n{stderr}"
    );
    assert!(
        !stdout.contains("SLEEP_DONE"),
        "process should have been terminated before completing sleep:\n{stdout}"
    );
}

#[test]
fn import_rejects_invalid_policy_bounds() {
    let cli = cli_path();
    let probe = probe_path();

    let out = Command::new(&cli)
        .args(["import", &probe.to_string_lossy(), "--max-memory-mb", "4"])
        .output()
        .expect("run import bad mem");
    assert!(
        !out.status.success(),
        "out-of-range max_memory_mb must fail"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("max_memory_mb"),
        "expected max_memory_mb error, got:\n{stderr}"
    );
}

#[test]
fn cli_info_json_add_export_reset_and_prune() {
    let cli = cli_path();
    let probe = probe_path();

    let suffix = Uuid::new_v4().simple().to_string();
    let tmp = std::env::temp_dir().join(format!("safebox_it_p5_{suffix}"));
    fs::create_dir_all(&tmp).expect("create tmp");
    let _tmp_guard = CleanupDir(tmp.clone());

    let extra = tmp.join("extra_note.txt");
    fs::write(&extra, b"EXTRA_DATA").expect("write extra");
    let exported = tmp.join("exported_note.txt");

    // 1. Import container
    let import_out = Command::new(&cli)
        .args(["import", &probe.to_string_lossy()])
        .output()
        .expect("import");
    assert!(import_out.status.success());
    let import_stdout = String::from_utf8_lossy(&import_out.stdout);
    let id = parse_field(&import_stdout, "id");
    let folder = PathBuf::from(parse_field(&import_stdout, "folder"));
    let _guard = CleanupContainer {
        cli: cli.clone(),
        id: id.clone(),
        active: true,
    };

    // 2. list --json contains the container
    let list_out = Command::new(&cli)
        .args(["list", "--json"])
        .output()
        .expect("list --json");
    assert!(list_out.status.success());
    let list_json: serde_json::Value =
        serde_json::from_slice(&list_out.stdout).expect("parse list json");
    assert!(
        list_json
            .as_array()
            .expect("list json array")
            .iter()
            .any(|v| v["id"] == id),
        "expected container {id} in list --json"
    );

    // 3. info --json returns PE inspection with 64-char SHA-256
    let info_out = Command::new(&cli)
        .args(["info", &id, "--json"])
        .output()
        .expect("info --json");
    assert!(info_out.status.success());
    let info_json: serde_json::Value =
        serde_json::from_slice(&info_out.stdout).expect("parse info json");
    let sha = info_json["executable"]["sha256"]
        .as_str()
        .expect("executable sha256");
    assert_eq!(sha.len(), 64);

    // 4. add-file & export-file (and reject traversal)
    let add_out = Command::new(&cli)
        .args(["add-file", &id, &extra.to_string_lossy()])
        .output()
        .expect("add-file");
    assert!(
        add_out.status.success(),
        "add-file failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );
    assert!(folder.join("extra_note.txt").is_file());

    let bad_export = Command::new(&cli)
        .args([
            "export-file",
            &id,
            r"..\evil.txt",
            &tmp.join("never.txt").to_string_lossy(),
        ])
        .output()
        .expect("bad export-file");
    assert!(!bad_export.status.success(), "traversal export must fail");

    let exp_out = Command::new(&cli)
        .args([
            "export-file",
            &id,
            "extra_note.txt",
            &exported.to_string_lossy(),
        ])
        .output()
        .expect("export-file");
    assert!(
        exp_out.status.success(),
        "export-file failed: {}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
    assert_eq!(
        fs::read_to_string(&exported).expect("read exported"),
        "EXTRA_DATA"
    );

    // 5. reset removes dirty extra file while keeping entry exe
    let reset_out = Command::new(&cli)
        .args(["reset", &id])
        .output()
        .expect("reset");
    assert!(
        reset_out.status.success(),
        "reset failed: {}",
        String::from_utf8_lossy(&reset_out.stderr)
    );
    assert!(
        !folder.join("extra_note.txt").exists(),
        "reset should remove added/dirty files"
    );
    assert!(folder.join("safebox-probe.exe").is_file());

    // 6. prune removes an orphaned container folder with no metadata
    let orphan_id = Uuid::new_v4().simple().to_string();
    let orphan_dir = folder.parent().expect("containers root").join(&orphan_id);
    fs::create_dir_all(&orphan_dir).expect("create orphan dir");
    fs::write(orphan_dir.join("stale.txt"), b"stale").expect("write orphan file");

    let prune_out = Command::new(&cli)
        .args(["prune", "--json"])
        .output()
        .expect("prune --json");
    assert!(
        prune_out.status.success(),
        "prune failed: {}",
        String::from_utf8_lossy(&prune_out.stderr)
    );
    let prune_json: serde_json::Value =
        serde_json::from_slice(&prune_out.stdout).expect("parse prune json");
    assert!(
        prune_json["removed_folders"]
            .as_array()
            .expect("removed_folders")
            .iter()
            .any(|v| v == &orphan_id),
        "expected orphan {orphan_id} in prune report:\n{prune_json}"
    );
    assert!(!orphan_dir.exists(), "orphan folder should be deleted");
    assert!(folder.exists(), "active valid container must survive prune");
}

#[test]
fn in_place_read_only_launches_blocks_writes_and_revokes_acl() {
    let cli = cli_path();
    let probe = probe_path();

    let suffix = Uuid::new_v4().simple().to_string();
    let base = std::env::temp_dir().join(format!("safebox_it_inplace_{suffix}"));
    let src_app = base.join("big_app");
    fs::create_dir_all(&src_app).expect("create src_app");
    let _base_guard = CleanupDir(base.clone());

    fs::copy(&probe, src_app.join("safebox-probe.exe")).expect("copy probe");
    let asset = src_app.join("asset.txt");
    fs::write(&asset, b"IMMUTABLE_ASSET").expect("write asset");

    let docs_dir =
        PathBuf::from(std::env::var_os("USERPROFILE").expect("USERPROFILE")).join("Documents");
    let canary = docs_dir.join(format!("safebox_ip_canary_{suffix}.txt"));
    fs::write(&canary, b"IP_SECRET").expect("write canary");
    let _canary_guard = CleanupFile(canary.clone());
    let outside = base.join("escape.txt");

    // 1. Mount in-place read-only with --game-preset (16 GiB RAM, 128 procs).
    let import_out = Command::new(&cli)
        .args([
            "import",
            "--in-place",
            "--game-preset",
            &src_app.to_string_lossy(),
        ])
        .output()
        .expect("import --in-place");
    let import_stdout = String::from_utf8_lossy(&import_out.stdout);
    let import_stderr = String::from_utf8_lossy(&import_out.stderr);
    assert!(
        import_out.status.success(),
        "import --in-place failed:\nstdout:\n{import_stdout}\nstderr:\n{import_stderr}"
    );
    let id = parse_field(&import_stdout, "id");
    let scratch = PathBuf::from(parse_field(&import_stdout, "folder"));
    let mut guard = CleanupContainer {
        cli: cli.clone(),
        id: id.clone(),
        active: true,
    };

    // 2. Verify info --json reflects in_place_read_only and game preset limits.
    let info_out = Command::new(&cli)
        .args(["info", &id, "--json"])
        .output()
        .expect("info --json");
    assert!(info_out.status.success());
    let info_json: serde_json::Value =
        serde_json::from_slice(&info_out.stdout).expect("parse info json");
    assert_eq!(info_json["meta"]["mode"], "in_place_read_only");
    assert_eq!(info_json["meta"]["policy"]["max_memory_mb"], 16384);
    assert_eq!(info_json["meta"]["policy"]["max_processes"], 128);

    // 3. Verify ONLY RX ACE was added for this container's AppContainer SID on src_app.
    let acl_before = Command::new("icacls")
        .arg(&src_app)
        .output()
        .expect("icacls");
    let acl_before_txt = String::from_utf8_lossy(&acl_before.stdout);
    let container_sid = acl_before_txt
        .lines()
        .find_map(|l| {
            let idx = l.find("S-1-15-2-")?;
            let rest = &l[idx..];
            Some(rest.split(':').next()?.trim().to_string())
        })
        .expect("expected AppContainer SID ACE on in-place source folder");
    for line in acl_before_txt
        .lines()
        .filter(|l| l.contains(&container_sid))
    {
        assert!(
            line.contains("(RX)"),
            "expected RX permission on in-place ACE, got: {line}"
        );
        assert!(
            !line.contains("(F)") && !line.contains("(M)") && !line.contains("(W)"),
            "in-place ACE must be strictly read-only, got: {line}"
        );
    }

    // 4. Run probe inside container: writes to src_app must FAIL, scratch TEMP write must SUCCEED.
    let run_out = Command::new(&cli)
        .env("SAFEBOX_CANARY_SECRET", "TOP_SECRET_IP")
        .args([
            "run",
            &id,
            "--capture",
            "--",
            &canary.to_string_lossy(),
            &outside.to_string_lossy(),
            "127.0.0.1:443",
        ])
        .output()
        .expect("run in-place probe");
    let run_stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(
        run_out.status.success(),
        "run in-place failed:\nstdout:\n{run_stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    for expected in [
        "app_container=true, elevated=false, integrity=0x1000, admin=false",
        "SELF_WRITE: FAIL",
        "TEST_TEMP_WRITE: OK",
        "TEST_SCRATCH_WRITE: OK",
        "TEST_READ_DOCS: BLOCKED",
        "TEST_WRITE_OUTSIDE: BLOCKED",
        "TEST_NETWORK: BLOCKED",
        "TEST_ENV_CANARY: BLOCKED",
    ] {
        assert!(
            run_stdout.contains(expected),
            "missing '{expected}' in in-place probe output:\n{run_stdout}"
        );
    }
    assert!(
        !src_app.join("container_write_ok.txt").exists(),
        "in-place read-only source folder must NOT be writable"
    );
    assert!(
        scratch.join("scratch_write_ok.txt").is_file(),
        "scratch folder must hold writable TEMP output"
    );

    // 5. Reset clears scratch folder without touching source asset.
    let reset_out = Command::new(&cli)
        .args(["reset", &id])
        .output()
        .expect("reset in-place");
    assert!(reset_out.status.success());
    assert!(!scratch.join("scratch_write_ok.txt").exists());
    assert_eq!(
        fs::read_to_string(&asset).expect("read asset"),
        "IMMUTABLE_ASSET"
    );

    // 6. Delete revokes ACE from src_app while leaving src_app and asset intact.
    let del_out = Command::new(&cli)
        .args(["delete", &id])
        .output()
        .expect("delete in-place");
    assert!(
        del_out.status.success(),
        "delete in-place failed: {}",
        String::from_utf8_lossy(&del_out.stderr)
    );
    guard.active = false;

    assert!(asset.is_file(), "source asset must survive delete");
    assert!(!scratch.exists(), "scratch folder must be deleted");
    let acl_after = Command::new("icacls")
        .arg(&src_app)
        .output()
        .expect("icacls after delete");
    let acl_after_txt = String::from_utf8_lossy(&acl_after.stdout);
    assert!(
        !acl_after_txt.contains(&container_sid),
        "container SID {container_sid} must be revoked after delete:\n{acl_after_txt}"
    );
}

#[test]
fn in_place_rejects_sensitive_directories() {
    let cli = cli_path();
    let user_profile = std::env::var("USERPROFILE").expect("USERPROFILE");
    let local_app_data = std::env::var("LOCALAPPDATA").expect("LOCALAPPDATA");
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
    let safebox_dir = format!(r"{local_app_data}\SafeBox");

    for dir in [r"C:\", &windir, &user_profile, &safebox_dir] {
        let out = Command::new(&cli)
            .args(["import", "--in-place", dir])
            .output()
            .expect("import --in-place sensitive dir");
        assert!(
            !out.status.success(),
            "in-place import must reject sensitive directory: {dir}"
        );
    }
}
