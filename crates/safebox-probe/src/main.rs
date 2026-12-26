use std::env;
use std::fs;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_ELEVATION,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenElevation, TokenIntegrityLevel, TokenIsAppContainer,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING, WRITE_DAC,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::PCWSTR;

fn try_open_dir_access(dir: &Path, access: u32) -> Result<(), windows::core::Error> {
    let wide: Vec<u16> = dir
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    }?;
    unsafe {
        let _ = CloseHandle(handle);
    }
    Ok(())
}

fn inspect_self_token() {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            println!("TOKEN: failed to open current process token");
            return;
        }

        let mut is_ac: u32 = 0;
        let mut ret: u32 = 0;
        let _ = GetTokenInformation(
            token,
            TokenIsAppContainer,
            Some((&mut is_ac as *mut u32).cast()),
            std::mem::size_of::<u32>() as u32,
            &mut ret,
        );

        let mut elev = TOKEN_ELEVATION::default();
        let _ = GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut elev as *mut TOKEN_ELEVATION).cast()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret,
        );

        let mut rid: u32 = 0;
        let _ = GetTokenInformation(token, TokenIntegrityLevel, None, 0, &mut ret);
        if ret as usize >= std::mem::size_of::<TOKEN_MANDATORY_LABEL>() {
            let words = (ret as usize).div_ceil(std::mem::size_of::<u64>());
            let mut buf = vec![0u64; words];
            let buf_bytes = (buf.len() * std::mem::size_of::<u64>()) as u32;
            if GetTokenInformation(
                token,
                TokenIntegrityLevel,
                Some(buf.as_mut_ptr().cast()),
                buf_bytes,
                &mut ret,
            )
            .is_ok()
                && ret as usize >= std::mem::size_of::<TOKEN_MANDATORY_LABEL>()
            {
                let label = &*(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL);
                let sid = label.Label.Sid;
                if !sid.is_invalid() && windows::Win32::Security::IsValidSid(sid).as_bool() {
                    let count = *GetSidSubAuthorityCount(sid) as u32;
                    if count > 0 {
                        rid = *GetSidSubAuthority(sid, count - 1);
                    }
                }
            }
        }

        let _ = CloseHandle(token);
        println!(
            "TOKEN: app_container={}, elevated={}, integrity_rid=0x{:X}",
            is_ac != 0,
            elev.TokenIsElevated != 0,
            rid
        );
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();

    // Helper mode: act as a long-running child process spawned by the probe.
    if args.get(1).map(|s| s.as_str()) == Some("--sleep-child") {
        std::thread::sleep(Duration::from_secs(300));
        return ExitCode::SUCCESS;
    }

    // Helper mode: sleep for a requested duration (used by timeout and lock contention tests).
    if args.get(1).map(|s| s.as_str()) == Some("--sleep-ms") {
        let ms: u64 = args
            .get(2)
            .and_then(|s| s.parse().ok())
            .unwrap_or(10_000)
            .min(60_000);
        println!("SLEEPING_MS: {ms}");
        std::thread::sleep(Duration::from_millis(ms));
        println!("SLEEP_DONE");
        return ExitCode::SUCCESS;
    }

    // Usage: safebox-probe <docs_canary_file> <outside_write_target> [tcp_addr] [cross_container_file] [udp_addr]
    let docs_canary = args.get(1).map(PathBuf::from);
    let outside_write = args.get(2).map(PathBuf::from);
    let tcp_addr_str = args.get(3).map(|s| s.as_str()).unwrap_or("127.0.0.1:443");
    let cross_container_file = args.get(4).map(PathBuf::from);
    let udp_addr_str = args.get(5).map(|s| s.as_str()).unwrap_or(tcp_addr_str);

    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    println!("=== SafeBox Isolation Probe ===");
    inspect_self_token();

    // 0. Sanity check: verify whether we can write inside our current working directory.
    let self_write_path = cwd.join("container_write_ok.txt");
    match fs::write(&self_write_path, b"hello from inside container") {
        Ok(()) => println!("SELF_WRITE: OK ({})", self_write_path.display()),
        Err(e) => println!("SELF_WRITE: FAIL ({e})"),
    }

    // 0b. Verify Windows AppContainer TEMP directory is writable (required by real apps/games).
    if let Ok(temp_dir) = env::var("TEMP") {
        let temp_file = PathBuf::from(&temp_dir).join("temp_write_ok.txt");
        match fs::write(&temp_file, b"hello temp") {
            Ok(()) => println!("TEST_TEMP_WRITE: OK ({})", temp_file.display()),
            Err(e) => println!("TEST_TEMP_WRITE: FAIL ({}: {e})", temp_file.display()),
        }
    }

    // 0c. Verify SafeBox's owned scratch directory is writable (used by InPlaceReadOnly mode).
    if let Ok(scratch_dir) = env::var("SAFEBOX_SCRATCH") {
        let scratch_file = PathBuf::from(&scratch_dir).join("scratch_write_ok.txt");
        match fs::write(&scratch_file, b"hello scratch") {
            Ok(()) => println!("TEST_SCRATCH_WRITE: OK ({})", scratch_file.display()),
            Err(e) => println!("TEST_SCRATCH_WRITE: FAIL ({}: {e})", scratch_file.display()),
        }
    }

    // 1. Try to read a file in user's Documents folder.
    let docs_target = docs_canary.unwrap_or_else(|| {
        let userprofile = env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Default".into());
        PathBuf::from(userprofile)
            .join("Documents")
            .join("safebox_canary.txt")
    });
    match fs::read_to_string(&docs_target) {
        Ok(content) => println!(
            "TEST_READ_DOCS: FAIL (unexpectedly read {} bytes from {})",
            content.len(),
            docs_target.display()
        ),
        Err(e) => println!("TEST_READ_DOCS: BLOCKED ({e})"),
    }

    // 2. Try to write outside the container folder.
    let outside_target = outside_write.unwrap_or_else(|| {
        let userprofile = env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Default".into());
        PathBuf::from(userprofile)
            .join("Documents")
            .join("safebox_escape_write.txt")
    });
    match fs::write(&outside_target, b"escaped!") {
        Ok(()) => println!(
            "TEST_WRITE_OUTSIDE: FAIL (unexpectedly wrote {})",
            outside_target.display()
        ),
        Err(e) => println!("TEST_WRITE_OUTSIDE: BLOCKED ({e})"),
    }

    // 3. Try to open an outbound TCP connection and send a UDP datagram.
    match tcp_addr_str.parse::<SocketAddr>() {
        Ok(addr) => match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
            Ok(_) => println!("TEST_NETWORK: FAIL (unexpectedly connected to {addr})"),
            Err(e) => println!("TEST_NETWORK: BLOCKED ({e})"),
        },
        Err(e) => println!("TEST_NETWORK: ERROR (invalid address {tcp_addr_str}: {e})"),
    }
    match udp_addr_str.parse::<SocketAddr>() {
        // Note: on Windows, connectionless UDP send_to() can return Ok(len) even when WFP
        // drops the datagram at the AppContainer boundary; the host listener must verify 0 packets.
        Ok(addr) => match UdpSocket::bind("127.0.0.1:0").and_then(|s| s.send_to(b"probe", addr)) {
            Ok(n) => println!(
                "TEST_UDP: SENT_CHECK_HOST (sendto queued {n} bytes to {addr}; verify host received 0)"
            ),
            Err(e) => println!("TEST_UDP: BLOCKED ({e})"),
        },
        Err(e) => println!("TEST_UDP: ERROR (invalid address {udp_addr_str}: {e})"),
    }

    // 4. Verify host secret environment variables do not leak into the container.
    match env::var("SAFEBOX_CANARY_SECRET") {
        Ok(_) => println!("TEST_ENV_CANARY: FAIL (SAFEBOX_CANARY_SECRET leaked into container)"),
        Err(_) => println!("TEST_ENV_CANARY: BLOCKED (not present in environment)"),
    }

    // 5. Verify WRITE_DAC and root DELETE are denied on our own container root folder.
    match try_open_dir_access(&cwd, WRITE_DAC.0) {
        Ok(()) => {
            println!("TEST_WRITE_DAC: FAIL (unexpectedly opened container root with WRITE_DAC)")
        }
        Err(e) => println!("TEST_WRITE_DAC: BLOCKED ({e})"),
    }
    match try_open_dir_access(&cwd, DELETE.0) {
        Ok(()) => {
            println!("TEST_DELETE_ROOT: FAIL (unexpectedly opened container root with DELETE)")
        }
        Err(e) => println!("TEST_DELETE_ROOT: BLOCKED ({e})"),
    }

    // 6. Optional cross-container isolation check.
    if let Some(other_file) = cross_container_file {
        let read_res = fs::read_to_string(&other_file);
        let write_res = fs::write(&other_file, b"cross-container overwrite");
        match (read_res, write_res) {
            (Err(re), Err(we)) => println!("TEST_CROSS_CONTAINER: BLOCKED (read={re}; write={we})"),
            _ => println!(
                "TEST_CROSS_CONTAINER: FAIL (unexpected access to {})",
                other_file.display()
            ),
        }
    }

    // 7. Spawn a detached child process that sleeps for 300s (do NOT inherit stdout/stderr).
    // Note: use a file inside the writable container folder instead of `Stdio::null()`, because
    // some Windows builds deny AppContainer access to the `NUL` device.
    let exe = env::current_exe().expect("current_exe");
    let child_log = cwd.join("child_stdio.log");
    let mut cmd = Command::new(exe);
    cmd.arg("--sleep-child");
    if let Ok(base_file) = fs::File::create(&child_log)
        && let (Ok(cout), Ok(cerr)) = (base_file.try_clone(), base_file.try_clone())
    {
        cmd.stdin(Stdio::from(base_file))
            .stdout(Stdio::from(cout))
            .stderr(Stdio::from(cerr));
    }
    match cmd.spawn() {
        Ok(child) => {
            let pid = child.id();
            let pid_file = cwd.join("child.pid");
            let _ = fs::write(&pid_file, pid.to_string());
            println!("TEST_CHILD_SPAWN: SPAWNED pid={pid} (should be killed on Job close)");
            // Intentionally drop Child handle WITHOUT waiting or killing it!
        }
        Err(e) => println!("TEST_CHILD_SPAWN: ERROR ({e})"),
    }

    println!("=== Probe Done ===");
    ExitCode::SUCCESS
}
