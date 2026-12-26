use std::env;
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_ELEVATION,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenElevation, TokenIntegrityLevel, TokenIsAppContainer,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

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

    // Usage: safebox-probe <docs_canary_file> <outside_write_target> [tcp_addr]
    let docs_canary = args.get(1).map(PathBuf::from);
    let outside_write = args.get(2).map(PathBuf::from);
    let tcp_addr_str = args.get(3).map(|s| s.as_str()).unwrap_or("127.0.0.1:443");

    println!("=== SafeBox Isolation Probe ===");
    inspect_self_token();

    // 0. Sanity check: verify we CAN write inside our own container working directory.
    let self_write_path = env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("container_write_ok.txt");
    match fs::write(&self_write_path, b"hello from inside container") {
        Ok(()) => println!("SELF_WRITE: OK ({})", self_write_path.display()),
        Err(e) => println!("SELF_WRITE: FAIL ({e})"),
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

    // 3. Try to open an outbound TCP connection.
    let parsed_addr: Result<SocketAddr, _> = tcp_addr_str.parse();
    match parsed_addr {
        Ok(addr) => match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
            Ok(_) => println!("TEST_NETWORK: FAIL (unexpectedly connected to {addr})"),
            Err(e) => println!("TEST_NETWORK: BLOCKED ({e})"),
        },
        Err(e) => println!("TEST_NETWORK: ERROR (invalid address {tcp_addr_str}: {e})"),
    }

    // 4. Spawn a detached child process that sleeps for 300s (do NOT inherit stdout/stderr).
    // Note: use a file inside the writable container folder instead of `Stdio::null()`, because
    // some Windows builds deny AppContainer access to the `NUL` device.
    let exe = env::current_exe().expect("current_exe");
    let child_log = env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("child_stdio.log");
    let mut cmd = Command::new(exe);
    cmd.arg("--sleep-child");
    if let (Ok(cin), Ok(cout), Ok(cerr)) = (
        fs::File::create(&child_log),
        fs::File::create(&child_log),
        fs::File::create(&child_log),
    ) {
        cmd.stdin(Stdio::from(cin))
            .stdout(Stdio::from(cout))
            .stderr(Stdio::from(cerr));
    }
    match cmd.spawn() {
        Ok(child) => {
            let pid = child.id();
            let pid_file = env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join("child.pid");
            let _ = fs::write(&pid_file, pid.to_string());
            println!("TEST_CHILD_SPAWN: SPAWNED pid={pid} (should be killed on Job close)");
            // Intentionally drop Child handle WITHOUT waiting or killing it!
        }
        Err(e) => println!("TEST_CHILD_SPAWN: ERROR ({e})"),
    }

    println!("=== Probe Done ===");
    ExitCode::SUCCESS
}
