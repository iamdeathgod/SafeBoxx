use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use safebox_core::{
    ContainerMeta, ContainerPolicy, LaunchOptions, delete_container, import_app, launch_container,
    list_containers_with_warnings, load_meta, sanitize_display_text, sanitize_terminal_output,
    save_meta, token::is_current_process_elevated, validate_policy,
};

const DEFAULT_MAX_OUTPUT_BYTES: usize = 1024 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 120;

#[derive(Args, Debug, Clone, Default)]
struct PolicyFlags {
    /// Optional Job Object memory limit in MiB (16..=32768; default 4096 on 64-bit)
    #[arg(long)]
    max_memory_mb: Option<u32>,
    /// Optional Job Object active process limit (1..=1024; default 64)
    #[arg(long)]
    max_processes: Option<u32>,
    /// Opt in to clipboard read/write access (blocked by default)
    #[arg(long)]
    allow_clipboard: bool,
    /// Opt in to outbound internet capability (internetClient, S-1-15-3-1; blocked by default)
    #[arg(long)]
    allow_internet: bool,
    /// Optional default capture timeout in seconds (1..=86400; default 120)
    #[arg(long)]
    timeout_secs: Option<u64>,
}

impl PolicyFlags {
    fn to_policy(&self) -> safebox_core::Result<ContainerPolicy> {
        let policy = ContainerPolicy {
            max_memory_mb: self.max_memory_mb,
            max_processes: self.max_processes,
            allow_clipboard: self.allow_clipboard,
            allow_internet: self.allow_internet,
            timeout_secs: self.timeout_secs,
        };
        validate_policy(&policy)?;
        Ok(policy)
    }

    fn has_overrides(&self) -> bool {
        self.max_memory_mb.is_some()
            || self.max_processes.is_some()
            || self.allow_clipboard
            || self.allow_internet
            || self.timeout_secs.is_some()
    }
}

#[derive(Parser)]
#[command(
    name = "safebox",
    about = "Run untrusted Windows programs in an isolated AppContainer"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Import an .exe file or app folder into a new isolated container
    Import {
        /// Path to an .exe file or application directory
        path: PathBuf,
        /// Relative path to the entry executable (for folders with multiple .exe files)
        #[arg(long)]
        entry: Option<String>,
        #[command(flatten)]
        policy: PolicyFlags,
    },
    /// List all containers
    List,
    /// Run a container inside its AppContainer and Job Object
    Run {
        /// Container ID (from `import` or `list`)
        id: String,
        /// Capture stdout/stderr and print sanitized output (for console tools / probes)
        #[arg(long)]
        capture: bool,
        /// Maximum capture duration in seconds before terminating the container (used with --capture)
        #[arg(long)]
        timeout: Option<u64>,
        /// Extra arguments passed to the target executable
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Disposable mode: import, run once, and ALWAYS delete the container on exit
    RunOnce {
        /// Path to an .exe file or application directory
        path: PathBuf,
        /// Relative path to the entry executable (for folders with multiple .exe files)
        #[arg(long)]
        entry: Option<String>,
        /// Capture stdout/stderr and print sanitized output (for console tools / probes)
        #[arg(long)]
        capture: bool,
        /// Maximum capture duration in seconds before terminating the container (used with --capture)
        #[arg(long)]
        timeout: Option<u64>,
        #[command(flatten)]
        policy: PolicyFlags,
        /// Extra arguments passed to the target executable
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Delete a container's AppContainer profile and folder (never follows links/junctions)
    Delete {
        /// Container ID
        id: String,
    },
}

struct EphemeralGuard {
    id: String,
}

impl Drop for EphemeralGuard {
    fn drop(&mut self) {
        if let Err(err) = delete_container(&self.id) {
            eprintln!(
                "WARNING: failed to clean up ephemeral container {}: {err}",
                self.id
            );
        } else {
            println!("Deleted ephemeral container {}", self.id);
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    let res = match cli.command {
        Commands::Import {
            path,
            entry,
            policy,
        } => cmd_import(path, entry, policy),
        Commands::List => cmd_list(),
        Commands::Run {
            id,
            capture,
            timeout,
            args,
        } => cmd_run(&id, capture, timeout, args),
        Commands::RunOnce {
            path,
            entry,
            capture,
            timeout,
            policy,
            args,
        } => cmd_run_once(path, entry, capture, timeout, policy, args),
        Commands::Delete { id } => cmd_delete(&id),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_import(
    path: PathBuf,
    entry: Option<String>,
    policy_flags: PolicyFlags,
) -> safebox_core::Result<()> {
    let policy = policy_flags.to_policy()?;
    let mut meta = import_app(&path, entry.as_deref())?;
    if policy_flags.has_overrides() {
        meta.policy = policy;
        save_meta(&meta)?;
    }
    let folder = meta.folder_path()?;
    println!("Imported container:");
    println!("  id:      {}", meta.id);
    println!("  name:    {}", sanitize_display_text(&meta.name, 128));
    println!("  profile: {}", meta.profile_name);
    println!("  folder:  {}", folder.display());
    println!("  entry:   {}", sanitize_display_text(&meta.entry_exe, 260));
    if meta.policy.allow_internet || meta.policy.allow_clipboard {
        println!(
            "  policy:  internet={}, clipboard={}",
            meta.policy.allow_internet, meta.policy.allow_clipboard
        );
    }
    Ok(())
}

fn cmd_list() -> safebox_core::Result<()> {
    let (items, warnings) = list_containers_with_warnings()?;
    for warning in warnings {
        eprintln!("WARNING: {}", sanitize_terminal_output(&warning));
    }
    if items.is_empty() {
        println!("No containers.");
        return Ok(());
    }
    for m in items {
        let mut flags = Vec::new();
        if m.policy.allow_internet {
            flags.push("net");
        }
        if m.policy.allow_clipboard {
            flags.push("clipboard");
        }
        let suffix = if flags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", flags.join(","))
        };
        println!(
            "{}  {}  (entry: {}){suffix}",
            m.id,
            sanitize_display_text(&m.name, 128),
            sanitize_display_text(&m.entry_exe, 260)
        );
    }
    Ok(())
}

fn run_meta(
    meta: &ContainerMeta,
    capture: bool,
    timeout_override: Option<u64>,
    args: Vec<String>,
) -> safebox_core::Result<()> {
    if is_current_process_elevated().unwrap_or(false) {
        eprintln!(
            "WARNING: SafeBox is running elevated. Target programs are forced into a non-admin, non-elevated Low-integrity AppContainer, but running as a standard user is recommended."
        );
    }
    if meta.policy.allow_internet {
        eprintln!(
            "WARNING: container policy grants outbound internet access (internetClient, S-1-15-3-1)."
        );
    }
    if meta.policy.allow_clipboard {
        eprintln!("WARNING: container policy grants clipboard read/write access.");
    }

    let timeout_secs = timeout_override
        .or(meta.policy.timeout_secs)
        .unwrap_or(DEFAULT_TIMEOUT_SECS);
    let opts = LaunchOptions {
        args,
        capture_output: capture,
    };

    let mut running = launch_container(meta, &opts)?;
    println!(
        "Launched pid={} (app_container={}, elevated={}, integrity=0x{:X}, admin={})",
        running.pid,
        running.token_status.is_app_container,
        running.token_status.is_elevated,
        running.token_status.integrity_rid,
        running.token_status.is_admin_member,
    );

    if capture {
        let cap = running
            .read_output_bounded(DEFAULT_MAX_OUTPUT_BYTES, Duration::from_secs(timeout_secs))?;
        let clean = sanitize_terminal_output(&cap.output);
        if !clean.is_empty() {
            print!("{clean}");
        }
        if cap.truncated {
            eprintln!(
                "WARNING: output exceeded {} bytes and was truncated.",
                DEFAULT_MAX_OUTPUT_BYTES
            );
        }
        if cap.timed_out {
            eprintln!("WARNING: timed out after {timeout_secs}s; terminating container.");
            let _ = running.stop_and_wait(Duration::from_secs(3));
        }
    }

    let code = running.wait()?;
    println!("Exited with code {code}");
    // Dropping `running` closes the Job Object handle (KILL_ON_JOB_CLOSE) and releases ContainerLock.
    drop(running);
    Ok(())
}

fn cmd_run(
    id: &str,
    capture: bool,
    timeout_override: Option<u64>,
    args: Vec<String>,
) -> safebox_core::Result<()> {
    let meta = load_meta(id)?;
    run_meta(&meta, capture, timeout_override, args)
}

fn cmd_run_once(
    path: PathBuf,
    entry: Option<String>,
    capture: bool,
    timeout_override: Option<u64>,
    policy_flags: PolicyFlags,
    args: Vec<String>,
) -> safebox_core::Result<()> {
    let policy = policy_flags.to_policy()?;
    let mut meta = import_app(&path, entry.as_deref())?;
    let _guard = EphemeralGuard {
        id: meta.id.clone(),
    };
    if policy_flags.has_overrides() {
        meta.policy = policy;
        save_meta(&meta)?;
    }
    println!("Running ephemeral container {}", meta.id);
    run_meta(&meta, capture, timeout_override, args)
}

fn cmd_delete(id: &str) -> safebox_core::Result<()> {
    delete_container(id)?;
    println!("Deleted container {id}");
    Ok(())
}
