use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use safebox_core::{
    LaunchOptions, delete_container, import_app, launch_container, list_containers_with_warnings,
    load_meta, sanitize_display_text, sanitize_terminal_output, token::is_current_process_elevated,
};

const DEFAULT_MAX_OUTPUT_BYTES: usize = 1024 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 120;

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
    },
    /// List all containers
    List,
    /// Run a container inside its zero-capability AppContainer and Job Object
    Run {
        /// Container ID (from `import` or `list`)
        id: String,
        /// Capture stdout/stderr and print sanitized output (for console tools / probes)
        #[arg(long)]
        capture: bool,
        /// Maximum capture duration in seconds before terminating the container (used with --capture)
        #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECS)]
        timeout: u64,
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

fn main() -> ExitCode {
    let cli = Cli::parse();

    let res = match cli.command {
        Commands::Import { path, entry } => cmd_import(path, entry),
        Commands::List => cmd_list(),
        Commands::Run {
            id,
            capture,
            timeout,
            args,
        } => cmd_run(&id, capture, timeout, args),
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

fn cmd_import(path: PathBuf, entry: Option<String>) -> safebox_core::Result<()> {
    let meta = import_app(&path, entry.as_deref())?;
    let folder = meta.folder_path()?;
    println!("Imported container:");
    println!("  id:      {}", meta.id);
    println!("  name:    {}", sanitize_display_text(&meta.name, 128));
    println!("  profile: {}", meta.profile_name);
    println!("  folder:  {}", folder.display());
    println!("  entry:   {}", sanitize_display_text(&meta.entry_exe, 260));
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
        println!(
            "{}  {}  (entry: {})",
            m.id,
            sanitize_display_text(&m.name, 128),
            sanitize_display_text(&m.entry_exe, 260)
        );
    }
    Ok(())
}

fn cmd_run(
    id: &str,
    capture: bool,
    timeout_secs: u64,
    args: Vec<String>,
) -> safebox_core::Result<()> {
    if is_current_process_elevated().unwrap_or(false) {
        eprintln!(
            "WARNING: SafeBox is running elevated. Target programs are forced into a non-admin, non-elevated Low-integrity AppContainer, but running as a standard user is recommended."
        );
    }

    let meta = load_meta(id)?;
    let opts = LaunchOptions {
        args,
        capture_output: capture,
    };

    let mut running = launch_container(&meta, &opts)?;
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

fn cmd_delete(id: &str) -> safebox_core::Result<()> {
    delete_container(id)?;
    println!("Deleted container {id}");
    Ok(())
}
