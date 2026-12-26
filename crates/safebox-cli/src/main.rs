use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use safebox_core::{
    ContainerMeta, ContainerMode, ContainerPolicy, GAME_PRESET_MEMORY_MB, GAME_PRESET_PROCESSES,
    LaunchOptions, delete_container, dir_stats, export_container_file, format_bytes, import_app,
    import_extra_file, import_in_place, inspect_executable, launch_container,
    list_containers_with_warnings, load_meta, prune_orphans, record_run_result, reset_container,
    sanitize_display_text, sanitize_terminal_output, save_meta, token::is_current_process_elevated,
    validate_policy,
};

const DEFAULT_MAX_OUTPUT_BYTES: usize = 1024 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 120;

#[derive(Args, Debug, Clone, Default)]
struct PolicyFlags {
    /// Apply large-app/game preset (16 GiB RAM, 128 processes; internet/clipboard remain opt-in)
    #[arg(long)]
    game_preset: bool,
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
            max_memory_mb: self
                .max_memory_mb
                .or(self.game_preset.then_some(GAME_PRESET_MEMORY_MB)),
            max_processes: self
                .max_processes
                .or(self.game_preset.then_some(GAME_PRESET_PROCESSES)),
            allow_clipboard: self.allow_clipboard,
            allow_internet: self.allow_internet,
            timeout_secs: self.timeout_secs,
        };
        validate_policy(&policy)?;
        Ok(policy)
    }

    fn has_overrides(&self) -> bool {
        self.game_preset
            || self.max_memory_mb.is_some()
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
        /// Mount folder in-place with Read & Execute only (instant, 0 extra disk; for 12 GB+ apps/games)
        #[arg(long)]
        in_place: bool,
        #[command(flatten)]
        policy: PolicyFlags,
    },
    /// List all containers
    List {
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Show detailed container metadata, policy, disk usage, and static PE inspection
    Info {
        /// Container ID
        id: String,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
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
        /// Mount folder in-place with Read & Execute only (instant, 0 extra disk; revokes ACE on exit)
        #[arg(long)]
        in_place: bool,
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
    /// Reset a container's folder back to a clean copy of its original source path
    Reset {
        /// Container ID
        id: String,
    },
    /// Safely copy an extra file into an existing container folder
    AddFile {
        /// Container ID
        id: String,
        /// Host file path to copy into the container
        source: PathBuf,
    },
    /// Safely export a single file out of a container folder (rejects traversal/reparse points)
    ExportFile {
        /// Container ID
        id: String,
        /// Relative file path inside the container
        rel_path: String,
        /// Destination file path on the host (must not already exist)
        dest: PathBuf,
    },
    /// Remove orphaned container folders and stale unlocked lock files
    Prune {
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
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
            in_place,
            policy,
        } => cmd_import(path, entry, in_place, policy),
        Commands::List { json } => cmd_list(json),
        Commands::Info { id, json } => cmd_info(&id, json),
        Commands::Run {
            id,
            capture,
            timeout,
            args,
        } => cmd_run(&id, capture, timeout, args),
        Commands::RunOnce {
            path,
            entry,
            in_place,
            capture,
            timeout,
            policy,
            args,
        } => cmd_run_once(path, entry, in_place, capture, timeout, policy, args),
        Commands::Reset { id } => cmd_reset(&id),
        Commands::AddFile { id, source } => cmd_add_file(&id, source),
        Commands::ExportFile { id, rel_path, dest } => cmd_export_file(&id, &rel_path, dest),
        Commands::Prune { json } => cmd_prune(json),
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
    in_place: bool,
    policy_flags: PolicyFlags,
) -> safebox_core::Result<()> {
    let policy = policy_flags.to_policy()?;
    let mut meta = if in_place {
        import_in_place(&path, entry.as_deref())?
    } else {
        import_app(&path, entry.as_deref())?
    };
    if policy_flags.has_overrides() {
        meta.policy = policy;
        save_meta(&meta)?;
    }
    let folder = meta.folder_path()?;
    println!("Imported container:");
    println!("  id:      {}", meta.id);
    println!("  name:    {}", sanitize_display_text(&meta.name, 128));
    println!(
        "  mode:    {}",
        match meta.mode {
            ContainerMode::Copy => "copy",
            ContainerMode::InPlaceReadOnly => "in_place_read_only",
        }
    );
    println!("  profile: {}", meta.profile_name);
    println!("  folder:  {}", folder.display());
    if meta.mode == ContainerMode::InPlaceReadOnly {
        println!("  source:  {}", meta.source_path);
    }
    println!("  entry:   {}", sanitize_display_text(&meta.entry_exe, 260));
    if meta.policy.allow_internet || meta.policy.allow_clipboard {
        println!(
            "  policy:  internet={}, clipboard={}",
            meta.policy.allow_internet, meta.policy.allow_clipboard
        );
    }
    Ok(())
}

fn cmd_list(json: bool) -> safebox_core::Result<()> {
    let (items, warnings) = list_containers_with_warnings()?;
    for warning in warnings {
        eprintln!("WARNING: {}", sanitize_terminal_output(&warning));
    }
    if json {
        let out = serde_json::to_string_pretty(&items)?;
        println!("{out}");
        return Ok(());
    }
    if items.is_empty() {
        println!("No containers.");
        return Ok(());
    }
    for m in items {
        let mut flags = Vec::new();
        if m.mode == ContainerMode::InPlaceReadOnly {
            flags.push("RO");
        }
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

fn cmd_info(id: &str, json: bool) -> safebox_core::Result<()> {
    let meta = load_meta(id)?;
    let folder = meta.folder_path()?;
    let exe_path = meta.exe_path()?;
    let (total_bytes, file_count) = dir_stats(&folder);
    let inspection = inspect_executable(&exe_path).ok();

    if json {
        let val = serde_json::json!({
            "meta": meta,
            "folder": folder.display().to_string(),
            "container_bytes": total_bytes,
            "file_count": file_count,
            "executable": inspection,
        });
        println!("{}", serde_json::to_string_pretty(&val)?);
        return Ok(());
    }

    println!("Container: {}", sanitize_display_text(&meta.name, 128));
    println!("  id:          {}", meta.id);
    println!(
        "  mode:        {}",
        match meta.mode {
            ContainerMode::Copy => "copy",
            ContainerMode::InPlaceReadOnly => "in_place_read_only",
        }
    );
    println!("  profile:     {}", meta.profile_name);
    println!("  folder:      {}", folder.display());
    println!(
        "  entry:       {}",
        sanitize_display_text(&meta.entry_exe, 260)
    );
    println!("  source:      {}", meta.source_path);
    println!(
        "  disk usage:  {} ({file_count} files)",
        format_bytes(total_bytes)
    );
    println!(
        "  policy:      internet={}, clipboard={}, max_ram_mb={:?}, max_procs={:?}, timeout_secs={:?}",
        meta.policy.allow_internet,
        meta.policy.allow_clipboard,
        meta.policy.max_memory_mb,
        meta.policy.max_processes,
        meta.policy.timeout_secs
    );
    if let (Some(ts), Some(code)) = (meta.last_run_unix, meta.last_exit_code) {
        println!("  last run:    unix={ts}, exit_code={code}");
    }
    if !meta.notes.is_empty() {
        println!("  notes:       {}", sanitize_display_text(&meta.notes, 256));
    }
    if let Some(exe) = inspection {
        println!("Executable Inspection:");
        println!("  size:        {}", format_bytes(exe.size_bytes));
        println!("  sha256:      {}", exe.sha256);
        println!("  arch:        {}", exe.pe_arch);
        println!("  subsystem:   {}", exe.pe_subsystem);
        println!(
            "  signature:   {}",
            if exe.has_embedded_signature {
                "embedded signature directory present (not verified)"
            } else {
                "unsigned (no embedded signature)"
            }
        );
    }
    Ok(())
}

fn run_meta(
    meta: &ContainerMeta,
    capture: bool,
    timeout_override: Option<u64>,
    args: Vec<String>,
) -> safebox_core::Result<u32> {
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
    Ok(code)
}

fn cmd_run(
    id: &str,
    capture: bool,
    timeout_override: Option<u64>,
    args: Vec<String>,
) -> safebox_core::Result<()> {
    let mut meta = load_meta(id)?;
    let code = run_meta(&meta, capture, timeout_override, args)?;
    let _ = record_run_result(&mut meta, code);
    Ok(())
}

fn cmd_run_once(
    path: PathBuf,
    entry: Option<String>,
    in_place: bool,
    capture: bool,
    timeout_override: Option<u64>,
    policy_flags: PolicyFlags,
    args: Vec<String>,
) -> safebox_core::Result<()> {
    let policy = policy_flags.to_policy()?;
    let mut meta = if in_place {
        import_in_place(&path, entry.as_deref())?
    } else {
        import_app(&path, entry.as_deref())?
    };
    let _guard = EphemeralGuard {
        id: meta.id.clone(),
    };
    if policy_flags.has_overrides() {
        meta.policy = policy;
        save_meta(&meta)?;
    }
    println!("Running ephemeral container {}", meta.id);
    let _ = run_meta(&meta, capture, timeout_override, args)?;
    Ok(())
}

fn cmd_reset(id: &str) -> safebox_core::Result<()> {
    let meta = reset_container(id)?;
    println!(
        "Reset container {} from {}",
        meta.id,
        sanitize_display_text(&meta.source_path, 260)
    );
    Ok(())
}

fn cmd_add_file(id: &str, source: PathBuf) -> safebox_core::Result<()> {
    let dst = import_extra_file(id, &source)?;
    println!("Added file: {}", dst.display());
    Ok(())
}

fn cmd_export_file(id: &str, rel_path: &str, dest: PathBuf) -> safebox_core::Result<()> {
    export_container_file(id, rel_path, &dest)?;
    println!("Exported '{rel_path}' to {}", dest.display());
    Ok(())
}

fn cmd_prune(json: bool) -> safebox_core::Result<()> {
    let report = prune_orphans()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    println!(
        "Pruned {} folder(s), {} profile(s), {} stale lock(s) (skipped {} active).",
        report.removed_folders.len(),
        report.removed_profiles.len(),
        report.removed_locks.len(),
        report.skipped_active.len()
    );
    Ok(())
}

fn cmd_delete(id: &str) -> safebox_core::Result<()> {
    delete_container(id)?;
    println!("Deleted container {id}");
    Ok(())
}
