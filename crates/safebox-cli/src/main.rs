use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use safebox_core::{
    LaunchOptions, delete_container, import_app, launch_container, list_containers, load_meta,
};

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
        /// Capture stdout/stderr and print after exit (for console tools / probes)
        #[arg(long)]
        capture: bool,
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
        Commands::Run { id, capture, args } => cmd_run(&id, capture, args),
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
    println!("  name:    {}", meta.name);
    println!("  profile: {}", meta.profile_name);
    println!("  folder:  {}", folder.display());
    println!("  entry:   {}", meta.entry_exe);
    Ok(())
}

fn cmd_list() -> safebox_core::Result<()> {
    let items = list_containers()?;
    if items.is_empty() {
        println!("No containers.");
        return Ok(());
    }
    for m in items {
        println!("{}  {}  (entry: {})", m.id, m.name, m.entry_exe);
    }
    Ok(())
}

fn cmd_run(id: &str, capture: bool, args: Vec<String>) -> safebox_core::Result<()> {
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
        let output = running.read_output()?;
        if !output.is_empty() {
            print!("{output}");
        }
    }

    let code = running.wait()?;
    println!("Exited with code {code}");
    // Dropping `running` closes the Job Object handle, terminating any remaining child processes
    // via JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
    drop(running);
    Ok(())
}

fn cmd_delete(id: &str) -> safebox_core::Result<()> {
    delete_container(id)?;
    println!("Deleted container {id}");
    Ok(())
}
