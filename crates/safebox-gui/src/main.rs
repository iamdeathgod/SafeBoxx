#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use eframe::egui;
use safebox_core::{
    ActivityDiff, ContainerMeta, ContainerMode, DirectorySnapshot, ExeInspection,
    GAME_PRESET_MEMORY_MB, GAME_PRESET_PROCESSES, LaunchOptions, MAX_MEMORY_LIMIT_MB,
    MAX_PROCESS_LIMIT, MAX_TIMEOUT_SECS, MIN_MEMORY_LIMIT_MB, MIN_PROCESS_LIMIT, MIN_TIMEOUT_SECS,
    RunningProcess, delete_container, diff_snapshots_lazy, dir_stats, export_container_file,
    find_executables, format_bytes, import_app, import_extra_file, import_in_place,
    inspect_executable, is_reparse_point, launch_container, list_containers_with_warnings,
    record_run_result, reset_container, sanitize_display_text, sanitize_terminal_output, save_meta,
    snapshot_directory_fast, system_windows_dir, token::is_current_process_elevated,
    validate_policy,
};

const ICON_RGBA_64: &[u8] = include_bytes!("../../../assets/safebox_64.rgba");
const GUI_MAX_OUTPUT_BYTES: usize = 1024 * 1024;

enum WorkerResult {
    Import {
        path: PathBuf,
        result: safebox_core::Result<ContainerMeta>,
    },
    Delete {
        name: String,
        id: String,
        result: safebox_core::Result<()>,
    },
    Reset {
        name: String,
        id: String,
        result: safebox_core::Result<ContainerMeta>,
    },
}

fn split_args(input: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut has_token = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                // Match Windows CommandLineToArgvW backslash handling before a double quote:
                // 2n backslashes + '"' -> n literal backslashes + toggle quotes
                // 2n+1 backslashes + '"' -> n literal backslashes + literal '"'
                let mut count = 1usize;
                while chars.peek() == Some(&'\\') {
                    chars.next();
                    count += 1;
                }
                if chars.peek() == Some(&'"') {
                    for _ in 0..(count / 2) {
                        cur.push('\\');
                    }
                    if count % 2 == 1 {
                        chars.next();
                        cur.push('"');
                    }
                } else {
                    for _ in 0..count {
                        cur.push('\\');
                    }
                }
                has_token = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                has_token = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if has_token {
                    args.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            c => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        args.push(cur);
    }
    args
}

struct SafeBoxApp {
    containers: Vec<ContainerMeta>,
    selected_id: Option<String>,
    search_query: String,
    dark_mode: bool,
    running: HashMap<String, RunningProcess>,
    last_token_info: HashMap<String, String>,
    exe_choices: HashMap<String, Vec<String>>,
    disk_usage: HashMap<String, (u64, usize)>,
    exe_inspections: HashMap<String, ExeInspection>,
    pre_run_snapshots: HashMap<String, DirectorySnapshot>,
    activity_diffs: HashMap<String, ActivityDiff>,
    output_logs: HashMap<String, String>,
    output_truncated: HashSet<String>,
    ephemeral_ids: HashSet<String>,
    capture_output: bool,
    policy_memory_input: HashMap<String, String>,
    policy_procs_input: HashMap<String, String>,
    policy_timeout_input: HashMap<String, String>,
    pending_delete: Option<ContainerMeta>,
    pending_reset: Option<ContainerMeta>,
    pending_inplace_prompt: Option<(PathBuf, String)>,
    busy_label: Option<String>,
    worker_rx: Option<Receiver<WorkerResult>>,
    status_msg: Option<String>,
    error_msg: Option<String>,
    self_elevated: bool,
}

impl SafeBoxApp {
    fn new(_cc: &eframe::CreationContext<'_>) -> Self {
        let self_elevated = is_current_process_elevated().unwrap_or(false);
        let mut app = Self {
            containers: Vec::new(),
            selected_id: None,
            search_query: String::new(),
            dark_mode: true,
            running: HashMap::new(),
            last_token_info: HashMap::new(),
            exe_choices: HashMap::new(),
            disk_usage: HashMap::new(),
            exe_inspections: HashMap::new(),
            pre_run_snapshots: HashMap::new(),
            activity_diffs: HashMap::new(),
            output_logs: HashMap::new(),
            output_truncated: HashSet::new(),
            ephemeral_ids: HashSet::new(),
            capture_output: false,
            policy_memory_input: HashMap::new(),
            policy_procs_input: HashMap::new(),
            policy_timeout_input: HashMap::new(),
            pending_delete: None,
            pending_reset: None,
            pending_inplace_prompt: None,
            busy_label: None,
            worker_rx: None,
            status_msg: None,
            error_msg: None,
            self_elevated,
        };
        app.refresh_containers();
        app
    }

    fn is_busy(&self) -> bool {
        self.worker_rx.is_some()
    }

    fn refresh_containers(&mut self) {
        match list_containers_with_warnings() {
            Ok((list, warnings)) => {
                self.containers = list;
                self.exe_choices.clear();
                self.disk_usage.clear();
                for c in &self.containers {
                    if let Ok(folder) = c.folder_path() {
                        self.disk_usage.insert(c.id.clone(), dir_stats(&folder));
                        if c.mode == ContainerMode::Copy
                            && let Ok(exes) = find_executables(&folder)
                        {
                            self.exe_choices.insert(c.id.clone(), exes);
                        }
                    }
                    if c.mode == ContainerMode::InPlaceReadOnly {
                        let source = PathBuf::from(&c.source_path);
                        if source.is_dir()
                            && let Ok(exes) = find_executables(&source)
                        {
                            self.exe_choices.insert(c.id.clone(), exes);
                        }
                    }
                    self.policy_memory_input
                        .entry(c.id.clone())
                        .or_insert_with(|| {
                            c.policy
                                .max_memory_mb
                                .map(|v| v.to_string())
                                .unwrap_or_default()
                        });
                    self.policy_procs_input
                        .entry(c.id.clone())
                        .or_insert_with(|| {
                            c.policy
                                .max_processes
                                .map(|v| v.to_string())
                                .unwrap_or_default()
                        });
                    self.policy_timeout_input
                        .entry(c.id.clone())
                        .or_insert_with(|| {
                            c.policy
                                .timeout_secs
                                .map(|v| v.to_string())
                                .unwrap_or_default()
                        });
                }
                if self.selected_id.is_none()
                    || !self
                        .containers
                        .iter()
                        .any(|c| Some(&c.id) == self.selected_id.as_ref())
                {
                    self.selected_id = self.containers.first().map(|c| c.id.clone());
                }
                if !warnings.is_empty() {
                    self.error_msg = Some(warnings.join("\n"));
                }
            }
            Err(e) => {
                self.error_msg = Some(format!("Failed to list containers: {e}"));
            }
        }
    }

    fn start_import(&mut self, paths: Vec<PathBuf>, ctx: &egui::Context) {
        if paths.is_empty() || self.is_busy() {
            return;
        }
        self.error_msg = None;
        let extra_count = paths.len().saturating_sub(1);
        let path = paths[0].clone();
        let label = path
            .file_name()
            .map(|n| sanitize_display_text(&n.to_string_lossy(), 128))
            .unwrap_or_else(|| path.display().to_string());
        self.busy_label = Some(format!("Copying '{label}' into isolated container..."));
        if extra_count > 0 {
            self.status_msg = Some(format!(
                "Only one item is imported at a time; skipped {extra_count} additional dropped item(s)."
            ));
        }

        let (tx, rx) = mpsc::channel();
        let ctx_clone = ctx.clone();
        self.worker_rx = Some(rx);
        thread::spawn(move || {
            let result = import_app(&path, None);
            let _ = tx.send(WorkerResult::Import { path, result });
            ctx_clone.request_repaint();
        });
    }

    fn start_import_in_place(&mut self, folder: PathBuf, ctx: &egui::Context) {
        if self.is_busy() {
            return;
        }
        self.error_msg = None;
        let label = folder
            .file_name()
            .map(|n| sanitize_display_text(&n.to_string_lossy(), 128))
            .unwrap_or_else(|| folder.display().to_string());
        self.busy_label = Some(format!("Linking '{label}' in-place (read-only)..."));

        let (tx, rx) = mpsc::channel();
        let ctx_clone = ctx.clone();
        self.worker_rx = Some(rx);
        thread::spawn(move || {
            let result = import_in_place(&folder, None);
            let _ = tx.send(WorkerResult::Import {
                path: folder,
                result,
            });
            ctx_clone.request_repaint();
        });
    }

    fn start_delete(&mut self, meta: ContainerMeta, ctx: &egui::Context) {
        if self.is_busy() {
            return;
        }
        self.error_msg = None;
        if self.running.contains_key(&meta.id) {
            self.stop_container(&meta.id);
        }
        let id = meta.id.clone();
        let name = meta.name.clone();
        self.busy_label = Some(format!("Deleting container '{name}'..."));

        let (tx, rx) = mpsc::channel();
        let ctx_clone = ctx.clone();
        self.worker_rx = Some(rx);
        thread::spawn(move || {
            let result = delete_container(&id);
            let _ = tx.send(WorkerResult::Delete { name, id, result });
            ctx_clone.request_repaint();
        });
    }

    fn start_reset(&mut self, meta: ContainerMeta, ctx: &egui::Context) {
        if self.is_busy() {
            return;
        }
        self.error_msg = None;
        if self.running.contains_key(&meta.id) {
            self.stop_container(&meta.id);
        }
        let id = meta.id.clone();
        let name = meta.name.clone();
        self.busy_label = Some(format!("Resetting container '{name}'..."));

        let (tx, rx) = mpsc::channel();
        let ctx_clone = ctx.clone();
        self.worker_rx = Some(rx);
        thread::spawn(move || {
            let result = reset_container(&id);
            let _ = tx.send(WorkerResult::Reset { name, id, result });
            ctx_clone.request_repaint();
        });
    }

    fn poll_worker(&mut self) {
        let Some(rx) = &self.worker_rx else {
            return;
        };
        let Ok(msg) = rx.try_recv() else {
            return;
        };
        self.worker_rx = None;
        self.busy_label = None;

        match msg {
            WorkerResult::Import { path, result } => match result {
                Ok(meta) => {
                    let msg = if meta.mode == ContainerMode::InPlaceReadOnly {
                        format!("Linked '{}' in-place (read-only).", meta.name)
                    } else {
                        format!("Imported '{}' into isolated container.", meta.name)
                    };
                    self.status_msg = Some(msg);
                    self.selected_id = Some(meta.id.clone());
                    self.refresh_containers();
                }
                Err(e) => {
                    let err_text = e.to_string();
                    let oversized = err_text.contains("exceeds maximum total size")
                        || err_text.contains("exceeds maximum file count");
                    if oversized && path.is_dir() {
                        self.pending_inplace_prompt = Some((path, err_text));
                    } else {
                        self.error_msg = Some(format!(
                            "Import failed for '{}': {err_text}",
                            path.display()
                        ));
                    }
                }
            },
            WorkerResult::Delete { name, id, result } => match result {
                Ok(()) => {
                    self.last_token_info.remove(&id);
                    self.exe_inspections.remove(&id);
                    self.pre_run_snapshots.remove(&id);
                    self.activity_diffs.remove(&id);
                    self.output_logs.remove(&id);
                    self.output_truncated.remove(&id);
                    self.ephemeral_ids.remove(&id);
                    self.policy_memory_input.remove(&id);
                    self.policy_procs_input.remove(&id);
                    self.policy_timeout_input.remove(&id);
                    self.status_msg = Some(format!("Deleted container '{name}'."));
                    if self.selected_id.as_deref() == Some(&id) {
                        self.selected_id = None;
                    }
                    self.refresh_containers();
                }
                Err(e) => {
                    self.error_msg = Some(format!("Delete failed for '{name}': {e}"));
                }
            },
            WorkerResult::Reset { name, id, result } => match result {
                Ok(_) => {
                    self.exe_inspections.remove(&id);
                    self.pre_run_snapshots.remove(&id);
                    self.activity_diffs.remove(&id);
                    self.status_msg = Some(format!("Reset container '{name}' to clean state."));
                    self.refresh_containers();
                }
                Err(e) => {
                    self.error_msg = Some(format!("Reset failed for '{name}': {e}"));
                }
            },
        }
    }

    fn finish_diff(&mut self, id: &str) {
        if let Some(before) = self.pre_run_snapshots.remove(id)
            && let Some(meta) = self.containers.iter().find(|c| c.id == id)
            && let Ok(folder) = meta.folder_path()
            && let Ok(after) = snapshot_directory_fast(&folder)
        {
            self.disk_usage.insert(id.to_string(), dir_stats(&folder));
            self.activity_diffs.insert(
                id.to_string(),
                diff_snapshots_lazy(&folder, &before, &after),
            );
        }
    }

    fn append_output(&mut self, id: &str, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let log = self.output_logs.entry(id.to_string()).or_default();
        let remaining = GUI_MAX_OUTPUT_BYTES.saturating_sub(log.len());
        if remaining == 0 {
            self.output_truncated.insert(id.to_string());
            return;
        }
        let text = sanitize_terminal_output(&String::from_utf8_lossy(bytes));
        if text.len() > remaining {
            let mut end = remaining;
            while !text.is_char_boundary(end) && end > 0 {
                end -= 1;
            }
            log.push_str(&text[..end]);
            self.output_truncated.insert(id.to_string());
        } else {
            log.push_str(&text);
        }
    }

    fn poll_running(&mut self, ctx: &egui::Context) {
        let ids: Vec<String> = self.running.keys().cloned().collect();
        let mut finished = Vec::new();
        for id in ids {
            let chunk = if let Some(proc) = self.running.get_mut(&id) {
                let (bytes, _) = proc.drain_output_chunk(64 * 1024);
                let alive = proc.is_running();
                Some((bytes, alive))
            } else {
                None
            };
            if let Some((bytes, alive)) = chunk {
                self.append_output(&id, &bytes);
                if !alive {
                    finished.push(id);
                }
            }
        }

        let mut ephemeral_to_delete = Vec::new();
        for id in finished {
            if let Some(mut proc) = self.running.remove(&id) {
                let (bytes, _) = proc.drain_output_chunk(64 * 1024);
                self.append_output(&id, &bytes);
                let exit_code = proc.wait().ok();
                let code_str = match exit_code {
                    Some(code) => format!("exit code {code}"),
                    None => "exited".to_string(),
                };
                // Dropping `proc` closes the Job Object handle (KILL_ON_JOB_CLOSE).
                drop(proc);
                self.status_msg = Some(format!(
                    "Container {} finished ({code_str}).",
                    &id[..id.len().min(8)]
                ));
                let is_ephemeral = self.ephemeral_ids.remove(&id);
                if is_ephemeral {
                    if let Some(meta) = self.containers.iter().find(|c| c.id == id).cloned() {
                        ephemeral_to_delete.push(meta);
                    }
                } else {
                    if let Some(code) = exit_code
                        && let Some(meta) = self.containers.iter_mut().find(|c| c.id == id)
                    {
                        let _ = record_run_result(meta, code);
                    }
                    self.finish_diff(&id);
                }
            }
        }
        if let Some(meta) = ephemeral_to_delete.into_iter().next() {
            self.start_delete(meta, ctx);
        }
    }

    fn handle_drops(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if dropped.is_empty() {
            return;
        }
        let paths: Vec<PathBuf> = dropped
            .into_iter()
            .map(|f| f.path().to_path_buf())
            .collect();
        self.start_import(paths, ctx);
    }

    fn run_container(&mut self, meta: &ContainerMeta, ephemeral: bool) {
        if self.running.contains_key(&meta.id) || self.is_busy() {
            return;
        }
        self.error_msg = None;
        let opts = LaunchOptions {
            args: split_args(&meta.args),
            capture_output: self.capture_output,
        };
        if self.capture_output {
            self.output_logs.insert(meta.id.clone(), String::new());
            self.output_truncated.remove(&meta.id);
        }
        if !ephemeral
            && let Ok(folder) = meta.folder_path()
            && let Ok(snap) = snapshot_directory_fast(&folder)
        {
            self.pre_run_snapshots.insert(meta.id.clone(), snap);
        }
        match launch_container(meta, &opts) {
            Ok(proc) => {
                if ephemeral {
                    self.ephemeral_ids.insert(meta.id.clone());
                } else {
                    self.ephemeral_ids.remove(&meta.id);
                }
                let ts = &proc.token_status;
                let eph_tag = if ephemeral { " | Ephemeral" } else { "" };
                let net_tag = if meta.policy.allow_internet {
                    " | Net: ON"
                } else {
                    ""
                };
                self.last_token_info.insert(
                    meta.id.clone(),
                    format!(
                        "PID {} | AppContainer: {} | Elevated: {} | Integrity: 0x{:X} | Admin: {}{eph_tag}{net_tag}",
                        proc.pid,
                        ts.is_app_container,
                        ts.is_elevated,
                        ts.integrity_rid,
                        ts.is_admin_member
                    ),
                );
                let label = if ephemeral {
                    format!("Running '{}' ephemerally (PID {}).", meta.name, proc.pid)
                } else {
                    format!("Running '{}' (PID {}).", meta.name, proc.pid)
                };
                self.status_msg = Some(label);
                self.running.insert(meta.id.clone(), proc);
            }
            Err(e) => {
                self.error_msg = Some(format!("Isolation failed — program NOT started: {e}"));
            }
        }
    }

    fn stop_container(&mut self, id: &str) {
        if let Some(mut proc) = self.running.remove(id) {
            self.error_msg = None;
            let res = proc.stop_and_wait(Duration::from_secs(3));
            let (bytes, _) = proc.drain_output_chunk(64 * 1024);
            self.append_output(id, &bytes);
            drop(proc); // Closes Job Object handle (KILL_ON_JOB_CLOSE) and releases ContainerLock.
            self.finish_diff(id);
            match res {
                Ok(true) => {
                    self.status_msg = Some("Stopped container and its process tree.".into());
                }
                Ok(false) => {
                    self.status_msg =
                        Some("Stop requested; waiting for container process to exit.".into());
                }
                Err(e) => self.error_msg = Some(format!("Failed to stop container: {e}")),
            }
        }
    }

    fn open_container_folder(&mut self, meta: &ContainerMeta) {
        let folder = match meta.folder_path() {
            Ok(f) => f,
            Err(e) => {
                self.error_msg = Some(format!("Invalid container folder: {e}"));
                return;
            }
        };
        match is_reparse_point(&folder) {
            Ok(true) => {
                self.error_msg = Some(format!(
                    "Refusing to open reparse point / symlink / junction: {}",
                    folder.display()
                ));
                return;
            }
            Err(e) => {
                self.error_msg = Some(format!("Failed to validate container folder: {e}"));
                return;
            }
            Ok(false) => {}
        }
        let explorer = match system_windows_dir() {
            Ok(win_dir) => win_dir.join("explorer.exe"),
            Err(e) => {
                self.error_msg = Some(format!("Failed to locate Windows directory: {e}"));
                return;
            }
        };
        match Command::new(explorer).arg(&folder).spawn() {
            Ok(_) => {
                self.status_msg = Some(
                    "Opened container folder. Warning: files launched from Explorer run OUTSIDE SafeBox."
                        .into(),
                );
            }
            Err(e) => {
                self.error_msg = Some(format!("Failed to open folder: {e}"));
            }
        }
    }
}

impl eframe::App for SafeBoxApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll_worker();
        self.poll_running(&ctx);
        self.handle_drops(&ctx);

        // Apply selected theme cleanly each frame.
        ctx.set_visuals(if self.dark_mode {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        });

        // Keyboard shortcuts when no text input is focused and no dialog is open.
        if !ctx.egui_wants_keyboard_input()
            && self.pending_delete.is_none()
            && self.pending_reset.is_none()
            && self.pending_inplace_prompt.is_none()
            && !self.is_busy()
            && let Some(sel_id) = self.selected_id.clone()
            && let Some(sel_meta) = self.containers.iter().find(|c| c.id == sel_id).cloned()
        {
            let run_key = ctx.input_mut(|i| i.consume_key(egui::Modifiers::CTRL, egui::Key::R));
            let stop_key = ctx.input_mut(|i| {
                i.consume_key(egui::Modifiers::CTRL | egui::Modifiers::SHIFT, egui::Key::S)
            });
            let del_key =
                ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Delete));
            if run_key && !self.running.contains_key(&sel_meta.id) {
                self.run_container(&sel_meta, false);
            } else if stop_key && self.running.contains_key(&sel_meta.id) {
                self.stop_container(&sel_meta.id);
            } else if del_key {
                self.pending_delete = Some(sel_meta);
            }
        }

        if !self.running.is_empty() || self.is_busy() {
            ctx.request_repaint_after(Duration::from_millis(200));
        }

        let is_hovering_files = ctx.input(|i| !i.raw.hovered_files.is_empty());
        let is_busy = self.is_busy();

        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading("SafeBox");
                ui.label(
                    egui::RichText::new("AppContainer Isolation (zero capabilities, no network)")
                        .weak(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let theme_label = if self.dark_mode { "Light" } else { "Dark" };
                    if ui
                        .small_button(theme_label)
                        .on_hover_text("Toggle light/dark theme")
                        .clicked()
                    {
                        self.dark_mode = !self.dark_mode;
                    }
                });
            });
            ui.separator();

            if self.self_elevated {
                egui::Frame::NONE
                    .fill(egui::Color32::from_rgb(78, 56, 18))
                    .inner_margin(8.0)
                    .corner_radius(4.0)
                    .show(ui, |ui| {
                        ui.colored_label(
                            egui::Color32::from_rgb(255, 224, 140),
                            "Warning: SafeBox is running elevated. Target programs are still forced into a non-admin, non-elevated Low-integrity AppContainer.",
                        );
                    });
                ui.add_space(6.0);
            }

            // Drag-and-drop zone + Browse buttons
            let drop_fill = if is_hovering_files {
                egui::Color32::from_rgb(38, 72, 112)
            } else {
                egui::Color32::from_rgb(34, 38, 46)
            };
            let drop_stroke = if is_hovering_files {
                egui::Stroke::new(2.0, egui::Color32::from_rgb(100, 175, 255))
            } else {
                egui::Stroke::new(1.0, egui::Color32::from_rgb(75, 82, 95))
            };
            egui::Frame::NONE
                .fill(drop_fill)
                .stroke(drop_stroke)
                .inner_margin(12.0)
                .corner_radius(6.0)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        let text = if is_hovering_files {
                            "Release to copy into a new isolated container"
                        } else {
                            "Drag and drop an .exe file or app folder here"
                        };
                        ui.label(egui::RichText::new(text).strong());
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(!is_busy, egui::Button::new("Add .exe..."))
                                .clicked()
                                && let Some(path) = rfd::FileDialog::new()
                                    .add_filter("Executable", &["exe"])
                                    .pick_file()
                            {
                                self.start_import(vec![path], &ctx);
                            }
                            if ui
                                .add_enabled(!is_busy, egui::Button::new("Add folder..."))
                                .clicked()
                                && let Some(path) = rfd::FileDialog::new().pick_folder()
                            {
                                self.start_import(vec![path], &ctx);
                            }
                            if ui
                                .add_enabled(!is_busy, egui::Button::new("Link Folder (RO)..."))
                                .on_hover_text(
                                    "Instant zero-copy mount (read-only) for large 12 GB+ apps and games",
                                )
                                .clicked()
                                && let Some(path) = rfd::FileDialog::new().pick_folder()
                            {
                                self.start_import_in_place(path, &ctx);
                            }
                        });
                        ui.add_space(2.0);
                        ui.label(
                            egui::RichText::new(
                                "Copy mode isolates files (≤ 2 GiB). Link Folder (RO) mounts large apps in-place read-only with 0 extra disk space.",
                            )
                            .small()
                            .weak(),
                        );
                    });
                });

            ui.add_space(8.0);

            if let Some(busy) = &self.busy_label {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(egui::RichText::new(busy).small().color(egui::Color32::from_rgb(140, 210, 255)));
                });
                ui.add_space(4.0);
            } else if let Some(err) = self.error_msg.clone() {
                egui::Frame::NONE
                    .fill(egui::Color32::from_rgb(82, 28, 28))
                    .inner_margin(8.0)
                    .corner_radius(4.0)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.colored_label(egui::Color32::from_rgb(255, 180, 180), &err);
                            if ui.small_button("Dismiss").clicked() {
                                self.error_msg = None;
                            }
                        });
                    });
                ui.add_space(6.0);
            } else if let Some(msg) = &self.status_msg {
                ui.label(
                    egui::RichText::new(msg)
                        .small()
                        .color(egui::Color32::from_rgb(155, 215, 165)),
                );
                ui.add_space(4.0);
            }

            // Main split view: container list + details
            ui.columns(2, |cols| {
                cols[0].group(|ui| {
                    ui.set_min_height(300.0);
                    ui.set_width(ui.available_width());
                    ui.label(egui::RichText::new("Containers").strong());
                    ui.add(
                        egui::TextEdit::singleline(&mut self.search_query)
                            .hint_text("Search containers...")
                            .desired_width(f32::INFINITY),
                    );
                    ui.separator();

                    let needle = self.search_query.trim().to_lowercase();
                    let filtered: Vec<&ContainerMeta> = self
                        .containers
                        .iter()
                        .filter(|c| {
                            needle.is_empty()
                                || c.name.to_lowercase().contains(&needle)
                                || c.id.contains(&needle)
                                || c.notes.to_lowercase().contains(&needle)
                        })
                        .collect();

                    if self.containers.is_empty() {
                        ui.label(egui::RichText::new("No containers yet.").weak());
                    } else if filtered.is_empty() {
                        ui.label(egui::RichText::new("No matching containers.").weak());
                    } else {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            for c in filtered {
                                let is_sel = self.selected_id.as_deref() == Some(c.id.as_str());
                                let is_run = self.running.contains_key(&c.id);
                                let mut badges = String::new();
                                if is_run {
                                    badges.push_str("[RUNNING] ");
                                }
                                if c.mode == ContainerMode::InPlaceReadOnly {
                                    badges.push_str("[RO] ");
                                }
                                if c.policy.allow_internet {
                                    badges.push_str("[NET] ");
                                }
                                if c.policy.allow_clipboard {
                                    badges.push_str("[CLIP] ");
                                }
                                let safe_name = sanitize_display_text(&c.name, 128);
                                let label = format!("{badges}{safe_name}");
                                if ui.selectable_label(is_sel, label).clicked() {
                                    self.selected_id = Some(c.id.clone());
                                }
                            }
                        });
                    }
                });

                cols[1].group(|ui| {
                    ui.set_min_height(300.0);
                    ui.set_width(ui.available_width());

                    let selected_idx = self
                        .selected_id
                        .as_ref()
                        .and_then(|id| self.containers.iter().position(|c| &c.id == id));

                    if let Some(idx) = selected_idx {
                        let mut meta = self.containers[idx].clone();
                        let is_running = self.running.contains_key(&meta.id);
                        ui.label(
                            egui::RichText::new(sanitize_display_text(&meta.name, 128)).heading(),
                        );
                        ui.separator();

                        ui.horizontal(|ui| {
                            ui.label("Name:");
                            let resp = ui.add_enabled(
                                !is_busy,
                                egui::TextEdit::singleline(&mut meta.name)
                                    .desired_width(f32::INFINITY),
                            );
                            if resp.changed() {
                                self.containers[idx].name = meta.name.clone();
                            }
                            if resp.lost_focus()
                                && let Err(e) = save_meta(&meta)
                            {
                                self.error_msg = Some(format!("Failed to save name: {e}"));
                            }
                        });
                        ui.horizontal(|ui| {
                            ui.label("Notes:");
                            let resp = ui.add_enabled(
                                !is_busy,
                                egui::TextEdit::singleline(&mut meta.notes)
                                    .hint_text("Optional notes")
                                    .desired_width(f32::INFINITY),
                            );
                            if resp.changed() {
                                self.containers[idx].notes = meta.notes.clone();
                            }
                            if resp.lost_focus()
                                && let Err(e) = save_meta(&meta)
                            {
                                self.error_msg = Some(format!("Failed to save notes: {e}"));
                            }
                        });

                        ui.label(format!("ID: {}", meta.id));
                        ui.label(format!(
                            "Mode: {}",
                            match meta.mode {
                                ContainerMode::Copy => "Isolated Copy",
                                ContainerMode::InPlaceReadOnly => "In-Place (Read-Only)",
                            }
                        ));
                        ui.label(format!("Profile: {}", meta.profile_name));
                        if meta.mode == ContainerMode::InPlaceReadOnly {
                            ui.label(format!("Source (RO): {}", meta.source_path));
                        }
                        if let Some((bytes, files)) = self.disk_usage.get(&meta.id) {
                            let disk_label = if meta.mode == ContainerMode::InPlaceReadOnly {
                                "Scratch"
                            } else {
                                "Disk"
                            };
                            ui.label(format!(
                                "{disk_label}: {} ({files} files)",
                                format_bytes(*bytes)
                            ));
                        }
                        if let (Some(ts), Some(code)) = (meta.last_run_unix, meta.last_exit_code) {
                            ui.label(format!("Last run: unix={ts} (exit {code})"));
                        }
                        if let Ok(folder) = meta.folder_path() {
                            ui.label(format!("Folder: {}", folder.display()));
                        }

                        ui.add_space(6.0);
                        let choices = self
                            .exe_choices
                            .get(&meta.id)
                            .cloned()
                            .unwrap_or_else(|| vec![meta.entry_exe.clone()]);
                        if choices.len() > 1 {
                            let mut changed = false;
                            ui.horizontal(|ui| {
                                ui.label("Entry .exe:");
                                egui::ComboBox::from_id_salt("entry_exe_combo")
                                    .selected_text(&meta.entry_exe)
                                    .show_ui(ui, |ui| {
                                        for exe in &choices {
                                            if ui
                                                .selectable_value(
                                                    &mut meta.entry_exe,
                                                    exe.clone(),
                                                    exe,
                                                )
                                                .clicked()
                                            {
                                                changed = true;
                                            }
                                        }
                                    });
                            });
                            if changed {
                                if let Err(e) = save_meta(&meta) {
                                    self.error_msg = Some(format!("Failed to save entry exe: {e}"));
                                } else {
                                    self.containers[idx].entry_exe = meta.entry_exe.clone();
                                }
                            }
                        } else {
                            ui.label(format!(
                                "Entry .exe: {}",
                                sanitize_display_text(&meta.entry_exe, 260)
                            ));
                        }

                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ui.label("Args:");
                            let resp = ui.add_enabled(
                                !is_running && !is_busy,
                                egui::TextEdit::singleline(&mut meta.args)
                                    .hint_text("Optional command-line args"),
                            );
                            if resp.changed() {
                                self.containers[idx].args = meta.args.clone();
                            }
                            if resp.lost_focus()
                                && let Err(e) = save_meta(&meta)
                            {
                                self.error_msg = Some(format!("Failed to save args: {e}"));
                            }
                        });

                        ui.add_space(6.0);
                        ui.checkbox(
                            &mut self.capture_output,
                            "Capture stdout/stderr in Output panel (for console tools)",
                        );

                        egui::CollapsingHeader::new("Sandbox Policy")
                            .default_open(meta.policy.allow_internet || meta.policy.allow_clipboard)
                            .show(ui, |ui| {
                                let mut policy_changed = false;
                                ui.add_enabled_ui(!is_running && !is_busy, |ui| {
                                    let net_enabled = meta.policy.allow_internet;
                                    if ui
                                        .checkbox(
                                            &mut meta.policy.allow_internet,
                                            egui::RichText::new(
                                                "Allow outbound internet (internetClient, S-1-15-3-1)",
                                            )
                                            .color(if net_enabled {
                                                egui::Color32::from_rgb(255, 190, 100)
                                            } else {
                                                ui.visuals().text_color()
                                            }),
                                        )
                                        .changed()
                                    {
                                        policy_changed = true;
                                    }
                                    let clip_enabled = meta.policy.allow_clipboard;
                                    if ui
                                        .checkbox(
                                            &mut meta.policy.allow_clipboard,
                                            egui::RichText::new("Allow clipboard read/write")
                                                .color(if clip_enabled {
                                                    egui::Color32::from_rgb(255, 190, 100)
                                                } else {
                                                    ui.visuals().text_color()
                                                }),
                                        )
                                        .changed()
                                    {
                                        policy_changed = true;
                                    }

                                    let mem_str = self
                                        .policy_memory_input
                                        .entry(meta.id.clone())
                                        .or_default();
                                    let procs_str = self
                                        .policy_procs_input
                                        .entry(meta.id.clone())
                                        .or_default();
                                    let timeout_str = self
                                        .policy_timeout_input
                                        .entry(meta.id.clone())
                                        .or_default();

                                    ui.horizontal(|ui| {
                                        ui.label("Max RAM (MiB):");
                                        ui.add(
                                            egui::TextEdit::singleline(mem_str)
                                                .desired_width(70.0)
                                                .hint_text("4096"),
                                        );
                                        ui.label("Max procs:");
                                        ui.add(
                                            egui::TextEdit::singleline(procs_str)
                                                .desired_width(50.0)
                                                .hint_text("64"),
                                        );
                                        ui.label("Timeout (s):");
                                        ui.add(
                                            egui::TextEdit::singleline(timeout_str)
                                                .desired_width(55.0)
                                                .hint_text("120"),
                                        );
                                    });
                                    ui.horizontal(|ui| {
                                        if ui.small_button("Game Preset (16 GiB / 128 procs)")
                                            .on_hover_text(
                                                "Raises RAM/process caps for large apps/games; keeps internet and clipboard blocked",
                                            )
                                            .clicked()
                                        {
                                            meta.policy.max_memory_mb = Some(GAME_PRESET_MEMORY_MB);
                                            meta.policy.max_processes = Some(GAME_PRESET_PROCESSES);
                                            *mem_str = GAME_PRESET_MEMORY_MB.to_string();
                                            *procs_str = GAME_PRESET_PROCESSES.to_string();
                                            policy_changed = true;
                                        }
                                        if ui.small_button("Save Limits").clicked() {
                                        let parse_opt_u32 = |raw: &str, name: &str| -> Result<Option<u32>, String> {
                                            let t = raw.trim();
                                            if t.is_empty() {
                                                Ok(None)
                                            } else {
                                                t.parse::<u32>()
                                                    .map(Some)
                                                    .map_err(|_| format!("Invalid {name}: '{t}'"))
                                            }
                                        };
                                        let parse_opt_u64 = |raw: &str, name: &str| -> Result<Option<u64>, String> {
                                            let t = raw.trim();
                                            if t.is_empty() {
                                                Ok(None)
                                            } else {
                                                t.parse::<u64>()
                                                    .map(Some)
                                                    .map_err(|_| format!("Invalid {name}: '{t}'"))
                                            }
                                        };
                                        match (
                                            parse_opt_u32(
                                                mem_str,
                                                &format!("RAM ({MIN_MEMORY_LIMIT_MB}..={MAX_MEMORY_LIMIT_MB})"),
                                            ),
                                            parse_opt_u32(
                                                procs_str,
                                                &format!("max procs ({MIN_PROCESS_LIMIT}..={MAX_PROCESS_LIMIT})"),
                                            ),
                                            parse_opt_u64(
                                                timeout_str,
                                                &format!("timeout ({MIN_TIMEOUT_SECS}..={MAX_TIMEOUT_SECS})"),
                                            ),
                                        ) {
                                            (Ok(mem), Ok(procs), Ok(timeout)) => {
                                                meta.policy.max_memory_mb = mem;
                                                meta.policy.max_processes = procs;
                                                meta.policy.timeout_secs = timeout;
                                                match validate_policy(&meta.policy) {
                                                    Ok(()) => policy_changed = true,
                                                    Err(e) => {
                                                        self.error_msg = Some(format!(
                                                            "Invalid policy: {e}"
                                                        ));
                                                    }
                                                }
                                            }
                                            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                                                self.error_msg = Some(e);
                                            }
                                        }
                                    }
                                    });
                                });
                                if policy_changed {
                                    if let Err(e) = save_meta(&meta) {
                                        self.error_msg =
                                            Some(format!("Failed to save policy: {e}"));
                                    } else {
                                        self.containers[idx].policy = meta.policy.clone();
                                        self.status_msg = Some("Saved container policy.".into());
                                    }
                                }
                            });

                        if let Some(info) = self.last_token_info.get(&meta.id) {
                            ui.add_space(6.0);
                            ui.label(
                                egui::RichText::new(info)
                                    .small()
                                    .color(egui::Color32::from_rgb(160, 200, 255)),
                            );
                        }

                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(!is_running && !is_busy, egui::Button::new("Run"))
                                .clicked()
                            {
                                if let Err(e) = save_meta(&meta) {
                                    self.error_msg =
                                        Some(format!("Failed to save container metadata: {e}"));
                                } else {
                                    self.run_container(&meta, false);
                                }
                            }
                            if ui
                                .add_enabled(!is_running && !is_busy, egui::Button::new("Run Once"))
                                .on_hover_text("Run and automatically delete container on exit")
                                .clicked()
                            {
                                if let Err(e) = save_meta(&meta) {
                                    self.error_msg =
                                        Some(format!("Failed to save container metadata: {e}"));
                                } else {
                                    self.run_container(&meta, true);
                                }
                            }
                            if ui
                                .add_enabled(is_running && !is_busy, egui::Button::new("Stop"))
                                .clicked()
                            {
                                self.stop_container(&meta.id);
                            }
                            if ui
                                .add_enabled(!is_busy, egui::Button::new("Open Folder"))
                                .clicked()
                            {
                                self.open_container_folder(&meta);
                            }
                            if ui
                                .add_enabled(!is_running && !is_busy, egui::Button::new("Reset"))
                                .on_hover_text(
                                    "Restore container folder from its original source path",
                                )
                                .clicked()
                            {
                                self.pending_reset = Some(meta.clone());
                            }
                            if ui
                                .add_enabled(!is_busy, egui::Button::new("Delete"))
                                .clicked()
                            {
                                self.pending_delete = Some(meta.clone());
                            }
                        });

                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(!is_running && !is_busy, egui::Button::new("Add File..."))
                                .clicked()
                                && let Some(src) = rfd::FileDialog::new().pick_file()
                            {
                                match import_extra_file(&meta.id, &src) {
                                    Ok(dst) => {
                                        self.status_msg = Some(format!(
                                            "Added file '{}' to container.",
                                            dst.file_name()
                                                .map(|n| sanitize_display_text(
                                                    &n.to_string_lossy(),
                                                    128
                                                ))
                                                .unwrap_or_default()
                                        ));
                                        self.refresh_containers();
                                    }
                                    Err(e) => {
                                        self.error_msg = Some(format!("Add file failed: {e}"));
                                    }
                                }
                            }
                            if ui
                                .add_enabled(
                                    !is_running && !is_busy,
                                    egui::Button::new("Export File..."),
                                )
                                .clicked()
                                && let Ok(folder) = meta.folder_path()
                                && let Some(src) =
                                    rfd::FileDialog::new().set_directory(&folder).pick_file()
                                && let Ok(rel) = src.strip_prefix(&folder)
                                && let Some(name) = src.file_name()
                                && let Some(dest) = rfd::FileDialog::new()
                                    .set_file_name(name.to_string_lossy().as_ref())
                                    .save_file()
                            {
                                match export_container_file(
                                    &meta.id,
                                    &rel.to_string_lossy(),
                                    &dest,
                                ) {
                                    Ok(()) => {
                                        self.status_msg = Some(format!(
                                            "Exported '{}' safely.",
                                            sanitize_display_text(&rel.to_string_lossy(), 200)
                                        ));
                                    }
                                    Err(e) => {
                                        self.error_msg = Some(format!("Export failed: {e}"));
                                    }
                                }
                            }
                        });

                        // Static PE inspection card (read-only from the container copy).
                        ui.add_space(6.0);
                        egui::CollapsingHeader::new("Inspect Executable")
                            .default_open(false)
                            .show(ui, |ui| {
                                if !self.exe_inspections.contains_key(&meta.id)
                                    && let Ok(exe_path) = meta.exe_path()
                                    && let Ok(info) = inspect_executable(&exe_path)
                                {
                                    self.exe_inspections.insert(meta.id.clone(), info);
                                }
                                if ui.small_button("Refresh").clicked()
                                    && let Ok(exe_path) = meta.exe_path()
                                {
                                    match inspect_executable(&exe_path) {
                                        Ok(info) => {
                                            self.exe_inspections.insert(meta.id.clone(), info);
                                        }
                                        Err(e) => {
                                            self.error_msg =
                                                Some(format!("Inspection failed: {e}"));
                                        }
                                    }
                                }
                                if let Some(info) = self.exe_inspections.get(&meta.id) {
                                    ui.label(format!("Size: {}", format_bytes(info.size_bytes)));
                                    ui.label(format!("Arch: {}", info.pe_arch));
                                    ui.label(format!("Subsystem: {}", info.pe_subsystem));
                                    ui.label(format!(
                                        "Signature: {}",
                                        if info.has_embedded_signature {
                                            "Embedded signature present (not verified)"
                                        } else {
                                            "No embedded signature"
                                        }
                                    ));
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            egui::RichText::new(format!("SHA-256: {}", info.sha256))
                                                .monospace()
                                                .small(),
                                        );
                                        if ui.small_button("Copy Hash").clicked() {
                                            ctx.copy_text(info.sha256.clone());
                                        }
                                    });
                                } else {
                                    ui.label(egui::RichText::new("Unable to inspect executable.").weak());
                                }
                            });

                        // Post-run file activity diff.
                        if let Some(diff) = self.activity_diffs.get(&meta.id) {
                            ui.add_space(6.0);
                            let summary = format!(
                                "File Changes (+{} ~{} -{})",
                                diff.created.len(),
                                diff.modified.len(),
                                diff.deleted.len()
                            );
                            egui::CollapsingHeader::new(summary)
                                .default_open(!diff.is_empty())
                                .show(ui, |ui| {
                                    if diff.is_empty() {
                                        ui.label(
                                            egui::RichText::new("No file changes detected.").weak(),
                                        );
                                    } else {
                                        egui::ScrollArea::vertical()
                                            .id_salt("diff_scroll")
                                            .max_height(120.0)
                                            .show(ui, |ui| {
                                                for f in &diff.created {
                                                    ui.colored_label(
                                                        egui::Color32::from_rgb(130, 220, 150),
                                                        format!(
                                                            "+ {} ({})",
                                                            sanitize_display_text(&f.path, 200),
                                                            format_bytes(f.size)
                                                        ),
                                                    );
                                                }
                                                for f in &diff.modified {
                                                    ui.colored_label(
                                                        egui::Color32::from_rgb(255, 210, 120),
                                                        format!(
                                                            "~ {} ({})",
                                                            sanitize_display_text(&f.path, 200),
                                                            format_bytes(f.size)
                                                        ),
                                                    );
                                                }
                                                for f in &diff.deleted {
                                                    ui.colored_label(
                                                        egui::Color32::from_rgb(255, 140, 140),
                                                        format!(
                                                            "- {} ({})",
                                                            sanitize_display_text(&f.path, 200),
                                                            format_bytes(f.size)
                                                        ),
                                                    );
                                                }
                                            });
                                    }
                                });
                        }

                        let has_log = self.output_logs.contains_key(&meta.id);
                        if has_log || self.capture_output {
                            ui.add_space(8.0);
                            let truncated = self.output_truncated.contains(&meta.id);
                            let header = if truncated {
                                "Output (truncated at 1 MiB)"
                            } else {
                                "Output"
                            };
                            egui::CollapsingHeader::new(header)
                                .default_open(has_log)
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        if ui.small_button("Copy").clicked()
                                            && let Some(text) = self.output_logs.get(&meta.id)
                                        {
                                            ctx.copy_text(text.clone());
                                        }
                                        if ui.small_button("Clear").clicked() {
                                            self.output_logs.remove(&meta.id);
                                            self.output_truncated.remove(&meta.id);
                                        }
                                    });
                                    let log_text = self
                                        .output_logs
                                        .get(&meta.id)
                                        .map(|s| s.as_str())
                                        .unwrap_or("No captured output yet.");
                                    egui::ScrollArea::vertical()
                                        .id_salt("output_scroll")
                                        .max_height(150.0)
                                        .stick_to_bottom(true)
                                        .show(ui, |ui| {
                                            ui.add(
                                                egui::Label::new(
                                                    egui::RichText::new(log_text).monospace().small(),
                                                )
                                                .selectable(true),
                                            );
                                        });
                                });
                        }
                    } else {
                        ui.label(egui::RichText::new("Select or add an app to begin.").weak());
                    }
                });
            });

            ui.add_space(8.0);
            ui.label(
                egui::RichText::new(
                    "Note: SafeBox reduces risk using Windows AppContainer isolation, but does not make malware safe. Shortcuts: Ctrl+R Run, Ctrl+Shift+S Stop, Del Delete.",
                )
                .small()
                .weak(),
            );
        });

        // Prompt when a dropped/picked folder exceeds Copy limits (offer instant In-Place RO).
        if let Some((folder, reason)) = self.pending_inplace_prompt.clone() {
            let mut close_dialog = false;
            let mut do_link = false;

            egui::Window::new("Folder Too Large to Copy")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .show(&ctx, |ui| {
                    ui.label(format!(
                        "'{}' cannot be copied into SafeBox:",
                        folder
                            .file_name()
                            .map(|n| sanitize_display_text(&n.to_string_lossy(), 128))
                            .unwrap_or_else(|| folder.display().to_string())
                    ));
                    ui.label(egui::RichText::new(&reason).small().weak());
                    ui.add_space(6.0);
                    ui.label(
                        "Link it in-place (Read-Only)? This takes milliseconds and uses 0 extra disk space. \
                         SafeBox adds a single read/execute AppContainer permission and removes it on delete.",
                    );
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            close_dialog = true;
                        }
                        if ui.button("Link In-Place (RO)").clicked() {
                            do_link = true;
                            close_dialog = true;
                        }
                    });
                });

            if do_link {
                self.start_import_in_place(folder, &ctx);
            }
            if close_dialog {
                self.pending_inplace_prompt = None;
            }
        }

        // Confirmation dialog for Reset
        if let Some(target) = self.pending_reset.clone() {
            let mut close_dialog = false;
            let mut do_reset = false;

            egui::Window::new("Confirm Reset")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .show(&ctx, |ui| {
                    let msg = if target.mode == ContainerMode::InPlaceReadOnly {
                        format!(
                            "Clear scratch folder data for '{}'?",
                            sanitize_display_text(&target.name, 128)
                        )
                    } else {
                        format!(
                            "Reset container '{}' to a clean copy?",
                            sanitize_display_text(&target.name, 128)
                        )
                    };
                    let detail = if target.mode == ContainerMode::InPlaceReadOnly {
                        format!(
                            "Removes temporary/writable data inside SafeBox's scratch folder.\nYour original folder is NOT modified:\n{}",
                            target.source_path
                        )
                    } else {
                        format!(
                            "Deletes all files inside the container and re-copies from:\n{}",
                            target.source_path
                        )
                    };
                    ui.label(msg);
                    ui.label(egui::RichText::new(detail).small().weak());
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            close_dialog = true;
                        }
                        if ui.button("Reset").clicked() {
                            do_reset = true;
                            close_dialog = true;
                        }
                    });
                });

            if do_reset {
                self.start_reset(target, &ctx);
            }
            if close_dialog {
                self.pending_reset = None;
            }
        }

        // Confirmation dialog for Delete
        if let Some(target) = self.pending_delete.clone() {
            let mut close_dialog = false;
            let mut do_delete = false;

            egui::Window::new("Confirm Delete")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .show(&ctx, |ui| {
                    ui.label(format!(
                        "Permanently delete container '{}'?",
                        sanitize_display_text(&target.name, 128)
                    ));
                    let detail = if target.mode == ContainerMode::InPlaceReadOnly {
                        "Stops any running process, revokes the AppContainer read-only ACE from the source folder (your source files are NOT deleted), removes its profile, and deletes SafeBox's scratch folder."
                    } else {
                        "This stops any running process, removes its AppContainer profile, and deletes its folder without following links or junctions."
                    };
                    ui.label(egui::RichText::new(detail).small().weak());
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            close_dialog = true;
                        }
                        if ui
                            .button(
                                egui::RichText::new("Delete")
                                    .color(egui::Color32::from_rgb(255, 110, 110)),
                            )
                            .clicked()
                        {
                            do_delete = true;
                            close_dialog = true;
                        }
                    });
                });

            if do_delete {
                self.start_delete(target, &ctx);
            }
            if close_dialog {
                self.pending_delete = None;
            }
        }
    }
}

fn show_fatal_error(msg: &str) {
    use safebox_core::appcontainer::to_wide_null;
    use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
    use windows::core::PCWSTR;

    let text_w = to_wide_null(msg);
    let title_w = to_wide_null("SafeBox - Startup Error");
    unsafe {
        let _ = MessageBoxW(
            None,
            PCWSTR(text_w.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            MB_OK | MB_ICONERROR,
        );
    }
}

fn main() {
    let icon = egui::IconData {
        rgba: ICON_RGBA_64.to_vec(),
        width: 64,
        height: 64,
    };
    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Glow,
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([800.0, 560.0])
            .with_min_inner_size([620.0, 440.0])
            .with_drag_and_drop(true)
            .with_icon(icon),
        ..Default::default()
    };

    if let Err(err) = eframe::run_native(
        "SafeBox",
        options,
        Box::new(|cc| Ok(Box::new(SafeBoxApp::new(cc)))),
    ) {
        let msg = format!("SafeBox failed to start:\n\n{err}");
        eprintln!("{msg}");
        show_fatal_error(&msg);
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::split_args;

    #[test]
    fn splits_quoted_and_plain_args() {
        assert_eq!(split_args(""), Vec::<String>::new());
        assert_eq!(split_args("  --foo   bar "), vec!["--foo", "bar"]);
        assert_eq!(
            split_args(r#"--path "C:\My App\data.txt" "" baz"#),
            vec!["--path", r"C:\My App\data.txt", "", "baz"]
        );
        assert_eq!(split_args(r#""C:\dir\\" next"#), vec![r"C:\dir\", "next"]);
        assert_eq!(
            split_args(r#""say \"hi\"" end"#),
            vec![r#"say "hi""#, "end"]
        );
    }
}
