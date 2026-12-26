#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use eframe::egui;
use safebox_core::{
    ContainerMeta, LaunchOptions, RunningProcess, delete_container, find_executables, import_app,
    is_reparse_point, launch_container, list_containers_with_warnings, sanitize_display_text,
    save_meta, system_windows_dir, token::is_current_process_elevated,
};

const ICON_RGBA_64: &[u8] = include_bytes!("../../../assets/safebox_64.rgba");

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
    running: HashMap<String, RunningProcess>,
    last_token_info: HashMap<String, String>,
    exe_choices: HashMap<String, Vec<String>>,
    pending_delete: Option<ContainerMeta>,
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
            running: HashMap::new(),
            last_token_info: HashMap::new(),
            exe_choices: HashMap::new(),
            pending_delete: None,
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
                for c in &self.containers {
                    if let Ok(folder) = c.folder_path()
                        && let Ok(exes) = find_executables(&folder)
                    {
                        self.exe_choices.insert(c.id.clone(), exes);
                    }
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
                    self.status_msg =
                        Some(format!("Imported '{}' into isolated container.", meta.name));
                    self.selected_id = Some(meta.id.clone());
                    self.refresh_containers();
                }
                Err(e) => {
                    self.error_msg = Some(format!("Import failed for '{}': {e}", path.display()));
                }
            },
            WorkerResult::Delete { name, id, result } => match result {
                Ok(()) => {
                    self.last_token_info.remove(&id);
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
        }
    }

    fn poll_running(&mut self) {
        let finished: Vec<String> = self
            .running
            .iter()
            .filter_map(|(id, proc)| {
                if !proc.is_running() {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect();

        for id in finished {
            if let Some(proc) = self.running.remove(&id) {
                let code_str = match proc.wait() {
                    Ok(code) => format!("exit code {code}"),
                    Err(_) => "exited".to_string(),
                };
                // Dropping `proc` closes the Job Object handle (KILL_ON_JOB_CLOSE).
                drop(proc);
                self.status_msg = Some(format!(
                    "Container {} finished ({code_str}).",
                    &id[..id.len().min(8)]
                ));
            }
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

    fn run_container(&mut self, meta: &ContainerMeta) {
        if self.running.contains_key(&meta.id) || self.is_busy() {
            return;
        }
        self.error_msg = None;
        let opts = LaunchOptions {
            args: split_args(&meta.args),
            capture_output: false,
        };
        match launch_container(meta, &opts) {
            Ok(proc) => {
                let ts = &proc.token_status;
                self.last_token_info.insert(
                    meta.id.clone(),
                    format!(
                        "PID {} | AppContainer: {} | Elevated: {} | Integrity: 0x{:X} | Admin: {}",
                        proc.pid,
                        ts.is_app_container,
                        ts.is_elevated,
                        ts.integrity_rid,
                        ts.is_admin_member
                    ),
                );
                self.status_msg = Some(format!("Running '{}' (PID {}).", meta.name, proc.pid));
                self.running.insert(meta.id.clone(), proc);
            }
            Err(e) => {
                self.error_msg = Some(format!("Isolation failed — program NOT started: {e}"));
            }
        }
    }

    fn stop_container(&mut self, id: &str) {
        if let Some(proc) = self.running.remove(id) {
            self.error_msg = None;
            let res = proc.stop_and_wait(Duration::from_secs(3));
            drop(proc); // Closes Job Object handle (KILL_ON_JOB_CLOSE) and releases ContainerLock.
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
        self.poll_running();
        self.handle_drops(&ctx);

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
                        });
                        ui.add_space(2.0);
                        ui.label(
                            egui::RichText::new(
                                "Files are copied into their own container folder. Links/junctions are rejected.",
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
                    ui.separator();

                    if self.containers.is_empty() {
                        ui.label(egui::RichText::new("No containers yet.").weak());
                    } else {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            for c in &self.containers {
                                let is_sel = self.selected_id.as_deref() == Some(c.id.as_str());
                                let is_run = self.running.contains_key(&c.id);
                                let badge = if is_run { "[RUNNING] " } else { "" };
                                let safe_name = sanitize_display_text(&c.name, 128);
                                let label = format!("{badge}{safe_name}");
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

                        ui.label(format!("ID: {}", meta.id));
                        ui.label(format!("Profile: {}", meta.profile_name));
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

                        if let Some(info) = self.last_token_info.get(&meta.id) {
                            ui.add_space(6.0);
                            ui.label(
                                egui::RichText::new(info)
                                    .small()
                                    .color(egui::Color32::from_rgb(160, 200, 255)),
                            );
                        }

                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(!is_running && !is_busy, egui::Button::new("Run"))
                                .clicked()
                            {
                                if let Err(e) = save_meta(&meta) {
                                    self.error_msg =
                                        Some(format!("Failed to save container metadata: {e}"));
                                } else {
                                    self.run_container(&meta);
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
                                .add_enabled(!is_busy, egui::Button::new("Delete"))
                                .clicked()
                            {
                                self.pending_delete = Some(meta.clone());
                            }
                        });
                    } else {
                        ui.label(egui::RichText::new("Select or add an app to begin.").weak());
                    }
                });
            });

            ui.add_space(8.0);
            ui.label(
                egui::RichText::new(
                    "Note: SafeBox reduces risk using Windows AppContainer isolation, but does not make malware safe.",
                )
                .small()
                .weak(),
            );
        });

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
                    ui.label(
                        egui::RichText::new(
                            "This stops any running process, removes its AppContainer profile, and deletes its folder without following links or junctions.",
                        )
                        .small()
                        .weak(),
                    );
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
