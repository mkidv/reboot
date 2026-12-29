// SPDX-License-Identifier: MIT

//! Interactive `ratatui` TUI wizard for `reboot-installer`.
//!
//! Launches automatically when `reboot-installer` is invoked without arguments (or via `tui`).
//! Displays physical drives from `rimhost::devices::list_physical_drives()`, protects system
//! disks from accidental writes, supports both Clean Install and Non-Destructive ESP Update,
//! and streams live `BuildEvent` progress from a worker thread.

use std::io;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Gauge, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use reboot_installer::{RebootPayloads, install_to_io, resolve_efi_payload, update_existing_esp};
use rimgen::builder::BuildEvent;
use rimhost::devices::{PhysicalDriveInfo, RawDeviceRimIO, RawOpenOptions, list_physical_drives};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActionMode {
    CleanInstall,
    NonDestructiveUpdate,
}

impl ActionMode {
    fn label(self) -> &'static str {
        match self {
            Self::CleanInstall => "INSTALL (Clean GPT + FAT32 ESP + ExFAT ISOS)",
            Self::NonDestructiveUpdate => "UPDATE (Non-Destructive ESP In-Place)",
        }
    }

    fn toggle(self) -> Self {
        match self {
            Self::CleanInstall => Self::NonDestructiveUpdate,
            Self::NonDestructiveUpdate => Self::CleanInstall,
        }
    }
}

enum WorkerMsg {
    Progress { ratio: f64, label: String },
    Log(String),
    Done(Result<String, String>),
}

enum ModalState {
    None,
    Confirm,
    Running {
        ratio: f64,
        label: String,
        rx: Receiver<WorkerMsg>,
    },
}

struct App {
    drives: Vec<PhysicalDriveInfo>,
    list_state: ListState,
    mode: ActionMode,
    x64_payload: Option<(String, Vec<u8>)>,
    aa64_payload: Option<(String, Vec<u8>)>,
    status_line: String,
    modal: ModalState,
}

impl App {
    fn new() -> Self {
        let mut app = Self {
            drives: Vec::new(),
            list_state: ListState::default(),
            mode: ActionMode::CleanInstall,
            x64_payload: resolve_efi_payload(None, "x86_64-unknown-uefi")
                .ok()
                .flatten(),
            aa64_payload: resolve_efi_payload(None, "aarch64-unknown-uefi")
                .ok()
                .flatten(),
            status_line: String::from(
                "Ready. Select a target drive and press [Enter], or [M] to switch mode.",
            ),
            modal: ModalState::None,
        };
        app.refresh_drives();
        app
    }

    fn refresh_drives(&mut self) {
        match list_physical_drives() {
            Ok(drives) => {
                self.drives = drives;
                if self.drives.is_empty() {
                    self.list_state.select(None);
                } else {
                    // Prefer first non-system removable drive by default
                    let preferred = self
                        .drives
                        .iter()
                        .position(|d| !d.is_system_disk && d.is_removable)
                        .or_else(|| self.drives.iter().position(|d| !d.is_system_disk))
                        .unwrap_or(0);
                    self.list_state.select(Some(preferred));
                }
                self.status_line = format!(
                    "Detected {} physical drive(s) via native OS syscalls.",
                    self.drives.len()
                );
            }
            Err(e) => {
                self.status_line = format!("Drive scan error: {e}");
            }
        }
    }

    fn selected_drive(&self) -> Option<&PhysicalDriveInfo> {
        self.list_state.selected().and_then(|i| self.drives.get(i))
    }

    fn move_up(&mut self) {
        if self.drives.is_empty() {
            return;
        }
        let cur = self.list_state.selected().unwrap_or(0);
        self.list_state.select(Some(cur.saturating_sub(1)));
    }

    fn move_down(&mut self) {
        if self.drives.is_empty() {
            return;
        }
        let cur = self.list_state.selected().unwrap_or(0);
        let next = (cur + 1).min(self.drives.len() - 1);
        self.list_state.select(Some(next));
    }

    fn start_worker(&mut self) {
        let Some(drive) = self.selected_drive().cloned() else {
            self.status_line = String::from("No drive selected.");
            self.modal = ModalState::None;
            return;
        };
        if drive.is_system_disk {
            self.status_line = format!(
                "Blocked: '{}' is the active OS system disk.",
                drive.device_path
            );
            self.modal = ModalState::None;
            return;
        }

        let boot_x64 = self.x64_payload.as_ref().map(|(_, b)| b.clone());
        let boot_aa64 = self.aa64_payload.as_ref().map(|(_, b)| b.clone());
        if boot_x64.is_none() && boot_aa64.is_none() {
            self.status_line = String::from(
                "No EFI binaries found. Run `cargo build --release --target x86_64-unknown-uefi` first.",
            );
            self.modal = ModalState::None;
            return;
        }

        let payloads = RebootPayloads {
            boot_x64,
            boot_aa64,
            reboot_toml: None,
            iso_files: Vec::new(),
        };
        let mode = self.mode;
        let (tx, rx) = mpsc::channel::<WorkerMsg>();

        thread::spawn(move || {
            let _ = tx.send(WorkerMsg::Progress {
                ratio: 0.05,
                label: format!("Opening {} (locking volumes)...", drive.device_path),
            });

            let mut raw_io =
                match RawDeviceRimIO::open(&drive, RawOpenOptions::read_write_removable()) {
                    Ok(io) => io,
                    Err(e) => {
                        let _ = tx.send(WorkerMsg::Done(Err(format!("{e:#}"))));
                        return;
                    }
                };

            match mode {
                ActionMode::CleanInstall => {
                    let tx_ev = tx.clone();
                    let res = install_to_io(
                        &mut raw_io,
                        drive.size_bytes,
                        drive.sector_size,
                        &payloads,
                        move |ev| match ev {
                            BuildEvent::LayoutPlanned { total_sectors, .. } => {
                                let _ = tx_ev.send(WorkerMsg::Progress {
                                    ratio: 0.15,
                                    label: format!("Layout planned ({total_sectors} sectors)..."),
                                });
                            }
                            BuildEvent::GptWritten { .. } => {
                                let _ = tx_ev.send(WorkerMsg::Progress {
                                    ratio: 0.30,
                                    label: String::from("GPT partition table written..."),
                                });
                            }
                            BuildEvent::PartitionStart { index, total, name } => {
                                let ratio = 0.30
                                    + 0.55
                                        * ((index.saturating_sub(1)) as f64 / total.max(1) as f64);
                                let _ = tx_ev.send(WorkerMsg::Progress {
                                    ratio,
                                    label: format!(
                                        "Formatting partition {index}/{total}: {name}..."
                                    ),
                                });
                            }
                            BuildEvent::PartitionFormatted(rep) => {
                                let _ = tx_ev.send(WorkerMsg::Log(format!(
                                    "Formatted '{}' ({:?})",
                                    rep.name, rep.fs
                                )));
                            }
                            BuildEvent::PayloadProgress {
                                current_bytes,
                                total_bytes,
                            } => {
                                if total_bytes > 0 {
                                    let ratio =
                                        0.85 + 0.14 * (current_bytes as f64 / total_bytes as f64);
                                    let _ = tx_ev.send(WorkerMsg::Progress {
                                        ratio: ratio.min(0.99),
                                        label: format!(
                                            "Writing payloads ({current_bytes}/{total_bytes} B)..."
                                        ),
                                    });
                                }
                            }
                        },
                    );
                    match res {
                        Ok(rep) => {
                            let _ = tx.send(WorkerMsg::Done(Ok(format!(
                                "Reboot installed on '{}' ({} partitions, {:.2?})!",
                                drive.device_path,
                                rep.partitions.len(),
                                rep.total_duration
                            ))));
                        }
                        Err(e) => {
                            let _ = tx.send(WorkerMsg::Done(Err(format!("{e:#}"))));
                        }
                    }
                }
                ActionMode::NonDestructiveUpdate => {
                    let _ = tx.send(WorkerMsg::Progress {
                        ratio: 0.45,
                        label: String::from("Updating EFI binaries in-place on ESP..."),
                    });
                    match update_existing_esp(&mut raw_io, &payloads) {
                        Ok(rep) => {
                            let _ = tx.send(WorkerMsg::Done(Ok(format!(
                                "Updated ESP partition {} on '{}': {}",
                                rep.esp_partition_index,
                                drive.device_path,
                                rep.updated_files.join(", ")
                            ))));
                        }
                        Err(e) => {
                            let _ = tx.send(WorkerMsg::Done(Err(format!("{e:#}"))));
                        }
                    }
                }
            }
        });

        self.modal = ModalState::Running {
            ratio: 0.02,
            label: String::from("Starting operation..."),
            rx,
        };
    }

    fn poll_worker(&mut self) {
        let mut finished: Option<Result<String, String>> = None;
        if let ModalState::Running { ratio, label, rx } = &mut self.modal {
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    WorkerMsg::Progress { ratio: r, label: l } => {
                        *ratio = r.clamp(0.0, 1.0);
                        *label = l;
                    }
                    WorkerMsg::Log(msg) => {
                        self.status_line = msg;
                    }
                    WorkerMsg::Done(res) => {
                        finished = Some(res);
                        break;
                    }
                }
            }
        }
        if let Some(res) = finished {
            self.modal = ModalState::None;
            match res {
                Ok(msg) => {
                    self.status_line = format!("OK: {msg}");
                    self.refresh_drives();
                }
                Err(err) => {
                    self.status_line = format!("ERROR: {err}");
                }
            }
        }
    }
}

fn format_size(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes as f64 >= GIB {
        format!("{:.1} GiB", (bytes as f64) / GIB)
    } else {
        format!("{:.0} MiB", (bytes as f64) / MIB)
    }
}

fn centered_rect(percent_x: u16, height: u16, area: Rect) -> Rect {
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Fill(1),
            Constraint::Length(height),
            Constraint::Fill(1),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vert[1])[1]
}

fn draw_ui(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(6),
            Constraint::Length(3),
            Constraint::Length(2),
        ])
        .split(area);

    // Header
    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            concat!(" Reboot Installer v", env!("CARGO_PKG_VERSION"), " "),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("| Powered by "),
        Span::styled("RIM", Style::default().fg(Color::Green)),
        Span::raw(" | Pure OS Kernel Syscalls"),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan)),
    );
    frame.render_widget(header, chunks[0]);

    // Drives list
    let items: Vec<ListItem> = app
        .drives
        .iter()
        .map(|d| {
            let (tag, tag_color) = if d.is_system_disk {
                ("PROTECTED", Color::Red)
            } else if d.is_removable {
                ("REMOVABLE", Color::Green)
            } else {
                ("FIXED    ", Color::Yellow)
            };
            let mounts = if d.mountpoints.is_empty() {
                "-".to_string()
            } else {
                d.mountpoints.join(",")
            };
            ListItem::new(Line::from(vec![
                Span::styled(format!("[{tag}] "), Style::default().fg(tag_color)),
                Span::styled(
                    format!("{:<20} ", d.device_path),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!(
                    "{:>9}  {:>4}B  {:<6} {:<10} {}",
                    format_size(d.size_bytes),
                    d.sector_size,
                    d.bus_type,
                    mounts,
                    d.model
                )),
            ]))
        })
        .collect();

    let drives_list = List::new(items)
        .block(
            Block::default()
                .title(" Physical Drives (System Disks Protected) ")
                .borders(Borders::ALL),
        )
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(30, 58, 95))
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");
    frame.render_stateful_widget(drives_list, chunks[1], &mut app.list_state);

    // Mode & Payloads panel
    let x64_span = match &app.x64_payload {
        Some((src, _)) => Span::styled(format!("OK ({src})"), Style::default().fg(Color::Green)),
        None => Span::styled("not built", Style::default().fg(Color::DarkGray)),
    };
    let aa64_span = match &app.aa64_payload {
        Some((src, _)) => Span::styled(format!("OK ({src})"), Style::default().fg(Color::Green)),
        None => Span::styled("not built", Style::default().fg(Color::DarkGray)),
    };
    let mode_color = match app.mode {
        ActionMode::CleanInstall => Color::Yellow,
        ActionMode::NonDestructiveUpdate => Color::Cyan,
    };

    let info = Paragraph::new(vec![
        Line::from(vec![
            Span::raw(" Mode    : "),
            Span::styled(
                app.mode.label(),
                Style::default().fg(mode_color).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![Span::raw(" x86_64  : "), x64_span]),
        Line::from(vec![Span::raw(" aarch64 : "), aa64_span]),
    ])
    .block(
        Block::default()
            .title(" Operation & Dual-Arch EFI Payloads ")
            .borders(Borders::ALL),
    );
    frame.render_widget(info, chunks[2]);

    // Status bar
    let status = Paragraph::new(app.status_line.as_str())
        .wrap(Wrap { trim: true })
        .block(Block::default().title(" Status ").borders(Borders::ALL));
    frame.render_widget(status, chunks[3]);

    // Footer shortcuts
    let footer = Paragraph::new(
        " [Up/Down] Select Drive   [M] Toggle Install/Update   [R] Refresh   [Enter] Run   [Q/Esc] Quit",
    )
    .style(Style::default().fg(Color::DarkGray));
    frame.render_widget(footer, chunks[4]);

    // Modal overlay (Confirm or Running Progress)
    match &app.modal {
        ModalState::None => {}
        ModalState::Confirm => {
            let popup = centered_rect(72, 9, area);
            frame.render_widget(Clear, popup);
            let drive_desc = app
                .selected_drive()
                .map(|d| {
                    format!(
                        "{} ({}, {})",
                        d.device_path,
                        d.model,
                        format_size(d.size_bytes)
                    )
                })
                .unwrap_or_default();
            let (title, border_color, warning) = match app.mode {
                ActionMode::CleanInstall => (
                    " CONFIRM DESTRUCTIVE INSTALL ",
                    Color::Red,
                    "ALL DATA on this drive will be ERASED and replaced with GPT + FAT32 ESP + ExFAT ISOS.",
                ),
                ActionMode::NonDestructiveUpdate => (
                    " CONFIRM IN-PLACE ESP UPDATE ",
                    Color::Cyan,
                    "Reboot EFI binaries will be updated in-place on the ESP. ExFAT ISOS will NOT be touched.",
                ),
            };
            let modal_text = Paragraph::new(vec![
                Line::from(""),
                Line::from(Span::styled(
                    drive_desc,
                    Style::default().add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(warning),
                Line::from(""),
                Line::from(Span::styled(
                    "Press [Y] to confirm, or [N] / [Esc] to cancel.",
                    Style::default()
                        .fg(border_color)
                        .add_modifier(Modifier::BOLD),
                )),
            ])
            .alignment(Alignment::Center)
            .wrap(Wrap { trim: true })
            .block(
                Block::default()
                    .title(title)
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(border_color)),
            );
            frame.render_widget(modal_text, popup);
        }
        ModalState::Running { ratio, label, .. } => {
            let popup = centered_rect(70, 5, area);
            frame.render_widget(Clear, popup);
            let gauge = Gauge::default()
                .block(
                    Block::default()
                        .title(" Working... ")
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(Color::Cyan)),
                )
                .gauge_style(Style::default().fg(Color::Cyan).bg(Color::Rgb(30, 41, 59)))
                .ratio(*ratio)
                .label(label.as_str());
            frame.render_widget(gauge, popup);
        }
    }
}

/// Runs the interactive `ratatui` TUI wizard.
pub fn run_tui() -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new();
    let run_res = (|| -> Result<()> {
        loop {
            app.poll_worker();
            terminal.draw(|f| draw_ui(f, &mut app))?;

            if event::poll(Duration::from_millis(80))?
                && let Event::Key(key) = event::read()?
                && key.kind == KeyEventKind::Press
            {
                match app.modal {
                    ModalState::Running { .. } => {}
                    ModalState::Confirm => match key.code {
                        KeyCode::Char('y') | KeyCode::Char('Y') => app.start_worker(),
                        KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                            app.modal = ModalState::None;
                            app.status_line = String::from("Cancelled.");
                        }
                        _ => {}
                    },
                    ModalState::None => match key.code {
                        KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => break,
                        KeyCode::Up | KeyCode::Char('k') => app.move_up(),
                        KeyCode::Down | KeyCode::Char('j') => app.move_down(),
                        KeyCode::Char('m') | KeyCode::Char('M') => {
                            app.mode = app.mode.toggle();
                        }
                        KeyCode::Char('r') | KeyCode::Char('R') => app.refresh_drives(),
                        KeyCode::Enter => {
                            if let Some(d) = app.selected_drive() {
                                if d.is_system_disk {
                                    app.status_line = format!(
                                        "Protected: '{}' is the active OS system disk.",
                                        d.device_path
                                    );
                                } else {
                                    app.modal = ModalState::Confirm;
                                }
                            }
                        }
                        _ => {}
                    },
                }
            }
        }
        Ok(())
    })();

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    run_res
}
