// SPDX-License-Identifier: MIT

//! Interactive console/serial TUI menu (Phase 3).
//!
//! Works identically on local UEFI consoles and headless serial consoles (QEMU `-nographic`),
//! with instant filter (`/`), temporary cmdline editing (`E`), hot-plug rescan (`R`),
//! RIM Explorer (`F2` / `X`), and configurable auto-boot countdown.

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};

use reboot_core::arch::TargetArch;
use reboot_core::config::RebootConfig;
use reboot_core::entries::{BootEntry, KernelGroupKey, build_display_rows};
use uefi::boot::{EventType, TimerTrigger, Tpl};
use uefi::proto::console::text::{Key, ScanCode};
use uefi::{boot, println, system};

use crate::nvram::SecureBootStatus;
use crate::uefi_disk::UefiDiscoveredDisk;

/// User action returned by the interactive TUI menu.
pub enum MenuAction {
    Launch {
        entry_index: usize,
        extra_cmdline: Option<String>,
    },
    OpenExplorer,
    OpenFirmware,
    RescanDisks,
    ToggleUi,
    Reboot,
    Shutdown,
}

/// Prints the Phase 1/3 discovery summary (used before menu or in non-interactive fallback).
pub fn print_discovery_report(disks: &[UefiDiscoveredDisk], arch: TargetArch) {
    println!("============================================================");
    println!("  Reboot -- Powered by RIM 0.12.0 (arch: {})", arch);
    println!("============================================================");
    println!("Discovered {} physical block device(s):", disks.len());

    let mut total_bytes_read = 0u64;
    for disk in disks {
        total_bytes_read = total_bytes_read.saturating_add(disk.bytes_read_during_scan);
        println!(
            "  [Disk {}] {} MiB | sector: {}B | scheme: {} | scan I/O: {} KiB",
            disk.scan.disk_index,
            disk.total_size_bytes / (1024 * 1024),
            disk.block_size,
            disk.scan.scheme,
            disk.bytes_read_during_scan / 1024
        );
    }

    println!(
        "Discovery complete (total firmware BlockIO read: {} KiB).",
        total_bytes_read / 1024
    );
}

fn clear_screen() {
    let _ = system::with_stdout(|out| out.clear());
}

/// Waits for either a keystroke or a 1-second timer tick (when `timeout_active` is true).
pub(crate) fn wait_for_key_or_tick(timeout_active: bool) -> Option<Key> {
    if !timeout_active {
        return system::with_stdin(|stdin| {
            if let Ok(event) = stdin.wait_for_key_event() {
                let mut events = [event];
                let _ = boot::wait_for_event(&mut events);
            }
            stdin.read_key().ok().flatten()
        });
    }

    system::with_stdin(|stdin| {
        let timer =
            unsafe { boot::create_event(EventType::TIMER, Tpl::APPLICATION, None, None) }.ok();
        if let Some(ref t) = timer {
            let _ = boot::set_timer(t, TimerTrigger::Relative(core::time::Duration::from_secs(1)));
        }
        if let (Ok(key_ev), Some(timer_ev)) = (stdin.wait_for_key_event(), timer) {
            let mut events = [key_ev, timer_ev];
            let _ = boot::wait_for_event(&mut events);
            let [_key_ev, timer_ev] = events;
            let _ = boot::close_event(timer_ev);
        }
        stdin.read_key().ok().flatten()
    })
}

fn edit_line_prompt(title: &str, initial: &str) -> Option<String> {
    let mut buf = initial.to_string();
    loop {
        clear_screen();
        println!("============================================================");
        println!("  {}", title);
        println!("============================================================");
        println!("  > {}_", buf);
        println!("------------------------------------------------------------");
        println!(" [Enter] Confirm  [Esc] Cancel  [Backspace] Delete");

        let key = wait_for_key_or_tick(false);
        match key {
            Some(Key::Special(ScanCode::ESCAPE)) => return None,
            Some(Key::Printable(c)) => match char::from(c) {
                '\r' | '\n' => return Some(buf),
                '\x08' => {
                    buf.pop();
                }
                ch if (' '..='~').contains(&ch) => buf.push(ch),
                _ => {}
            },
            _ => {}
        }
    }
}

/// Runs the interactive TUI menu loop and returns the chosen [`MenuAction`].
pub fn run_main_menu(
    disks: &[UefiDiscoveredDisk],
    entries: &[BootEntry],
    config: &RebootConfig,
    arch: TargetArch,
    secure_boot: SecureBootStatus,
    status_msg: Option<&str>,
) -> MenuAction {
    // Select default entry from config or first launchable entry
    let default_idx = config
        .default_entry
        .as_deref()
        .and_then(|needle| {
            let q = needle.to_ascii_lowercase();
            entries
                .iter()
                .position(|e| e.is_launchable() && e.label.to_ascii_lowercase().contains(&q))
        })
        .or_else(|| entries.iter().position(|e| e.is_launchable()))
        .unwrap_or(0);

    let mut selected_filtered = default_idx;
    let mut filter = String::new();
    let mut filter_mode = false;
    let mut expanded_groups: BTreeSet<KernelGroupKey> = BTreeSet::new();
    let mut extra_cmdline = config.extra_cmdline.clone();
    let mut remaining_secs = if entries.get(default_idx).is_some_and(|e| e.is_launchable()) {
        config.timeout_seconds
    } else {
        None
    };

    // Instant auto-boot if timeout_seconds == Some(0) and no error status
    if remaining_secs == Some(0) && status_msg.is_none() {
        return MenuAction::Launch {
            entry_index: default_idx,
            extra_cmdline,
        };
    }

    let total_scan_kib: u64 = disks
        .iter()
        .map(|d| d.bytes_read_during_scan)
        .sum::<u64>()
        / 1024;

    loop {
        let rows = build_display_rows(entries, &filter, &expanded_groups);

        if selected_filtered >= rows.len() && !rows.is_empty() {
            selected_filtered = rows.len() - 1;
        }

        clear_screen();
        println!("============================================================");
        println!(
            "  Reboot (RIM 0.12) | {} | SecureBoot: {} | {} disk(s) ({} KiB)",
            arch,
            secure_boot.as_str(),
            disks.len(),
            total_scan_kib
        );
        println!("============================================================");

        if filter_mode || !filter.is_empty() {
            let cursor = if filter_mode { "_" } else { "" };
            println!("  Filter: /{}{}  ({} match)", filter, cursor, rows.len());
            println!("------------------------------------------------------------");
        }

        if rows.is_empty() {
            println!("  <no matching boot entries -- press F2/X for RIM Explorer>");
        } else {
            for (vis_idx, row) in rows.iter().enumerate().take(14) {
                let e = &entries[row.entry_index];
                let marker = if vis_idx == selected_filtered { ">" } else { " " };
                let launch_tag = if e.is_launchable() { "BOOT" } else { "EXPL" };
                if row.is_group_child {
                    println!(
                        " {}   |- {:<6} {:<4} {}",
                        marker, e.fs_identifier, launch_tag, e.label
                    );
                } else if row.hidden_siblings > 0 {
                    let fold = if row.is_expanded { "[-]" } else { "[+]" };
                    println!(
                        " {} [{}] {:<6} {:<4} {} {} ({} more ->)",
                        marker,
                        e.category().badge(),
                        e.fs_identifier,
                        launch_tag,
                        e.label,
                        fold,
                        row.hidden_siblings
                    );
                } else {
                    println!(
                        " {} [{}] {:<6} {:<4} {}",
                        marker,
                        e.category().badge(),
                        e.fs_identifier,
                        launch_tag,
                        e.label
                    );
                }
            }
        }

        if let Some(ref extra) = extra_cmdline {
            println!("------------------------------------------------------------");
            println!("  Extra cmdline: {}", extra);
        }
        if let Some(msg) = status_msg {
            println!("------------------------------------------------------------");
            println!("  Status: {}", msg);
        }

        println!("------------------------------------------------------------");
        if let Some(secs) = remaining_secs {
            println!(
                "  Auto-booting default entry in {}s... (press any key to cancel)",
                secs
            );
        }
        println!(" [Up/Down] Move  [Enter] Boot  [/] Filter  [E] Cmdline  [T] GUI");
        println!(" [F2/X] RIM Explorer  [F3/F] Firmware/NVRAM  [R] Rescan  [F12] Reboot");

        match wait_for_key_or_tick(remaining_secs.is_some()) {
            None => {
                // Timer tick elapsed without keypress
                if let Some(secs) = remaining_secs {
                    if secs <= 1 {
                        let target = rows
                            .get(selected_filtered)
                            .map(|r| r.entry_index)
                            .unwrap_or(default_idx);
                        return MenuAction::Launch {
                            entry_index: target,
                            extra_cmdline,
                        };
                    }
                    remaining_secs = Some(secs - 1);
                }
            }
            Some(key) => {
                // Any keypress cancels countdown immediately
                remaining_secs = None;

                if filter_mode {
                    match key {
                        Key::Special(ScanCode::ESCAPE) => {
                            filter.clear();
                            filter_mode = false;
                            selected_filtered = 0;
                        }
                        Key::Printable(c) => match char::from(c) {
                            '\r' | '\n' => filter_mode = false,
                            '\x08' => {
                                filter.pop();
                                selected_filtered = 0;
                            }
                            ch if (' '..='~').contains(&ch) => {
                                filter.push(ch);
                                selected_filtered = 0;
                            }
                            _ => {}
                        },
                        _ => {}
                    }
                    continue;
                }

                match key {
                    Key::Special(ScanCode::UP) => {
                        selected_filtered = selected_filtered.saturating_sub(1);
                    }
                    Key::Special(ScanCode::DOWN) => {
                        if selected_filtered + 1 < rows.len() {
                            selected_filtered += 1;
                        }
                    }
                    Key::Special(ScanCode::RIGHT) => {
                        if let Some(row) = rows.get(selected_filtered)
                            && let Some(key) = row.group_key
                        {
                            expanded_groups.insert(key);
                        }
                    }
                    Key::Special(ScanCode::LEFT) => {
                        if let Some(row) = rows.get(selected_filtered)
                            && let Some(key) = row.group_key
                        {
                            expanded_groups.remove(&key);
                        }
                    }
                    Key::Special(ScanCode::FUNCTION_2) => return MenuAction::OpenExplorer,
                    Key::Special(ScanCode::FUNCTION_3) => return MenuAction::OpenFirmware,
                    Key::Special(ScanCode::FUNCTION_10) => return MenuAction::Shutdown,
                    Key::Special(ScanCode::FUNCTION_12) => return MenuAction::Reboot,
                    Key::Printable(c) => match char::from(c) {
                        'k' => selected_filtered = selected_filtered.saturating_sub(1),
                        'j' => {
                            if selected_filtered + 1 < rows.len() {
                                selected_filtered += 1;
                            }
                        }
                        '/' => {
                            filter_mode = true;
                            selected_filtered = 0;
                        }
                        't' | 'T' => return MenuAction::ToggleUi,
                        'x' | 'X' => return MenuAction::OpenExplorer,
                        'f' | 'F' => return MenuAction::OpenFirmware,
                        'r' | 'R' => return MenuAction::RescanDisks,
                        'e' | 'E' => {
                            let current = extra_cmdline.as_deref().unwrap_or("");
                            if let Some(updated) =
                                edit_line_prompt("Extra Linux Kernel Cmdline", current)
                            {
                                let trimmed = updated.trim();
                                extra_cmdline = if trimmed.is_empty() {
                                    None
                                } else {
                                    Some(trimmed.to_string())
                                };
                            }
                        }
                        '\r' | '\n' => {
                            if let Some(row) = rows.get(selected_filtered) {
                                let entry_index = row.entry_index;
                                if entries[entry_index].is_launchable() {
                                    return MenuAction::Launch {
                                        entry_index,
                                        extra_cmdline,
                                    };
                                } else {
                                    return MenuAction::OpenExplorer;
                                }
                            }
                        }
                        _ => {}
                    },
                    _ => {}
                }
            }
        }
    }
}
