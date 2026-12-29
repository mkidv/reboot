// SPDX-License-Identifier: MIT

#![no_main]
#![no_std]

extern crate alloc;

pub mod boot;
pub mod http_io;
pub mod nvram;
pub mod uefi_disk;
pub mod ui;

use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::Cell;

use reboot_core::arch::TargetArch;
use reboot_core::config::{RebootConfig, UiMode};
use reboot_core::entries::{
    BootEngine, BootEntry, EntrySource, EntryState, PayloadKind, sort_entries_for_display,
};
use uefi::prelude::*;
use uefi::println;
use uefi::runtime::ResetType;

use crate::uefi_disk::{UefiDiscoveredDisk, open_readonly_session};
use crate::ui::tui::MenuAction;

#[global_allocator]
static ALLOCATOR: uefi::allocator::Allocator = uefi::allocator::Allocator;

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("\n[REBOOT PANIC] {}", info);
    loop {
        uefi::boot::stall(core::time::Duration::from_secs(1));
    }
}

/// Attempts to load optional `/reboot.toml` or `/EFI/BOOT/reboot.toml` from discovered partitions.
fn load_reboot_config(disks: &[UefiDiscoveredDisk]) -> RebootConfig {
    let candidates = ["/reboot.toml", "/EFI/BOOT/reboot.toml", "/EFI/reboot.toml"];
    for disk in disks {
        for part in &disk.scan.partitions {
            if part.fs_identifier == "Raw / Unknown" || part.fs_identifier == "ISO9660" {
                continue;
            }
            let counter = Rc::new(Cell::new(0u64));
            let Ok(mut session) = open_readonly_session(disk.handle, counter) else {
                continue;
            };
            let Ok(mut vfs) = session.open_vfs_read(part.partition_selector) else {
                continue;
            };
            for path in candidates {
                if let Ok(bytes) = vfs.read_file(path)
                    && let Ok(text) = core::str::from_utf8(&bytes)
                {
                    return RebootConfig::parse_toml(text);
                }
            }
        }
    }
    RebootConfig::default()
}

fn collect_entries(disks: &[UefiDiscoveredDisk], config: &RebootConfig) -> Vec<BootEntry> {
    let mut entries = Vec::new();
    for disk in disks {
        entries.extend(disk.scan.entries.iter().cloned());
    }
    // Surface configured remote URLs as explicitly non-auto-booted entries
    let http_ready = http_io::firmware_supports_http();
    for url in &config.remote_urls {
        entries.push(BootEntry {
            label: url.clone(),
            source: EntrySource::Url { url: url.clone() },
            payload: PayloadKind::Iso,
            engine: if http_ready {
                BootEngine::ElToritoEfi
            } else {
                BootEngine::None
            },
            arch: Some(TargetArch::current()),
            state: if http_ready {
                EntryState::Experimental
            } else {
                EntryState::Unsupported("UEFI HTTP protocol unavailable")
            },
            fs_identifier: String::from("HTTP"),
        });
    }
    sort_entries_for_display(&mut entries);
    entries
}

#[entry]
fn main() -> Status {
    uefi::helpers::init().expect("Failed to initialize UEFI environment");

    let arch = TargetArch::current();
    let parent_handle = uefi::boot::image_handle();
    let secure_boot = nvram::query_secure_boot_status();

    let mut disks = uefi_disk::discover_all_disks(arch);
    let mut config = load_reboot_config(&disks);
    if config.default_entry.is_none() {
        config.default_entry = nvram::query_last_boot_label();
    }
    if !config.extra_iso_dirs.is_empty() {
        disks = uefi_disk::discover_all_disks_with_extra_dirs(arch, &config.extra_iso_dirs);
    }
    let mut entries = collect_entries(&disks, &config);
    let mut status_msg: Option<String> = None;
    if let Some(pending) = nvram::query_boot_once_pending() {
        let _ = nvram::clear_boot_once_pending();
        status_msg = Some(format!(
            "Auto-Rollback: previous Boot-Once '{}' did not confirm",
            pending
        ));
    }

    let mut use_gui = match config.ui_mode {
        UiMode::Tui => false,
        UiMode::Gui | UiMode::Auto => ui::gui::try_open_gop().is_some(),
    };

    loop {
        let action = if use_gui {
            match ui::gui::run_gop_menu(
                &disks,
                &entries,
                &config,
                arch,
                secure_boot,
                status_msg.as_deref(),
            ) {
                Some(a) => a,
                None => {
                    use_gui = false;
                    ui::tui::run_main_menu(
                        &disks,
                        &entries,
                        &config,
                        arch,
                        secure_boot,
                        status_msg.as_deref(),
                    )
                }
            }
        } else {
            ui::tui::run_main_menu(
                &disks,
                &entries,
                &config,
                arch,
                secure_boot,
                status_msg.as_deref(),
            )
        };

        match action {
            MenuAction::Launch {
                entry_index,
                extra_cmdline,
            } => {
                if let Some(entry) = entries.get(entry_index) {
                    let _ = nvram::save_last_boot_label(&entry.label);
                    println!(
                        "\n[*] Launching \"{}\" via {:?} ({})...",
                        entry.label, entry.engine, entry.fs_identifier
                    );
                    match boot::launch_entry(
                        entry,
                        &disks,
                        extra_cmdline.as_deref(),
                        parent_handle,
                        arch,
                    ) {
                        Ok(()) => return Status::SUCCESS,
                        Err(e) => {
                            status_msg = Some(format!("Launch failed: {}", e));
                        }
                    }
                }
            }
            MenuAction::OpenExplorer => {
                ui::explorer::run_explorer(&disks);
                status_msg = None;
            }
            MenuAction::OpenFirmware => {
                ui::firmware::run_firmware_panel(arch, secure_boot);
                status_msg = None;
            }
            MenuAction::ToggleUi => {
                use_gui = !use_gui;
                if use_gui && ui::gui::try_open_gop().is_none() {
                    use_gui = false;
                    status_msg = Some(String::from("GOP framebuffer unavailable; staying in TUI"));
                } else {
                    status_msg = None;
                }
            }
            MenuAction::RescanDisks => {
                if let Ok(handles) =
                    uefi::boot::locate_handle_buffer(uefi::boot::SearchType::AllHandles)
                {
                    for &h in handles.iter() {
                        let _ = uefi::boot::connect_controller(h, &[], None, true);
                    }
                }
                disks = uefi_disk::discover_all_disks(arch);
                config = load_reboot_config(&disks);
                if !config.extra_iso_dirs.is_empty() {
                    disks =
                        uefi_disk::discover_all_disks_with_extra_dirs(arch, &config.extra_iso_dirs);
                }
                entries = collect_entries(&disks, &config);
                status_msg = Some(format!(
                    "Rescanned: {} disk(s), {} entry(ies)",
                    disks.len(),
                    entries.len()
                ));
            }
            MenuAction::Reboot => {
                uefi::runtime::reset(ResetType::COLD, Status::SUCCESS, None);
            }
            MenuAction::Shutdown => {
                uefi::runtime::reset(ResetType::SHUTDOWN, Status::SUCCESS, None);
            }
        }
    }
}
