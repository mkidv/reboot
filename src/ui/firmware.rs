// SPDX-License-Identifier: MIT

//! Firmware & UEFI NVRAM panel (`F3`, Phase 4D).
//!
//! Displays Secure Boot status, `BootCurrent`, `BootNext`, and `BootOrder` entries,
//! and provides explicitly confirmed `BootNext` (Boot-Once) and `Reboot to UEFI Setup`.

use alloc::format;
use alloc::string::String;

use reboot_core::arch::TargetArch;
use uefi::proto::console::text::{Key, ScanCode};
use uefi::runtime::ResetType;
use uefi::{Status, boot, println, system};

use crate::nvram::{
    SecureBootStatus, list_boot_order_entries, move_boot_order_entry, query_boot_current,
    query_boot_next, request_boot_to_firmware_ui, set_boot_next, supports_boot_to_firmware_ui,
    toggle_boot_entry_active,
};

fn clear_screen() {
    let _ = system::with_stdout(|out| out.clear());
}

fn wait_for_key() -> Option<Key> {
    system::with_stdin(|stdin| {
        if let Ok(event) = stdin.wait_for_key_event() {
            let mut events = [event];
            let _ = boot::wait_for_event(&mut events);
        }
        stdin.read_key().ok().flatten()
    })
}

fn confirm_action(prompt: &str) -> bool {
    clear_screen();
    println!("============================================================");
    println!("  CONFIRMATION REQUIRED");
    println!("============================================================");
    println!("  {}", prompt);
    println!("------------------------------------------------------------");
    println!("  Press [Y] to confirm, any other key to cancel.");
    matches!(wait_for_key(), Some(Key::Printable(c)) if matches!(char::from(c), 'y' | 'Y'))
}

/// Interactive Firmware & UEFI NVRAM management panel (`F3`).
pub fn run_firmware_panel(arch: TargetArch, secure_boot: SecureBootStatus) {
    let mut selected = 0usize;
    let mut status_msg: Option<String> = None;

    loop {
        let entries = list_boot_order_entries();
        let boot_current = query_boot_current();
        let boot_next = query_boot_next();
        let fw_ui_supported = supports_boot_to_firmware_ui();

        if selected >= entries.len() && !entries.is_empty() {
            selected = entries.len() - 1;
        }

        clear_screen();
        println!("============================================================");
        println!(
            "  Firmware & UEFI NVRAM | {} | SecureBoot: {}",
            arch,
            secure_boot.as_str()
        );
        println!("============================================================");
        println!(
            "  BootCurrent: {:?} | BootNext (Boot-Once): {:?}",
            boot_current.map(|n| format!("Boot{:04X}", n)),
            boot_next.map(|n| format!("Boot{:04X}", n))
        );
        println!(
            "  UEFI Firmware Setup (OsIndications): {}",
            if fw_ui_supported { "Supported" } else { "Unsupported" }
        );
        println!("------------------------------------------------------------");

        if entries.is_empty() {
            println!("  <No BootOrder NVRAM entries found>");
        } else {
            for (idx, e) in entries.iter().enumerate().take(14) {
                let marker = if idx == selected { ">" } else { " " };
                let active_flag = if e.active { "ACT" } else { "OFF" };
                let cur_flag = if boot_current == Some(e.number) {
                    "*"
                } else {
                    " "
                };
                println!(
                    " {} {}Boot{:04X} [{}] {}",
                    marker, cur_flag, e.number, active_flag, e.description
                );
            }
        }

        if let Some(ref msg) = status_msg {
            println!("------------------------------------------------------------");
            println!("  Status: {}", msg);
        }

        println!("------------------------------------------------------------");
        #[cfg(feature = "provisioning")]
        println!(" [Up/Down] Select  [B] BootNext  [+/-] Reorder  [A] Active  [U] Setup  [I] Install");
        #[cfg(not(feature = "provisioning"))]
        println!(" [Up/Down] Select  [B] BootNext  [+/-] Reorder  [A] Active  [U] UEFI Setup");
        println!(" [F12] Reboot  [F10] Poweroff  [Esc/Q] Back to Menu");

        match wait_for_key() {
            Some(Key::Special(ScanCode::UP)) => selected = selected.saturating_sub(1),
            Some(Key::Special(ScanCode::DOWN)) => {
                if selected + 1 < entries.len() {
                    selected += 1;
                }
            }
            Some(Key::Special(ScanCode::ESCAPE)) => return,
            Some(Key::Special(ScanCode::FUNCTION_12)) => {
                uefi::runtime::reset(ResetType::COLD, Status::SUCCESS, None);
            }
            Some(Key::Special(ScanCode::FUNCTION_10)) => {
                uefi::runtime::reset(ResetType::SHUTDOWN, Status::SUCCESS, None);
            }
            Some(Key::Printable(c)) => match char::from(c) {
                'q' | 'Q' => return,
                'k' => selected = selected.saturating_sub(1),
                'j' => {
                    if selected + 1 < entries.len() {
                        selected += 1;
                    }
                }
                'b' | 'B' => {
                    if let Some(e) = entries.get(selected) {
                        let prompt = format!(
                            "Set BootNext (Boot-Once) to Boot{:04X} ({})?",
                            e.number, e.description
                        );
                        if confirm_action(&prompt) {
                            match set_boot_next(e.number) {
                                Ok(()) => {
                                    status_msg = Some(format!(
                                        "BootNext set to Boot{:04X}. Press [F12] to reboot into it.",
                                        e.number
                                    ));
                                }
                                Err(err) => {
                                    status_msg = Some(format!("Failed to set BootNext: {:?}", err));
                                }
                            }
                        }
                    }
                }
                '+' | '=' => {
                    if let Some(e) = entries.get(selected) {
                        let prompt = format!(
                            "Move Boot{:04X} ({}) UP in UEFI BootOrder?",
                            e.number, e.description
                        );
                        if confirm_action(&prompt) {
                            match move_boot_order_entry(e.number, true) {
                                Ok(true) => {
                                    selected = selected.saturating_sub(1);
                                    status_msg = Some(format!(
                                        "Moved Boot{:04X} up in BootOrder.",
                                        e.number
                                    ));
                                }
                                Ok(false) => {
                                    status_msg = Some(String::from("Already at top of BootOrder."));
                                }
                                Err(err) => {
                                    status_msg =
                                        Some(format!("Failed to reorder BootOrder: {:?}", err));
                                }
                            }
                        }
                    }
                }
                '-' => {
                    if let Some(e) = entries.get(selected) {
                        let prompt = format!(
                            "Move Boot{:04X} ({}) DOWN in UEFI BootOrder?",
                            e.number, e.description
                        );
                        if confirm_action(&prompt) {
                            match move_boot_order_entry(e.number, false) {
                                Ok(true) => {
                                    if selected + 1 < entries.len() {
                                        selected += 1;
                                    }
                                    status_msg = Some(format!(
                                        "Moved Boot{:04X} down in BootOrder.",
                                        e.number
                                    ));
                                }
                                Ok(false) => {
                                    status_msg =
                                        Some(String::from("Already at bottom of BootOrder."));
                                }
                                Err(err) => {
                                    status_msg =
                                        Some(format!("Failed to reorder BootOrder: {:?}", err));
                                }
                            }
                        }
                    }
                }
                'a' | 'A' => {
                    if let Some(e) = entries.get(selected) {
                        let action_str = if e.active { "DISABLE" } else { "ENABLE" };
                        let prompt = format!(
                            "{} UEFI boot entry Boot{:04X} ({})?",
                            action_str, e.number, e.description
                        );
                        if confirm_action(&prompt) {
                            match toggle_boot_entry_active(e.number) {
                                Ok(now_active) => {
                                    status_msg = Some(format!(
                                        "Boot{:04X} is now {}.",
                                        e.number,
                                        if now_active { "ACTIVE" } else { "DISABLED" }
                                    ));
                                }
                                Err(err) => {
                                    status_msg = Some(format!(
                                        "Failed to toggle Boot{:04X}: {:?}",
                                        e.number, err
                                    ));
                                }
                            }
                        }
                    }
                }
                #[cfg(feature = "provisioning")]
                'i' | 'I' => {
                    status_msg = Some(run_self_install_wizard(arch));
                }
                'u' | 'U' => {
                    if !fw_ui_supported {
                        status_msg = Some(String::from(
                            "Firmware does not advertise OsIndications Boot-to-FW-UI",
                        ));
                    } else if confirm_action(
                        "Set OsIndications and immediately reboot into UEFI Firmware Setup?",
                    ) {
                        match request_boot_to_firmware_ui() {
                            Ok(()) => {
                                uefi::runtime::reset(ResetType::COLD, Status::SUCCESS, None);
                            }
                            Err(err) => {
                                status_msg =
                                    Some(format!("Failed to set OsIndications: {:?}", err));
                            }
                        }
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
}

/// Interactive self-install wizard (`--features provisioning`) powered by `rimgen 0.12.0`.
///
/// Explicitly excludes the active boot disk (`LoadedImage::device()`), rejects read-only
/// or < 128 MiB targets, and requires double confirmation before writing GPT + FAT32 ESP + ExFAT.
#[cfg(feature = "provisioning")]
fn run_self_install_wizard(arch: TargetArch) -> String {
    use alloc::vec;
    use alloc::vec::Vec;
    use rimfs::core::resolver::{FileAttributes, FsNode};
    use rimgen::builder::build_on_io;
    use rimgen::guid::{GuidGenerator, SeededGuidGenerator};
    use rimgen::layout::{Filesystem, Layout, Partition, PartitionKind};
    use rimio::UefiRimIO;
    use uefi::proto::loaded_image::LoadedImage;
    use uefi::proto::media::block::BlockIO;
    use uefi::proto::media::file::{File, FileAttribute, FileInfo, FileMode};
    use uefi::proto::media::fs::SimpleFileSystem;

    // 1. Identify our own active boot device handle so we NEVER overwrite it
    let my_device = boot::open_protocol_exclusive::<LoadedImage>(boot::image_handle())
        .ok()
        .and_then(|li| li.device());

    // 2. Read our own BOOTX64.EFI / BOOTAA64.EFI binary from the active ESP
    let self_efi_bytes = (|| -> Option<Vec<u8>> {
        let dev = my_device?;
        let mut sfs = boot::open_protocol_exclusive::<SimpleFileSystem>(dev).ok()?;
        let mut root = sfs.open_volume().ok()?;
        let path_str = match arch {
            TargetArch::X86_64 => "\\EFI\\BOOT\\BOOTX64.EFI",
            TargetArch::Aarch64 => "\\EFI\\BOOT\\BOOTAA64.EFI",
        };
        let c16_path = uefi::CString16::try_from(path_str).ok()?;
        let mut file = root
            .open(&c16_path, FileMode::Read, FileAttribute::empty())
            .ok()?
            .into_regular_file()?;
        let info = file.get_boxed_info::<FileInfo>().ok()?;
        let mut buf = vec![0u8; info.file_size() as usize];
        let _ = file.read(&mut buf).ok()?;
        Some(buf)
    })();

    let Some(self_efi_bytes) = self_efi_bytes else {
        return String::from("Self-install aborted: unable to read active REBOOT EFI binary");
    };

    // 3. Enumerate candidate physical writable drives >= 128 MiB (excluding active device)
    let Ok(handles) = boot::find_handles::<BlockIO>() else {
        return String::from("No BlockIO handles found");
    };

    let mut candidates: Vec<(uefi::Handle, u64, u32)> = Vec::new();
    for h in handles {
        if Some(h) == my_device {
            continue;
        }
        let Ok(blk) = boot::open_protocol_exclusive::<BlockIO>(h) else {
            continue;
        };
        let m = blk.media();
        if m.is_logical_partition() || m.is_read_only() || !m.is_media_present() {
            continue;
        }
        let bs = m.block_size();
        let total_bytes = m.last_block().saturating_add(1).saturating_mul(bs as u64);
        if total_bytes >= 128 * 1024 * 1024 {
            candidates.push((h, total_bytes, bs));
        }
    }

    if candidates.is_empty() {
        return String::from("No eligible target drive (>= 128 MiB, writable, non-active) found");
    }

    let mut sel = 0usize;
    loop {
        clear_screen();
        println!("============================================================");
        println!("  Install REBOOT to Drive (rimgen 0.12.0 -- DESTRUCTIVE)");
        println!("============================================================");
        for (idx, (h, bytes, bs)) in candidates.iter().enumerate() {
            let marker = if idx == sel { ">" } else { " " };
            println!(
                " {} Target {}: {} MiB (sector {}B, handle {:?})",
                marker,
                idx,
                bytes / (1024 * 1024),
                bs,
                h
            );
        }
        println!("------------------------------------------------------------");
        println!(" [Up/Down] Select  [Enter] Provision Drive  [Esc] Cancel");

        match wait_for_key() {
            Some(Key::Special(ScanCode::UP)) => sel = sel.saturating_sub(1),
            Some(Key::Special(ScanCode::DOWN)) => {
                if sel + 1 < candidates.len() {
                    sel += 1;
                }
            }
            Some(Key::Special(ScanCode::ESCAPE)) => return String::from("Self-install cancelled"),
            Some(Key::Printable(c)) if matches!(char::from(c), '\r' | '\n') => {
                let (target_handle, total_bytes, bs) = candidates[sel];
                let msg = format!(
                    "ERASE ALL DATA on Target {} ({} MiB) and install REBOOT?",
                    sel,
                    total_bytes / (1024 * 1024)
                );
                if !confirm_action(&msg) {
                    return String::from("Self-install cancelled");
                }

                let Ok(target_blk) = boot::open_protocol_exclusive::<BlockIO>(target_handle) else {
                    return String::from("Failed to open exclusive BlockIO on target drive");
                };
                let mut io = UefiRimIO::new(target_blk);
                let mut guid_gen = SeededGuidGenerator::new(0x5245_424F_4F54_2026);

                let esp_sectors: u64 = (64 * 1024 * 1024) / (bs as u64);
                let total_sectors = total_bytes / (bs as u64);
                let data_sectors = total_sectors.saturating_sub(esp_sectors + 8192);

                let esp_tree = FsNode::Container {
                    attr: FileAttributes::new_dir(),
                    children: vec![FsNode::Dir {
                        name: String::from("EFI"),
                        attr: FileAttributes::new_dir(),
                        children: vec![FsNode::Dir {
                            name: String::from("BOOT"),
                            attr: FileAttributes::new_dir(),
                            children: vec![FsNode::new_file(
                                arch.default_boot_filename(),
                                self_efi_bytes,
                            )],
                        }],
                    }],
                };
                let data_tree = FsNode::Container {
                    attr: FileAttributes::new_dir(),
                    children: vec![FsNode::Dir {
                        name: String::from("ISO"),
                        attr: FileAttributes::new_dir(),
                        children: vec![],
                    }],
                };

                let esp = Partition::new(
                    "REBOOT_ESP",
                    PartitionKind::Esp,
                    Filesystem::Fat32,
                    esp_sectors,
                    guid_gen.generate_guid(),
                )
                .with_bootable(true)
                .with_label("REBOOT")
                .with_root(esp_tree);

                let data = Partition::new(
                    "ISO_DATA",
                    PartitionKind::Data,
                    Filesystem::ExFat,
                    data_sectors,
                    guid_gen.generate_guid(),
                )
                .with_label("ISOS")
                .with_root(data_tree);

                let mut layout = Layout::new(guid_gen.generate_guid())
                    .add_partition(esp)
                    .add_partition(data);
                layout.total_disk_sectors = Some(total_sectors);

                clear_screen();
                println!("Synthesizing GPT + FAT32 ESP + ExFAT ISO_DATA via rimgen...");
                match build_on_io(&mut layout, &mut io) {
                    Ok(rep) => {
                        return format!(
                            "REBOOT installed! ({} partitions provisioned)",
                            rep.partitions.len()
                        );
                    }
                    Err(e) => {
                        return format!("Provisioning failed: {:?}", e);
                    }
                }
            }
            _ => {}
        }
    }
}
