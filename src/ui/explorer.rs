// SPDX-License-Identifier: MIT

//! Interactive read-only RIM Explorer (Phase 3).
//!
//! Lets users browse FAT12/16/32, ExFAT, EXT2/3/4, NTFS, ISO9660, ZIP, and TAR volumes,
//! open nested containers/archives recursively (`.iso`, `.img`, `.vhd`, `.qcow2`, `.vdi`, `.vmdk`,
//! `.tar`, `.zip`) without extraction, and inspect files via bounded 4 KiB windows.

use alloc::format;
use alloc::rc::Rc;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::Cell;

use reboot_core::rescue::{
    DEFAULT_REBOOT_SANDBOX_MAX_BYTES, MAX_EXPLORER_NESTING_DEPTH, check_partition_readonly,
    copy_between_sessions_verified, format_size_human, format_window_preview,
    is_explorable_container, join_explorer_path, list_dir_entries, open_nested_image_session,
    parent_explorer_path, read_file_window,
};
use rimdisk::DiskSession;
use rimfs::core::vfs::{FsVfs, OverwritePolicy};
use uefi::proto::console::text::{Key, ScanCode};
use uefi::{boot, println, system};

use crate::uefi_disk::{UefiDiscoveredDisk, open_readonly_session, open_sandbox_session};

const VIEWER_WINDOW_BYTES: usize = 4096;
const PAGE_ROWS: usize = 16;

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

/// Entrypoint for the read-only RIM Explorer starting from the discovered disks/partitions list.
pub fn run_explorer(disks: &[UefiDiscoveredDisk]) {
    let mut flat_parts: Vec<(usize, Option<usize>, String)> = Vec::new();
    for disk in disks {
        for part in &disk.scan.partitions {
            let name = if part.name.is_empty() {
                "<unnamed>"
            } else {
                &part.name
            };
            let label = format!(
                "Disk {} Part {:?} | {:<10} | {:>9} | {}",
                disk.scan.disk_index,
                part.partition_selector,
                part.fs_identifier,
                format_size_human(part.size_bytes),
                name
            );
            flat_parts.push((disk.scan.disk_index, part.partition_selector, label));
        }
    }

    if flat_parts.is_empty() {
        clear_screen();
        println!("=== RIM Explorer (Read-Only) ===");
        println!("No partitions or volumes discovered.");
        println!("\nPress any key to return...");
        let _ = wait_for_key();
        return;
    }

    let mut selected = 0usize;
    loop {
        clear_screen();
        println!("============================================================");
        println!("  RIM Explorer (Read-Only) -- Select Disk / Partition");
        println!("============================================================");
        for (idx, (_, _, label)) in flat_parts.iter().enumerate() {
            let marker = if idx == selected { ">" } else { " " };
            println!(" {} {}", marker, label);
        }
        println!("------------------------------------------------------------");
        println!(" [Up/Down] Navigate  [Enter] Browse RO  [C] Check FS (fsck RO)");
        println!(" [S] Open CoW Sandbox (16 MiB RAM)  [Esc/Q] Back to Menu");

        match wait_for_key() {
            Some(Key::Special(ScanCode::UP)) => {
                selected = selected.saturating_sub(1);
            }
            Some(Key::Special(ScanCode::DOWN)) => {
                if selected + 1 < flat_parts.len() {
                    selected += 1;
                }
            }
            Some(Key::Special(ScanCode::ESCAPE)) => return,
            Some(Key::Printable(c)) => match char::from(c) {
                'q' | 'Q' => return,
                'k' => selected = selected.saturating_sub(1),
                'j' => {
                    if selected + 1 < flat_parts.len() {
                        selected += 1;
                    }
                }
                'c' | 'C' => {
                    let (disk_idx, selector, _) = &flat_parts[selected];
                    if let Some(disk) = disks.iter().find(|d| d.scan.disk_index == *disk_idx) {
                        run_partition_check(disk.handle, *disk_idx, *selector);
                    }
                }
                's' | 'S' => {
                    let (disk_idx, selector, _) = &flat_parts[selected];
                    if let Some(disk) = disks.iter().find(|d| d.scan.disk_index == *disk_idx) {
                        let counter = Rc::new(Cell::new(0u64));
                        if let Ok(mut session) = open_sandbox_session(
                            disk.handle,
                            counter,
                            DEFAULT_REBOOT_SANDBOX_MAX_BYTES,
                        ) {
                            let breadcrumb =
                                format!("SANDBOX Disk {} Part {:?}", disk_idx, selector);
                            let copy_ctx = CopySourceCtx {
                                disks,
                                src_disk_handle: disk.handle,
                                src_selector: *selector,
                            };
                            browse_session_partition(
                                &mut session,
                                *selector,
                                &breadcrumb,
                                0,
                                Some(&copy_ctx),
                            );
                            let _ = session.discard_sandbox();
                        }
                    }
                }
                '\r' | '\n' => {
                    let (disk_idx, selector, _) = &flat_parts[selected];
                    if let Some(disk) = disks.iter().find(|d| d.scan.disk_index == *disk_idx) {
                        let counter = Rc::new(Cell::new(0u64));
                        if let Ok(mut session) = open_readonly_session(disk.handle, counter) {
                            let breadcrumb = format!("Disk {} Part {:?}", disk_idx, selector);
                            let copy_ctx = CopySourceCtx {
                                disks,
                                src_disk_handle: disk.handle,
                                src_selector: *selector,
                            };
                            browse_session_partition(
                                &mut session,
                                *selector,
                                &breadcrumb,
                                0,
                                Some(&copy_ctx),
                            );
                        }
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
}

/// Runs a strictly read-only integrity check (`fsck`) via `DiskSession::check_partition`.
fn run_partition_check(disk_handle: uefi::Handle, disk_idx: usize, selector: Option<usize>) {
    clear_screen();
    println!("============================================================");
    println!(
        "  RIM Integrity Check (Read-Only) | Disk {} Part {:?}",
        disk_idx, selector
    );
    println!("============================================================");
    println!("  Running read-only filesystem verification...");

    let counter = Rc::new(Cell::new(0u64));
    match open_readonly_session(disk_handle, Rc::clone(&counter)) {
        Ok(mut session) => match check_partition_readonly(&mut session, selector) {
            Ok(summary) => {
                println!(
                    "  Result   : {}",
                    if summary.ok { "CLEAN (0 errors)" } else { "ISSUES DETECTED" }
                );
                println!(
                    "  Counts   : {} error(s), {} warning(s), {} info(s)",
                    summary.errors, summary.warnings, summary.infos
                );
                println!(
                    "  BlockIO  : {} KiB read (strictly read-only)",
                    counter.get() / 1024
                );
                if !summary.findings.is_empty() {
                    println!("------------------------------------------------------------");
                    for line in summary.findings.iter().take(14) {
                        println!("  {}", line);
                    }
                    if summary.findings.len() > 14 {
                        println!(
                            "  ... and {} more finding(s)",
                            summary.findings.len() - 14
                        );
                    }
                }
            }
            Err(e) => {
                println!("  Check failed: {:?}", e);
            }
        },
        Err(e) => {
            println!("  Unable to open disk session: {:?}", e);
        }
    }

    println!("------------------------------------------------------------");
    println!("  Press any key to return...");
    let _ = wait_for_key();
}

/// Context needed to trigger an inter-FS verified copy (`[Y]`) from a top-level partition.
struct CopySourceCtx<'a> {
    disks: &'a [UefiDiscoveredDisk],
    src_disk_handle: uefi::Handle,
    src_selector: Option<usize>,
}

/// Interactive destination picker & verified inter-FS copy into a bounded 16 MiB CoW Sandbox.
fn run_verified_copy_to_sandbox(ctx: &CopySourceCtx<'_>, src_path: &str) {
    let mut targets: Vec<(uefi::Handle, Option<usize>, String)> = Vec::new();
    for disk in ctx.disks {
        for part in &disk.scan.partitions {
            if matches!(
                part.fs_identifier.as_str(),
                "FAT12" | "FAT16" | "FAT32" | "ExFAT" | "EXT2" | "EXT3" | "EXT4" | "NTFS"
            ) {
                targets.push((
                    disk.handle,
                    part.partition_selector,
                    format!(
                        "Disk {} Part {:?} ({}) {}",
                        disk.scan.disk_index,
                        part.partition_selector,
                        part.fs_identifier,
                        format_size_human(part.size_bytes)
                    ),
                ));
            }
        }
    }

    if targets.is_empty() {
        clear_screen();
        println!("No writable/sandbox-capable destination partition available.");
        println!("Press any key to return...");
        let _ = wait_for_key();
        return;
    }

    let mut selected = 0usize;
    loop {
        clear_screen();
        println!("============================================================");
        println!("  Verified Copy to CoW Sandbox (16 MiB RAM, zero disk write)");
        println!("  Source: {}", src_path);
        println!("============================================================");
        for (idx, (_, _, label)) in targets.iter().enumerate() {
            let marker = if idx == selected { ">" } else { " " };
            println!(" {} {}", marker, label);
        }
        println!("------------------------------------------------------------");
        println!(" [Up/Down] Select Dest  [Enter] Copy & Verify  [Esc] Cancel");

        match wait_for_key() {
            Some(Key::Special(ScanCode::UP)) => selected = selected.saturating_sub(1),
            Some(Key::Special(ScanCode::DOWN)) => {
                if selected + 1 < targets.len() {
                    selected += 1;
                }
            }
            Some(Key::Special(ScanCode::ESCAPE)) => return,
            Some(Key::Printable(c)) if matches!(char::from(c), '\r' | '\n') => {
                let (dst_handle, dst_sel, ref dst_label) = targets[selected];
                clear_screen();
                println!("Copying \"{}\" -> {} (CoW Sandbox)...", src_path, dst_label);

                let src_counter = Rc::new(Cell::new(0u64));
                let dst_counter = Rc::new(Cell::new(0u64));
                let result = (|| {
                    let mut src_sess = open_readonly_session(ctx.src_disk_handle, src_counter)?;
                    let mut dst_sess = open_sandbox_session(
                        dst_handle,
                        dst_counter,
                        DEFAULT_REBOOT_SANDBOX_MAX_BYTES,
                    )?;
                    let res = copy_between_sessions_verified(
                        &mut src_sess,
                        ctx.src_selector,
                        src_path,
                        &mut dst_sess,
                        dst_sel,
                        "/",
                        OverwritePolicy::Replace,
                    )?;
                    let dirty = dst_sess.sandbox_dirty_bytes();
                    let _ = dst_sess.discard_sandbox();
                    Ok::<_, rimdisk::DiskError>((res, dirty))
                })();

                match result {
                    Ok((res, dirty)) => {
                        println!("  Status      : OK (verified={})", res.hash_verified);
                        println!("  Files copied: {}", res.report.files_copied);
                        println!(
                            "  Bytes copied: {}",
                            format_size_human(res.report.bytes_transferred)
                        );
                        if let (Some(sh), Some(dh)) = (res.src_hash, res.dst_hash) {
                            println!("  FNV-1a src  : 0x{:016X}", sh);
                            println!("  FNV-1a dst  : 0x{:016X}", dh);
                        }
                        println!(
                            "  Sandbox RAM : {} dirty (discarded; physical disk untouched)",
                            format_size_human(dirty as u64)
                        );
                    }
                    Err(e) => {
                        println!("  Copy failed : {:?}", e);
                    }
                }
                println!("\nPress any key to return...");
                let _ = wait_for_key();
                return;
            }
            _ => {}
        }
    }
}

/// Opens a partition directly inside a `DiskSession` and launches the VFS directory browser.
fn browse_session_partition(
    session: &mut DiskSession<'_>,
    partition: Option<usize>,
    breadcrumb: &str,
    depth: usize,
    copy_ctx: Option<&CopySourceCtx<'_>>,
) {
    let Ok(mut vfs) = session.open_vfs_read(partition) else {
        clear_screen();
        println!("=== RIM Explorer ===");
        println!("Unable to mount filesystem on {}", breadcrumb);
        println!("\nPress any key to go back...");
        let _ = wait_for_key();
        return;
    };

    let fs_id = vfs.identifier().to_string();
    let title = format!("{} ({})", breadcrumb, fs_id);
    browse_vfs(vfs.as_mut(), &title, depth, copy_ctx);
}

fn browse_vfs(
    vfs: &mut dyn FsVfs,
    title: &str,
    depth: usize,
    copy_ctx: Option<&CopySourceCtx<'_>>,
) {
    let mut cwd = "/".to_string();
    let mut selected = 0usize;
    let mut scroll = 0usize;

    loop {
        let entries = match list_dir_entries(vfs, &cwd) {
            Ok(list) => list,
            Err(e) => {
                clear_screen();
                println!("=== RIM Explorer: {} ===", title);
                println!("Path: {}", cwd);
                println!("Error reading directory: {:?}", e);
                println!("\nPress any key to go back...");
                let _ = wait_for_key();
                if let Some(parent) = parent_explorer_path(&cwd) {
                    cwd = parent;
                    selected = 0;
                    scroll = 0;
                    continue;
                } else {
                    return;
                }
            }
        };

        if selected >= entries.len() && !entries.is_empty() {
            selected = entries.len() - 1;
        }
        if selected < scroll {
            scroll = selected;
        } else if selected >= scroll + PAGE_ROWS {
            scroll = selected + 1 - PAGE_ROWS;
        }

        clear_screen();
        println!("============================================================");
        println!("  RIM Explorer [RO] | {} | depth {}/{}", title, depth, MAX_EXPLORER_NESTING_DEPTH);
        println!("  Path: {}", cwd);
        println!("============================================================");

        if entries.is_empty() {
            println!("  <empty directory>");
        } else {
            let end = (scroll + PAGE_ROWS).min(entries.len());
            for (idx, entry) in entries.iter().enumerate().take(end).skip(scroll) {
                let marker = if idx == selected { ">" } else { " " };
                let kind = if entry.stat.is_dir() {
                    "[DIR ]"
                } else if entry.stat.is_symlink() {
                    "[LINK]"
                } else if is_explorable_container(&entry.name) {
                    "[CONT]"
                } else {
                    "[FILE]"
                };
                let size_str = match entry.stat.size {
                    Some(sz) => format_size_human(sz),
                    None => String::new(),
                };
                println!(" {} {} {:>9}  {}", marker, kind, size_str, entry.name);
            }
            if entries.len() > PAGE_ROWS {
                println!(
                    "  -- showing {}-{} of {} entries --",
                    scroll + 1,
                    end,
                    entries.len()
                );
            }
        }

        println!("------------------------------------------------------------");
        if copy_ctx.is_some() {
            println!(" [Up/Down] Move  [Enter] Open/View  [Y] Copy(Sandbox)  [Bksp] Up  [Esc] Exit");
        } else {
            println!(" [Up/Down] Move  [Enter] Open/View  [Bksp] Up  [Esc] Exit");
        }

        match wait_for_key() {
            Some(Key::Special(ScanCode::UP)) => selected = selected.saturating_sub(1),
            Some(Key::Special(ScanCode::DOWN)) => {
                if selected + 1 < entries.len() {
                    selected += 1;
                }
            }
            Some(Key::Special(ScanCode::PAGE_UP)) => selected = selected.saturating_sub(PAGE_ROWS),
            Some(Key::Special(ScanCode::PAGE_DOWN)) => {
                if !entries.is_empty() {
                    selected = (selected + PAGE_ROWS).min(entries.len() - 1);
                }
            }
            Some(Key::Special(ScanCode::ESCAPE)) => return,
            Some(Key::Printable(c)) => match char::from(c) {
                'q' | 'Q' => return,
                'k' => selected = selected.saturating_sub(1),
                'j' => {
                    if selected + 1 < entries.len() {
                        selected += 1;
                    }
                }
                'y' | 'Y' => {
                    if let (Some(ctx), Some(entry)) = (copy_ctx, entries.get(selected))
                        && entry.stat.is_file()
                    {
                        let target_path = join_explorer_path(&cwd, &entry.name);
                        run_verified_copy_to_sandbox(ctx, &target_path);
                    }
                }
                '\x08' => {
                    if let Some(parent) = parent_explorer_path(&cwd) {
                        cwd = parent;
                        selected = 0;
                        scroll = 0;
                    } else {
                        return;
                    }
                }
                '\r' | '\n' => {
                    let Some(entry) = entries.get(selected) else {
                        continue;
                    };
                    let target_path = join_explorer_path(&cwd, &entry.name);
                    if entry.stat.is_dir() {
                        cwd = target_path;
                        selected = 0;
                        scroll = 0;
                    } else if is_explorable_container(&entry.name)
                        && depth < MAX_EXPLORER_NESTING_DEPTH
                    {
                        let child_title = format!("{} > {}", title, entry.name);
                        let opened_nested = if let Ok(mut nested) =
                            open_nested_image_session(vfs, &target_path, None)
                        {
                            browse_nested_session(&mut nested, &child_title, depth + 1);
                            true
                        } else {
                            false
                        };
                        if !opened_nested {
                            view_file_windowed(vfs, &target_path, entry.stat.size.unwrap_or(0));
                        }
                    } else {
                        view_file_windowed(vfs, &target_path, entry.stat.size.unwrap_or(0));
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
}

fn browse_nested_session(session: &mut DiskSession<'_>, title: &str, depth: usize) {
    if !session.is_partitioned() {
        browse_session_partition(session, None, title, depth, None);
        return;
    }

    let Ok(summaries) = session.summarize_partitions() else {
        browse_session_partition(session, None, title, depth, None);
        return;
    };

    if summaries.len() == 1 {
        browse_session_partition(session, Some(summaries[0].index), title, depth, None);
        return;
    }

    let mut selected = 0usize;
    loop {
        clear_screen();
        println!("============================================================");
        println!("  Nested Image: {} ({})", title, session.scheme_name());
        println!("============================================================");
        for (idx, p) in summaries.iter().enumerate() {
            let marker = if idx == selected { ">" } else { " " };
            println!(
                " {} Part {} | {:<10} | {:>9} | {}",
                marker,
                p.index,
                p.fs_identifier,
                format_size_human(p.size_bytes),
                p.name
            );
        }
        println!("------------------------------------------------------------");
        println!(" [Up/Down] Move  [Enter] Open Partition  [Esc] Back");

        match wait_for_key() {
            Some(Key::Special(ScanCode::UP)) => selected = selected.saturating_sub(1),
            Some(Key::Special(ScanCode::DOWN)) => {
                if selected + 1 < summaries.len() {
                    selected += 1;
                }
            }
            Some(Key::Special(ScanCode::ESCAPE)) => return,
            Some(Key::Printable(c)) => match char::from(c) {
                'q' | 'Q' => return,
                '\r' | '\n' => {
                    let p = &summaries[selected];
                    let part_title = format!("{} [Part {}]", title, p.index);
                    browse_session_partition(session, Some(p.index), &part_title, depth, None);
                }
                _ => {}
            },
            _ => {}
        }
    }
}

fn view_file_windowed(vfs: &mut dyn FsVfs, path: &str, total_size: u64) {
    let mut offset = 0u64;

    loop {
        let data = match read_file_window(vfs, path, offset, VIEWER_WINDOW_BYTES) {
            Ok(d) => d,
            Err(e) => {
                clear_screen();
                println!("=== File Viewer: {} ===", path);
                println!("Error reading window at offset 0x{:X}: {:?}", offset, e);
                println!("\nPress any key to go back...");
                let _ = wait_for_key();
                return;
            }
        };

        clear_screen();
        println!("============================================================");
        println!(
            "  Viewer [RO] | {} ({}) | offset 0x{:X}",
            path,
            format_size_human(total_size),
            offset
        );
        println!("============================================================");

        for line in format_window_preview(&data, offset, 18) {
            println!("{}", line);
        }

        println!("------------------------------------------------------------");
        println!(" [PgDn/Down] Next 4 KiB  [PgUp/Up] Prev 4 KiB  [Esc/Q] Back");

        match wait_for_key() {
            Some(Key::Special(ScanCode::ESCAPE)) => return,
            Some(Key::Special(ScanCode::PAGE_DOWN | ScanCode::DOWN)) => {
                let next = offset.saturating_add(VIEWER_WINDOW_BYTES as u64);
                if next < total_size {
                    offset = next;
                }
            }
            Some(Key::Special(ScanCode::PAGE_UP | ScanCode::UP)) => {
                offset = offset.saturating_sub(VIEWER_WINDOW_BYTES as u64);
            }
            Some(Key::Printable(c)) => match char::from(c) {
                'q' | 'Q' | '\x08' => return,
                ' ' | 'j' => {
                    let next = offset.saturating_add(VIEWER_WINDOW_BYTES as u64);
                    if next < total_size {
                        offset = next;
                    }
                }
                'k' => offset = offset.saturating_sub(VIEWER_WINDOW_BYTES as u64),
                _ => {}
            },
            _ => {}
        }
    }
}
