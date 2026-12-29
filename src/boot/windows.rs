// SPDX-License-Identifier: MIT

//! Experimental Windows `.wim` / WinPE boot engine.
//!
//! Lazily validates the target `.wim` header (`MSWIM\0\0\0`, 8 bytes read — never buffering
//! the `.wim` in RAM), locates a compatible `bootmgfw.efi` across the target or discovered
//! EFI System Partitions, and chainloads Windows Boot Manager with native UEFI `DevicePath`.

use alloc::rc::Rc;
use core::cell::Cell;

use reboot_core::arch::TargetArch;
use reboot_core::discovery::validate_wim_header;
use uefi::{Handle, println};

use crate::boot::BootError;
use crate::boot::efi::boot_efi_file;
use crate::uefi_disk::{UefiDiscoveredDisk, open_readonly_session};

const WINDOWS_BOOTMGR_PATHS: &[&str] = &[
    "/EFI/Microsoft/Boot/bootmgfw.efi",
    "/efi/microsoft/boot/bootmgfw.efi",
    "/efi/boot/bootx64.efi",
    "/EFI/BOOT/BOOTX64.EFI",
];

/// Launches an experimental Windows `.wim` / WinPE entry by lazily validating its `MSWIM`
/// header and locating a compatible Windows Boot Manager (`bootmgfw.efi`) on the host media.
pub fn boot_windows_wim(
    disks: &[UefiDiscoveredDisk],
    disk_index: usize,
    partition_selector: Option<usize>,
    wim_path: &str,
    parent_handle: Handle,
    arch: TargetArch,
) -> Result<(), BootError> {
    let target_disk = disks
        .iter()
        .find(|d| d.scan.disk_index == disk_index)
        .ok_or(BootError::DiskNotFound)?;

    // 1. Lazily verify the 8-byte MSWIM header without buffering the .wim in RAM.
    {
        let counter = Rc::new(Cell::new(0u64));
        let mut session = open_readonly_session(target_disk.handle, counter)
            .map_err(|_| BootError::SessionOpenFailed)?;
        let mut vfs = session
            .open_vfs_read(partition_selector)
            .map_err(|_| BootError::PartitionOpenFailed)?;
        if !validate_wim_header(vfs.as_mut(), wim_path) {
            return Err(BootError::WindowsWimInvalid);
        }
    }

    println!("      -> Validated MSWIM header lazily for {}", wim_path);

    // 2. Locate `bootmgfw.efi` on the same disk first, then across any discovered partition.
    for disk in core::iter::once(target_disk).chain(disks.iter().filter(|d| d.scan.disk_index != disk_index)) {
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
            for &mgr_path in WINDOWS_BOOTMGR_PATHS {
                if vfs.exists(mgr_path) {
                    println!(
                        "      -> Chainloading Windows Boot Manager {} (Disk {} Part {:?})",
                        mgr_path, disk.scan.disk_index, part.partition_selector
                    );
                    drop(vfs);
                    drop(session);
                    return boot_efi_file(
                        disk.handle,
                        part.partition_selector,
                        part.size_bytes,
                        mgr_path,
                        parent_handle,
                        arch,
                    );
                }
            }
        }
    }

    Err(BootError::WindowsBootMgrNotFound)
}
