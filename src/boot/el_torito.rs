// SPDX-License-Identifier: MIT

//! Lazy streaming ISO boot engine powered by RIM 0.12.0:
//! 1. Prefers Direct Linux EFI Stub (`EFI_LOAD_FILE2_PROTOCOL` + distro profile) when a known
//!    Linux Live ISO is detected (survives `ExitBootServices()` and mounts real rootfs).
//! 2. Falls back seamlessly to El Torito EFI FAT chainloading for generic EFI ISOs.

use alloc::rc::Rc;
use core::cell::Cell;

use reboot_core::arch::TargetArch;
use reboot_core::discovery::{
    LinuxLoadError, extract_el_torito_efi_payload, extract_linux_iso_payload,
};
use reboot_core::distro::{HostMediaId, detect_sibling_persistence_args};
use rimio::{BoundedRimIO, UefiRimIO};
use uefi::{Handle, println};

use crate::boot::BootError;
use crate::boot::efi::load_and_start_buffer;
use crate::boot::linux::boot_linux_kernel;
use crate::uefi_disk::{CountingRimRead, open_block_io_readonly, open_readonly_session};

/// Boots an ISO file stored on any RIM-supported host partition without buffering the ISO in RAM.
pub fn boot_iso_file(
    disk_handle: Handle,
    partition_selector: Option<usize>,
    iso_path: &str,
    host_media: &HostMediaId,
    extra_cmdline: Option<&str>,
    parent_handle: Handle,
    arch: TargetArch,
) -> Result<(), BootError> {
    let counter = Rc::new(Cell::new(0u64));
    let mut session = open_readonly_session(disk_handle, Rc::clone(&counter))
        .map_err(|_| BootError::SessionOpenFailed)?;

    let mut vfs = session
        .open_vfs_read(partition_selector)
        .map_err(|_| BootError::PartitionOpenFailed)?;

    // 1. Try Direct Linux EFI Stub first (recognizes SystemRescue, Arch, Ubuntu, Debian, Alpine)
    {
        let iso_stream = vfs
            .open_file(iso_path)
            .map_err(|_| BootError::IsoOpenFailed)?;

        match extract_linux_iso_payload(iso_stream, iso_path, host_media, arch) {
            Ok(mut linux_payload) => {
                if let Some(persist_arg) = detect_sibling_persistence_args(
                    vfs.as_mut(),
                    iso_path,
                    linux_payload.spec.distro,
                ) {
                    linux_payload.spec.cmdline.push(' ');
                    linux_payload.spec.cmdline.push_str(persist_arg);
                    println!("      -> Detected sibling persistence: {}", persist_arg);
                }
                if let Some(extra) = extra_cmdline
                    && !extra.is_empty()
                {
                    linux_payload.spec.cmdline.push(' ');
                    linux_payload.spec.cmdline.push_str(extra);
                }
                println!(
                    "      -> Linux EFI Stub payload ready (total disk I/O: {} KiB)",
                    counter.get() / 1024
                );
                drop(vfs);
                drop(session);
                return boot_linux_kernel(&linux_payload, parent_handle, arch);
            }
            Err(LinuxLoadError::NoDistroProfile) => {
                // Fall through to El Torito EFI chainloading
            }
            Err(e) => {
                println!(
                    "      -> Linux EFI Stub probe skipped ({}), falling back to El Torito...",
                    e
                );
            }
        }
    }

    // 2. Fallback: El Torito EFI FAT chainloading
    let iso_stream = vfs
        .open_file(iso_path)
        .map_err(|_| BootError::IsoOpenFailed)?;

    let payload =
        extract_el_torito_efi_payload(iso_stream, arch).map_err(BootError::ElTorito)?;

    println!(
        "      -> Extracted {} ({} bytes; total disk I/O: {} KiB)",
        payload.efi_path,
        payload.bytes.len(),
        counter.get() / 1024
    );

    // Drop VFS and DiskSession before transferring control to the child EFI image.
    drop(vfs);
    drop(session);

    load_and_start_buffer(parent_handle, &payload.bytes, arch)
}

/// Boots a raw ISO 9660 volume (partition or unpartitioned USB) directly via El Torito.
pub fn boot_raw_iso_partition(
    disk_handle: Handle,
    offset_bytes: u64,
    size_bytes: u64,
    parent_handle: Handle,
    arch: TargetArch,
) -> Result<(), BootError> {
    let scoped_blk =
        open_block_io_readonly(disk_handle).map_err(|_| BootError::SessionOpenFailed)?;
    let counter = Rc::new(Cell::new(0u64));
    let uefi_io = UefiRimIO::new(scoped_blk);
    let bounded = BoundedRimIO::new(uefi_io, offset_bytes, size_bytes);
    let counting = CountingRimRead::new(bounded, Rc::clone(&counter));

    let payload = extract_el_torito_efi_payload(counting, arch).map_err(BootError::ElTorito)?;

    println!(
        "      -> Extracted {} ({} bytes; total disk I/O: {} KiB)",
        payload.efi_path,
        payload.bytes.len(),
        counter.get() / 1024
    );

    load_and_start_buffer(parent_handle, &payload.bytes, arch)
}
