// SPDX-License-Identifier: MIT

//! Lazy disk image boot engine (`.img`, `.vhd`, `.qcow2`, `.vdi`, `.vmdk`).
//!
//! Opens the container lazily from any RIM-supported host partition via `DiskSession<'_>`,
//! extracts ONLY the internal `.efi` bootloader after PE/COFF validation, mounts the image
//! stream as a read-only pre-handoff `VirtualBlockGuard` (`EFI_BLOCK_IO_PROTOCOL` +
//! `connect_controller`), and launches the bootloader without buffering the image in RAM.

use alloc::rc::Rc;
use core::cell::Cell;

use reboot_core::arch::TargetArch;
use reboot_core::discovery::extract_disk_image_efi_payload;
use uefi::{Handle, println};

use crate::boot::BootError;
use crate::boot::efi::load_and_start_buffer;
use crate::boot::virtual_block::VirtualBlockGuard;
use crate::uefi_disk::open_readonly_session;

/// Boots a nested disk image file (`.img`, `.vhd`, `.qcow2`, `.vdi`, `.vmdk`) lazily via
/// `DiskSession<'_>` + `VirtualBlockGuard`.
pub fn boot_disk_image_file(
    disk_handle: Handle,
    partition_selector: Option<usize>,
    image_path: &str,
    parent_handle: Handle,
    arch: TargetArch,
) -> Result<(), BootError> {
    let counter = Rc::new(Cell::new(0u64));
    let mut session = open_readonly_session(disk_handle, Rc::clone(&counter))
        .map_err(|_| BootError::SessionOpenFailed)?;

    let mut vfs = session
        .open_vfs_read(partition_selector)
        .map_err(|_| BootError::PartitionOpenFailed)?;

    // 1. Lazily probe the disk image and materialize ONLY its internal `.efi` bootloader.
    let payload = {
        let img_stream = vfs
            .open_file(image_path)
            .map_err(|_| BootError::IsoOpenFailed)?;
        extract_disk_image_efi_payload(img_stream, arch).map_err(BootError::DiskImage)?
    };

    println!(
        "      -> Disk image {} -> {} ({} bytes; total disk I/O: {} KiB)",
        image_path,
        payload.efi_path,
        payload.bytes.len(),
        counter.get() / 1024
    );

    // 2. Mount the backing disk image stream as a read-only virtual UEFI BlockIO device
    //    so firmware drivers and the child bootloader can inspect the virtual disk.
    let vblk_stream = vfs
        .open_file(image_path)
        .map_err(|_| BootError::IsoOpenFailed)?;
    let _vblk_guard = VirtualBlockGuard::mount(vblk_stream, 512)?;

    load_and_start_buffer(parent_handle, &payload.bytes, arch)
}
