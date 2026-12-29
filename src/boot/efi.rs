// SPDX-License-Identifier: MIT

//! Direct UEFI PE/COFF image validation, loading, and execution with native `DevicePath` resolution.

use alloc::rc::Rc;
use core::cell::Cell;

use reboot_core::arch::{TargetArch, validate_efi_pe};
use uefi::boot::{
    LoadImageSource, OpenProtocolAttributes, OpenProtocolParams, ScopedProtocol, find_handles,
    image_handle, load_image, open_protocol, start_image,
};
use uefi::proto::device_path::DevicePath;
use uefi::proto::media::fs::SimpleFileSystem;
use uefi::{Handle, println};

use crate::boot::BootError;
use crate::uefi_disk::{open_block_io_readonly, open_readonly_session};

/// Attempts to locate the firmware `DevicePath` for a logical partition whose size matches
/// `partition_size_bytes` (so chained OS bootloaders like Windows `bootmgfw.efi` or `systemd-boot`
/// receive a valid `LoadedImage::device()` handle).
fn find_partition_device_path(partition_size_bytes: u64) -> Option<ScopedProtocol<DevicePath>> {
    let fs_handles = find_handles::<SimpleFileSystem>().ok()?;
    for fh in fs_handles {
        let Ok(blk) = open_block_io_readonly(fh) else {
            continue;
        };
        let media = blk.media();
        if !media.is_logical_partition() {
            continue;
        }
        let size = media
            .last_block()
            .saturating_add(1)
            .saturating_mul(media.block_size() as u64);
        drop(blk);

        if size == partition_size_bytes {
            let dp = unsafe {
                open_protocol::<DevicePath>(
                    OpenProtocolParams {
                        handle: fh,
                        agent: image_handle(),
                        controller: None,
                    },
                    OpenProtocolAttributes::GetProtocol,
                )
            }
            .ok();
            if dp.is_some() {
                return dp;
            }
        }
    }
    None
}

/// Validates `efi_bytes` for `arch`, loads it via UEFI Boot Services, and starts it.
pub fn load_and_start_buffer(
    parent_handle: Handle,
    efi_bytes: &[u8],
    arch: TargetArch,
) -> Result<(), BootError> {
    load_and_start_buffer_with_dp(parent_handle, efi_bytes, None, arch)
}

/// Validates `efi_bytes` for `arch`, loads it with an optional firmware `DevicePath`, and starts it.
pub fn load_and_start_buffer_with_dp(
    parent_handle: Handle,
    efi_bytes: &[u8],
    device_path: Option<&DevicePath>,
    arch: TargetArch,
) -> Result<(), BootError> {
    validate_efi_pe(efi_bytes, arch).map_err(BootError::PeValidation)?;

    let image = load_image(
        parent_handle,
        LoadImageSource::FromBuffer {
            buffer: efi_bytes,
            file_path: device_path,
        },
    )
    .map_err(|e| BootError::UefiLoadFailed(e.status()))?;

    start_image(image).map_err(|e| BootError::UefiStartFailed(e.status()))?;
    Ok(())
}

/// Reads an `.efi` executable or UKI directly from any RIM-supported partition and executes it,
/// attaching the partition's native UEFI `DevicePath` when available.
pub fn boot_efi_file(
    disk_handle: Handle,
    partition_selector: Option<usize>,
    partition_size_bytes: u64,
    efi_path: &str,
    parent_handle: Handle,
    arch: TargetArch,
) -> Result<(), BootError> {
    let counter = Rc::new(Cell::new(0u64));
    let mut session = open_readonly_session(disk_handle, Rc::clone(&counter))
        .map_err(|_| BootError::SessionOpenFailed)?;

    let mut vfs = session
        .open_vfs_read(partition_selector)
        .map_err(|_| BootError::PartitionOpenFailed)?;

    let efi_bytes = vfs
        .read_file(efi_path)
        .map_err(|_| BootError::IsoOpenFailed)?;

    println!(
        "      -> Loaded {} ({} bytes; total disk I/O: {} KiB)",
        efi_path,
        efi_bytes.len(),
        counter.get() / 1024
    );

    drop(vfs);
    drop(session);

    let dp_guard = find_partition_device_path(partition_size_bytes);
    if dp_guard.is_some() {
        println!("      -> Attached native firmware partition DevicePath");
    }

    load_and_start_buffer_with_dp(parent_handle, &efi_bytes, dp_guard.as_deref(), arch)
}
