// SPDX-License-Identifier: MIT

//! UEFI BlockIO <-> `UefiRimIO` <-> `rimdisk::DiskSession` bridge.
//!
//! Opens `BlockIO` non-destructively via `OpenProtocolAttributes::GetProtocol` for
//! strictly read-only access so firmware drivers (such as OVMF's `SimpleFileSystem`
//! on the active ESP) are never disconnected.

use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::Cell;

use reboot_core::arch::TargetArch;
use reboot_core::discovery::{DiskScanResult, scan_session_with_extra_dirs};
use rimdisk::{DiskError, DiskSession, SessionMode, SessionOptions};
use rimio::{RimIOResult, RimRead, UefiRimIO};
use uefi::Handle;
use uefi::boot::{OpenProtocolAttributes, OpenProtocolParams, ScopedProtocol, image_handle, open_protocol};
use uefi::proto::media::block::BlockIO;

/// Lightweight wrapper around any `RimRead` that counts bytes actually read from firmware BlockIO.
pub struct CountingRimRead<R> {
    inner: R,
    bytes_read: Rc<Cell<u64>>,
}

impl<R> CountingRimRead<R> {
    pub fn new(inner: R, counter: Rc<Cell<u64>>) -> Self {
        Self {
            inner,
            bytes_read: counter,
        }
    }
}

impl<R: RimRead> RimRead for CountingRimRead<R> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> RimIOResult {
        self.inner.read_at(offset, buf)?;
        self.bytes_read
            .set(self.bytes_read.get().saturating_add(buf.len() as u64));
        Ok(())
    }

    fn total_size(&mut self) -> RimIOResult<u64> {
        self.inner.total_size()
    }
}

/// Discovered UEFI physical disk paired with its firmware handle and discovery scan result.
pub struct UefiDiscoveredDisk {
    pub handle: Handle,
    pub block_size: u32,
    pub total_size_bytes: u64,
    pub bytes_read_during_scan: u64,
    pub scan: DiskScanResult,
}

/// Opens a UEFI `BlockIO` protocol non-destructively (`GetProtocol`) for read-only inspection.
pub fn open_block_io_readonly(handle: Handle) -> uefi::Result<ScopedProtocol<BlockIO>> {
    // SAFETY: We only perform read-only `read_blocks` calls via `DiskSession` in `SessionMode::ReadOnly`,
    // and the returned `ScopedProtocol` is dropped before any hot-plug or image exit.
    unsafe {
        open_protocol::<BlockIO>(
            OpenProtocolParams {
                handle,
                agent: image_handle(),
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    }
}

/// Opens a strictly read-only `DiskSession` on a physical UEFI `BlockIO` handle using its
/// exact firmware logical sector size (`media().block_size()`).
pub fn open_readonly_session(
    handle: Handle,
    bytes_counter: Rc<Cell<u64>>,
) -> Result<DiskSession<'static>, DiskError> {
    let scoped_blk = open_block_io_readonly(handle)
        .map_err(|_| DiskError::Unsupported("Failed to open UEFI BlockIO protocol"))?;

    let block_size = scoped_blk.media().block_size() as u64;
    if block_size == 0 || !block_size.is_power_of_two() {
        return Err(DiskError::Unsupported("Invalid UEFI BlockIO sector size"));
    }

    let uefi_io = UefiRimIO::new(scoped_blk);
    let counting = CountingRimRead::new(uefi_io, bytes_counter);
    let options = SessionOptions::new(SessionMode::ReadOnly).with_sector_size(block_size);
    DiskSession::from_read_with_options(Box::new(counting), options)
}

/// Opens a bounded in-memory Copy-on-Write `Sandbox` session over a strictly read-only
/// UEFI `BlockIO` handle (Phase 4C — zero physical disk writes possible).
pub fn open_sandbox_session(
    handle: Handle,
    bytes_counter: Rc<Cell<u64>>,
    max_bytes: u64,
) -> Result<DiskSession<'static>, DiskError> {
    let scoped_blk = open_block_io_readonly(handle)
        .map_err(|_| DiskError::Unsupported("Failed to open UEFI BlockIO protocol"))?;

    let block_size = scoped_blk.media().block_size() as u64;
    if block_size == 0 || !block_size.is_power_of_two() {
        return Err(DiskError::Unsupported("Invalid UEFI BlockIO sector size"));
    }

    let uefi_io = UefiRimIO::new(scoped_blk);
    let counting = CountingRimRead::new(uefi_io, bytes_counter);
    let options = SessionOptions::new(SessionMode::Sandbox)
        .with_sector_size(block_size)
        .with_sandbox_limit(Some(max_bytes));
    DiskSession::from_read_with_options(Box::new(counting), options)
}

/// Discovers all physical UEFI block devices and scans their partitions and payloads.
pub fn discover_all_disks(arch: TargetArch) -> Vec<UefiDiscoveredDisk> {
    discover_all_disks_with_extra_dirs(arch, &[])
}

/// Discovers all physical UEFI block devices with optional extra ISO directories from `reboot.toml`.
pub fn discover_all_disks_with_extra_dirs(
    arch: TargetArch,
    extra_iso_dirs: &[String],
) -> Vec<UefiDiscoveredDisk> {
    let mut results = Vec::new();
    let Ok(handles) = uefi::boot::find_handles::<BlockIO>() else {
        return results;
    };

    let mut disk_idx = 0usize;
    for handle in handles {
        let Ok(scoped_blk) = open_block_io_readonly(handle) else {
            continue;
        };
        let media = scoped_blk.media();
        if !media.is_media_present() || media.is_logical_partition() {
            continue;
        }
        let block_size = media.block_size();
        let total_size_bytes = media
            .last_block()
            .saturating_add(1)
            .saturating_mul(block_size as u64);
        drop(scoped_blk);

        let counter = Rc::new(Cell::new(0u64));
        let Ok(mut session) = open_readonly_session(handle, Rc::clone(&counter)) else {
            continue;
        };

        if let Ok(scan) = scan_session_with_extra_dirs(disk_idx, &mut session, arch, extra_iso_dirs) {
            results.push(UefiDiscoveredDisk {
                handle,
                block_size,
                total_size_bytes,
                bytes_read_during_scan: counter.get(),
                scan,
            });
            disk_idx += 1;
        }
    }

    results
}
