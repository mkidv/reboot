// SPDX-License-Identifier: MIT

//! Virtual read-only UEFI `EFI_BLOCK_IO_PROTOCOL` backed by any `RimRead` stream.
//!
//! Exposes an El Torito image, ISO, or nested disk container as a temporary pre-handoff
//! UEFI block device (zero whole-image RAM buffering), binds firmware drivers via
//! `connect_controller`, and cleanly disconnects/uninstalls on `Drop`.
//!
//! Note: UEFI Boot Services protocols do not survive `ExitBootServices()`.

use alloc::boxed::Box;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};

use rimio::RimRead;
use uefi::boot::{
    connect_controller, disconnect_controller, install_protocol_interface,
    uninstall_protocol_interface,
};
use uefi::{Guid, Handle, Status, guid};
use uefi_raw::Boolean;
use uefi_raw::protocol::block::{BlockIoMedia, BlockIoProtocol, Lba};
use uefi_raw::protocol::device_path::DevicePathProtocol;

use crate::boot::BootError;

/// Vendor GUID for REBOOT's virtual pre-handoff block devices.
const REBOOT_VIRTUAL_BLOCK_GUID: Guid = guid!("7265626f-6f74-424c-4b49-4f5649525431");

static NEXT_INSTANCE_ID: AtomicU32 = AtomicU32::new(1);

/// Packed 28-byte UEFI DevicePath:
/// `[Media Vendor Node (GUID + u32 instance_id)] + [End Entire Device Path]`.
#[repr(C, packed)]
struct VirtualBlockDevicePath {
    media_type: u8,
    media_subtype: u8,
    media_length: [u8; 2],
    vendor_guid: [u8; 16],
    instance_id: [u8; 4],
    end_type: u8,
    end_subtype: u8,
    end_length: [u8; 2],
}

impl VirtualBlockDevicePath {
    fn new(instance_id: u32) -> Self {
        Self {
            media_type: 0x04,    // MEDIA_DEVICE_PATH
            media_subtype: 0x03, // MEDIA_VENDOR_DP
            media_length: 24u16.to_le_bytes(),
            vendor_guid: REBOOT_VIRTUAL_BLOCK_GUID.to_bytes(),
            instance_id: instance_id.to_le_bytes(),
            end_type: 0x7F,    // END_DEVICE_PATH_TYPE
            end_subtype: 0xFF, // END_ENTIRE_DEVICE_PATH_SUBTYPE
            end_length: 4u16.to_le_bytes(),
        }
    }
}

/// `#[repr(C)]` wrapper so `*const BlockIoProtocol` can be cast back to `*const VirtualBlockContext`.
#[repr(C)]
struct VirtualBlockContext<'a> {
    proto: BlockIoProtocol,
    media: BlockIoMedia,
    total_size: u64,
    reader: UnsafeCell<Box<dyn RimRead + 'a>>,
}

unsafe extern "efiapi" fn vblk_reset(
    _this: *mut BlockIoProtocol,
    _extended_verification: Boolean,
) -> Status {
    Status::SUCCESS
}

unsafe extern "efiapi" fn vblk_read_blocks(
    this: *const BlockIoProtocol,
    media_id: u32,
    lba: Lba,
    buffer_size: usize,
    buffer: *mut c_void,
) -> Status {
    if this.is_null() {
        return Status::INVALID_PARAMETER;
    }
    // SAFETY: `proto` is the first field of `#[repr(C)] struct VirtualBlockContext`.
    let ctx = unsafe { &*(this as *const VirtualBlockContext<'_>) };
    if media_id != ctx.media.media_id {
        return Status::MEDIA_CHANGED;
    }
    if buffer_size == 0 {
        return Status::SUCCESS;
    }
    if buffer.is_null() {
        return Status::INVALID_PARAMETER;
    }

    let bs = ctx.media.block_size as usize;
    if bs == 0 || !buffer_size.is_multiple_of(bs) {
        return Status::BAD_BUFFER_SIZE;
    }

    let Some(byte_offset) = lba.checked_mul(bs as u64) else {
        return Status::INVALID_PARAMETER;
    };
    let Some(byte_end) = byte_offset.checked_add(buffer_size as u64) else {
        return Status::INVALID_PARAMETER;
    };
    if byte_end > ctx.total_size {
        return Status::INVALID_PARAMETER;
    }

    // SAFETY: UEFI Boot Services are single-threaded; `buffer` is valid for `buffer_size` bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(buffer as *mut u8, buffer_size) };
    let reader = unsafe { &mut *ctx.reader.get() };
    match reader.read_at(byte_offset, out) {
        Ok(()) => Status::SUCCESS,
        Err(_) => Status::DEVICE_ERROR,
    }
}

unsafe extern "efiapi" fn vblk_write_blocks(
    _this: *mut BlockIoProtocol,
    _media_id: u32,
    _lba: Lba,
    _buffer_size: usize,
    _buffer: *const c_void,
) -> Status {
    Status::WRITE_PROTECTED
}

unsafe extern "efiapi" fn vblk_flush_blocks(_this: *mut BlockIoProtocol) -> Status {
    Status::SUCCESS
}

/// RAII guard for a mounted read-only virtual UEFI `EFI_BLOCK_IO_PROTOCOL` handle.
pub struct VirtualBlockGuard<'a> {
    handle: Handle,
    dp_box: Box<VirtualBlockDevicePath>,
    ctx_box: Box<VirtualBlockContext<'a>>,
}

impl<'a> VirtualBlockGuard<'a> {
    /// Installs a read-only virtual `BlockIoProtocol` backed by `reader` with `block_size` (e.g. 512 or 2048),
    /// then calls `connect_controller` so firmware drivers (e.g. `SimpleFileSystem`) can bind to it.
    pub fn mount(mut reader: Box<dyn RimRead + 'a>, block_size: u32) -> Result<Self, BootError> {
        if block_size == 0 || !block_size.is_power_of_two() {
            return Err(BootError::UefiLoadFailed(Status::INVALID_PARAMETER));
        }

        let total_size = reader
            .total_size()
            .map_err(|_| BootError::UefiLoadFailed(Status::DEVICE_ERROR))?;
        let total_blocks = total_size / (block_size as u64);
        if total_blocks == 0 {
            return Err(BootError::UefiLoadFailed(Status::INVALID_PARAMETER));
        }

        let instance_id = NEXT_INSTANCE_ID.fetch_add(1, Ordering::Relaxed);
        let dp_box = Box::new(VirtualBlockDevicePath::new(instance_id));

        let media = BlockIoMedia {
            media_id: instance_id,
            removable_media: Boolean::TRUE,
            media_present: Boolean::TRUE,
            logical_partition: Boolean::FALSE,
            read_only: Boolean::TRUE,
            write_caching: Boolean::FALSE,
            block_size,
            io_align: 1,
            last_block: total_blocks - 1,
            lowest_aligned_lba: 0,
            logical_blocks_per_physical_block: 1,
            optimal_transfer_length_granularity: 1,
        };

        let mut ctx_box = Box::new(VirtualBlockContext {
            proto: BlockIoProtocol {
                revision: BlockIoProtocol::REVISION,
                media: core::ptr::null(),
                reset: vblk_reset,
                read_blocks: vblk_read_blocks,
                write_blocks: vblk_write_blocks,
                flush_blocks: vblk_flush_blocks,
            },
            media,
            total_size,
            reader: UnsafeCell::new(reader),
        });

        // Point `proto.media` to the stable heap-allocated `ctx_box.media`.
        ctx_box.proto.media = &ctx_box.media as *const BlockIoMedia;

        let dp_ptr: *const c_void = (&*dp_box as *const VirtualBlockDevicePath).cast();
        let ctx_ptr: *const c_void = (&*ctx_box as *const VirtualBlockContext<'a>).cast();

        let handle = unsafe {
            install_protocol_interface(None, &DevicePathProtocol::GUID, dp_ptr)
        }
        .map_err(|e| BootError::UefiLoadFailed(e.status()))?;

        if let Err(e) = unsafe {
            install_protocol_interface(Some(handle), &BlockIoProtocol::GUID, ctx_ptr)
        } {
            let _ = unsafe {
                uninstall_protocol_interface(handle, &DevicePathProtocol::GUID, dp_ptr)
            };
            return Err(BootError::UefiLoadFailed(e.status()));
        }

        // Let firmware partition/FAT drivers bind to the virtual block device.
        let _ = connect_controller(handle, &[], None, true);

        Ok(Self {
            handle,
            dp_box,
            ctx_box,
        })
    }

    /// Returns the UEFI `Handle` on which `BlockIoProtocol` and `DevicePathProtocol` are installed.
    #[inline]
    pub fn handle(&self) -> Handle {
        self.handle
    }
}

impl Drop for VirtualBlockGuard<'_> {
    fn drop(&mut self) {
        let _ = disconnect_controller(self.handle, None, None);
        let dp_ptr: *const c_void = (&*self.dp_box as *const VirtualBlockDevicePath).cast();
        let ctx_ptr: *const c_void = (&*self.ctx_box as *const VirtualBlockContext<'_>).cast();
        let _ = unsafe {
            uninstall_protocol_interface(self.handle, &BlockIoProtocol::GUID, ctx_ptr)
        };
        let _ = unsafe {
            uninstall_protocol_interface(self.handle, &DevicePathProtocol::GUID, dp_ptr)
        };
    }
}
