// SPDX-License-Identifier: MIT

//! Direct Linux EFI Stub boot engine using `EFI_LOAD_FILE2_PROTOCOL` for initrd delivery
//! (official Linux Kernel EFI Boot Protocol >= 5.8, works on both x86_64 and AArch64).

use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::Cell;
use core::ffi::c_void;

use reboot_core::arch::{TargetArch, validate_efi_pe};
use reboot_core::discovery::{LinuxKernelPayload, extract_host_linux_payload};
use reboot_core::distro::HostMediaId;
use uefi::boot::{
    LoadImageSource, install_protocol_interface, load_image, open_protocol_exclusive, start_image,
    uninstall_protocol_interface,
};
use uefi::proto::loaded_image::LoadedImage;
use uefi::{Guid, Handle, Status, guid, println};
use uefi_raw::Boolean;
use uefi_raw::protocol::device_path::DevicePathProtocol;
use uefi_raw::protocol::media::LoadFile2Protocol;

use crate::boot::BootError;
use crate::uefi_disk::open_readonly_session;

/// Official Linux kernel Vendor Media Device Path GUID for initrd via `EFI_LOAD_FILE2_PROTOCOL`.
/// Defined in `drivers/firmware/efi/libstub/efi-stub-helper.c`.
const LINUX_EFI_INITRD_MEDIA_GUID: Guid = guid!("5568e427-68fc-4f3d-ac74-ca555231cc68");

/// Packed 24-byte UEFI DevicePath:
/// `[Media Vendor Node (LINUX_EFI_INITRD_MEDIA_GUID)] + [End Entire Device Path]`.
#[repr(C, packed)]
struct LinuxInitrdDevicePath {
    media_type: u8,
    media_subtype: u8,
    media_length: [u8; 2],
    vendor_guid: [u8; 16],
    end_type: u8,
    end_subtype: u8,
    end_length: [u8; 2],
}

impl LinuxInitrdDevicePath {
    const fn new() -> Self {
        Self {
            media_type: 0x04,    // MEDIA_DEVICE_PATH
            media_subtype: 0x03, // MEDIA_VENDOR_DP
            media_length: 20u16.to_le_bytes(),
            vendor_guid: LINUX_EFI_INITRD_MEDIA_GUID.to_bytes(),
            end_type: 0x7F,    // END_DEVICE_PATH_TYPE
            end_subtype: 0xFF, // END_ENTIRE_DEVICE_PATH_SUBTYPE
            end_length: 4u16.to_le_bytes(),
        }
    }
}

/// `#[repr(C)]` wrapper so `*mut LoadFile2Protocol` can be cast back to `*const InitrdLoadFile2Context`.
#[repr(C)]
struct InitrdLoadFile2Context {
    proto: LoadFile2Protocol,
    data_ptr: *const u8,
    data_len: usize,
}

unsafe extern "efiapi" fn initrd_load_file(
    this: *mut LoadFile2Protocol,
    _file_path: *const DevicePathProtocol,
    boot_policy: Boolean,
    buffer_size: *mut usize,
    buffer: *mut c_void,
) -> Status {
    // Per Linux EFI initrd spec, BootPolicy MUST be false.
    if boot_policy != Boolean::FALSE {
        return Status::UNSUPPORTED;
    }
    if this.is_null() || buffer_size.is_null() {
        return Status::INVALID_PARAMETER;
    }

    // SAFETY: `proto` is the first field of `#[repr(C)] struct InitrdLoadFile2Context`.
    let ctx = unsafe { &*(this as *const InitrdLoadFile2Context) };
    let requested = unsafe { *buffer_size };

    if buffer.is_null() || requested < ctx.data_len {
        unsafe {
            *buffer_size = ctx.data_len;
        }
        return Status::BUFFER_TOO_SMALL;
    }

    if ctx.data_len > 0 {
        // SAFETY: `ctx.data_ptr` is valid for `ctx.data_len` bytes for the lifetime of the guard,
        // and `buffer` is caller-allocated with at least `ctx.data_len` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(ctx.data_ptr, buffer as *mut u8, ctx.data_len);
        }
    }
    unsafe {
        *buffer_size = ctx.data_len;
    }
    Status::SUCCESS
}

/// RAII guard that installs and uninstalls the temporary `LINUX_EFI_INITRD_MEDIA_GUID` +
/// `EFI_LOAD_FILE2_PROTOCOL` handle for the duration of `start_image()`.
struct InitrdProtocolGuard {
    handle: Handle,
    dp_box: Box<LinuxInitrdDevicePath>,
    ctx_box: Box<InitrdLoadFile2Context>,
}

impl InitrdProtocolGuard {
    fn install(initrd_bytes: &[u8]) -> Result<Self, BootError> {
        let dp_box = Box::new(LinuxInitrdDevicePath::new());
        let ctx_box = Box::new(InitrdLoadFile2Context {
            proto: LoadFile2Protocol {
                load_file: initrd_load_file,
            },
            data_ptr: initrd_bytes.as_ptr(),
            data_len: initrd_bytes.len(),
        });

        let dp_ptr: *const c_void = (&*dp_box as *const LinuxInitrdDevicePath).cast();
        let ctx_ptr: *const c_void = (&*ctx_box as *const InitrdLoadFile2Context).cast();

        // Install DevicePathProtocol first to create a new handle, then LoadFile2Protocol on it.
        let handle = unsafe {
            install_protocol_interface(None, &DevicePathProtocol::GUID, dp_ptr)
        }
        .map_err(|e| BootError::UefiLoadFailed(e.status()))?;

        if let Err(e) = unsafe {
            install_protocol_interface(Some(handle), &LoadFile2Protocol::GUID, ctx_ptr)
        } {
            let _ = unsafe {
                uninstall_protocol_interface(handle, &DevicePathProtocol::GUID, dp_ptr)
            };
            return Err(BootError::UefiLoadFailed(e.status()));
        }

        Ok(Self {
            handle,
            dp_box,
            ctx_box,
        })
    }
}

impl Drop for InitrdProtocolGuard {
    fn drop(&mut self) {
        let dp_ptr: *const c_void = (&*self.dp_box as *const LinuxInitrdDevicePath).cast();
        let ctx_ptr: *const c_void = (&*self.ctx_box as *const InitrdLoadFile2Context).cast();
        let _ = unsafe {
            uninstall_protocol_interface(self.handle, &LoadFile2Protocol::GUID, ctx_ptr)
        };
        let _ = unsafe {
            uninstall_protocol_interface(self.handle, &DevicePathProtocol::GUID, dp_ptr)
        };
    }
}

/// Launches a materialized Linux EFI Stub kernel + optional initrd + UTF-16 cmdline.
pub fn boot_linux_kernel(
    payload: &LinuxKernelPayload,
    parent_handle: Handle,
    arch: TargetArch,
) -> Result<(), BootError> {
    validate_efi_pe(&payload.kernel_bytes, arch).map_err(BootError::PeValidation)?;

    println!(
        "      -> Distro: {} | kernel: {} ({} KiB)",
        payload.spec.distro,
        payload.spec.kernel_path,
        payload.kernel_bytes.len() / 1024
    );
    if let Some(ref initrd) = payload.initrd_bytes {
        println!(
            "      -> Initrd: {} part(s) ({} KiB) via EFI_LOAD_FILE2_PROTOCOL",
            payload.spec.initrd_paths.len(),
            initrd.len() / 1024
        );
    }
    println!("      -> Cmdline: {}", payload.spec.cmdline);

    // Keep initrd protocol installed until `start_image` returns (or hands off to Linux).
    let _initrd_guard = match payload.initrd_bytes.as_deref() {
        Some(bytes) if !bytes.is_empty() => Some(InitrdProtocolGuard::install(bytes)?),
        _ => None,
    };

    let image = load_image(
        parent_handle,
        LoadImageSource::FromBuffer {
            buffer: &payload.kernel_bytes,
            file_path: None,
        },
    )
    .map_err(|e| BootError::UefiLoadFailed(e.status()))?;

    // Encode cmdline as NUL-terminated UTF-16 and attach via LoadedImage::set_load_options.
    let mut cmdline_utf16: Vec<u16> = payload.spec.cmdline.encode_utf16().collect();
    cmdline_utf16.push(0);
    let options_size_bytes = (cmdline_utf16.len() * core::mem::size_of::<u16>()) as u32;

    {
        let mut loaded_img = open_protocol_exclusive::<LoadedImage>(image)
            .map_err(|e| BootError::UefiLoadFailed(e.status()))?;
        // SAFETY: `cmdline_utf16` lives past `start_image(image)` below.
        unsafe {
            loaded_img.set_load_options(cmdline_utf16.as_ptr().cast(), options_size_bytes);
        }
    }

    println!("      -> Entering Linux EFI Stub (start_image)...");
    start_image(image).map_err(|e| BootError::UefiStartFailed(e.status()))?;
    Ok(())
}

/// Loads a Linux EFI Stub kernel + matching initrd directly from a host partition
/// (e.g. EXT4 `/boot/vmlinuz-linux`) and boots it via `EFI_LOAD_FILE2_PROTOCOL`.
pub fn boot_host_linux_kernel(
    disk_handle: Handle,
    partition_selector: Option<usize>,
    kernel_path: &str,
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

    let mut payload = extract_host_linux_payload(vfs.as_mut(), kernel_path, host_media, arch)
        .map_err(BootError::LinuxLoad)?;

    if let Some(extra) = extra_cmdline
        && !extra.is_empty()
    {
        payload.spec.cmdline.push(' ');
        payload.spec.cmdline.push_str(extra);
    }

    println!(
        "      -> Host Linux payload ready (total disk I/O: {} KiB)",
        counter.get() / 1024
    );

    drop(vfs);
    drop(session);

    boot_linux_kernel(&payload, parent_handle, arch)
}
