// SPDX-License-Identifier: MIT

//! Boot engine dispatch for Reboot.

pub mod disk_image;
pub mod efi;
pub mod el_torito;
pub mod linux;
pub mod virtual_block;
pub mod windows;

use reboot_core::arch::{PeValidationError, TargetArch};
use reboot_core::discovery::{DiskImageError, ElToritoError, LinuxLoadError};
use reboot_core::entries::{BootEngine, BootEntry, EntrySource, PayloadKind};
use uefi::Handle;

use crate::uefi_disk::UefiDiscoveredDisk;

/// Errors raised while launching a `BootEntry`.
#[derive(Debug)]
pub enum BootError {
    NotLaunchable,
    DiskNotFound,
    SessionOpenFailed,
    PartitionOpenFailed,
    IsoOpenFailed,
    ElTorito(ElToritoError),
    DiskImage(DiskImageError),
    LinuxLoad(LinuxLoadError),
    WindowsWimInvalid,
    WindowsBootMgrNotFound,
    PeValidation(PeValidationError),
    UefiLoadFailed(uefi::Status),
    UefiStartFailed(uefi::Status),
}

impl core::fmt::Display for BootError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotLaunchable => write!(f, "Entry is not launchable"),
            Self::DiskNotFound => write!(f, "Backing UEFI disk handle not found"),
            Self::SessionOpenFailed => write!(f, "Failed to open read-only DiskSession"),
            Self::PartitionOpenFailed => write!(f, "Failed to open host partition VFS"),
            Self::IsoOpenFailed => write!(f, "Failed to open payload file stream"),
            Self::ElTorito(e) => write!(f, "El Torito error: {}", e),
            Self::DiskImage(e) => write!(f, "Disk image error: {}", e),
            Self::LinuxLoad(e) => write!(f, "Linux EFI Stub error: {}", e),
            Self::WindowsWimInvalid => write!(f, "Invalid Windows WIM header (missing MSWIM magic)"),
            Self::WindowsBootMgrNotFound => {
                write!(f, "Windows Boot Manager (bootmgfw.efi) not found on discovered disks")
            }
            Self::PeValidation(e) => write!(f, "PE/COFF validation error: {}", e),
            Self::UefiLoadFailed(s) => write!(f, "UEFI LoadImage failed ({:?})", s),
            Self::UefiStartFailed(s) => write!(f, "UEFI StartImage failed ({:?})", s),
        }
    }
}

/// Launches a compatible `BootEntry` using the appropriate boot engine.
pub fn launch_entry(
    entry: &BootEntry,
    disks: &[UefiDiscoveredDisk],
    extra_cmdline: Option<&str>,
    parent_handle: Handle,
    arch: TargetArch,
) -> Result<(), BootError> {
    if !entry.is_launchable() {
        return Err(BootError::NotLaunchable);
    }

    match (entry.engine, &entry.source) {
        (
            BootEngine::DirectEfi,
            EntrySource::File {
                disk_index,
                partition_selector,
                path,
            },
        ) => {
            let disk = disks
                .iter()
                .find(|d| d.scan.disk_index == *disk_index)
                .ok_or(BootError::DiskNotFound)?;
            let part_size = disk
                .scan
                .partitions
                .iter()
                .find(|p| p.partition_selector == *partition_selector)
                .map(|p| p.size_bytes)
                .unwrap_or(0);
            efi::boot_efi_file(
                disk.handle,
                *partition_selector,
                part_size,
                path,
                parent_handle,
                arch,
            )
        }
        (
            BootEngine::LinuxEfiStub,
            EntrySource::File {
                disk_index,
                partition_selector,
                path,
            },
        ) if entry.payload == PayloadKind::LinuxKernel => {
            let disk = disks
                .iter()
                .find(|d| d.scan.disk_index == *disk_index)
                .ok_or(BootError::DiskNotFound)?;
            let host_media = disk
                .scan
                .partitions
                .iter()
                .find(|p| p.partition_selector == *partition_selector)
                .map(|p| p.host_media_id())
                .unwrap_or_default();
            linux::boot_host_linux_kernel(
                disk.handle,
                *partition_selector,
                path,
                &host_media,
                extra_cmdline,
                parent_handle,
                arch,
            )
        }
        (
            BootEngine::ElToritoEfi | BootEngine::LinuxEfiStub,
            EntrySource::File {
                disk_index,
                partition_selector,
                path,
            },
        ) => {
            let disk = disks
                .iter()
                .find(|d| d.scan.disk_index == *disk_index)
                .ok_or(BootError::DiskNotFound)?;
            let host_media = disk
                .scan
                .partitions
                .iter()
                .find(|p| p.partition_selector == *partition_selector)
                .map(|p| p.host_media_id())
                .unwrap_or_default();
            el_torito::boot_iso_file(
                disk.handle,
                *partition_selector,
                path,
                &host_media,
                extra_cmdline,
                parent_handle,
                arch,
            )
        }
        (
            BootEngine::ElToritoEfi,
            EntrySource::Partition {
                disk_index,
                partition_selector,
            },
        ) => {
            let disk = disks
                .iter()
                .find(|d| d.scan.disk_index == *disk_index)
                .ok_or(BootError::DiskNotFound)?;
            let part = disk
                .scan
                .partitions
                .iter()
                .find(|p| p.partition_selector == *partition_selector)
                .ok_or(BootError::PartitionOpenFailed)?;
            el_torito::boot_raw_iso_partition(
                disk.handle,
                part.offset_bytes,
                part.size_bytes,
                parent_handle,
                arch,
            )
        }
        (
            BootEngine::VirtualBlockEfi,
            EntrySource::File {
                disk_index,
                partition_selector,
                path,
            },
        ) => {
            let disk = disks
                .iter()
                .find(|d| d.scan.disk_index == *disk_index)
                .ok_or(BootError::DiskNotFound)?;
            disk_image::boot_disk_image_file(
                disk.handle,
                *partition_selector,
                path,
                parent_handle,
                arch,
            )
        }
        (
            BootEngine::WindowsWim,
            EntrySource::File {
                disk_index,
                partition_selector,
                path,
            },
        ) => windows::boot_windows_wim(
            disks,
            *disk_index,
            *partition_selector,
            path,
            parent_handle,
            arch,
        ),
        (
            BootEngine::ElToritoEfi,
            EntrySource::Url { url },
        ) => {
            let transport = crate::http_io::UefiHttpRangeTransport::connect(url)
                .map_err(|_| BootError::IsoOpenFailed)?;
            let mut http_io = reboot_core::http_range::HttpRangeRimRead::open(
                transport,
                reboot_core::http_range::HttpRangeOptions::default(),
            )
            .map_err(|_| BootError::IsoOpenFailed)?;
            let payload =
                reboot_core::discovery::extract_el_torito_efi_payload(&mut http_io, arch)
                    .map_err(BootError::ElTorito)?;
            uefi::println!(
                "      -> HTTP Range extracted {} ({} bytes; fetched {} KiB in {} reqs)",
                payload.efi_path,
                payload.bytes.len(),
                http_io.network_bytes_fetched() / 1024,
                http_io.network_requests()
            );
            efi::load_and_start_buffer(parent_handle, &payload.bytes, arch)
        }
        _ => Err(BootError::NotLaunchable),
    }
}
