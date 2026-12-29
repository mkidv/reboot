// SPDX-License-Identifier: MIT

//! Firmware-independent disk, partition, and payload discovery over `rimdisk::DiskSession`.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rimdisk::{DiskError, DiskSession};
use rimfs::core::vfs::FsVfs;
use rimfs::fat::FatVfs;
use rimfs::iso::IsoVfs;
use rimio::RimRead;

use crate::arch::{PeValidationError, TargetArch, validate_efi_pe};
use crate::distro::{HostMediaId, LinuxBootSpec, detect_linux_iso_profile, format_gpt_guid};
use crate::entries::{BootEngine, BootEntry, EntrySource, EntryState, PayloadKind};

/// Lightweight descriptor of a discovered partition or raw unpartitioned volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionDescriptor {
    pub disk_index: usize,
    /// `Some(1..=N)` for partitioned disks, `None` for unpartitioned / raw volumes.
    pub partition_selector: Option<usize>,
    pub name: String,
    pub kind: String,
    pub offset_bytes: u64,
    pub size_bytes: u64,
    pub fs_identifier: String,
    /// Lowercase dashed GPT PARTUUID if present (`None` for MBR / raw volumes).
    pub part_uuid: Option<String>,
}

impl PartitionDescriptor {
    /// Builds a [`HostMediaId`] for post-handoff Linux initramfs loopback resolution.
    pub fn host_media_id(&self) -> HostMediaId {
        HostMediaId {
            part_uuid: self.part_uuid.clone(),
            label: if self.name.is_empty() {
                None
            } else {
                Some(self.name.clone())
            },
            fs_identifier: self.fs_identifier.clone(),
        }
    }
}

/// Complete discovery result for a single `DiskSession`.
#[derive(Debug, Clone)]
pub struct DiskScanResult {
    pub disk_index: usize,
    pub scheme: String,
    pub sector_size: u64,
    pub logical_len: u64,
    pub partitions: Vec<PartitionDescriptor>,
    pub entries: Vec<BootEntry>,
}

/// Errors that can occur during El Torito lazy extraction and validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElToritoError {
    InvalidIso,
    ElToritoNotFound,
    FatMountFailed,
    EfiBinaryNotFound,
    EfiReadFailed,
    InvalidPe(PeValidationError),
}

impl core::fmt::Display for ElToritoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidIso => write!(f, "Invalid ISO 9660 image"),
            Self::ElToritoNotFound => write!(f, "No El Torito EFI boot record found"),
            Self::FatMountFailed => write!(f, "Failed to mount El Torito EFI FAT volume"),
            Self::EfiBinaryNotFound => write!(f, "No compatible .EFI binary found in El Torito"),
            Self::EfiReadFailed => write!(f, "Failed to read EFI executable payload"),
            Self::InvalidPe(e) => write!(f, "EFI validation failed: {}", e),
        }
    }
}

/// Materialized EFI executable extracted lazily from an ISO's El Torito EFI boot image.
#[derive(Debug, Clone)]
pub struct ElToritoPayload {
    pub efi_path: String,
    pub bytes: Vec<u8>,
}

/// Materialized EFI executable extracted lazily from a nested disk image container
/// (`.img`, `.vhd`, `.qcow2`, `.vdi`, `.vmdk`) via `DiskSession<'_>`.
#[derive(Debug, Clone)]
pub struct DiskImageEfiPayload {
    pub partition_selector: Option<usize>,
    pub efi_path: String,
    pub bytes: Vec<u8>,
}

/// Errors that can occur while probing and extracting an EFI binary from a nested disk image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskImageError {
    SessionOpenFailed,
    NoBootablePartition,
    EfiBinaryNotFound,
    EfiReadFailed,
    InvalidPe(PeValidationError),
}

impl core::fmt::Display for DiskImageError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::SessionOpenFailed => write!(f, "Failed to open nested disk image container"),
            Self::NoBootablePartition => write!(f, "No readable partition found inside disk image"),
            Self::EfiBinaryNotFound => write!(f, "No compatible .EFI binary found inside disk image"),
            Self::EfiReadFailed => write!(f, "Failed to read .EFI binary from disk image"),
            Self::InvalidPe(e) => write!(f, "Disk image EFI validation failed: {}", e),
        }
    }
}

/// Materialized Linux kernel + initrd stream extracted lazily from an ISO or host partition.
#[derive(Debug, Clone)]
pub struct LinuxKernelPayload {
    pub spec: LinuxBootSpec,
    pub kernel_bytes: Vec<u8>,
    pub initrd_bytes: Option<Vec<u8>>,
}

/// Errors that can occur while loading a Linux EFI Stub kernel + initrd.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxLoadError {
    InvalidIso,
    NoDistroProfile,
    KernelReadFailed,
    InitrdReadFailed,
    InvalidKernelPe(PeValidationError),
}

impl core::fmt::Display for LinuxLoadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidIso => write!(f, "Invalid ISO 9660 image"),
            Self::NoDistroProfile => write!(f, "No known Linux distro profile detected in ISO"),
            Self::KernelReadFailed => write!(f, "Failed to read Linux kernel image"),
            Self::InitrdReadFailed => write!(f, "Failed to read Linux initrd image"),
            Self::InvalidKernelPe(e) => write!(f, "Linux kernel EFI Stub validation failed: {}", e),
        }
    }
}

fn is_iso_file(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".iso")
}

fn is_disk_image_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".img")
        || lower.ends_with(".vhd")
        || lower.ends_with(".qcow2")
        || lower.ends_with(".vdi")
        || lower.ends_with(".vmdk")
}

fn is_wim_file(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".wim")
}

/// 8-byte Windows Imaging Format (`WIM`) file signature (`"MSWIM\0\0\0"`).
pub const WIM_MAGIC: &[u8; 8] = b"MSWIM\0\0\0";

/// Validates a `.wim` file header lazily by reading ONLY its first 8 bytes (zero whole-file buffering).
pub fn validate_wim_header(vfs: &mut dyn FsVfs, wim_path: &str) -> bool {
    let Ok(mut stream) = vfs.open_file(wim_path) else {
        return false;
    };
    let mut magic = [0u8; 8];
    stream.read_at(0, &mut magic).is_ok() && &magic == WIM_MAGIC
}

/// Non-recursive scan of standard Windows `.wim` / WinPE locations (`/sources/boot.wim`, `/WIM`, `/wim`).
pub fn search_windows_wim_entries(
    vfs: &mut dyn FsVfs,
    disk_index: usize,
    partition_selector: Option<usize>,
    fs_identifier: &str,
    arch: TargetArch,
) -> Vec<BootEntry> {
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();

    for dir in ["/sources", "/SOURCES", "/WIM", "/wim"] {
        let Ok(files) = vfs.read_dir(dir) else {
            continue;
        };
        for file in files {
            if !is_wim_file(&file) {
                continue;
            }
            let path = format!("{}/{}", dir, file);
            if seen.insert(path.to_ascii_lowercase()) {
                entries.push(BootEntry {
                    label: format!("Windows WIM: {}", path),
                    source: EntrySource::File {
                        disk_index,
                        partition_selector,
                        path,
                    },
                    payload: PayloadKind::WinPe,
                    engine: BootEngine::WindowsWim,
                    arch: Some(arch),
                    state: EntryState::Experimental,
                    fs_identifier: fs_identifier.to_string(),
                });
            }
        }
    }

    entries
}

/// Non-recursive scan of standard ISO locations (`/`, `/ISO`, `/ISOS`, `/boot`, etc.)
/// plus any caller-provided `extra_dirs` (e.g. from `reboot.toml`).
///
/// Deduplicates matches case-insensitively for FAT/ExFAT/NTFS.
pub fn search_standard_iso_locations_with_extra(
    vfs: &mut dyn FsVfs,
    extra_dirs: &[String],
) -> Vec<String> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();

    if let Ok(entries) = vfs.read_dir("/") {
        for entry in entries {
            if is_iso_file(&entry) {
                let full_path = format!("/{}", entry);
                if seen.insert(full_path.to_ascii_lowercase()) {
                    found.push(full_path);
                }
            }
        }
    }

    let candidate_dirs = ["ISO", "ISOS", "iso", "isos", "boot", "BOOT"];
    for dir in candidate_dirs {
        let dir_path = format!("/{}", dir);
        if let Ok(entries) = vfs.read_dir(&dir_path) {
            for entry in entries {
                if is_iso_file(&entry) {
                    let full_path = format!("/{}/{}", dir, entry);
                    if seen.insert(full_path.to_ascii_lowercase()) {
                        found.push(full_path);
                    }
                }
            }
        }
    }

    for extra in extra_dirs {
        let trimmed = extra.trim_matches('/');
        if trimmed.is_empty() {
            continue;
        }
        let dir_path = format!("/{}", trimmed);
        if let Ok(entries) = vfs.read_dir(&dir_path) {
            for entry in entries {
                if is_iso_file(&entry) {
                    let full_path = format!("{}/{}", dir_path, entry);
                    if seen.insert(full_path.to_ascii_lowercase()) {
                        found.push(full_path);
                    }
                }
            }
        }
    }

    found
}

/// Non-recursive scan of standard ISO locations (`/`, `/ISO`, `/ISOS`, `/boot`, etc.).
pub fn search_standard_iso_locations(vfs: &mut dyn FsVfs) -> Vec<String> {
    search_standard_iso_locations_with_extra(vfs, &[])
}

/// Non-recursive scan of standard disk image locations (`/`, `/IMG`, `/IMAGES`).
pub fn search_standard_disk_images(vfs: &mut dyn FsVfs) -> Vec<String> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();

    for dir in ["/", "/IMG", "/IMAGES", "/img", "/images"] {
        if let Ok(entries) = vfs.read_dir(dir) {
            for entry in entries {
                if is_disk_image_file(&entry) {
                    let full_path = if dir == "/" {
                        format!("/{}", entry)
                    } else {
                        format!("{}/{}", dir, entry)
                    };
                    if seen.insert(full_path.to_ascii_lowercase()) {
                        found.push(full_path);
                    }
                }
            }
        }
    }

    found
}

/// Discovers installed OS loaders, UKIs, and EFI tools on a partition (Phase 2A).
///
/// Intentionally skips `/EFI/BOOT/BOOTX64.EFI` and `/EFI/BOOT/BOOTAA64.EFI` to avoid
/// self-chaining back into REBOOT on the active ESP.
pub fn search_installed_efi_entries(
    vfs: &mut dyn FsVfs,
    disk_index: usize,
    partition_selector: Option<usize>,
    fs_identifier: &str,
    arch: TargetArch,
) -> Vec<BootEntry> {
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();

    let known_loaders: &[(&str, &str, PayloadKind)] = match arch {
        TargetArch::X86_64 => &[
            (
                "/EFI/Microsoft/Boot/bootmgfw.efi",
                "Windows Boot Manager",
                PayloadKind::Efi,
            ),
            (
                "/EFI/systemd/systemd-bootx64.efi",
                "systemd-boot",
                PayloadKind::Efi,
            ),
            ("/EFI/GRUB/grubx64.efi", "GRUB", PayloadKind::Efi),
            ("/EFI/ubuntu/grubx64.efi", "Ubuntu (GRUB)", PayloadKind::Efi),
            ("/EFI/debian/grubx64.efi", "Debian (GRUB)", PayloadKind::Efi),
            ("/EFI/fedora/grubx64.efi", "Fedora (GRUB)", PayloadKind::Efi),
            ("/EFI/BOOT/Shell.efi", "UEFI Shell", PayloadKind::Efi),
        ],
        TargetArch::Aarch64 => &[
            (
                "/EFI/Microsoft/Boot/bootmgfw.efi",
                "Windows Boot Manager (ARM64)",
                PayloadKind::Efi,
            ),
            (
                "/EFI/systemd/systemd-bootaa64.efi",
                "systemd-boot (ARM64)",
                PayloadKind::Efi,
            ),
            ("/EFI/GRUB/grubaa64.efi", "GRUB (ARM64)", PayloadKind::Efi),
            ("/EFI/BOOT/Shell.efi", "UEFI Shell (ARM64)", PayloadKind::Efi),
        ],
    };

    for &(path, label, payload) in known_loaders {
        if vfs.exists(path) && seen.insert(path.to_ascii_lowercase()) {
            entries.push(BootEntry {
                label: label.to_string(),
                source: EntrySource::File {
                    disk_index,
                    partition_selector,
                    path: path.to_string(),
                },
                payload,
                engine: BootEngine::DirectEfi,
                arch: Some(arch),
                state: EntryState::Chainloadable,
                fs_identifier: fs_identifier.to_string(),
            });
        }
    }

    // Unified Kernel Images (BLS standard: /EFI/Linux/*.efi)
    if let Ok(files) = vfs.read_dir("/EFI/Linux") {
        for file in files {
            if file.to_ascii_lowercase().ends_with(".efi") {
                let path = format!("/EFI/Linux/{}", file);
                if seen.insert(path.to_ascii_lowercase()) {
                    entries.push(BootEntry {
                        label: format!("UKI: {}", file),
                        source: EntrySource::File {
                            disk_index,
                            partition_selector,
                            path,
                        },
                        payload: PayloadKind::Uki,
                        engine: BootEngine::DirectEfi,
                        arch: Some(arch),
                        state: EntryState::Compatible,
                        fs_identifier: fs_identifier.to_string(),
                    });
                }
            }
        }
    }

    entries
}

/// Discovers installed Linux kernels (`/boot/vmlinuz*`) on a host partition (EXT4, FAT, ExFAT, NTFS).
pub fn search_host_linux_kernels(
    vfs: &mut dyn FsVfs,
    disk_index: usize,
    partition_selector: Option<usize>,
    fs_identifier: &str,
    arch: TargetArch,
) -> Vec<BootEntry> {
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();

    for dir in ["/boot", "/"] {
        let Ok(files) = vfs.read_dir(dir) else {
            continue;
        };
        for file in files {
            let lower = file.to_ascii_lowercase();
            if !lower.starts_with("vmlinuz") {
                continue;
            }
            let path = if dir == "/" {
                format!("/{}", file)
            } else {
                format!("{}/{}", dir, file)
            };
            if seen.insert(path.to_ascii_lowercase()) {
                entries.push(BootEntry {
                    label: format!("Linux Kernel: {}", file),
                    source: EntrySource::File {
                        disk_index,
                        partition_selector,
                        path,
                    },
                    payload: PayloadKind::LinuxKernel,
                    engine: BootEngine::LinuxEfiStub,
                    arch: Some(arch),
                    state: EntryState::Compatible,
                    fs_identifier: fs_identifier.to_string(),
                });
            }
        }
    }

    entries
}

/// Finds a matching initramfs/initrd for a host Linux kernel (e.g. `vmlinuz-linux` -> `initramfs-linux.img`).
pub fn find_matching_host_initrd(vfs: &mut dyn FsVfs, kernel_path: &str) -> Option<String> {
    let (dir, filename) = match kernel_path.rfind('/') {
        Some(0) => ("/", &kernel_path[1..]),
        Some(pos) => (&kernel_path[..pos], &kernel_path[pos + 1..]),
        None => ("/", kernel_path),
    };
    let suffix = filename
        .strip_prefix("vmlinuz-")
        .or_else(|| filename.strip_prefix("vmlinuz"))
        .unwrap_or("");

    let mut candidates = Vec::new();
    if !suffix.is_empty() {
        candidates.push(format!("initramfs-{}.img", suffix));
        candidates.push(format!("initrd.img-{}", suffix));
        candidates.push(format!("initrd-{}", suffix));
        candidates.push(format!("initramfs-{}", suffix));
    }
    candidates.push("initramfs-linux.img".to_string());
    candidates.push("initrd.img".to_string());
    candidates.push("initrd".to_string());

    for cand in candidates {
        let full = if dir == "/" {
            format!("/{}", cand)
        } else {
            format!("{}/{}", dir, cand)
        };
        if vfs.exists(&full) {
            return Some(full);
        }
    }

    None
}

/// Extracts a Linux EFI Stub kernel + matching initrd directly from a host partition VFS
/// (e.g. EXT4 `/boot/vmlinuz-linux`) without needing GRUB or copying kernels to the ESP.
pub fn extract_host_linux_payload(
    vfs: &mut dyn FsVfs,
    kernel_path: &str,
    host_media: &HostMediaId,
    arch: TargetArch,
) -> Result<LinuxKernelPayload, LinuxLoadError> {
    let kernel_bytes = vfs
        .read_file(kernel_path)
        .map_err(|_| LinuxLoadError::KernelReadFailed)?;

    validate_efi_pe(&kernel_bytes, arch).map_err(LinuxLoadError::InvalidKernelPe)?;

    let (initrd_paths, initrd_bytes) = if let Some(initrd_path) =
        find_matching_host_initrd(vfs, kernel_path)
    {
        let bytes = vfs
            .read_file(&initrd_path)
            .map_err(|_| LinuxLoadError::InitrdReadFailed)?;
        (alloc::vec![initrd_path], Some(bytes))
    } else {
        (Vec::new(), None)
    };

    let root_arg = if let Some(ref partuuid) = host_media.part_uuid {
        format!("root=PARTUUID={} rw", partuuid)
    } else if let Some(ref label) = host_media.label {
        format!("root=LABEL={} rw", label)
    } else {
        String::from("rw")
    };

    let cmdline = format!(
        "{} console=tty0 console=ttyS0,115200n8",
        root_arg
    );

    let spec = LinuxBootSpec {
        distro: crate::distro::DistroKind::Custom,
        display_name: format!("Host Linux ({})", kernel_path),
        kernel_path: kernel_path.to_string(),
        initrd_paths,
        cmdline,
        post_handoff_supported: host_media.part_uuid.is_some() || host_media.label.is_some(),
    };

    Ok(LinuxKernelPayload {
        spec,
        kernel_bytes,
        initrd_bytes,
    })
}

/// Scans a `DiskSession` for partitions and bootable/explorable payloads without modifying the disk.
pub fn scan_session(
    disk_index: usize,
    session: &mut DiskSession<'_>,
    arch: TargetArch,
) -> Result<DiskScanResult, DiskError> {
    scan_session_with_extra_dirs(disk_index, session, arch, &[])
}

/// Scans a `DiskSession` with optional extra ISO directories (e.g. from `reboot.toml`).
pub fn scan_session_with_extra_dirs(
    disk_index: usize,
    session: &mut DiskSession<'_>,
    arch: TargetArch,
    extra_iso_dirs: &[String],
) -> Result<DiskScanResult, DiskError> {
    let is_partitioned = session.is_partitioned();
    let scheme = session.scheme_name();
    let sector_size = session.sector_size();
    let logical_len = session.logical_len();

    // Extract GPT unique_guid (PARTUUID) per 1-based partition index if available.
    let part_uuids: Vec<Option<String>> = session
        .raw_partitions()
        .iter()
        .map(|p| {
            if p.unique_guid == [0u8; 16] {
                None
            } else {
                Some(format_gpt_guid(&p.unique_guid))
            }
        })
        .collect();

    let summaries = session.summarize_partitions()?;
    let mut partitions = Vec::with_capacity(summaries.len());
    let mut entries = Vec::new();

    for summary in summaries {
        let selector = if is_partitioned {
            Some(summary.index)
        } else {
            None
        };
        let part_uuid = if is_partitioned && summary.index > 0 {
            part_uuids.get(summary.index - 1).cloned().flatten()
        } else {
            None
        };

        let desc = PartitionDescriptor {
            disk_index,
            partition_selector: selector,
            name: summary.name.clone(),
            kind: summary.kind.clone(),
            offset_bytes: summary.offset_bytes,
            size_bytes: summary.size_bytes,
            fs_identifier: summary.fs_identifier.clone(),
            part_uuid,
        };

        if summary.fs_identifier == "ISO9660" {
            let label = if summary.name.is_empty() {
                format!("Raw ISO9660 (Disk {})", disk_index)
            } else {
                format!("ISO9660: {}", summary.name)
            };
            entries.push(BootEntry {
                label,
                source: EntrySource::Partition {
                    disk_index,
                    partition_selector: selector,
                },
                payload: PayloadKind::Iso,
                engine: BootEngine::ElToritoEfi,
                arch: Some(arch),
                state: EntryState::Chainloadable,
                fs_identifier: summary.fs_identifier.clone(),
            });
        } else if summary.fs_identifier != "Raw / Unknown" {
            if let Ok(mut vfs) = session.open_vfs_read(selector) {
                for iso_path in search_standard_iso_locations_with_extra(vfs.as_mut(), extra_iso_dirs) {
                    entries.push(BootEntry {
                        label: iso_path.clone(),
                        source: EntrySource::File {
                            disk_index,
                            partition_selector: selector,
                            path: iso_path,
                        },
                        payload: PayloadKind::Iso,
                        engine: BootEngine::ElToritoEfi,
                        arch: Some(arch),
                        state: EntryState::Chainloadable,
                        fs_identifier: summary.fs_identifier.clone(),
                    });
                }

                // Installed EFI loaders and UKIs
                entries.extend(search_installed_efi_entries(
                    vfs.as_mut(),
                    disk_index,
                    selector,
                    &summary.fs_identifier,
                    arch,
                ));

                // Direct host Linux kernels (/boot/vmlinuz*)
                entries.extend(search_host_linux_kernels(
                    vfs.as_mut(),
                    disk_index,
                    selector,
                    &summary.fs_identifier,
                    arch,
                ));

                // Windows Setup / WinPE images (/sources/*.wim, /WIM/*.wim)
                entries.extend(search_windows_wim_entries(
                    vfs.as_mut(),
                    disk_index,
                    selector,
                    &summary.fs_identifier,
                    arch,
                ));

                for img_path in search_standard_disk_images(vfs.as_mut()) {
                    entries.push(BootEntry {
                        label: img_path.clone(),
                        source: EntrySource::File {
                            disk_index,
                            partition_selector: selector,
                            path: img_path,
                        },
                        payload: PayloadKind::DiskImage,
                        engine: BootEngine::VirtualBlockEfi,
                        arch: Some(arch),
                        state: EntryState::Experimental,
                        fs_identifier: summary.fs_identifier.clone(),
                    });
                }
            }
        }

        partitions.push(desc);
    }

    Ok(DiskScanResult {
        disk_index,
        scheme,
        sector_size,
        logical_len,
        partitions,
        entries,
    })
}

/// Locates a bootable `.efi` executable inside an El Torito FAT volume for `arch`.
pub fn find_boot_binary(vfs: &mut dyn FsVfs, arch: TargetArch) -> Option<String> {
    for path in arch.standard_efi_paths() {
        if vfs.exists(path) {
            return Some((*path).to_string());
        }
    }

    for dir in ["/EFI/BOOT", "/efi/boot", "/EFI", "/efi", "/"] {
        if let Ok(entries) = vfs.read_dir(dir) {
            for entry in entries {
                if entry.to_ascii_lowercase().ends_with(".efi") {
                    if dir == "/" {
                        return Some(format!("/{}", entry));
                    } else {
                        return Some(format!("{}/{}", dir, entry));
                    }
                }
            }
        }
    }

    None
}

/// Lazily parses an ISO 9660 stream, opens its El Torito EFI FAT image, and materializes
/// ONLY the final `.efi` executable after validating its PE/COFF header for `arch`.
pub fn extract_el_torito_efi_payload<IO: RimRead>(
    iso_io: IO,
    arch: TargetArch,
) -> Result<ElToritoPayload, ElToritoError> {
    let mut iso_vfs = IsoVfs::open(iso_io).map_err(|_| ElToritoError::InvalidIso)?;

    let el_torito_stream = iso_vfs
        .open_el_torito_efi_image()
        .map_err(|_| ElToritoError::ElToritoNotFound)?
        .ok_or(ElToritoError::ElToritoNotFound)?;

    let mut fat_vfs = FatVfs::open(el_torito_stream).map_err(|_| ElToritoError::FatMountFailed)?;
    let efi_path =
        find_boot_binary(&mut fat_vfs, arch).ok_or(ElToritoError::EfiBinaryNotFound)?;

    let bytes = fat_vfs
        .read_file(&efi_path)
        .map_err(|_| ElToritoError::EfiReadFailed)?;

    validate_efi_pe(&bytes, arch).map_err(ElToritoError::InvalidPe)?;

    Ok(ElToritoPayload { efi_path, bytes })
}

/// Lazily opens an ISO 9660 stream, detects a known Linux Live distro profile, and materializes
/// ONLY the Linux EFI Stub kernel + initrd (never buffering the full ISO in RAM).
pub fn extract_linux_iso_payload<IO: RimRead>(
    iso_io: IO,
    iso_path_on_host: &str,
    host_media: &HostMediaId,
    arch: TargetArch,
) -> Result<LinuxKernelPayload, LinuxLoadError> {
    let mut iso_vfs = IsoVfs::open(iso_io).map_err(|_| LinuxLoadError::InvalidIso)?;

    let spec = detect_linux_iso_profile(&mut iso_vfs, iso_path_on_host, host_media, arch)
        .ok_or(LinuxLoadError::NoDistroProfile)?;

    let kernel_bytes = iso_vfs
        .read_file(&spec.kernel_path)
        .map_err(|_| LinuxLoadError::KernelReadFailed)?;

    validate_efi_pe(&kernel_bytes, arch).map_err(LinuxLoadError::InvalidKernelPe)?;

    let initrd_bytes = if spec.initrd_paths.is_empty() {
        None
    } else {
        let mut combined = Vec::new();
        for path in &spec.initrd_paths {
            let chunk = iso_vfs
                .read_file(path)
                .map_err(|_| LinuxLoadError::InitrdReadFailed)?;
            combined.extend_from_slice(&chunk);
            // Align concatenated cpio archives to 4-byte boundary as required by Linux initramfs
            while !combined.len().is_multiple_of(4) {
                combined.push(0);
            }
        }
        Some(combined)
    };

    Ok(LinuxKernelPayload {
        spec,
        kernel_bytes,
        initrd_bytes,
    })
}

/// Lazily opens a nested disk image stream (`.img`, `.vhd`, `.qcow2`, `.vdi`, `.vmdk`) using
/// `DiskSession<'_>`, locates a compatible `.efi` bootloader inside its ESP or readable partitions,
/// validates the PE/COFF header for `arch`, and materializes ONLY the final `.efi` binary.
pub fn extract_disk_image_efi_payload<'a>(
    image_stream: alloc::boxed::Box<dyn RimRead + 'a>,
    arch: TargetArch,
) -> Result<DiskImageEfiPayload, DiskImageError> {
    let mut session = DiskSession::from_read(image_stream, rimdisk::SessionMode::ReadOnly, None)
        .map_err(|_| DiskImageError::SessionOpenFailed)?;
    let is_partitioned = session.is_partitioned();
    let summaries = session
        .summarize_partitions()
        .map_err(|_| DiskImageError::NoBootablePartition)?;

    let mut readable_any = false;
    for summary in summaries {
        if summary.fs_identifier == "Raw / Unknown" {
            continue;
        }
        let selector = if is_partitioned {
            Some(summary.index)
        } else {
            None
        };
        let Ok(mut vfs) = session.open_vfs_read(selector) else {
            continue;
        };
        readable_any = true;

        // Prefer standard EFI boot path or known OS loader inside the disk image.
        let candidate_path = find_boot_binary(vfs.as_mut(), arch).or_else(|| {
            search_installed_efi_entries(vfs.as_mut(), 0, selector, &summary.fs_identifier, arch)
                .into_iter()
                .find_map(|e| match e.source {
                    EntrySource::File { path, .. } => Some(path),
                    _ => None,
                })
        });

        if let Some(efi_path) = candidate_path {
            let bytes = vfs
                .read_file(&efi_path)
                .map_err(|_| DiskImageError::EfiReadFailed)?;
            validate_efi_pe(&bytes, arch).map_err(DiskImageError::InvalidPe)?;
            return Ok(DiskImageEfiPayload {
                partition_selector: selector,
                efi_path,
                bytes,
            });
        }
    }

    if !readable_any {
        Err(DiskImageError::NoBootablePartition)
    } else {
        Err(DiskImageError::EfiBinaryNotFound)
    }
}
