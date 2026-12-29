// SPDX-License-Identifier: MIT

//! Core installation and non-destructive ESP update routines for `reboot-installer`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use rimdisk::{DiskSession, SessionMode};
use rimfs::core::resolver::{FileAttributes, FsNode};
use rimgen::builder::{BuildEvent, BuildOptions, BuildReport, build_on_io_with_options_and_events};
use rimgen::guid::{GuidGenerator, SeededGuidGenerator};
use rimgen::layout::{Filesystem, Layout, Partition, PartitionKind};
use rimio::prelude::{ReadOnlyFileRimIO, RimIO, RimRead, SliceRimIO};

include!(concat!(env!("OUT_DIR"), "/embedded_efi.rs"));

/// Fixed 64 MiB FAT32 EFI System Partition size.
pub const DEFAULT_ESP_BYTES: u64 = 64 * 1024 * 1024;
/// Minimum total target size (128 MiB: 64 MiB ESP + >= 64 MiB ExFAT ISO_DATA).
pub const MIN_TARGET_BYTES: u64 = 128 * 1024 * 1024;

/// Payloads to install or update on a Reboot drive.
#[derive(Debug, Clone)]
pub struct RebootPayloads {
    pub boot_x64: Option<Vec<u8>>,
    pub boot_aa64: Option<Vec<u8>>,
    pub reboot_toml: Option<Vec<u8>>,
    pub iso_files: Vec<PathBuf>,
}

impl RebootPayloads {
    pub fn ensure_has_efi(&self) -> Result<()> {
        if self.boot_x64.is_none() && self.boot_aa64.is_none() {
            bail!("At least one EFI binary (--x64 or --aa64) must be provided");
        }
        Ok(())
    }
}

/// Result of a non-destructive ESP update.
#[derive(Debug, Clone)]
pub struct UpdateReport {
    pub esp_partition_index: usize,
    pub updated_files: Vec<String>,
}

/// Synthesizes a fresh GPT + FAT32 ESP (`REBOOT`) + ExFAT (`ISOS`) layout onto `io`
/// via `rimgen`, reporting live [`BuildEvent`] progress, then optionally streams any
/// `--iso` files onto the ExFAT `/ISO/` directory without buffering them in RAM.
pub fn install_to_io<IO, F>(
    io: &mut IO,
    total_bytes: u64,
    sector_size: u32,
    payloads: &RebootPayloads,
    mut on_event: F,
) -> Result<BuildReport>
where
    IO: RimIO,
    F: for<'a> FnMut(BuildEvent<'a>),
{
    payloads.ensure_has_efi()?;

    if total_bytes < MIN_TARGET_BYTES {
        bail!(
            "Target size ({} MiB) is smaller than the minimum 128 MiB required for ESP + ISOS",
            total_bytes / (1024 * 1024)
        );
    }

    let bs = u64::from(sector_size.max(512));
    let total_sectors = total_bytes / bs;
    let esp_sectors = DEFAULT_ESP_BYTES / bs;
    // Leave 8192 sectors (4 MiB) headroom for primary/backup GPT + 3x 1 MiB partition alignment.
    let data_sectors = total_sectors
        .checked_sub(esp_sectors + 8192)
        .filter(|&s| s > 0)
        .ok_or_else(|| anyhow::anyhow!("Target drive too small after GPT alignment"))?;

    let mut boot_children = Vec::new();
    if let Some(ref x64) = payloads.boot_x64 {
        boot_children.push(FsNode::new_file("BOOTX64.EFI", x64.clone()));
    }
    if let Some(ref aa64) = payloads.boot_aa64 {
        boot_children.push(FsNode::new_file("BOOTAA64.EFI", aa64.clone()));
    }

    let mut esp_children = vec![FsNode::Dir {
        name: "EFI".to_string(),
        attr: FileAttributes::new_dir(),
        children: vec![FsNode::Dir {
            name: "BOOT".to_string(),
            attr: FileAttributes::new_dir(),
            children: boot_children,
        }],
    }];
    if let Some(ref toml_bytes) = payloads.reboot_toml {
        esp_children.push(FsNode::new_file("reboot.toml", toml_bytes.clone()));
    }

    let esp_tree = FsNode::Container {
        attr: FileAttributes::new_dir(),
        children: esp_children,
    };
    let data_tree = FsNode::Container {
        attr: FileAttributes::new_dir(),
        children: vec![FsNode::Dir {
            name: "ISO".to_string(),
            attr: FileAttributes::new_dir(),
            children: vec![],
        }],
    };

    let mut guid_gen = SeededGuidGenerator::new(0x5245_424F_4F54_0500);
    let esp = Partition::new(
        "REBOOT_ESP",
        PartitionKind::Esp,
        Filesystem::Fat32,
        esp_sectors,
        guid_gen.generate_guid(),
    )
    .with_bootable(true)
    .with_label("REBOOT")
    .with_root(esp_tree);

    let data = Partition::new(
        "ISO_DATA",
        PartitionKind::Data,
        Filesystem::ExFat,
        data_sectors,
        guid_gen.generate_guid(),
    )
    .with_label("ISOS")
    .with_root(data_tree);

    let mut layout = Layout::new(guid_gen.generate_guid())
        .add_partition(esp)
        .add_partition(data);
    layout.total_disk_sectors = Some(total_sectors);

    // Wipe stale MBR / primary GPT sectors on previously used drives before synthesis.
    io.zero_at(0, 64 * 1024)
        .map_err(|e| anyhow::anyhow!("Failed to wipe initial disk headers: {e:?}"))?;

    let report = build_on_io_with_options_and_events(
        &mut layout,
        io,
        BuildOptions::default(),
        &mut on_event,
    )
    .map_err(|e| anyhow::anyhow!("rimgen synthesis failed: {e:?}"))?;

    io.flush()
        .map_err(|e| anyhow::anyhow!("flush after rimgen failed: {e:?}"))?;

    // Stream any requested ISO files directly into `/ISO/` on partition 2 (ExFAT)
    if !payloads.iso_files.is_empty() {
        stream_isos_to_data_partition(io, &payloads.iso_files)?;
        io.flush()
            .map_err(|e| anyhow::anyhow!("flush after ISO copy failed: {e:?}"))?;
    }

    Ok(report)
}

/// Streams host ISO files into `/ISO/<filename>` on the ExFAT data partition (partition 2)
/// using `ReadOnlyFileRimIO` so even 8 GiB ISOs never get buffered in RAM.
fn stream_isos_to_data_partition<IO: RimIO>(io: &mut IO, iso_files: &[PathBuf]) -> Result<()> {
    let mut session = DiskSession::from_io(Box::new(io), SessionMode::ReadWrite, None)
        .map_err(|e| anyhow::anyhow!("Failed to open DiskSession for ISO copy: {e:?}"))?;

    let mut vfs = session
        .open_vfs_mut(Some(2))
        .map_err(|e| anyhow::anyhow!("Failed to open ExFAT partition 2 for ISO copy: {e:?}"))?;

    for iso_path in iso_files {
        let filename = iso_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow::anyhow!("Invalid ISO filename: {}", iso_path.display()))?;
        let dst_path = format!("/ISO/{filename}");
        let mut reader = ReadOnlyFileRimIO::open(iso_path)
            .with_context(|| format!("Failed to open ISO '{}'", iso_path.display()))?;
        let size = reader
            .total_size()
            .map_err(|e| anyhow::anyhow!("Failed to stat ISO '{}': {e:?}", iso_path.display()))?;
        let attrs = FileAttributes::new_file();
        vfs.write_file(&dst_path, &mut reader, size, &attrs, true)
            .map_err(|e| anyhow::anyhow!("Failed to stream '{dst_path}': {e:?}"))?;
    }

    Ok(())
}

/// Non-destructively locates an existing FAT32 EFI System Partition on `io` and updates
/// `BOOTX64.EFI`, `BOOTAA64.EFI`, and/or `reboot.toml` in-place without touching any other partition.
pub fn update_existing_esp<IO: RimIO>(
    io: &mut IO,
    payloads: &RebootPayloads,
) -> Result<UpdateReport> {
    if payloads.boot_x64.is_none() && payloads.boot_aa64.is_none() && payloads.reboot_toml.is_none()
    {
        bail!("Nothing to update: provide at least one of --x64, --aa64, or --config");
    }

    let mut session = DiskSession::from_io(Box::new(io), SessionMode::ReadWrite, None)
        .map_err(|e| anyhow::anyhow!("Failed to open target DiskSession (ReadWrite): {e:?}"))?;

    let summaries = session
        .summarize_partitions()
        .map_err(|e| anyhow::anyhow!("Failed to summarize partitions: {e:?}"))?;

    // Prefer an explicit ESP / FAT partition.
    let esp = summaries
        .iter()
        .find(|p| {
            let kind_l = p.kind.to_ascii_lowercase();
            let name_l = p.name.to_ascii_lowercase();
            (kind_l.contains("efi") || kind_l.contains("esp") || name_l.contains("reboot"))
                && p.fs_identifier.starts_with("FAT")
        })
        .or_else(|| {
            summaries
                .iter()
                .find(|p| p.fs_identifier.starts_with("FAT"))
        })
        .ok_or_else(|| anyhow::anyhow!("No FAT EFI System Partition found on target disk"))?;

    let esp_index = esp.index;
    let mut vfs = session.open_vfs_mut(Some(esp_index)).map_err(|e| {
        anyhow::anyhow!("Failed to open ESP partition {esp_index} ReadWrite: {e:?}")
    })?;

    // Ensure `/EFI` and `/EFI/BOOT` directories exist.
    let dir_attrs = FileAttributes::new_dir();
    if !vfs.exists("/EFI") {
        let _ = vfs.create_dir("/EFI", &dir_attrs);
    }
    if !vfs.exists("/EFI/BOOT") {
        let _ = vfs.create_dir("/EFI/BOOT", &dir_attrs);
    }

    let file_attrs = FileAttributes::new_file();
    let mut updated_files = Vec::new();

    if let Some(ref x64) = payloads.boot_x64 {
        let mut r = SliceRimIO::new(x64);
        vfs.write_file(
            "/EFI/BOOT/BOOTX64.EFI",
            &mut r,
            x64.len() as u64,
            &file_attrs,
            true,
        )
        .map_err(|e| anyhow::anyhow!("Failed to write /EFI/BOOT/BOOTX64.EFI: {e:?}"))?;
        updated_files.push("/EFI/BOOT/BOOTX64.EFI".to_string());
    }

    if let Some(ref aa64) = payloads.boot_aa64 {
        let mut r = SliceRimIO::new(aa64);
        vfs.write_file(
            "/EFI/BOOT/BOOTAA64.EFI",
            &mut r,
            aa64.len() as u64,
            &file_attrs,
            true,
        )
        .map_err(|e| anyhow::anyhow!("Failed to write /EFI/BOOT/BOOTAA64.EFI: {e:?}"))?;
        updated_files.push("/EFI/BOOT/BOOTAA64.EFI".to_string());
    }

    if let Some(ref toml_bytes) = payloads.reboot_toml {
        let mut r = SliceRimIO::new(toml_bytes);
        vfs.write_file(
            "/reboot.toml",
            &mut r,
            toml_bytes.len() as u64,
            &file_attrs,
            true,
        )
        .map_err(|e| anyhow::anyhow!("Failed to write /reboot.toml: {e:?}"))?;
        updated_files.push("/reboot.toml".to_string());
    }

    drop(vfs);
    drop(session);

    Ok(UpdateReport {
        esp_partition_index: esp_index,
        updated_files,
    })
}

/// Auto-discovers locally built `reboot.efi` binaries relative to both the current working
/// directory and the executable's own directory (works even when launched from `C:\Windows\System32`
/// in an elevated Administrator terminal or by double-clicking `reboot-installer.exe`).
pub fn detect_default_efi_binary(target_triple: &str) -> Option<PathBuf> {
    let rel = Path::new("target")
        .join(target_triple)
        .join("release/reboot.efi");
    let mut candidates = vec![rel.clone(), Path::new("../..").join(&rel)];

    if let Ok(exe) = std::env::current_exe() {
        let colocated = match target_triple {
            "x86_64-unknown-uefi" => "BOOTX64.EFI",
            "aarch64-unknown-uefi" => "BOOTAA64.EFI",
            _ => "reboot.efi",
        };
        for ancestor in exe.ancestors().skip(1).take(6) {
            candidates.push(ancestor.join(&rel));
            candidates.push(ancestor.join(colocated));
        }
    }

    candidates.into_iter().find(|p| p.is_file())
}

/// Resolves an EFI binary by checking an explicit override path, then a colocated/local file,
/// and finally the binary embedded directly inside `reboot-installer`.
pub fn resolve_efi_payload(
    explicit: Option<&Path>,
    target_triple: &str,
) -> Result<Option<(String, Vec<u8>)>> {
    if let Some(p) = explicit {
        let bytes = std::fs::read(p).with_context(|| format!("Failed to read {}", p.display()))?;
        return Ok(Some((p.display().to_string(), bytes)));
    }

    let embedded = match target_triple {
        "x86_64-unknown-uefi" => EMBEDDED_BOOT_X64,
        "aarch64-unknown-uefi" => EMBEDDED_BOOT_AA64,
        _ => None,
    };
    if let Some(bytes) = embedded {
        return Ok(Some((
            format!("embedded ({} KiB)", bytes.len() / 1024),
            bytes.to_vec(),
        )));
    }

    if let Some(p) = detect_default_efi_binary(target_triple) {
        let bytes = std::fs::read(&p).with_context(|| format!("Failed to read {}", p.display()))?;
        return Ok(Some((p.display().to_string(), bytes)));
    }

    Ok(None)
}
