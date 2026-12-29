// SPDX-License-Identifier: MIT

//! Builds reproducible GPT test disk images using RIM 0.12.0:
//! - Default mode (no args): 128 MiB GPT disk (ESP FAT32 + EXT4 `/ISO/test.iso` -> `test-stub.efi`)
//! - Real ISO mode (`--iso <path> [out.img]`): streaming GPT disk (ESP FAT32 + ExFAT `/ISO/<filename>`)
//!   built directly on `FileRimIO` without loading the ISO into RAM.

use std::fs::{self, OpenOptions};
use std::path::Path;

use rimfs::core::resolver::{FileAttributes, FsNode};
use rimfs::{FsFormatter, FsTreeInjector};
use rimio::prelude::*;
use rimpart::DEFAULT_SECTOR_SIZE;
use rimpart::gpt::{GptEntry, write_gpt_from_entries};
use rimpart::mbr::Mbr;

fn build_real_iso_disk(
    iso_path: &Path,
    out_path: &Path,
    reboot_bytes: Vec<u8>,
) -> Result<(), Box<dyn std::error::Error>> {
    let iso_file = fs::File::open(iso_path)
        .map_err(|e| format!("Failed to open {}: {}", iso_path.display(), e))?;
    let iso_len = iso_file.metadata()?.len();
    let iso_name = iso_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("Invalid ISO filename")?
        .to_string();

    println!(
        "[mktestdisk] Streaming real ISO \"{}\" ({} MiB) into {}...",
        iso_name,
        iso_len / (1024 * 1024),
        out_path.display()
    );

    let esp_start_lba = 2048u64;
    let esp_sectors = 67_584u64; // 33 MiB FAT32
    let esp_end_lba = esp_start_lba + esp_sectors - 1;

    // ExFAT data partition: ISO size + 64 MiB headroom, rounded up to 1 MiB
    let data_bytes = (iso_len + 64 * 1024 * 1024).next_multiple_of(1024 * 1024);
    let data_sectors = data_bytes / DEFAULT_SECTOR_SIZE;
    let data_start_lba = esp_end_lba + 1;
    let data_end_lba = data_start_lba + data_sectors - 1;
    let total_sectors = data_end_lba + 1 + 64; // reserve backup GPT
    let disk_size = total_sectors * DEFAULT_SECTOR_SIZE;

    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let out_file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(out_path)?;
    out_file.set_len(disk_size)?;
    let mut disk_io = FileRimIO::new(out_file);

    let esp_offset = esp_start_lba * DEFAULT_SECTOR_SIZE;
    let esp_size = esp_sectors * DEFAULT_SECTOR_SIZE;
    let data_offset = data_start_lba * DEFAULT_SECTOR_SIZE;
    let data_size = data_sectors * DEFAULT_SECTOR_SIZE;

    // 1. Format & populate ESP (FAT32)
    {
        let mut esp_view = BoundedRimIO::new(&mut disk_io, esp_offset, esp_size);
        let esp_meta = rimfs::fat::FatMeta::new_fat32(esp_size, Some("EFI"))?;
        rimfs::fat::FatFormatter::new(&mut esp_view, &esp_meta).format(false)?;

        let mut esp_tree = FsNode::Container {
            attr: FileAttributes::new_dir(),
            children: vec![FsNode::Dir {
                name: "EFI".to_string(),
                attr: FileAttributes::new_dir(),
                children: vec![FsNode::Dir {
                    name: "BOOT".to_string(),
                    attr: FileAttributes::new_dir(),
                    children: vec![FsNode::new_file("BOOTX64.EFI", reboot_bytes)],
                }],
            }],
        };
        rimfs::fat::FatInjector::new(&mut esp_view, &esp_meta)?.inject_tree(&mut esp_tree)?;
    }

    // 2. Format & populate DATA (ExFAT) by streaming directly from ReadOnlyFileRimIO!
    {
        let mut data_view = BoundedRimIO::new(&mut disk_io, data_offset, data_size);
        let exfat_meta = rimfs::exfat::ExFatMeta::new(data_size, Some("ISO_DATA"))?;
        rimfs::exfat::ExFatFormatter::new(&mut data_view, &exfat_meta).format(false)?;

        let iso_reader = ReadOnlyFileRimIO::from_file(iso_file)?;
        let mut data_tree = FsNode::Container {
            attr: FileAttributes::new_dir(),
            children: vec![FsNode::Dir {
                name: "ISO".to_string(),
                attr: FileAttributes::new_dir(),
                children: vec![FsNode::File {
                    name: iso_name,
                    source: Box::new(iso_reader),
                    attr: FileAttributes::new_file(),
                }],
            }],
        };
        rimfs::exfat::ExFatInjector::new(&mut data_view, &exfat_meta)?
            .inject_tree(&mut data_tree)?;
    }

    // 3. Protective MBR + GPT
    let protective_mbr = Mbr::new_protective(total_sectors);
    disk_io.write_struct(0, &protective_mbr)?;

    let entries = [
        GptEntry::new(
            rimpart::guids::GPT_PARTITION_TYPE_ESP,
            [0x01u8; 16],
            esp_start_lba,
            esp_end_lba,
            0,
            "EFI System Partition",
        ),
        GptEntry::new(
            rimpart::guids::GPT_PARTITION_TYPE_DATA,
            [0x78, 0x56, 0x34, 0x12, 0xBC, 0x9A, 0xF0, 0xDE, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
            data_start_lba,
            data_end_lba,
            0,
            "ISO_DATA",
        ),
    ];
    write_gpt_from_entries(&mut disk_io, &entries, total_sectors, [0xBBu8; 16])
        .map_err(|e| format!("GPT write failed: {}", e))?;
    disk_io.flush()?;

    println!(
        "[mktestdisk] Wrote {} ({} MiB, ExFAT PARTUUID=12345678-9abc-def0-1122-334455667788)",
        out_path.display(),
        disk_size / (1024 * 1024)
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let reboot_path = Path::new("target/x86_64-unknown-uefi/release/reboot.efi");
    let reboot_bytes = fs::read(reboot_path)
        .map_err(|e| format!("Failed to read {}: {}", reboot_path.display(), e))?;

    if args.len() >= 3 && args[1] == "--iso" {
        let iso_path = Path::new(&args[2]);
        let out_path = if args.len() >= 4 {
            Path::new(&args[3])
        } else {
            Path::new("target/sysrescue_disk.img")
        };
        return build_real_iso_disk(iso_path, out_path, reboot_bytes);
    }

    let stub_path = Path::new("tools/test-stub/target/x86_64-unknown-uefi/release/test-stub.efi");
    let stub_bytes = fs::read(stub_path)
        .map_err(|e| format!("Failed to read {}: {}", stub_path.display(), e))?;

    println!(
        "[mktestdisk] reboot.efi = {} bytes, test-stub.efi = {} bytes",
        reboot_bytes.len(),
        stub_bytes.len()
    );

    // 1. Build test.iso with El Torito EFI boot image
    let iso_size = 3 * 1024 * 1024usize;
    let mut iso_meta = rimfs::iso::IsoMeta::new(iso_size as u64, Some("REBOOT_TEST"))?;
    iso_meta.boot_efi = Some(stub_bytes);

    let mut iso_buf = vec![0u8; iso_size];
    {
        let mut iso_io = MemRimIO::new(&mut iso_buf);
        let mut iso_tree = FsNode::Container {
            attr: FileAttributes::new_dir(),
            children: vec![FsNode::new_file(
                "README.TXT",
                b"REBOOT 2.0 Phase 1 El Torito Test ISO".to_vec(),
            )],
        };
        rimfs::iso::IsoInjector::new(&mut iso_io, &iso_meta)?.inject_tree(&mut iso_tree)?;
    }
    println!("[mktestdisk] Built test.iso ({} bytes)", iso_buf.len());

    // 2. Allocate 128 MiB GPT disk
    let total_sectors = 262_144u64;
    let disk_size = total_sectors * DEFAULT_SECTOR_SIZE;
    let mut disk_data = vec![0u8; disk_size as usize];
    let mut disk_io = MemRimIO::new(&mut disk_data);

    let esp_start_lba = 2048u64;
    let esp_sectors = 67_584u64; // 33 MiB FAT32
    let esp_end_lba = esp_start_lba + esp_sectors - 1;

    let ext4_start_lba = esp_end_lba + 1;
    let ext4_sectors = 131_072u64; // 64 MiB EXT4
    let ext4_end_lba = ext4_start_lba + ext4_sectors - 1;

    let esp_offset = esp_start_lba * DEFAULT_SECTOR_SIZE;
    let esp_size = esp_sectors * DEFAULT_SECTOR_SIZE;
    let ext4_offset = ext4_start_lba * DEFAULT_SECTOR_SIZE;
    let ext4_size = ext4_sectors * DEFAULT_SECTOR_SIZE;

    // 3. Format & populate ESP (FAT32)
    {
        let mut esp_view = BoundedRimIO::new(&mut disk_io, esp_offset, esp_size);
        let esp_meta = rimfs::fat::FatMeta::new_fat32(esp_size, Some("EFI"))?;
        rimfs::fat::FatFormatter::new(&mut esp_view, &esp_meta).format(false)?;

        let mut esp_tree = FsNode::Container {
            attr: FileAttributes::new_dir(),
            children: vec![FsNode::Dir {
                name: "EFI".to_string(),
                attr: FileAttributes::new_dir(),
                children: vec![FsNode::Dir {
                    name: "BOOT".to_string(),
                    attr: FileAttributes::new_dir(),
                    children: vec![FsNode::new_file("BOOTX64.EFI", reboot_bytes)],
                }],
            }],
        };
        rimfs::fat::FatInjector::new(&mut esp_view, &esp_meta)?.inject_tree(&mut esp_tree)?;
    }

    // 4. Format & populate DATA (EXT4 — non-firmware-native FS!)
    {
        let mut ext4_view = BoundedRimIO::new(&mut disk_io, ext4_offset, ext4_size);
        let ext4_meta = rimfs::ext::ExtMeta::new(ext4_size, Some("DATA_EXT4"))?;
        rimfs::ext::ExtFormatter::new(&mut ext4_view, &ext4_meta).format(false)?;

        let mut ext4_tree = FsNode::Container {
            attr: FileAttributes::new_dir(),
            children: vec![FsNode::Dir {
                name: "ISO".to_string(),
                attr: FileAttributes::new_dir(),
                children: vec![FsNode::new_file("test.iso", iso_buf)],
            }],
        };
        rimfs::ext::ExtInjector::new(&mut ext4_view, &ext4_meta)?.inject_tree(&mut ext4_tree)?;
    }

    // 5. Protective MBR + GPT
    let protective_mbr = Mbr::new_protective(total_sectors);
    disk_io.write_struct(0, &protective_mbr)?;

    let entries = [
        GptEntry::new(
            rimpart::guids::GPT_PARTITION_TYPE_ESP,
            [0x01u8; 16],
            esp_start_lba,
            esp_end_lba,
            0,
            "EFI System Partition",
        ),
        GptEntry::new(
            rimpart::guids::GPT_PARTITION_TYPE_LINUX,
            [0x02u8; 16],
            ext4_start_lba,
            ext4_end_lba,
            0,
            "Linux Data EXT4",
        ),
    ];
    write_gpt_from_entries(&mut disk_io, &entries, total_sectors, [0xAAu8; 16])
        .map_err(|e| format!("GPT write failed: {}", e))?;

    let out_path = Path::new("target/test_disk.img");
    fs::create_dir_all("target")?;
    fs::write(out_path, &disk_data)?;
    println!(
        "[mktestdisk] Wrote {} ({} MiB)",
        out_path.display(),
        disk_size / (1024 * 1024)
    );
    Ok(())
}
