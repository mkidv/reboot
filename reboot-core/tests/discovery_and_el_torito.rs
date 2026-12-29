// SPDX-License-Identifier: MIT

//! Storage discovery, PE/COFF validation, nested image inspection, and lazy El Torito tests.

use std::cell::Cell;

use reboot_core::arch::{PeValidationError, TargetArch, validate_efi_pe};
use reboot_core::discovery::{ElToritoError, extract_el_torito_efi_payload, scan_session};
use reboot_core::entries::{BootEngine, EntrySource, PayloadKind};
use reboot_core::rescue::{open_nested_image_session, read_file_window};
use rimdisk::{DiskSession, SessionMode, SessionOptions};
use rimfs::core::resolver::{FileAttributes, FsNode};
use rimfs::{FsFormatter, FsTreeInjector};
use rimio::prelude::*;
use rimpart::gpt::{GptEntry, write_gpt_from_entries_with_sector};
use rimpart::mbr::Mbr;

fn synthetic_efi_pe(arch: TargetArch, marker: &[u8]) -> Vec<u8> {
    let pe_offset: usize = 0x80;
    let total_len = pe_offset + 4 + 20 + 128 + marker.len();
    let mut buf = vec![0u8; total_len];

    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3C..0x40].copy_from_slice(&(pe_offset as u32).to_le_bytes());
    buf[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
    buf[pe_offset + 4..pe_offset + 6].copy_from_slice(&arch.pe_machine().to_le_bytes());

    let opt = pe_offset + 24;
    buf[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
    buf[opt + 68..opt + 70].copy_from_slice(&10u16.to_le_bytes());

    let payload_off = pe_offset + 4 + 20 + 128;
    buf[payload_off..payload_off + marker.len()].copy_from_slice(marker);
    buf
}

fn build_el_torito_iso(efi_payload: Vec<u8>, extra_padding_bytes: usize) -> Vec<u8> {
    let iso_size = (3 * 1024 * 1024 + extra_padding_bytes).next_multiple_of(2048);
    let mut iso_meta = rimfs::iso::IsoMeta::new(iso_size as u64, Some("REBOOT_TEST")).unwrap();
    iso_meta.boot_efi = Some(efi_payload);

    let mut iso_buf = vec![0u8; iso_size];
    let mut iso_io = MemRimIO::new(&mut iso_buf);
    let mut tree = FsNode::Container {
        attr: FileAttributes::new_dir(),
        children: vec![FsNode::new_file(
            "README.TXT",
            b"REBOOT 2.0 El Torito Fixture".to_vec(),
        )],
    };
    rimfs::iso::IsoInjector::new(&mut iso_io, &iso_meta)
        .unwrap()
        .inject_tree(&mut tree)
        .unwrap();
    iso_buf
}

fn wrap_single_partition_gpt(part_data: &[u8], sector_size: u64, part_name: &str) -> Vec<u8> {
    let start_lba = if sector_size == 4096 { 256u64 } else { 2048u64 };
    let part_sectors = (part_data.len() as u64).div_ceil(sector_size);
    let end_lba = start_lba + part_sectors - 1;
    let backup_reserve = 64u64;
    let total_sectors = end_lba + 1 + backup_reserve;

    let mut disk = vec![0u8; (total_sectors * sector_size) as usize];
    let part_off = (start_lba * sector_size) as usize;
    disk[part_off..part_off + part_data.len()].copy_from_slice(part_data);

    let mut disk_io = MemRimIO::new(&mut disk);
    let protective = Mbr::new_protective(total_sectors);
    disk_io.write_struct(0, &protective).unwrap();

    let entry = GptEntry::new(
        rimpart::guids::GPT_PARTITION_TYPE_LINUX,
        [0x42u8; 16],
        start_lba,
        end_lba,
        0,
        part_name,
    );
    write_gpt_from_entries_with_sector(
        &mut disk_io,
        &[entry],
        sector_size,
        total_sectors,
        [0x11u8; 16],
    )
    .unwrap();

    disk
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[test]
fn pe_validation_rejects_wrong_arch_and_malformed_data() {
    let x64_pe = synthetic_efi_pe(TargetArch::X86_64, b"REBOOT ISO TEST OK");
    let aa64_pe = synthetic_efi_pe(TargetArch::Aarch64, b"REBOOT ISO TEST OK");

    assert_eq!(validate_efi_pe(&x64_pe, TargetArch::X86_64), Ok(()));
    assert_eq!(validate_efi_pe(&aa64_pe, TargetArch::Aarch64), Ok(()));

    assert_eq!(
        validate_efi_pe(&aa64_pe, TargetArch::X86_64),
        Err(PeValidationError::IncompatibleArch {
            expected: 0x8664,
            found: 0xAA64,
        })
    );
    assert_eq!(
        validate_efi_pe(&x64_pe, TargetArch::Aarch64),
        Err(PeValidationError::IncompatibleArch {
            expected: 0xAA64,
            found: 0x8664,
        })
    );

    assert_eq!(
        validate_efi_pe(&[], TargetArch::X86_64),
        Err(PeValidationError::TooSmall)
    );
    assert_eq!(
        validate_efi_pe(&[0u8; 128], TargetArch::X86_64),
        Err(PeValidationError::InvalidDosMagic)
    );
    assert_eq!(
        extract_el_torito_efi_payload(SliceRimIO::new(&[0u8; 4096]), TargetArch::X86_64)
            .unwrap_err(),
        ElToritoError::InvalidIso
    );
}

#[test]
fn discovery_handles_gpt_512_4kn_raw_and_rejects_corrupted_gpt() {
    let fat_meta = rimfs::fat::FatMeta::new_fat32(33 * 1024 * 1024, Some("VOL")).unwrap();
    let mut fat_vol = vec![0u8; fat_meta.volume_size_bytes as usize];
    {
        let mut io = MemRimIO::new(&mut fat_vol);
        rimfs::fat::FatFormatter::new(&mut io, &fat_meta)
            .format(false)
            .unwrap();
    }

    let disk_512 = wrap_single_partition_gpt(&fat_vol, 512, "DATA_512");
    let opts_512 = SessionOptions::new(SessionMode::ReadOnly).with_sector_size(512);
    let mut session_512 =
        DiskSession::from_read_with_options(Box::new(SliceRimIO::new(&disk_512)), opts_512)
            .unwrap();
    let scan_512 = scan_session(0, &mut session_512, TargetArch::X86_64).unwrap();
    assert_eq!(scan_512.scheme, "GPT");
    assert_eq!(scan_512.sector_size, 512);
    assert_eq!(scan_512.partitions.len(), 1);
    assert_eq!(scan_512.partitions[0].fs_identifier, "FAT32");

    let disk_4k = wrap_single_partition_gpt(&fat_vol, 4096, "DATA_4K");
    let opts_4k = SessionOptions::new(SessionMode::ReadOnly).with_sector_size(4096);
    let mut session_4k =
        DiskSession::from_read_with_options(Box::new(SliceRimIO::new(&disk_4k)), opts_4k).unwrap();
    let scan_4k = scan_session(1, &mut session_4k, TargetArch::X86_64).unwrap();
    assert_eq!(scan_4k.scheme, "GPT");
    assert_eq!(scan_4k.sector_size, 4096);
    assert_eq!(scan_4k.partitions.len(), 1);
    assert_eq!(scan_4k.partitions[0].fs_identifier, "FAT32");

    let mut session_raw =
        DiskSession::from_read(Box::new(SliceRimIO::new(&fat_vol)), SessionMode::ReadOnly, None)
            .unwrap();
    let scan_raw = scan_session(2, &mut session_raw, TargetArch::X86_64).unwrap();
    assert_eq!(scan_raw.partitions.len(), 1);
    assert_eq!(scan_raw.partitions[0].partition_selector, None);
    assert_eq!(scan_raw.partitions[0].fs_identifier, "FAT32");

    let mut bad_gpt = disk_512.clone();
    bad_gpt[512..520].copy_from_slice(b"CORRUPT!");
    let last_lba_off = bad_gpt.len() - 512;
    bad_gpt[last_lba_off..last_lba_off + 8].copy_from_slice(b"CORRUPT!");
    let res = DiskSession::from_read_with_options(
        Box::new(SliceRimIO::new(&bad_gpt)),
        SessionOptions::new(SessionMode::ReadOnly).with_sector_size(512),
    );
    assert!(res.is_err(), "Corrupted GPT must be rejected explicitly");
}

#[test]
fn el_torito_extraction_across_fat_ext_ntfs_exfat_preserves_source_hash() {
    let efi_stub = synthetic_efi_pe(TargetArch::X86_64, b"REBOOT ISO TEST OK");
    let iso_bytes = build_el_torito_iso(efi_stub.clone(), 0);

    let make_iso_tree = || FsNode::Container {
        attr: FileAttributes::new_dir(),
        children: vec![FsNode::Dir {
            name: "ISO".to_string(),
            attr: FileAttributes::new_dir(),
            children: vec![FsNode::new_file("test.iso", iso_bytes.clone())],
        }],
    };

    let verify_host_volume = |label: &str, vol: &[u8], expected_fs: &str| {
        let hash_before = fnv1a_64(vol);
        let mut session =
            DiskSession::from_read(Box::new(SliceRimIO::new(vol)), SessionMode::ReadOnly, None)
                .unwrap();
        let scan = scan_session(0, &mut session, TargetArch::X86_64).unwrap();
        assert_eq!(scan.partitions[0].fs_identifier, expected_fs, "{label}");

        let iso_entry = scan
            .entries
            .iter()
            .find(|e| e.payload == PayloadKind::Iso && e.engine == BootEngine::ElToritoEfi)
            .unwrap_or_else(|| panic!("{label}: expected ISO entry"));

        let EntrySource::File {
            partition_selector,
            path,
            ..
        } = &iso_entry.source
        else {
            panic!("{label}: expected File source");
        };

        let mut vfs = session.open_vfs_read(*partition_selector).unwrap();
        let iso_stream = vfs.open_file(path).unwrap();
        let extracted = extract_el_torito_efi_payload(iso_stream, TargetArch::X86_64).unwrap();
        assert_eq!(extracted.bytes, efi_stub, "{label}: extracted EFI mismatch");
        assert_eq!(fnv1a_64(vol), hash_before, "{label}: source mutated");
    };

    {
        let meta = rimfs::fat::FatMeta::new_fat32(33 * 1024 * 1024, Some("FAT")).unwrap();
        let mut buf = vec![0u8; meta.volume_size_bytes as usize];
        let mut io = MemRimIO::new(&mut buf);
        rimfs::fat::FatFormatter::new(&mut io, &meta)
            .format(false)
            .unwrap();
        rimfs::fat::FatInjector::new(&mut io, &meta)
            .unwrap()
            .inject_tree(&mut make_iso_tree())
            .unwrap();
        verify_host_volume("FAT32", &buf, "FAT32");
    }

    {
        let meta = rimfs::exfat::ExFatMeta::new(16 * 1024 * 1024, Some("EXFAT")).unwrap();
        let mut buf = vec![0u8; meta.volume_size_bytes as usize];
        let mut io = MemRimIO::new(&mut buf);
        rimfs::exfat::ExFatFormatter::new(&mut io, &meta)
            .format(false)
            .unwrap();
        rimfs::exfat::ExFatInjector::new(&mut io, &meta)
            .unwrap()
            .inject_tree(&mut make_iso_tree())
            .unwrap();
        verify_host_volume("ExFAT", &buf, "ExFAT");
    }

    {
        let meta = rimfs::ext::ExtMeta::new(16 * 1024 * 1024, Some("EXT4")).unwrap();
        let mut buf = vec![0u8; meta.volume_size_bytes as usize];
        let mut io = MemRimIO::new(&mut buf);
        rimfs::ext::ExtFormatter::new(&mut io, &meta)
            .format(false)
            .unwrap();
        rimfs::ext::ExtInjector::new(&mut io, &meta)
            .unwrap()
            .inject_tree(&mut make_iso_tree())
            .unwrap();
        verify_host_volume("EXT4", &buf, "EXT4");
    }

    {
        let meta = rimfs::ntfs::NtfsMeta::new(16 * 1024 * 1024, Some("NTFS")).unwrap();
        let mut buf = vec![0u8; meta.volume_size_bytes as usize];
        let mut io = MemRimIO::new(&mut buf);
        rimfs::ntfs::NtfsFormatter::new(&mut io, &meta)
            .format(false)
            .unwrap();
        rimfs::ntfs::NtfsInjector::new(&mut io, &meta)
            .unwrap()
            .inject_tree(&mut make_iso_tree())
            .unwrap();
        verify_host_volume("NTFS", &buf, "NTFS");
    }
}

#[test]
fn nested_disk_image_explored_without_extraction() {
    let inner_meta = rimfs::ext::ExtMeta::new(4 * 1024 * 1024, Some("INNER")).unwrap();
    let mut inner_buf = vec![0u8; inner_meta.volume_size_bytes as usize];
    {
        let mut io = MemRimIO::new(&mut inner_buf);
        rimfs::ext::ExtFormatter::new(&mut io, &inner_meta)
            .format(false)
            .unwrap();
        let mut tree = FsNode::Container {
            attr: FileAttributes::new_dir(),
            children: vec![FsNode::new_file(
                "secret.txt",
                b"nested-image-payload-ok".to_vec(),
            )],
        };
        rimfs::ext::ExtInjector::new(&mut io, &inner_meta)
            .unwrap()
            .inject_tree(&mut tree)
            .unwrap();
    }

    let host_meta = rimfs::exfat::ExFatMeta::new(16 * 1024 * 1024, Some("HOST")).unwrap();
    let mut host_buf = vec![0u8; host_meta.volume_size_bytes as usize];
    {
        let mut io = MemRimIO::new(&mut host_buf);
        rimfs::exfat::ExFatFormatter::new(&mut io, &host_meta)
            .format(false)
            .unwrap();
        let mut tree = FsNode::Container {
            attr: FileAttributes::new_dir(),
            children: vec![FsNode::Dir {
                name: "IMG".to_string(),
                attr: FileAttributes::new_dir(),
                children: vec![FsNode::new_file("inner.img", inner_buf)],
            }],
        };
        rimfs::exfat::ExFatInjector::new(&mut io, &host_meta)
            .unwrap()
            .inject_tree(&mut tree)
            .unwrap();
    }

    let mut host_session =
        DiskSession::from_read(Box::new(SliceRimIO::new(&host_buf)), SessionMode::ReadOnly, None)
            .unwrap();
    let scan = scan_session(0, &mut host_session, TargetArch::X86_64).unwrap();
    assert!(scan
        .entries
        .iter()
        .any(|e| e.payload == PayloadKind::DiskImage && e.label == "/IMG/inner.img"));

    let mut host_vfs = host_session.open_vfs_read(None).unwrap();
    let mut nested = open_nested_image_session(host_vfs.as_mut(), "/IMG/inner.img", None).unwrap();
    let mut nested_vfs = nested.open_vfs_read(None).unwrap();
    let window = read_file_window(nested_vfs.as_mut(), "/secret.txt", 0, 64).unwrap();
    assert_eq!(window, b"nested-image-payload-ok");
}

#[test]
fn large_iso_el_torito_extraction_is_strictly_lazy() {
    struct CountingRead<'a> {
        inner: SliceRimIO<'a>,
        bytes_read: &'a Cell<u64>,
    }

    impl RimRead for CountingRead<'_> {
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

    let efi_stub = synthetic_efi_pe(TargetArch::X86_64, b"REBOOT LAZY OK");
    let iso_bytes = build_el_torito_iso(efi_stub.clone(), 13 * 1024 * 1024);
    assert!(iso_bytes.len() >= 16 * 1024 * 1024);

    let counter = Cell::new(0u64);
    let reader = CountingRead {
        inner: SliceRimIO::new(&iso_bytes),
        bytes_read: &counter,
    };

    let extracted = extract_el_torito_efi_payload(reader, TargetArch::X86_64).unwrap();
    assert_eq!(extracted.bytes, efi_stub);
    assert!(
        counter.get() < 512 * 1024,
        "Expected lazy El Torito read (< 512 KiB), but read {} bytes from {} byte ISO",
        counter.get(),
        iso_bytes.len()
    );
}
