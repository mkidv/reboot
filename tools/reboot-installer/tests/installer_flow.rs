// SPDX-License-Identifier: MIT

//! End-to-end tests for `reboot-installer`: dual-arch GPT synthesis, ISO streaming,
//! and non-destructive in-place ESP updates.

use reboot_installer::{RebootPayloads, install_to_io, update_existing_esp};
use rimdisk::{DiskSession, SessionMode};
use rimgen::builder::BuildEvent;
use rimio::prelude::{FileRimIO, ReadOnlyFileRimIO};

#[test]
fn install_dual_arch_and_update_esp_non_destructively() {
    let tmp_dir =
        std::env::temp_dir().join(format!("reboot_installer_test_{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let img_path = tmp_dir.join("reboot_usb.img");
    let iso_path = tmp_dir.join("sample.iso");
    let sample_iso_bytes = vec![0x5A; 128 * 1024];
    std::fs::write(&iso_path, &sample_iso_bytes).unwrap();

    let total_bytes: u64 = 128 * 1024 * 1024;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&img_path)
        .unwrap();
    file.set_len(total_bytes).unwrap();
    let mut io = FileRimIO::new(file);

    let initial_payloads = RebootPayloads {
        boot_x64: Some(b"REBOOT-X64-V1".to_vec()),
        boot_aa64: Some(b"REBOOT-AA64-V1".to_vec()),
        reboot_toml: Some(b"timeout = 5\nui = \"auto\"\n".to_vec()),
        iso_files: vec![iso_path.clone()],
    };

    let mut saw_planned = false;
    let mut saw_gpt = false;
    let mut formatted_parts = 0usize;

    let report = install_to_io(
        &mut io,
        total_bytes,
        512,
        &initial_payloads,
        |ev| match ev {
            BuildEvent::LayoutPlanned { .. } => saw_planned = true,
            BuildEvent::GptWritten { .. } => saw_gpt = true,
            BuildEvent::PartitionFormatted(_) => formatted_parts += 1,
            _ => {}
        },
    )
    .expect("install_to_io should succeed");

    assert!(saw_planned);
    assert!(saw_gpt);
    assert_eq!(formatted_parts, 2);
    assert_eq!(report.partitions.len(), 2);

    // Non-destructive in-place update of BOOTX64.EFI only
    let update_payloads = RebootPayloads {
        boot_x64: Some(b"REBOOT-X64-V2-UPDATED".to_vec()),
        boot_aa64: None,
        reboot_toml: None,
        iso_files: Vec::new(),
    };
    let upd =
        update_existing_esp(&mut io, &update_payloads).expect("update_existing_esp should succeed");
    assert_eq!(upd.esp_partition_index, 1);
    assert_eq!(upd.updated_files, vec!["/EFI/BOOT/BOOTX64.EFI"]);
    drop(io);

    // Verify final disk strictly read-only via DiskSession
    let ro = ReadOnlyFileRimIO::open(&img_path).unwrap();
    let mut session = DiskSession::from_read(Box::new(ro), SessionMode::ReadOnly, None).unwrap();
    let parts = session.summarize_partitions().unwrap();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].fs_identifier, "FAT32");
    assert_eq!(parts[1].fs_identifier, "ExFAT");

    // ESP check: BOOTX64.EFI updated, BOOTAA64.EFI & reboot.toml preserved
    {
        let mut esp_vfs = session.open_vfs_read(Some(1)).unwrap();
        assert_eq!(
            esp_vfs.read_file("/EFI/BOOT/BOOTX64.EFI").unwrap(),
            b"REBOOT-X64-V2-UPDATED"
        );
        assert_eq!(
            esp_vfs.read_file("/EFI/BOOT/BOOTAA64.EFI").unwrap(),
            b"REBOOT-AA64-V1"
        );
        assert_eq!(
            esp_vfs.read_file("/reboot.toml").unwrap(),
            b"timeout = 5\nui = \"auto\"\n"
        );
    }

    // ExFAT data partition check: `/ISO/sample.iso` completely untouched
    {
        let mut data_vfs = session.open_vfs_read(Some(2)).unwrap();
        assert_eq!(
            data_vfs.read_file("/ISO/sample.iso").unwrap(),
            sample_iso_bytes
        );
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
