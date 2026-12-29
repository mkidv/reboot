// SPDX-License-Identifier: MIT

//! Direct EFI/UKI discovery, GPT PARTUUID formatting, and Linux Live ISO profile tests.

use std::path::Path;

use reboot_core::arch::{TargetArch, validate_efi_pe};
use reboot_core::discovery::{extract_host_linux_payload, extract_linux_iso_payload, scan_session};
use reboot_core::distro::{DistroKind, HostMediaId, format_gpt_guid};
use reboot_core::entries::{BootEngine, PayloadKind};
use rimdisk::{DiskSession, SessionMode};
use rimfs::core::resolver::{FileAttributes, FsNode};
use rimfs::{FsFormatter, FsTreeInjector};
use rimio::prelude::*;

#[test]
fn gpt_guid_mixed_endian_formatting_matches_linux_partuuid() {
    let raw: [u8; 16] = [
        0x78, 0x56, 0x34, 0x12, 0xBC, 0x9A, 0xF0, 0xDE, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88,
    ];
    assert_eq!(
        format_gpt_guid(&raw),
        "12345678-9abc-def0-1122-334455667788"
    );
}

#[test]
fn discovers_windows_and_uki_while_skipping_bootx64() {
    let meta = rimfs::fat::FatMeta::new_fat32(33 * 1024 * 1024, Some("ESP")).unwrap();
    let mut buf = vec![0u8; meta.volume_size_bytes as usize];
    {
        let mut io = MemRimIO::new(&mut buf);
        rimfs::fat::FatFormatter::new(&mut io, &meta)
            .format(false)
            .unwrap();
        let mut tree = FsNode::Container {
            attr: FileAttributes::new_dir(),
            children: vec![FsNode::Dir {
                name: "EFI".to_string(),
                attr: FileAttributes::new_dir(),
                children: vec![
                    FsNode::Dir {
                        name: "BOOT".to_string(),
                        attr: FileAttributes::new_dir(),
                        children: vec![FsNode::new_file("BOOTX64.EFI", vec![0u8; 64])],
                    },
                    FsNode::Dir {
                        name: "Microsoft".to_string(),
                        attr: FileAttributes::new_dir(),
                        children: vec![FsNode::Dir {
                            name: "Boot".to_string(),
                            attr: FileAttributes::new_dir(),
                            children: vec![FsNode::new_file("bootmgfw.efi", vec![0u8; 64])],
                        }],
                    },
                    FsNode::Dir {
                        name: "Linux".to_string(),
                        attr: FileAttributes::new_dir(),
                        children: vec![FsNode::new_file("arch-linux.efi", vec![0u8; 64])],
                    },
                ],
            }],
        };
        rimfs::fat::FatInjector::new(&mut io, &meta)
            .unwrap()
            .inject_tree(&mut tree)
            .unwrap();
    }

    let mut session =
        DiskSession::from_read(Box::new(SliceRimIO::new(&buf)), SessionMode::ReadOnly, None)
            .unwrap();
    let scan = scan_session(0, &mut session, TargetArch::X86_64).unwrap();

    assert!(scan.entries.iter().any(|e| {
        e.label == "Windows Boot Manager"
            && e.payload == PayloadKind::Efi
            && e.engine == BootEngine::DirectEfi
    }));
    assert!(scan.entries.iter().any(|e| {
        e.label == "UKI: arch-linux.efi"
            && e.payload == PayloadKind::Uki
            && e.engine == BootEngine::DirectEfi
    }));
    assert!(
        !scan.entries.iter().any(|e| e.label.contains("BOOTX64")),
        "Must not self-discover BOOTX64.EFI"
    );
}

#[test]
fn systemrescue_iso_profile_and_efi_stub_validation() {
    let iso_path = Path::new("../layout/ISO/systemrescue-12.01-amd64.iso");
    if !iso_path.exists() {
        return;
    }

    let file = std::fs::File::open(iso_path).unwrap();
    let reader = ReadOnlyFileRimIO::from_file(file).unwrap();
    let host_media = HostMediaId {
        part_uuid: Some("11111111-2222-3333-4444-555555555555".to_string()),
        label: Some("ISO".to_string()),
        fs_identifier: "ExFAT".to_string(),
    };

    let payload = extract_linux_iso_payload(
        reader,
        "/ISO/systemrescue-12.01-amd64.iso",
        &host_media,
        TargetArch::X86_64,
    )
    .expect("SystemRescue ISO must be detected and extracted lazily");

    assert_eq!(payload.spec.distro, DistroKind::SystemRescue);
    assert!(payload.spec.post_handoff_supported);
    assert!(payload
        .spec
        .cmdline
        .contains("img_dev=/dev/disk/by-partuuid/11111111-2222-3333-4444-555555555555"));
    assert!(payload
        .spec
        .cmdline
        .contains("img_loop=/ISO/systemrescue-12.01-amd64.iso"));
    assert_eq!(
        validate_efi_pe(&payload.kernel_bytes, TargetArch::X86_64),
        Ok(())
    );
    assert!(payload.initrd_bytes.is_some());
}

#[test]
fn discovers_and_extracts_host_ext4_linux_kernel_and_matching_initrd() {
    let mut fake_kernel = vec![0u8; 0x120];
    fake_kernel[0..2].copy_from_slice(b"MZ");
    fake_kernel[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    fake_kernel[0x80..0x84].copy_from_slice(b"PE\0\0");
    fake_kernel[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    fake_kernel[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes());
    fake_kernel[0xDC..0xDE].copy_from_slice(&10u16.to_le_bytes());

    let meta = rimfs::ext::ExtMeta::new(8 * 1024 * 1024, Some("ROOTFS")).unwrap();
    let mut buf = vec![0u8; meta.volume_size_bytes as usize];
    {
        let mut io = MemRimIO::new(&mut buf);
        rimfs::ext::ExtFormatter::new(&mut io, &meta)
            .format(false)
            .unwrap();
        let mut tree = FsNode::Container {
            attr: FileAttributes::new_dir(),
            children: vec![FsNode::Dir {
                name: "boot".to_string(),
                attr: FileAttributes::new_dir(),
                children: vec![
                    FsNode::new_file("vmlinuz-linux", fake_kernel.clone()),
                    FsNode::new_file("initramfs-linux.img", b"fake-initramfs".to_vec()),
                ],
            }],
        };
        rimfs::ext::ExtInjector::new(&mut io, &meta)
            .unwrap()
            .inject_tree(&mut tree)
            .unwrap();
    }

    let mut session =
        DiskSession::from_read(Box::new(SliceRimIO::new(&buf)), SessionMode::ReadOnly, None)
            .unwrap();
    let scan = scan_session(0, &mut session, TargetArch::X86_64).unwrap();
    assert!(scan.entries.iter().any(|e| {
        e.label == "Linux Kernel: vmlinuz-linux"
            && e.payload == PayloadKind::LinuxKernel
            && e.engine == BootEngine::LinuxEfiStub
    }));

    let mut vfs = session.open_vfs_read(None).unwrap();
    let host_media = HostMediaId {
        part_uuid: Some("12345678-9abc-def0-1122-334455667788".to_string()),
        label: Some("ROOTFS".to_string()),
        fs_identifier: "EXT4".to_string(),
    };
    let payload = extract_host_linux_payload(
        vfs.as_mut(),
        "/boot/vmlinuz-linux",
        &host_media,
        TargetArch::X86_64,
    )
    .unwrap();
    assert_eq!(payload.kernel_bytes, fake_kernel);
    assert_eq!(payload.initrd_bytes.as_deref(), Some(&b"fake-initramfs"[..]));
    assert!(payload
        .spec
        .cmdline
        .contains("root=PARTUUID=12345678-9abc-def0-1122-334455667788 rw"));
}

#[test]
fn detects_sibling_live_persistence_files() {
    use reboot_core::distro::{DistroKind, detect_sibling_persistence_args};

    let meta = rimfs::fat::FatMeta::new_fat32(33 * 1024 * 1024, Some("LIVEUSB")).unwrap();
    let mut buf = vec![0u8; meta.volume_size_bytes as usize];
    {
        let mut io = MemRimIO::new(&mut buf);
        rimfs::fat::FatFormatter::new(&mut io, &meta)
            .format(false)
            .unwrap();
        let mut tree = FsNode::Container {
            attr: FileAttributes::new_dir(),
            children: vec![FsNode::Dir {
                name: "ISO".to_string(),
                attr: FileAttributes::new_dir(),
                children: vec![
                    FsNode::new_file("ubuntu.iso", vec![0u8; 64]),
                    FsNode::new_file("casper-rw", vec![0u8; 64]),
                    FsNode::new_file("debian.iso", vec![0u8; 64]),
                    FsNode::new_file("persistence.img", vec![0u8; 64]),
                ],
            }],
        };
        rimfs::fat::FatInjector::new(&mut io, &meta)
            .unwrap()
            .inject_tree(&mut tree)
            .unwrap();
    }

    let mut session =
        DiskSession::from_read(Box::new(SliceRimIO::new(&buf)), SessionMode::ReadOnly, None)
            .unwrap();
    let mut vfs = session.open_vfs_read(None).unwrap();

    assert_eq!(
        detect_sibling_persistence_args(vfs.as_mut(), "/ISO/ubuntu.iso", DistroKind::Ubuntu),
        Some("persistent")
    );
    assert_eq!(
        detect_sibling_persistence_args(vfs.as_mut(), "/ISO/debian.iso", DistroKind::DebianLive),
        Some("persistence")
    );
    assert_eq!(
        detect_sibling_persistence_args(vfs.as_mut(), "/ISO/ubuntu.iso", DistroKind::Alpine),
        None
    );
}

#[test]
fn discovers_and_extracts_efi_from_nested_disk_image() {
    use reboot_core::discovery::extract_disk_image_efi_payload;
    use reboot_core::entries::EntryState;

    // Minimal valid x86_64 PE/COFF EFI application image
    let mut fake_efi = vec![0u8; 512];
    fake_efi[0..2].copy_from_slice(b"MZ");
    fake_efi[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    fake_efi[0x80..0x84].copy_from_slice(b"PE\0\0");
    fake_efi[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    fake_efi[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes());
    fake_efi[0xDC..0xDE].copy_from_slice(&10u16.to_le_bytes());

    // Build an inner FAT32 ESP disk image containing /EFI/BOOT/BOOTX64.EFI
    let inner_meta = rimfs::fat::FatMeta::new_fat32(33 * 1024 * 1024, Some("INNERESP")).unwrap();
    let mut inner_img = vec![0u8; inner_meta.volume_size_bytes as usize];
    {
        let mut io = MemRimIO::new(&mut inner_img);
        rimfs::fat::FatFormatter::new(&mut io, &inner_meta)
            .format(false)
            .unwrap();
        let mut tree = FsNode::Container {
            attr: FileAttributes::new_dir(),
            children: vec![FsNode::Dir {
                name: "EFI".to_string(),
                attr: FileAttributes::new_dir(),
                children: vec![FsNode::Dir {
                    name: "BOOT".to_string(),
                    attr: FileAttributes::new_dir(),
                    children: vec![FsNode::new_file("BOOTX64.EFI", fake_efi.clone())],
                }],
            }],
        };
        rimfs::fat::FatInjector::new(&mut io, &inner_meta)
            .unwrap()
            .inject_tree(&mut tree)
            .unwrap();
    }

    // Store the inner disk image inside an outer EXT4 partition at /IMG/rescue.img
    let outer_meta = rimfs::ext::ExtMeta::new(40 * 1024 * 1024, Some("DATA")).unwrap();
    let mut outer_buf = vec![0u8; outer_meta.volume_size_bytes as usize];
    {
        let mut io = MemRimIO::new(&mut outer_buf);
        rimfs::ext::ExtFormatter::new(&mut io, &outer_meta)
            .format(false)
            .unwrap();
        let mut tree = FsNode::Container {
            attr: FileAttributes::new_dir(),
            children: vec![FsNode::Dir {
                name: "IMG".to_string(),
                attr: FileAttributes::new_dir(),
                children: vec![FsNode::new_file("rescue.img", inner_img)],
            }],
        };
        rimfs::ext::ExtInjector::new(&mut io, &outer_meta)
            .unwrap()
            .inject_tree(&mut tree)
            .unwrap();
    }

    let mut session = DiskSession::from_read(
        Box::new(SliceRimIO::new(&outer_buf)),
        SessionMode::ReadOnly,
        None,
    )
    .unwrap();
    let scan = scan_session(0, &mut session, TargetArch::X86_64).unwrap();
    let img_entry = scan
        .entries
        .iter()
        .find(|e| e.label == "/IMG/rescue.img")
        .expect("expected /IMG/rescue.img entry");
    assert_eq!(img_entry.payload, PayloadKind::DiskImage);
    assert_eq!(img_entry.engine, BootEngine::VirtualBlockEfi);
    assert_eq!(img_entry.state, EntryState::Experimental);
    assert!(img_entry.is_launchable());

    let mut vfs = session.open_vfs_read(None).unwrap();
    let img_stream = vfs.open_file("/IMG/rescue.img").unwrap();
    let extracted = extract_disk_image_efi_payload(img_stream, TargetArch::X86_64).unwrap();
    assert_eq!(extracted.efi_path, "/EFI/BOOT/BOOTX64.EFI");
    assert_eq!(extracted.bytes, fake_efi);
}

#[test]
fn discovers_windows_wim_and_validates_mswim_magic_lazily() {
    use reboot_core::discovery::{WIM_MAGIC, validate_wim_header};
    use reboot_core::entries::EntryState;

    let mut valid_wim = vec![0u8; 256];
    valid_wim[..8].copy_from_slice(WIM_MAGIC);

    let meta = rimfs::fat::FatMeta::new_fat32(33 * 1024 * 1024, Some("WINPE")).unwrap();
    let mut buf = vec![0u8; meta.volume_size_bytes as usize];
    {
        let mut io = MemRimIO::new(&mut buf);
        rimfs::fat::FatFormatter::new(&mut io, &meta)
            .format(false)
            .unwrap();
        let mut tree = FsNode::Container {
            attr: FileAttributes::new_dir(),
            children: vec![FsNode::Dir {
                name: "sources".to_string(),
                attr: FileAttributes::new_dir(),
                children: vec![
                    FsNode::new_file("boot.wim", valid_wim),
                    FsNode::new_file("broken.wim", b"NOTAWIM!".to_vec()),
                ],
            }],
        };
        rimfs::fat::FatInjector::new(&mut io, &meta)
            .unwrap()
            .inject_tree(&mut tree)
            .unwrap();
    }

    let mut session =
        DiskSession::from_read(Box::new(SliceRimIO::new(&buf)), SessionMode::ReadOnly, None)
            .unwrap();
    let scan = scan_session(0, &mut session, TargetArch::X86_64).unwrap();
    assert!(scan.entries.iter().any(|e| {
        e.label == "Windows WIM: /sources/boot.wim"
            && e.payload == PayloadKind::WinPe
            && e.engine == BootEngine::WindowsWim
            && e.state == EntryState::Experimental
    }));

    let mut vfs = session.open_vfs_read(None).unwrap();
    assert!(validate_wim_header(vfs.as_mut(), "/sources/boot.wim"));
    assert!(!validate_wim_header(vfs.as_mut(), "/sources/broken.wim"));
}
