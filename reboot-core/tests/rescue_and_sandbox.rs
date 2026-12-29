// SPDX-License-Identifier: MIT

//! Read-only filesystem verification (`fsck`), inter-FS verified copy, and bounded CoW Sandbox tests.

use reboot_core::rescue::{
    check_partition_readonly, copy_between_sessions_verified, hash_vfs_file_fnv1a64,
};
use rimdisk::{DiskSession, SessionMode, SessionOptions};
use rimfs::core::resolver::{FileAttributes, FsNode};
use rimfs::core::vfs::OverwritePolicy;
use rimfs::{FsFormatter, FsTreeInjector};
use rimio::prelude::*;

fn fnv1a_bytes(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn make_ext4_with_file(name: &str, payload: Vec<u8>) -> Vec<u8> {
    let meta = rimfs::ext::ExtMeta::new(8 * 1024 * 1024, Some("SRC_EXT4")).unwrap();
    let mut buf = vec![0u8; meta.volume_size_bytes as usize];
    let mut io = MemRimIO::new(&mut buf);
    rimfs::ext::ExtFormatter::new(&mut io, &meta)
        .format(false)
        .unwrap();
    let mut tree = FsNode::Container {
        attr: FileAttributes::new_dir(),
        children: vec![FsNode::new_file(name, payload)],
    };
    rimfs::ext::ExtInjector::new(&mut io, &meta)
        .unwrap()
        .inject_tree(&mut tree)
        .unwrap();
    buf
}

fn make_empty_fat32() -> Vec<u8> {
    let meta = rimfs::fat::FatMeta::new_fat32(33 * 1024 * 1024, Some("DST_FAT")).unwrap();
    let mut buf = vec![0u8; meta.volume_size_bytes as usize];
    let mut io = MemRimIO::new(&mut buf);
    rimfs::fat::FatFormatter::new(&mut io, &meta)
        .format(false)
        .unwrap();
    buf
}

#[test]
fn readonly_fsck_reports_clean_volumes_without_mutating() {
    let ext4 = make_ext4_with_file("hello.txt", b"fsck-clean".to_vec());
    let before = fnv1a_bytes(&ext4);

    let mut session =
        DiskSession::from_read(Box::new(SliceRimIO::new(&ext4)), SessionMode::ReadOnly, None)
            .unwrap();
    let summary = check_partition_readonly(&mut session, None).unwrap();
    assert!(summary.ok, "Expected clean EXT4 check, got: {:?}", summary.findings);
    assert_eq!(summary.errors, 0);
    assert_eq!(fnv1a_bytes(&ext4), before);
}

#[test]
fn inter_fs_copy_ext4_to_fat32_sandbox_preserves_source_and_verifies_hash() {
    let payload: Vec<u8> = (0..(200 * 1024)).map(|i| (i % 251) as u8).collect();
    let ext4 = make_ext4_with_file("rescue.bin", payload.clone());
    let fat32 = make_empty_fat32();

    let ext4_hash_before = fnv1a_bytes(&ext4);
    let fat32_hash_before = fnv1a_bytes(&fat32);

    let mut src =
        DiskSession::from_read(Box::new(SliceRimIO::new(&ext4)), SessionMode::ReadOnly, None)
            .unwrap();
    let mut dst = DiskSession::from_read_with_options(
        Box::new(SliceRimIO::new(&fat32)),
        SessionOptions::new(SessionMode::Sandbox).with_sandbox_limit(Some(4 * 1024 * 1024)),
    )
    .unwrap();

    let res = copy_between_sessions_verified(
        &mut src,
        None,
        "/rescue.bin",
        &mut dst,
        None,
        "/",
        OverwritePolicy::Replace,
    )
    .unwrap();

    assert!(res.hash_verified, "Destination hash must match source hash");
    assert_eq!(res.src_hash, res.dst_hash);
    assert!(dst.sandbox_dirty_bytes() > 0);
    assert_eq!(fnv1a_bytes(&ext4), ext4_hash_before);
    assert_eq!(fnv1a_bytes(&fat32), fat32_hash_before);

    let (dst_h, dst_len) = dst
        .with_vfs_read(None, |vfs| Ok(hash_vfs_file_fnv1a64(vfs, "/rescue.bin")?))
        .unwrap();
    assert_eq!(dst_len, payload.len() as u64);
    assert_eq!(Some(dst_h), res.src_hash);

    dst.discard_sandbox().unwrap();
    assert_eq!(dst.sandbox_dirty_pages(), 0);
    assert!(!dst.is_poisoned());
}

#[test]
fn sandbox_budget_exceeded_fails_safely_without_mutating_base() {
    let big_payload = vec![0xA5u8; 256 * 1024];
    let ext4 = make_ext4_with_file("big.bin", big_payload);
    let fat32 = make_empty_fat32();
    let fat32_hash_before = fnv1a_bytes(&fat32);

    let mut src =
        DiskSession::from_read(Box::new(SliceRimIO::new(&ext4)), SessionMode::ReadOnly, None)
            .unwrap();
    let mut dst = DiskSession::from_read_with_options(
        Box::new(SliceRimIO::new(&fat32)),
        SessionOptions::new(SessionMode::Sandbox).with_sandbox_limit(Some(32 * 1024)),
    )
    .unwrap();

    let res = copy_between_sessions_verified(
        &mut src,
        None,
        "/big.bin",
        &mut dst,
        None,
        "/",
        OverwritePolicy::Replace,
    );
    assert!(res.is_err(), "Exceeding sandbox budget must return Err");
    assert_eq!(fnv1a_bytes(&fat32), fat32_hash_before);
}
