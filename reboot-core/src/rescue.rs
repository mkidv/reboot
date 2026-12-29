// SPDX-License-Identifier: MIT

//! Firmware-independent read-only VFS exploration and nested image helpers (Phase 3/4).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rimdisk::{DiskError, DiskSession, SessionMode, SessionOptions, copy_between_sessions};
use rimfs::core::checker::Severity;
use rimfs::core::vfs::{CopyOptions, CopyReport, FsVfs, FsVfsError, OverwritePolicy, VfsDirEntry};

/// Default bounded CoW Sandbox RAM budget in UEFI (16 MiB).
pub const DEFAULT_REBOOT_SANDBOX_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Structured read-only integrity verification summary (`fsck`, never mutates disk).
#[derive(Debug, Clone)]
pub struct PartitionCheckSummary {
    pub ok: bool,
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
    pub findings: Vec<String>,
}

/// Runs a strictly read-only integrity check via `DiskSession::check_partition`.
pub fn check_partition_readonly(
    session: &mut DiskSession<'_>,
    partition: Option<usize>,
) -> Result<PartitionCheckSummary, DiskError> {
    let report = session.check_partition(partition)?;
    let errors = report.count(Severity::Error);
    let warnings = report.count(Severity::Warn);
    let infos = report.count(Severity::Info);
    let findings = report
        .findings
        .iter()
        .map(|f| {
            let sev = match f.sev {
                Severity::Error => "ERR ",
                Severity::Warn => "WARN",
                Severity::Info => "INFO",
            };
            format!("[{}] {}: {}", sev, f.code, f.msg)
        })
        .collect();

    Ok(PartitionCheckSummary {
        ok: report.ok(),
        errors,
        warnings,
        infos,
        findings,
    })
}

/// Computes a streaming 64-bit FNV-1a checksum over a VFS file in 16 KiB chunks (zero full-file alloc).
pub fn hash_vfs_file_fnv1a64(vfs: &mut dyn FsVfs, path: &str) -> Result<(u64, u64), FsVfsError> {
    let mut stream = vfs.open_file(path)?;
    let total = stream.total_size().map_err(FsVfsError::IO)?;
    let mut buf = vec![0u8; 16 * 1024];
    let mut offset = 0u64;
    let mut hash = 0xcbf2_9ce4_8422_2325u64;

    while offset < total {
        let to_read = ((total - offset) as usize).min(buf.len());
        stream
            .read_at(offset, &mut buf[..to_read])
            .map_err(FsVfsError::IO)?;
        for &b in &buf[..to_read] {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        offset += to_read as u64;
    }

    Ok((hash, total))
}

/// Result of a verified inter-FS copy operation (Phase 4A).
#[derive(Debug, Clone)]
pub struct VerifiedCopyResult {
    pub report: CopyReport,
    pub src_hash: Option<u64>,
    pub dst_hash: Option<u64>,
    pub hash_verified: bool,
}

/// Copies a file or directory between a strictly read-only source session and a writable/sandbox
/// destination session into `dst_dir` via `rimdisk::copy_between_sessions`, then verifies file hash integrity.
#[allow(clippy::too_many_arguments)]
pub fn copy_between_sessions_verified(
    src_session: &mut DiskSession<'_>,
    src_partition: Option<usize>,
    src_path: &str,
    dst_session: &mut DiskSession<'_>,
    dst_partition: Option<usize>,
    dst_dir: &str,
    overwrite: OverwritePolicy,
) -> Result<VerifiedCopyResult, DiskError> {
    if !dst_session.is_writable() {
        return Err(DiskError::ReadOnly);
    }

    let is_regular_file = src_session
        .stat(src_partition, src_path)
        .map(|s| s.is_file())
        .unwrap_or(false);

    let src_hash = if is_regular_file {
        src_session
            .with_vfs_read(src_partition, |vfs| Ok(hash_vfs_file_fnv1a64(vfs, src_path)?.0))
            .ok()
    } else {
        None
    };

    let mut options = CopyOptions::default();
    options.overwrite_policy = overwrite;

    let report = copy_between_sessions(
        src_session,
        src_partition,
        src_path,
        dst_session,
        dst_partition,
        dst_dir,
        &options,
        None,
    )?;

    let dst_file_path = src_path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .map(|name| join_explorer_path(dst_dir, name));

    let dst_hash = if is_regular_file
        && let Some(ref target) = dst_file_path
    {
        dst_session
            .with_vfs_read(dst_partition, |vfs| Ok(hash_vfs_file_fnv1a64(vfs, target)?.0))
            .ok()
    } else {
        None
    };

    let hash_verified = match (src_hash, dst_hash) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    };

    Ok(VerifiedCopyResult {
        report,
        src_hash,
        dst_hash,
        hash_verified,
    })
}

/// Maximum nested container depth allowed in the interactive Explorer (R16).
pub const MAX_EXPLORER_NESTING_DEPTH: usize = 4;

/// Lists immediate directory entries with metadata using a single VFS call,
/// sorted directories-first then alphabetically (case-insensitive).
pub fn list_dir_entries(vfs: &mut dyn FsVfs, path: &str) -> Result<Vec<VfsDirEntry>, FsVfsError> {
    let mut entries = vfs.read_dir_entries(path)?;
    entries.sort_by(|a, b| {
        b.stat
            .is_dir()
            .cmp(&a.stat.is_dir())
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
    Ok(entries)
}

/// Returns `true` if `filename` is a container or archive that RIM can open recursively via `DiskSession`.
pub fn is_explorable_container(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    lower.ends_with(".iso")
        || lower.ends_with(".img")
        || lower.ends_with(".vhd")
        || lower.ends_with(".qcow2")
        || lower.ends_with(".vdi")
        || lower.ends_with(".vmdk")
        || lower.ends_with(".tar")
        || lower.ends_with(".zip")
}

/// Joins a normalized VFS directory path and a child entry name cleanly.
pub fn join_explorer_path(dir: &str, name: &str) -> String {
    let trimmed = dir.trim_end_matches('/');
    if trimmed.is_empty() {
        format!("/{}", name.trim_start_matches('/'))
    } else {
        format!("{}/{}", trimmed, name.trim_start_matches('/'))
    }
}

/// Returns the parent directory of `path`, or `None` if already at root `"/"`.
pub fn parent_explorer_path(path: &str) -> Option<String> {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.rfind('/') {
        Some(0) | None => Some("/".to_string()),
        Some(pos) => Some(trimmed[..pos].to_string()),
    }
}

/// Formats a byte count into a compact human-readable string (`B`, `KiB`, `MiB`, `GiB`).
pub fn format_size_human(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;

    if bytes >= GIB {
        let whole = bytes / GIB;
        let frac = ((bytes % GIB) * 10) / GIB;
        format!("{}.{} GiB", whole, frac)
    } else if bytes >= MIB {
        let whole = bytes / MIB;
        let frac = ((bytes % MIB) * 10) / MIB;
        format!("{}.{} MiB", whole, frac)
    } else if bytes >= KIB {
        let whole = bytes / KIB;
        let frac = ((bytes % KIB) * 10) / KIB;
        format!("{}.{} KiB", whole, frac)
    } else {
        format!("{} B", bytes)
    }
}

/// Opens a nested disk image or archive (`.img`, `.vhd`, `.qcow2`, `.vdi`, `.vmdk`, `.iso`, `.tar`, `.zip`)
/// directly from an open parent VFS in strictly read-only mode without copying it to RAM.
pub fn open_nested_image_session<'a>(
    parent_vfs: &'a mut dyn FsVfs,
    image_path: &str,
    sector_size: Option<u64>,
) -> Result<DiskSession<'a>, DiskError> {
    let stream = parent_vfs.open_file(image_path)?;
    let mut opts = SessionOptions::new(SessionMode::ReadOnly);
    if let Some(ss) = sector_size {
        opts = opts.with_sector_size(ss);
    }
    if let Some(ext) = image_path.rsplit('.').next() {
        opts = opts.with_hint(ext.to_ascii_lowercase());
    }
    DiskSession::from_read_with_options(stream, opts)
}

/// Reads a bounded byte window from a file without materializing the entire file.
pub fn read_file_window(
    vfs: &mut dyn FsVfs,
    path: &str,
    offset: u64,
    max_len: usize,
) -> Result<Vec<u8>, FsVfsError> {
    let mut stream = vfs.open_file(path)?;
    let total = stream.total_size().map_err(FsVfsError::IO)?;
    if offset >= total {
        return Ok(Vec::new());
    }
    let available = total - offset;
    let to_read = (max_len as u64).min(available) as usize;
    let mut buf = vec![0u8; to_read];
    stream.read_at(offset, &mut buf).map_err(FsVfsError::IO)?;
    Ok(buf)
}

/// Renders a byte window as clean text lines (if printable UTF-8) or a compact hex+ASCII dump.
pub fn format_window_preview(bytes: &[u8], base_offset: u64, max_lines: usize) -> Vec<String> {
    if bytes.is_empty() {
        return vec!["<empty file / end of file>".to_string()];
    }

    let is_probably_text = core::str::from_utf8(bytes).is_ok_and(|s| {
        s.bytes()
            .all(|b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80)
    });

    let mut lines = Vec::new();
    if is_probably_text {
        let text = core::str::from_utf8(bytes).unwrap_or("");
        for line in text.lines().take(max_lines) {
            let clipped: String = line.chars().take(78).collect();
            lines.push(clipped);
        }
    } else {
        for (row_idx, chunk) in bytes.chunks(16).take(max_lines).enumerate() {
            let addr = base_offset + (row_idx as u64) * 16;
            let mut hex = String::with_capacity(48);
            let mut ascii = String::with_capacity(16);
            for (i, &b) in chunk.iter().enumerate() {
                if i == 8 {
                    hex.push(' ');
                }
                hex.push_str(&format!("{:02X} ", b));
                ascii.push(if (0x20..=0x7E).contains(&b) {
                    b as char
                } else {
                    '.'
                });
            }
            lines.push(format!("{:08X}  {:<49} |{}|", addr, hex, ascii));
        }
    }

    lines
}
