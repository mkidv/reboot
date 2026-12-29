// SPDX-License-Identifier: MIT

//! Linux distribution profiles and post-handoff media parameters (Phase 2B).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rimfs::core::vfs::FsVfs;

use crate::arch::TargetArch;

/// Known Linux live/installed distribution profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DistroKind {
    SystemRescue,
    Arch,
    Ubuntu,
    DebianLive,
    Alpine,
    Custom,
}

impl core::fmt::Display for DistroKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::SystemRescue => f.write_str("SystemRescue"),
            Self::Arch => f.write_str("Arch Linux"),
            Self::Ubuntu => f.write_str("Ubuntu Live"),
            Self::DebianLive => f.write_str("Debian Live"),
            Self::Alpine => f.write_str("Alpine Linux"),
            Self::Custom => f.write_str("Custom Linux"),
        }
    }
}

/// Stable host partition / volume identifiers used by a Linux initramfs after `ExitBootServices()`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostMediaId {
    /// Standard lowercase dashed GPT PARTUUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
    pub part_uuid: Option<String>,
    /// Optional partition or filesystem label.
    pub label: Option<String>,
    /// Filesystem identifier (e.g. `"EXT4"`, `"ExFAT"`, `"NTFS"`, `"FAT32"`).
    pub fs_identifier: String,
}

/// Parameters required to launch a Linux kernel via EFI Stub + `EFI_LOAD_FILE2_PROTOCOL`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxBootSpec {
    pub distro: DistroKind,
    pub display_name: String,
    pub kernel_path: String,
    /// Ordered initrd image paths inside the VFS (concatenated into a single cpio stream if > 1).
    pub initrd_paths: Vec<String>,
    pub cmdline: String,
    /// True when the profile includes a known post-handoff root/loopback discovery mechanism.
    pub post_handoff_supported: bool,
}

/// Formats a raw 16-byte GPT/UEFI mixed-endian GUID into lowercase RFC 4122 string format
/// matching Linux `/dev/disk/by-partuuid/<guid>`.
pub fn format_gpt_guid(bytes: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        d1, d2, d3, bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

/// Inspects an opened ISO 9660 `FsVfs` and detects known Linux Live distribution profiles.
pub fn detect_linux_iso_profile(
    iso_vfs: &mut dyn FsVfs,
    iso_path_on_host: &str,
    host_media: &HostMediaId,
    arch: TargetArch,
) -> Option<LinuxBootSpec> {
    let console_args = "console=tty0 console=ttyS0,115200n8 earlyprintk=serial,ttyS0,115200";

    // 1. SystemRescue (x86_64)
    if arch == TargetArch::X86_64
        && iso_vfs.exists("/sysresccd/boot/x86_64/vmlinuz")
        && iso_vfs.exists("/sysresccd/boot/x86_64/sysresccd.img")
    {
        let mut initrds = Vec::new();
        for ucode in [
            "/sysresccd/boot/intel_ucode.img",
            "/sysresccd/boot/amd_ucode.img",
        ] {
            if iso_vfs.exists(ucode) {
                initrds.push(ucode.to_string());
            }
        }
        initrds.push("/sysresccd/boot/x86_64/sysresccd.img".to_string());

        let (media_args, post_handoff_supported) = if let Some(partuuid) = &host_media.part_uuid {
            (
                format!(
                    "img_dev=/dev/disk/by-partuuid/{} img_loop={}",
                    partuuid, iso_path_on_host
                ),
                true,
            )
        } else if let Some(label) = &host_media.label {
            (
                format!(
                    "img_dev=/dev/disk/by-label/{} img_loop={}",
                    label, iso_path_on_host
                ),
                true,
            )
        } else {
            (String::new(), false)
        };

        let cmdline = if media_args.is_empty() {
            format!("archisobasedir=sysresccd {}", console_args)
        } else {
            format!("archisobasedir=sysresccd {} {}", media_args, console_args)
        };

        return Some(LinuxBootSpec {
            distro: DistroKind::SystemRescue,
            display_name: "SystemRescue Live (Direct Linux EFI Stub)".to_string(),
            kernel_path: "/sysresccd/boot/x86_64/vmlinuz".to_string(),
            initrd_paths: initrds,
            cmdline,
            post_handoff_supported,
        });
    }

    // 2. Arch Linux Live ISO (x86_64)
    if arch == TargetArch::X86_64
        && iso_vfs.exists("/arch/boot/x86_64/vmlinuz-linux")
        && iso_vfs.exists("/arch/boot/x86_64/initramfs-linux.img")
    {
        let (media_args, post_handoff_supported) = if let Some(partuuid) = &host_media.part_uuid {
            (
                format!(
                    "img_dev=/dev/disk/by-partuuid/{} img_loop={}",
                    partuuid, iso_path_on_host
                ),
                true,
            )
        } else {
            (String::new(), false)
        };

        let cmdline = if media_args.is_empty() {
            format!("archisobasedir=arch {}", console_args)
        } else {
            format!("archisobasedir=arch {} {}", media_args, console_args)
        };

        return Some(LinuxBootSpec {
            distro: DistroKind::Arch,
            display_name: "Arch Linux Live (Direct Linux EFI Stub)".to_string(),
            kernel_path: "/arch/boot/x86_64/vmlinuz-linux".to_string(),
            initrd_paths: vec!["/arch/boot/x86_64/initramfs-linux.img".to_string()],
            cmdline,
            post_handoff_supported,
        });
    }

    // 3. Ubuntu / Casper Live ISO
    if iso_vfs.exists("/casper/vmlinuz") {
        let initrd = ["/casper/initrd", "/casper/initrd.lz", "/casper/initrd.gz"]
            .into_iter()
            .find(|p| iso_vfs.exists(p));
        if let Some(initrd_path) = initrd {
            let cmdline = format!(
                "boot=casper iso-scan/filename={} {}",
                iso_path_on_host, console_args
            );
            return Some(LinuxBootSpec {
                distro: DistroKind::Ubuntu,
                display_name: "Ubuntu Live (Direct Linux EFI Stub)".to_string(),
                kernel_path: "/casper/vmlinuz".to_string(),
                initrd_paths: vec![initrd_path.to_string()],
                cmdline,
                post_handoff_supported: true,
            });
        }
    }

    // 4. Debian Live ISO
    if iso_vfs.exists("/live/vmlinuz") && iso_vfs.exists("/live/initrd.img") {
        let cmdline = format!(
            "boot=live findiso={} {}",
            iso_path_on_host, console_args
        );
        return Some(LinuxBootSpec {
            distro: DistroKind::DebianLive,
            display_name: "Debian Live (Direct Linux EFI Stub)".to_string(),
            kernel_path: "/live/vmlinuz".to_string(),
            initrd_paths: vec!["/live/initrd.img".to_string()],
            cmdline,
            post_handoff_supported: true,
        });
    }

    // 5. Alpine Linux ISO
    for flavor in ["lts", "virt", "standard"] {
        let kernel = format!("/boot/vmlinuz-{}", flavor);
        let initrd = format!("/boot/initramfs-{}", flavor);
        if iso_vfs.exists(&kernel) && iso_vfs.exists(&initrd) {
            return Some(LinuxBootSpec {
                distro: DistroKind::Alpine,
                display_name: format!("Alpine Linux ({}) (Direct Linux EFI Stub)", flavor),
                kernel_path: kernel,
                initrd_paths: vec![initrd],
                cmdline: console_args.to_string(),
                post_handoff_supported: false,
            });
        }
    }

    None
}

/// Checks the host partition VFS for a sibling persistence file next to `iso_path_on_host`
/// (e.g. `casper-rw`, `persistence.img`, `<iso_stem>.persistence`) and returns the extra
/// kernel command-line argument to enable live persistence for `distro`.
pub fn detect_sibling_persistence_args(
    host_vfs: &mut dyn FsVfs,
    iso_path_on_host: &str,
    distro: DistroKind,
) -> Option<&'static str> {
    let (dir, filename) = match iso_path_on_host.rfind('/') {
        Some(0) => ("/", &iso_path_on_host[1..]),
        Some(pos) => (&iso_path_on_host[..pos], &iso_path_on_host[pos + 1..]),
        None => ("/", iso_path_on_host),
    };
    let stem = filename
        .strip_suffix(".iso")
        .or_else(|| filename.strip_suffix(".ISO"))
        .unwrap_or(filename);

    let join = |name: &str| -> String {
        if dir == "/" {
            format!("/{}", name)
        } else {
            format!("{}/{}", dir, name)
        }
    };

    match distro {
        DistroKind::Ubuntu => {
            let candidates = [
                join("casper-rw"),
                join("writable"),
                join(&format!("{}.casper-rw", stem)),
                join(&format!("{}.persistence", stem)),
            ];
            if candidates.iter().any(|p| host_vfs.exists(p)) {
                return Some("persistent");
            }
        }
        DistroKind::DebianLive => {
            let candidates = [
                join("persistence"),
                join("persistence.img"),
                join(&format!("{}.persistence", stem)),
            ];
            if candidates.iter().any(|p| host_vfs.exists(p)) {
                return Some("persistence");
            }
        }
        DistroKind::SystemRescue | DistroKind::Arch => {
            let candidates = [
                join("cow.img"),
                join(&format!("{}.cow", stem)),
                join(&format!("{}.persistence", stem)),
            ];
            if candidates.iter().any(|p| host_vfs.exists(p)) {
                return Some("cow_label=REBOOT_COW");
            }
        }
        _ => {}
    }

    None
}
