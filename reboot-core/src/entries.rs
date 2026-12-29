// SPDX-License-Identifier: MIT

//! Unified boot entry model distinguishing discovery, chainloading, and full OS boot.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use crate::arch::TargetArch;

/// High-level TUI / GUI display category for a [`BootEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryCategory {
    InstalledOs,
    Iso,
    DiskImage,
    EfiTool,
    Network,
}

impl EntryCategory {
    #[inline]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::InstalledOs => "OS ",
            Self::Iso => "ISO",
            Self::DiskImage => "IMG",
            Self::EfiTool => "EFI",
            Self::Network => "NET",
        }
    }

    #[inline]
    pub const fn sort_rank(self) -> u8 {
        match self {
            Self::InstalledOs => 0,
            Self::Iso => 1,
            Self::DiskImage => 2,
            Self::EfiTool => 3,
            Self::Network => 4,
        }
    }
}

/// Sorts boot entries cleanly by launchability, category (`OS -> ISO -> IMG -> EFI -> NET`),
/// and case-insensitive label.
pub fn sort_entries_for_display(entries: &mut [BootEntry]) {
    entries.sort_by(|a, b| {
        b.is_launchable()
            .cmp(&a.is_launchable())
            .then_with(|| a.category().sort_rank().cmp(&b.category().sort_rank()))
            .then_with(|| {
                a.label
                    .to_ascii_lowercase()
                    .cmp(&b.label.to_ascii_lowercase())
            })
    });
}

/// Provenance of a discovered entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntrySource {
    /// Whole partition or raw unpartitioned volume (e.g. raw ISO9660 USB).
    Partition {
        disk_index: usize,
        partition_selector: Option<usize>,
    },
    /// File inside a host partition filesystem.
    File {
        disk_index: usize,
        partition_selector: Option<usize>,
        path: String,
    },
    /// File or volume inside a nested disk container (e.g. `.vhd`, `.qcow2`, `.img`).
    NestedImage {
        disk_index: usize,
        partition_selector: Option<usize>,
        container_path: String,
        inner_partition: Option<usize>,
        inner_path: Option<String>,
    },
    /// Remote HTTP(S) Range source (Phase 5).
    Url { url: String },
}

/// Logical type of the discovered payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadKind {
    Efi,
    Uki,
    LinuxKernel,
    Iso,
    DiskImage,
    WinPe,
}

/// Boot engine selected to launch this entry (if bootable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootEngine {
    DirectEfi,
    LinuxEfiStub,
    ElToritoEfi,
    VirtualBlockEfi,
    WindowsWim,
    None,
}

/// Explicit lifecycle / capability state of an entry (Section 2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryState {
    /// Detected and explorable, not yet verified as bootable.
    Discovered,
    /// Bootloader binary can be chainloaded by UEFI services.
    Chainloadable,
    /// Profile-validated boot path.
    Compatible,
    /// Experimental boot path (explicitly labeled in UI).
    Experimental,
    /// Explicitly not supported (e.g. incompatible arch, missing prerequisite).
    Unsupported(&'static str),
}

/// Descriptor for a bootable or explorable target discovered by REBOOT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootEntry {
    pub label: String,
    pub source: EntrySource,
    pub payload: PayloadKind,
    pub engine: BootEngine,
    pub arch: Option<TargetArch>,
    pub state: EntryState,
    pub fs_identifier: String,
}

impl BootEntry {
    /// Returns `true` if this entry can currently be launched by a boot engine.
    #[inline]
    pub fn is_launchable(&self) -> bool {
        !matches!(self.engine, BootEngine::None)
            && matches!(
                self.state,
                EntryState::Chainloadable | EntryState::Compatible | EntryState::Experimental
            )
    }

    /// Returns the display category for grouping and badges in TUI/GUI.
    #[inline]
    pub fn category(&self) -> EntryCategory {
        if matches!(self.source, EntrySource::Url { .. }) {
            return EntryCategory::Network;
        }
        match self.payload {
            PayloadKind::Iso => EntryCategory::Iso,
            PayloadKind::DiskImage => EntryCategory::DiskImage,
            PayloadKind::Uki | PayloadKind::LinuxKernel => EntryCategory::InstalledOs,
            PayloadKind::Efi | PayloadKind::WinPe => {
                let lower = self.label.to_ascii_lowercase();
                if lower.contains("shell") || lower.contains("memtest") {
                    EntryCategory::EfiTool
                } else {
                    EntryCategory::InstalledOs
                }
            }
        }
    }

    /// Case-insensitive substring filter used by TUI/GUI instant search (`/`).
    pub fn matches_filter(&self, query: &str) -> bool {
        if query.is_empty() {
            return true;
        }
        let q = query.to_ascii_lowercase();
        self.label.to_ascii_lowercase().contains(&q)
            || self.fs_identifier.to_ascii_lowercase().contains(&q)
            || self.category().badge().to_ascii_lowercase().contains(&q)
    }

    /// Returns the kernel group key if this entry is a host Linux kernel stored on a partition.
    #[inline]
    pub fn kernel_group_key(&self) -> Option<KernelGroupKey> {
        if self.payload != PayloadKind::LinuxKernel {
            return None;
        }
        match self.source {
            EntrySource::File {
                disk_index,
                partition_selector,
                ..
            } => Some(KernelGroupKey {
                disk_index,
                partition_selector,
            }),
            _ => None,
        }
    }
}

/// Identifies a collapsible group of multiple Linux kernels on the same disk/partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct KernelGroupKey {
    pub disk_index: usize,
    pub partition_selector: Option<usize>,
}

/// Visible menu row produced by [`build_display_rows`] for both TUI and GOP GUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayRow {
    pub entry_index: usize,
    pub group_key: Option<KernelGroupKey>,
    pub hidden_siblings: usize,
    pub is_expanded: bool,
    pub is_group_child: bool,
}

/// Builds the visible menu rows applying `filter` and collapsing multiple Linux kernels
/// on the same partition under their primary entry unless expanded via `→`.
pub fn build_display_rows(
    entries: &[BootEntry],
    filter: &str,
    expanded_groups: &BTreeSet<KernelGroupKey>,
) -> Vec<DisplayRow> {
    let mut group_members: BTreeMap<KernelGroupKey, Vec<usize>> = BTreeMap::new();
    let mut matched_indices = Vec::new();

    for (idx, entry) in entries.iter().enumerate() {
        if !entry.matches_filter(filter) {
            continue;
        }
        matched_indices.push(idx);
        if let Some(key) = entry.kernel_group_key() {
            group_members.entry(key).or_default().push(idx);
        }
    }

    let mut rows = Vec::with_capacity(matched_indices.len());
    let mut emitted_groups = BTreeSet::new();

    for idx in matched_indices {
        let entry = &entries[idx];
        if let Some(key) = entry.kernel_group_key()
            && let Some(members) = group_members.get(&key)
            && members.len() > 1
        {
            if !emitted_groups.insert(key) {
                continue;
            }
            let is_expanded = expanded_groups.contains(&key);
            rows.push(DisplayRow {
                entry_index: members[0],
                group_key: Some(key),
                hidden_siblings: members.len() - 1,
                is_expanded,
                is_group_child: false,
            });
            if is_expanded {
                for &child_idx in &members[1..] {
                    rows.push(DisplayRow {
                        entry_index: child_idx,
                        group_key: Some(key),
                        hidden_siblings: 0,
                        is_expanded: true,
                        is_group_child: true,
                    });
                }
            }
            continue;
        }

        rows.push(DisplayRow {
            entry_index: idx,
            group_key: None,
            hidden_siblings: 0,
            is_expanded: false,
            is_group_child: false,
        });
    }

    rows
}
