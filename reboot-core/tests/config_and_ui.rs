// SPDX-License-Identifier: MIT

//! Configuration (`reboot.toml`), explorer helpers, text/hex preview, and entry sorting/filtering tests.

use reboot_core::config::{RebootConfig, UiMode};
use reboot_core::entries::{
    BootEngine, BootEntry, EntryCategory, EntrySource, EntryState, PayloadKind,
    sort_entries_for_display,
};
use reboot_core::rescue::{
    format_size_human, format_window_preview, is_explorable_container, join_explorer_path,
    parent_explorer_path,
};

#[test]
fn reboot_toml_parser_handles_comments_timeout_and_arrays() {
    let toml = r#"
# REBOOT configuration
timeout_seconds = 5 # wait 5s
default_entry = "systemrescue"
extra_cmdline = "copytoram nomodeset"
extra_iso_dirs = ["/OS", "/LIVE"]
remote_urls = ["http://nas.local/arch.iso"]
"#;
    let cfg = RebootConfig::parse_toml(toml);
    assert_eq!(cfg.timeout_seconds, Some(5));
    assert_eq!(cfg.default_entry.as_deref(), Some("systemrescue"));
    assert_eq!(cfg.extra_cmdline.as_deref(), Some("copytoram nomodeset"));
    assert_eq!(cfg.extra_iso_dirs, vec!["/OS", "/LIVE"]);
    assert_eq!(cfg.remote_urls, vec!["http://nas.local/arch.iso"]);

    let infinite = RebootConfig::parse_toml("timeout_seconds = \"none\"\nui_mode = \"tui\"\n");
    assert_eq!(infinite.timeout_seconds, None);
    assert_eq!(infinite.ui_mode, UiMode::Tui);
}

#[test]
fn entries_sort_by_launchability_and_category() {
    let mut entries = vec![
        BootEntry {
            label: "/IMG/vm.qcow2".to_string(),
            source: EntrySource::File {
                disk_index: 0,
                partition_selector: Some(2),
                path: "/IMG/vm.qcow2".to_string(),
            },
            payload: PayloadKind::DiskImage,
            engine: BootEngine::None,
            arch: None,
            state: EntryState::Discovered,
            fs_identifier: "ExFAT".to_string(),
        },
        BootEntry {
            label: "/ISO/test.iso".to_string(),
            source: EntrySource::File {
                disk_index: 0,
                partition_selector: Some(2),
                path: "/ISO/test.iso".to_string(),
            },
            payload: PayloadKind::Iso,
            engine: BootEngine::ElToritoEfi,
            arch: None,
            state: EntryState::Chainloadable,
            fs_identifier: "EXT4".to_string(),
        },
        BootEntry {
            label: "Windows Boot Manager".to_string(),
            source: EntrySource::File {
                disk_index: 0,
                partition_selector: Some(1),
                path: "/EFI/Microsoft/Boot/bootmgfw.efi".to_string(),
            },
            payload: PayloadKind::Efi,
            engine: BootEngine::DirectEfi,
            arch: None,
            state: EntryState::Chainloadable,
            fs_identifier: "FAT32".to_string(),
        },
    ];
    sort_entries_for_display(&mut entries);
    assert_eq!(entries[0].label, "Windows Boot Manager");
    assert_eq!(entries[1].label, "/ISO/test.iso");
    assert_eq!(entries[2].label, "/IMG/vm.qcow2");
}

#[test]
fn explorer_path_and_container_helpers() {
    assert_eq!(join_explorer_path("/", "ISO"), "/ISO");
    assert_eq!(join_explorer_path("/ISO", "test.iso"), "/ISO/test.iso");
    assert_eq!(parent_explorer_path("/"), None);
    assert_eq!(parent_explorer_path("/ISO"), Some("/".to_string()));
    assert_eq!(parent_explorer_path("/ISO/sub"), Some("/ISO".to_string()));

    assert!(is_explorable_container("systemrescue.ISO"));
    assert!(is_explorable_container("vm.qcow2"));
    assert!(is_explorable_container("backup.tar"));
    assert!(!is_explorable_container("vmlinuz"));

    assert_eq!(format_size_human(512), "512 B");
    assert_eq!(format_size_human(1536), "1.5 KiB");
    assert_eq!(format_size_human(10 * 1024 * 1024), "10.0 MiB");
}

#[test]
fn window_preview_renders_text_and_hex() {
    let text_lines = format_window_preview(b"line1\nline2\n", 0, 10);
    assert_eq!(text_lines, vec!["line1", "line2"]);

    let bin_lines = format_window_preview(&[0x7F, b'E', b'L', b'F', 0x00, 0xFF], 0x100, 10);
    assert_eq!(bin_lines.len(), 1);
    assert!(bin_lines[0].starts_with("00000100  7F 45 4C 46 00 FF"));
    assert!(bin_lines[0].contains("|.ELF..|"));
}

#[test]
fn boot_entry_categories_and_case_insensitive_filter() {
    let iso = BootEntry {
        label: "/ISO/systemrescue-12.01-amd64.iso".to_string(),
        source: EntrySource::File {
            disk_index: 0,
            partition_selector: Some(2),
            path: "/ISO/systemrescue-12.01-amd64.iso".to_string(),
        },
        payload: PayloadKind::Iso,
        engine: BootEngine::ElToritoEfi,
        arch: None,
        state: EntryState::Chainloadable,
        fs_identifier: "ExFAT".to_string(),
    };
    assert_eq!(iso.category(), EntryCategory::Iso);
    assert!(iso.matches_filter("RESCUE"));
    assert!(iso.matches_filter("exfat"));
    assert!(!iso.matches_filter("ubuntu"));
}

#[test]
fn collapses_and_expands_multiple_linux_kernels_on_same_partition() {
    use std::collections::BTreeSet;
    use reboot_core::entries::{KernelGroupKey, build_display_rows};

    let make_kernel = |name: &str| BootEntry {
        label: format!("Linux Kernel: {}", name),
        source: EntrySource::File {
            disk_index: 0,
            partition_selector: Some(2),
            path: format!("/boot/{}", name),
        },
        payload: PayloadKind::LinuxKernel,
        engine: BootEngine::LinuxEfiStub,
        arch: None,
        state: EntryState::Compatible,
        fs_identifier: "EXT4".to_string(),
    };

    let entries = vec![
        make_kernel("vmlinuz-6.12"),
        make_kernel("vmlinuz-6.11"),
        make_kernel("vmlinuz-lts"),
    ];

    let mut expanded = BTreeSet::new();
    let collapsed_rows = build_display_rows(&entries, "", &expanded);
    assert_eq!(collapsed_rows.len(), 1);
    assert_eq!(collapsed_rows[0].entry_index, 0);
    assert_eq!(collapsed_rows[0].hidden_siblings, 2);
    assert!(!collapsed_rows[0].is_expanded);

    let key = KernelGroupKey {
        disk_index: 0,
        partition_selector: Some(2),
    };
    expanded.insert(key);
    let expanded_rows = build_display_rows(&entries, "", &expanded);
    assert_eq!(expanded_rows.len(), 3);
    assert!(!expanded_rows[0].is_group_child);
    assert!(expanded_rows[0].is_expanded);
    assert!(expanded_rows[1].is_group_child);
    assert!(expanded_rows[2].is_group_child);
}
