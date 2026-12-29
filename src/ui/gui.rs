// SPDX-License-Identifier: MIT

//! Zero-bloat GOP Framebuffer GUI (Phase 3).
//!
//! Uses `BltOp::VideoFill` for panels/accents (0 bytes RAM) and a tiny single-line
//! `Vec<BltPixel>` tile buffer for text rendering (< 64 KiB even on 4K HiDPI) — never
//! allocates a 63 MiB 4K software double buffer. Automatically falls back to TUI if
//! GOP is unavailable or below 640x480.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use reboot_core::arch::TargetArch;
use reboot_core::config::RebootConfig;
use reboot_core::entries::{BootEntry, EntryCategory, KernelGroupKey, build_display_rows};
use uefi::boot::{
    OpenProtocolAttributes, OpenProtocolParams, ScopedProtocol, get_handle_for_protocol,
    image_handle, open_protocol,
};
use uefi::proto::console::gop::{BltOp, BltPixel, BltRegion, GraphicsOutput};
use uefi::proto::console::text::{Key, ScanCode};
use uefi::println;

use crate::nvram::SecureBootStatus;
use crate::uefi_disk::UefiDiscoveredDisk;
use crate::ui::font::{GLYPH_H, GLYPH_W, glyph_8x8};
use crate::ui::tui::{MenuAction, wait_for_key_or_tick};

// Dark Slate modern theme palette
const BG_COLOR: BltPixel = BltPixel::new(15, 23, 42); // #0F172A
const HEADER_BG: BltPixel = BltPixel::new(30, 41, 59); // #1E293B
const CARD_BG: BltPixel = BltPixel::new(22, 33, 54); // #162136
const CARD_SEL_BG: BltPixel = BltPixel::new(30, 58, 95); // #1E3A5F
const ACCENT_CYAN: BltPixel = BltPixel::new(56, 189, 248); // #38BDF8
const ACCENT_GREEN: BltPixel = BltPixel::new(52, 211, 153); // #34D399
const ACCENT_AMBER: BltPixel = BltPixel::new(251, 191, 36); // #FBBF24
const ACCENT_PURPLE: BltPixel = BltPixel::new(167, 139, 250); // #A78BFA
const TEXT_PRIMARY: BltPixel = BltPixel::new(241, 245, 249); // #F1F5F9
const TEXT_MUTED: BltPixel = BltPixel::new(148, 163, 184); // #94A3B8
const FOOTER_BG: BltPixel = BltPixel::new(15, 23, 42);

/// Opens the firmware GOP protocol non-destructively if resolution is at least 640x480.
pub fn try_open_gop() -> Option<ScopedProtocol<GraphicsOutput>> {
    let handle = get_handle_for_protocol::<GraphicsOutput>().ok()?;
    let gop = unsafe {
        open_protocol::<GraphicsOutput>(
            OpenProtocolParams {
                handle,
                agent: image_handle(),
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    }
    .ok()?;

    let (w, h) = gop.current_mode_info().resolution();
    if w < 640 || h < 480 {
        return None;
    }
    Some(gop)
}

fn fill_rect(gop: &mut GraphicsOutput, x: usize, y: usize, w: usize, h: usize, color: BltPixel) {
    if w == 0 || h == 0 {
        return;
    }
    let _ = gop.blt(BltOp::VideoFill {
        color,
        dest: (x, y),
        dims: (w, h),
    });
}

/// Draws an ASCII string using a tiny single-line `BltPixel` buffer (zero full-screen framebuffer alloc).
fn draw_text(
    gop: &mut GraphicsOutput,
    x: usize,
    y: usize,
    text: &str,
    fg: BltPixel,
    bg: BltPixel,
    scale: usize,
    max_width: usize,
) {
    let char_w = GLYPH_W * scale;
    let char_h = GLYPH_H * scale;
    let max_chars = max_width / char_w;
    if max_chars == 0 || text.is_empty() {
        return;
    }

    let chars: Vec<char> = text.chars().take(max_chars).collect();
    let total_w = chars.len() * char_w;
    let mut tile = vec![bg; total_w * char_h];

    for (ci, &ch) in chars.iter().enumerate() {
        let bits = glyph_8x8(ch);
        let base_x = ci * char_w;
        for (row, &row_bits) in bits.iter().enumerate() {
            for col in 0..GLYPH_W {
                // Note: font8x8 bit 0 is leftmost pixel
                if (row_bits & (1 << col)) != 0 {
                    for sy in 0..scale {
                        let py = row * scale + sy;
                        let row_off = py * total_w + base_x + col * scale;
                        for sx in 0..scale {
                            tile[row_off + sx] = fg;
                        }
                    }
                }
            }
        }
    }

    let _ = gop.blt(BltOp::BufferToVideo {
        buffer: &tile,
        src: BltRegion::Full,
        dest: (x, y),
        dims: (total_w, char_h),
    });
}

fn category_color(cat: EntryCategory) -> BltPixel {
    match cat {
        EntryCategory::InstalledOs => ACCENT_GREEN,
        EntryCategory::Iso => ACCENT_CYAN,
        EntryCategory::DiskImage => ACCENT_AMBER,
        EntryCategory::EfiTool => ACCENT_PURPLE,
        EntryCategory::Network => ACCENT_CYAN,
    }
}

/// Runs the GOP graphical menu. Returns `None` if GOP is unavailable so caller falls back to TUI.
pub fn run_gop_menu(
    disks: &[UefiDiscoveredDisk],
    entries: &[BootEntry],
    config: &RebootConfig,
    arch: TargetArch,
    secure_boot: SecureBootStatus,
    status_msg: Option<&str>,
) -> Option<MenuAction> {
    let mut gop = try_open_gop()?;
    let (screen_w, screen_h) = gop.current_mode_info().resolution();
    let scale: usize = if screen_w >= 2400 {
        3
    } else if screen_w >= 1200 {
        2
    } else {
        1
    };

    // Mirror a concise banner on serial/console so headless users know GOP is active and can press [T].
    println!(
        "Reboot GOP GUI active ({}x{}, scale {}x) -- press [T] for text/serial TUI",
        screen_w, screen_h, scale
    );

    let default_idx = config
        .default_entry
        .as_deref()
        .and_then(|needle| {
            let q = needle.to_ascii_lowercase();
            entries
                .iter()
                .position(|e| e.is_launchable() && e.label.to_ascii_lowercase().contains(&q))
        })
        .or_else(|| entries.iter().position(|e| e.is_launchable()))
        .unwrap_or(0);

    let mut selected_filtered = default_idx;
    let mut filter = String::new();
    let mut filter_mode = false;
    let mut expanded_groups: BTreeSet<KernelGroupKey> = BTreeSet::new();
    let extra_cmdline = config.extra_cmdline.clone();
    let mut remaining_secs = if entries.get(default_idx).is_some_and(|e| e.is_launchable()) {
        config.timeout_seconds
    } else {
        None
    };

    if remaining_secs == Some(0) && status_msg.is_none() {
        return Some(MenuAction::Launch {
            entry_index: default_idx,
            extra_cmdline,
        });
    }

    let total_scan_kib: u64 = disks
        .iter()
        .map(|d| d.bytes_read_during_scan)
        .sum::<u64>()
        / 1024;

    let pad = 20 * scale;
    let header_h = 44 * scale;
    let footer_h = 44 * scale;
    let row_h = 24 * scale;
    let text_y_off = (row_h.saturating_sub(GLYPH_H * scale)) / 2;

    loop {
        let rows = build_display_rows(entries, &filter, &expanded_groups);

        if selected_filtered >= rows.len() && !rows.is_empty() {
            selected_filtered = rows.len() - 1;
        }

        // Background + Header
        fill_rect(&mut gop, 0, 0, screen_w, screen_h, BG_COLOR);
        fill_rect(&mut gop, 0, 0, screen_w, header_h, HEADER_BG);
        fill_rect(&mut gop, 0, header_h, screen_w, 2 * scale, ACCENT_CYAN);

        let title = format!(
            "Reboot  |  RIM 0.12  |  {}  |  SB:{}  |  {} disk(s) ({} KiB)",
            arch,
            secure_boot.as_str(),
            disks.len(),
            total_scan_kib
        );
        draw_text(
            &mut gop,
            pad,
            (header_h - GLYPH_H * scale) / 2,
            &title,
            TEXT_PRIMARY,
            HEADER_BG,
            scale,
            screen_w.saturating_sub(pad * 2),
        );

        let mut cursor_y = header_h + 12 * scale;

        // Filter bar if active
        if filter_mode || !filter.is_empty() {
            let filter_str = format!(
                "Filter: /{}{}  ({} match)",
                filter,
                if filter_mode { "_" } else { "" },
                rows.len()
            );
            fill_rect(&mut gop, pad, cursor_y, screen_w - pad * 2, row_h, CARD_BG);
            draw_text(
                &mut gop,
                pad + 8 * scale,
                cursor_y + text_y_off,
                &filter_str,
                ACCENT_CYAN,
                CARD_BG,
                scale,
                screen_w.saturating_sub(pad * 2 + 16 * scale),
            );
            cursor_y += row_h + 8 * scale;
        }

        // Entry cards
        let avail_h = screen_h.saturating_sub(cursor_y + footer_h + 12 * scale);
        let max_rows = (avail_h / (row_h + 4 * scale)).max(1);

        if rows.is_empty() {
            draw_text(
                &mut gop,
                pad,
                cursor_y + text_y_off,
                "No matching entries -- press [F2/X] for RIM Explorer",
                TEXT_MUTED,
                BG_COLOR,
                scale,
                screen_w.saturating_sub(pad * 2),
            );
        } else {
            for (vis_idx, row) in rows.iter().enumerate().take(max_rows) {
                let e = &entries[row.entry_index];
                let is_sel = vis_idx == selected_filtered;
                let bg = if is_sel { CARD_SEL_BG } else { CARD_BG };
                let card_w = screen_w.saturating_sub(pad * 2);

                fill_rect(&mut gop, pad, cursor_y, card_w, row_h, bg);
                if is_sel {
                    fill_rect(&mut gop, pad, cursor_y, 4 * scale, row_h, ACCENT_CYAN);
                }

                let badge_text = if row.is_group_child {
                    String::from("  |-")
                } else {
                    format!("[{}]", e.category().badge())
                };
                draw_text(
                    &mut gop,
                    pad + 10 * scale,
                    cursor_y + text_y_off,
                    &badge_text,
                    category_color(e.category()),
                    bg,
                    scale,
                    60 * scale,
                );

                let line_text = if row.hidden_siblings > 0 {
                    let fold = if row.is_expanded { "[-]" } else { "[+]" };
                    format!(
                        "{:<6}  {} {} (+{})",
                        e.fs_identifier, e.label, fold, row.hidden_siblings
                    )
                } else {
                    format!("{:<6}  {}", e.fs_identifier, e.label)
                };
                draw_text(
                    &mut gop,
                    pad + 68 * scale,
                    cursor_y + text_y_off,
                    &line_text,
                    if is_sel { TEXT_PRIMARY } else { TEXT_MUTED },
                    bg,
                    scale,
                    card_w.saturating_sub(76 * scale),
                );

                cursor_y += row_h + 4 * scale;
            }
        }

        // Footer bar
        let footer_y = screen_h.saturating_sub(footer_h);
        fill_rect(&mut gop, 0, footer_y, screen_w, footer_h, FOOTER_BG);
        fill_rect(&mut gop, 0, footer_y, screen_w, scale, HEADER_BG);

        let top_footer = if let Some(secs) = remaining_secs {
            format!("Auto-boot in {}s... (press any key to cancel)", secs)
        } else if let Some(msg) = status_msg {
            format!("Status: {}", msg)
        } else if let Some(ref extra) = extra_cmdline {
            format!("Extra cmdline: {}", extra)
        } else {
            "[Up/Down] Move  [Enter] Boot  [/] Filter  [F2/X] Explorer".to_string()
        };

        draw_text(
            &mut gop,
            pad,
            footer_y + 8 * scale,
            &top_footer,
            if remaining_secs.is_some() {
                ACCENT_AMBER
            } else {
                TEXT_PRIMARY
            },
            FOOTER_BG,
            scale,
            screen_w.saturating_sub(pad * 2),
        );
        draw_text(
            &mut gop,
            pad,
            footer_y + 24 * scale,
            "[T] Text TUI  [F3/F] Firmware/NVRAM  [R] Rescan  [F12] Reboot",
            TEXT_MUTED,
            FOOTER_BG,
            scale,
            screen_w.saturating_sub(pad * 2),
        );

        match wait_for_key_or_tick(remaining_secs.is_some()) {
            None => {
                if let Some(secs) = remaining_secs {
                    if secs <= 1 {
                        let target = rows
                            .get(selected_filtered)
                            .map(|r| r.entry_index)
                            .unwrap_or(default_idx);
                        return Some(MenuAction::Launch {
                            entry_index: target,
                            extra_cmdline,
                        });
                    }
                    remaining_secs = Some(secs - 1);
                }
            }
            Some(key) => {
                remaining_secs = None;

                if filter_mode {
                    match key {
                        Key::Special(ScanCode::ESCAPE) => {
                            filter.clear();
                            filter_mode = false;
                            selected_filtered = 0;
                        }
                        Key::Printable(c) => match char::from(c) {
                            '\r' | '\n' => filter_mode = false,
                            '\x08' => {
                                filter.pop();
                                selected_filtered = 0;
                            }
                            ch if (' '..='~').contains(&ch) => {
                                filter.push(ch);
                                selected_filtered = 0;
                            }
                            _ => {}
                        },
                        _ => {}
                    }
                    continue;
                }

                match key {
                    Key::Special(ScanCode::UP) => {
                        selected_filtered = selected_filtered.saturating_sub(1);
                    }
                    Key::Special(ScanCode::DOWN) => {
                        if selected_filtered + 1 < rows.len() {
                            selected_filtered += 1;
                        }
                    }
                    Key::Special(ScanCode::RIGHT) => {
                        if let Some(row) = rows.get(selected_filtered)
                            && let Some(key) = row.group_key
                        {
                            expanded_groups.insert(key);
                        }
                    }
                    Key::Special(ScanCode::LEFT) => {
                        if let Some(row) = rows.get(selected_filtered)
                            && let Some(key) = row.group_key
                        {
                            expanded_groups.remove(&key);
                        }
                    }
                    Key::Special(ScanCode::FUNCTION_2) => return Some(MenuAction::OpenExplorer),
                    Key::Special(ScanCode::FUNCTION_3) => return Some(MenuAction::OpenFirmware),
                    Key::Special(ScanCode::FUNCTION_10) => return Some(MenuAction::Shutdown),
                    Key::Special(ScanCode::FUNCTION_12) => return Some(MenuAction::Reboot),
                    Key::Printable(c) => match char::from(c) {
                        'k' => selected_filtered = selected_filtered.saturating_sub(1),
                        'j' => {
                            if selected_filtered + 1 < rows.len() {
                                selected_filtered += 1;
                            }
                        }
                        '/' => {
                            filter_mode = true;
                            selected_filtered = 0;
                        }
                        't' | 'T' => return Some(MenuAction::ToggleUi),
                        'x' | 'X' => return Some(MenuAction::OpenExplorer),
                        'f' | 'F' => return Some(MenuAction::OpenFirmware),
                        'r' | 'R' => return Some(MenuAction::RescanDisks),
                        '\r' | '\n' => {
                            if let Some(row) = rows.get(selected_filtered) {
                                let entry_index = row.entry_index;
                                if entries[entry_index].is_launchable() {
                                    return Some(MenuAction::Launch {
                                        entry_index,
                                        extra_cmdline,
                                    });
                                } else {
                                    return Some(MenuAction::OpenExplorer);
                                }
                            }
                        }
                        _ => {}
                    },
                    _ => {}
                }
            }
        }
    }
}
