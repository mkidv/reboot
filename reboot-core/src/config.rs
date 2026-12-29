// SPDX-License-Identifier: MIT

//! Configuration model and zero-dependency `no_std` parser for `reboot.toml` (Phase 3).

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde::Deserialize;

/// Default auto-boot countdown in seconds when no `reboot.toml` is present.
pub const DEFAULT_TIMEOUT_SECONDS: u32 = 3;

/// Preferred UI renderer selected via `reboot.toml`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
pub enum UiMode {
    /// Use GOP graphical UI when available (>= 640x480), otherwise fall back to TUI.
    #[default]
    Auto,
    /// Force text/serial TUI even when GOP is present.
    Tui,
    /// Prefer GOP graphical UI (still falls back to TUI if GOP is absent).
    Gui,
}

/// Top-level REBOOT configuration loaded from `reboot.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RebootConfig {
    /// Countdown in seconds before auto-booting the default/first launchable entry.
    /// `Some(0)` boots immediately; `None` waits indefinitely for user input.
    pub timeout_seconds: Option<u32>,
    /// Optional substring or exact label of the preferred default boot entry.
    pub default_entry: Option<String>,
    /// Preferred UI mode (`auto`, `tui`, `gui`).
    #[serde(default)]
    pub ui_mode: UiMode,
    /// Additional root-relative directories to scan for `.iso` files.
    #[serde(default)]
    pub extra_iso_dirs: Vec<String>,
    /// Optional extra Linux kernel cmdline arguments appended to auto-detected profiles.
    pub extra_cmdline: Option<String>,
    /// Optional remote HTTP(S) Range ISO/image URLs (Phase 5A — never auto-booted).
    #[serde(default)]
    pub remote_urls: Vec<String>,
}

impl Default for RebootConfig {
    fn default() -> Self {
        Self {
            timeout_seconds: Some(DEFAULT_TIMEOUT_SECONDS),
            default_entry: None,
            ui_mode: UiMode::Auto,
            extra_iso_dirs: Vec::new(),
            extra_cmdline: None,
            remote_urls: Vec::new(),
        }
    }
}

impl RebootConfig {
    /// Parses a minimal `reboot.toml` text file in `no_std + alloc` without external parsers.
    ///
    /// Supported keys:
    /// - `timeout_seconds = 5` (or `timeout_seconds = "none"` / `-1` to disable auto-boot)
    /// - `default_entry = "systemrescue"`
    /// - `extra_cmdline = "copytoram"`
    /// - `extra_iso_dirs = ["/MY_ISOS", "/OS"]`
    pub fn parse_toml(input: &str) -> Self {
        let mut cfg = Self::default();

        for raw_line in input.lines() {
            // Strip `#` comments outside quotes (simple line-oriented config)
            let line = strip_comment(raw_line).trim();
            if line.is_empty() || line.starts_with('[') {
                continue;
            }
            let Some((key, val)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let val = val.trim();

            match key {
                "timeout_seconds" => {
                    let unquoted = unquote(val);
                    if unquoted.eq_ignore_ascii_case("none") || unquoted == "-1" {
                        cfg.timeout_seconds = None;
                    } else if let Ok(secs) = unquoted.parse::<u32>() {
                        cfg.timeout_seconds = Some(secs);
                    }
                }
                "ui_mode" => match unquote(val).to_ascii_lowercase().as_str() {
                    "tui" | "text" | "serial" => cfg.ui_mode = UiMode::Tui,
                    "gui" | "gop" => cfg.ui_mode = UiMode::Gui,
                    "auto" => cfg.ui_mode = UiMode::Auto,
                    _ => {}
                },
                "default_entry" => {
                    let s = unquote(val);
                    if !s.is_empty() {
                        cfg.default_entry = Some(s.to_string());
                    }
                }
                "extra_cmdline" => {
                    let s = unquote(val);
                    if !s.is_empty() {
                        cfg.extra_cmdline = Some(s.to_string());
                    }
                }
                "extra_iso_dirs" => {
                    if let Some(inner) = val.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                        for item in inner.split(',') {
                            let s = unquote(item.trim());
                            if !s.is_empty() {
                                cfg.extra_iso_dirs.push(s.to_string());
                            }
                        }
                    }
                }
                "remote_urls" => {
                    if let Some(inner) = val.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                        for item in inner.split(',') {
                            let s = unquote(item.trim());
                            if !s.is_empty() {
                                cfg.remote_urls.push(s.to_string());
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        cfg
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (idx, b) in line.bytes().enumerate() {
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if b == b'#' && !in_quotes {
            return &line[..idx];
        }
    }
    line
}

fn unquote(val: &str) -> &str {
    val.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(val)
}
