// SPDX-License-Identifier: MIT

//! UEFI NVRAM inspection and confirmed Boot-Once / Firmware-Setup controls (Phase 4D).
//!
//! Strictly read-only during discovery; NVRAM writes (`BootNext` / `OsIndications`)
//! are performed ONLY upon explicit user confirmation and never alter existing `BootOrder` entries.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use uefi::runtime::{
    VariableAttributes, VariableVendor, get_variable, get_variable_boxed, set_variable,
};
use uefi::{CString16, Result, Status, cstr16, guid};

/// `EFI_OS_INDICATIONS_BOOT_TO_FW_UI` bit (UEFI Spec 8.5.4).
const EFI_OS_INDICATIONS_BOOT_TO_FW_UI: u64 = 0x0000_0000_0000_0001;

/// `LOAD_OPTION_ACTIVE` attribute bit in `EFI_LOAD_OPTION`.
const LOAD_OPTION_ACTIVE: u32 = 0x0000_0001;

/// Vendor GUID for Reboot's own NVRAM state (`RebootLastBoot`, `RebootBootOnce`).
const REBOOT_NVRAM_VENDOR: VariableVendor =
    VariableVendor(guid!("7265626f-6f74-4e56-5241-4d5354415445"));

/// Observed firmware Secure Boot status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureBootStatus {
    Enabled,
    Disabled,
    SetupMode,
    Unknown,
}

impl SecureBootStatus {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "ON",
            Self::Disabled => "OFF",
            Self::SetupMode => "SETUP",
            Self::Unknown => "N/A",
        }
    }
}

/// Decoded UEFI `BootXXXX` NVRAM entry.
#[derive(Debug, Clone)]
pub struct NvramBootEntry {
    pub number: u16,
    pub active: bool,
    pub description: String,
}

/// Queries the standard `EFI_GLOBAL_VARIABLE` `SecureBoot` and `SetupMode` flags.
pub fn query_secure_boot_status() -> SecureBootStatus {
    let mut setup_buf = [0u8; 1];
    if let Ok((val, _)) = get_variable(
        cstr16!("SetupMode"),
        &VariableVendor::GLOBAL_VARIABLE,
        &mut setup_buf,
    ) && val.first() == Some(&1)
    {
        return SecureBootStatus::SetupMode;
    }

    let mut sb_buf = [0u8; 1];
    match get_variable(
        cstr16!("SecureBoot"),
        &VariableVendor::GLOBAL_VARIABLE,
        &mut sb_buf,
    ) {
        Ok((val, _)) if val.first() == Some(&1) => SecureBootStatus::Enabled,
        Ok((val, _)) if val.first() == Some(&0) => SecureBootStatus::Disabled,
        _ => SecureBootStatus::Unknown,
    }
}

/// Queries `BootCurrent` (the 16-bit `BootXXXX` index currently running), if available.
pub fn query_boot_current() -> Option<u16> {
    let mut buf = [0u8; 2];
    let (val, _) = get_variable(
        cstr16!("BootCurrent"),
        &VariableVendor::GLOBAL_VARIABLE,
        &mut buf,
    )
    .ok()?;
    if val.len() == 2 {
        Some(u16::from_le_bytes([val[0], val[1]]))
    } else {
        None
    }
}

/// Queries `BootNext` (one-shot next boot entry), if set.
pub fn query_boot_next() -> Option<u16> {
    let mut buf = [0u8; 2];
    let (val, _) = get_variable(
        cstr16!("BootNext"),
        &VariableVendor::GLOBAL_VARIABLE,
        &mut buf,
    )
    .ok()?;
    if val.len() == 2 {
        Some(u16::from_le_bytes([val[0], val[1]]))
    } else {
        None
    }
}

/// Returns `true` if firmware advertises `EFI_OS_INDICATIONS_BOOT_TO_FW_UI`.
pub fn supports_boot_to_firmware_ui() -> bool {
    let mut buf = [0u8; 8];
    if let Ok((val, _)) = get_variable(
        cstr16!("OsIndicationsSupported"),
        &VariableVendor::GLOBAL_VARIABLE,
        &mut buf,
    ) && val.len() == 8
    {
        let flags = u64::from_le_bytes([
            val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7],
        ]);
        return (flags & EFI_OS_INDICATIONS_BOOT_TO_FW_UI) != 0;
    }
    false
}

/// Lists UEFI NVRAM `BootOrder` entries with their decoded UTF-16 descriptions (read-only).
pub fn list_boot_order_entries() -> Vec<NvramBootEntry> {
    let Ok((order_bytes, _)) =
        get_variable_boxed(cstr16!("BootOrder"), &VariableVendor::GLOBAL_VARIABLE)
    else {
        return Vec::new();
    };

    let mut entries = Vec::new();
    for chunk in order_bytes.chunks_exact(2) {
        let num = u16::from_le_bytes([chunk[0], chunk[1]]);
        let var_name = format!("Boot{:04X}", num);
        let Ok(c16_name) = CString16::try_from(var_name.as_str()) else {
            continue;
        };

        let (active, description) =
            match get_variable_boxed(&c16_name, &VariableVendor::GLOBAL_VARIABLE) {
                Ok((data, _)) if data.len() >= 6 => {
                    let attrs = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                    let active = (attrs & 0x0000_0001) != 0; // LOAD_OPTION_ACTIVE
                    let desc = decode_utf16_nul_str(&data[6..]);
                    (active, desc)
                }
                _ => (false, String::from("<unreadable>")),
            };

        entries.push(NvramBootEntry {
            number: num,
            active,
            description,
        });
    }

    entries
}

fn decode_utf16_nul_str(bytes: &[u8]) -> String {
    let mut units = Vec::new();
    for pair in bytes.chunks_exact(2) {
        let u = u16::from_le_bytes([pair[0], pair[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

/// Sets `BootNext` (UEFI Boot-Once) to `boot_num` without modifying `BootOrder`.
pub fn set_boot_next(boot_num: u16) -> Result {
    let attrs = VariableAttributes::NON_VOLATILE
        | VariableAttributes::BOOTSERVICE_ACCESS
        | VariableAttributes::RUNTIME_ACCESS;
    set_variable(
        cstr16!("BootNext"),
        &VariableVendor::GLOBAL_VARIABLE,
        attrs,
        &boot_num.to_le_bytes(),
    )
}

/// Sets `EFI_OS_INDICATIONS_BOOT_TO_FW_UI` in `OsIndications` so the next reset enters BIOS/UEFI Setup.
pub fn request_boot_to_firmware_ui() -> Result {
    let mut existing = 0u64;
    let mut buf = [0u8; 8];
    if let Ok((val, _)) = get_variable(
        cstr16!("OsIndications"),
        &VariableVendor::GLOBAL_VARIABLE,
        &mut buf,
    ) && val.len() == 8
    {
        existing = u64::from_le_bytes([
            val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7],
        ]);
    }
    let updated = existing | EFI_OS_INDICATIONS_BOOT_TO_FW_UI;
    let attrs = VariableAttributes::NON_VOLATILE
        | VariableAttributes::BOOTSERVICE_ACCESS
        | VariableAttributes::RUNTIME_ACCESS;
    set_variable(
        cstr16!("OsIndications"),
        &VariableVendor::GLOBAL_VARIABLE,
        attrs,
        &updated.to_le_bytes(),
    )
}

/// Reorders `boot_num` one slot up (`move_up = true`) or down (`move_up = false`) in `BootOrder`.
/// Returns `Ok(true)` if `BootOrder` was updated, or `Ok(false)` if already at the boundary.
pub fn move_boot_order_entry(boot_num: u16, move_up: bool) -> Result<bool> {
    let (order_bytes, attrs) =
        get_variable_boxed(cstr16!("BootOrder"), &VariableVendor::GLOBAL_VARIABLE)?;
    let mut order: Vec<u16> = order_bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();

    let Some(pos) = order.iter().position(|&n| n == boot_num) else {
        return Ok(false);
    };

    let target = if move_up {
        if pos == 0 {
            return Ok(false);
        }
        pos - 1
    } else {
        if pos + 1 >= order.len() {
            return Ok(false);
        }
        pos + 1
    };

    order.swap(pos, target);

    let mut encoded = Vec::with_capacity(order.len() * 2);
    for num in order {
        encoded.extend_from_slice(&num.to_le_bytes());
    }

    set_variable(
        cstr16!("BootOrder"),
        &VariableVendor::GLOBAL_VARIABLE,
        attrs,
        &encoded,
    )?;
    Ok(true)
}

/// Toggles the `LOAD_OPTION_ACTIVE` bit on a `BootXXXX` NVRAM entry and returns the new active state.
pub fn toggle_boot_entry_active(boot_num: u16) -> Result<bool> {
    let var_name = format!("Boot{:04X}", boot_num);
    let c16_name = CString16::try_from(var_name.as_str())
        .map_err(|_| uefi::Error::from(Status::INVALID_PARAMETER))?;

    let (data, attrs) = get_variable_boxed(&c16_name, &VariableVendor::GLOBAL_VARIABLE)?;
    if data.len() < 6 {
        return Err(uefi::Error::from(Status::COMPROMISED_DATA));
    }

    let mut updated = data.into_vec();
    let cur_flags = u32::from_le_bytes([updated[0], updated[1], updated[2], updated[3]]);
    let new_flags = cur_flags ^ LOAD_OPTION_ACTIVE;
    updated[0..4].copy_from_slice(&new_flags.to_le_bytes());

    set_variable(&c16_name, &VariableVendor::GLOBAL_VARIABLE, attrs, &updated)?;
    Ok((new_flags & LOAD_OPTION_ACTIVE) != 0)
}

/// Reads the label of the last entry launched by Reboot from Reboot's vendor NVRAM namespace.
pub fn query_last_boot_label() -> Option<String> {
    let (bytes, _) = get_variable_boxed(cstr16!("RebootLastBoot"), &REBOOT_NVRAM_VENDOR).ok()?;
    core::str::from_utf8(&bytes)
        .ok()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

/// Persists the label of the launched entry into Reboot's vendor NVRAM namespace.
pub fn save_last_boot_label(label: &str) -> Result {
    let attrs = VariableAttributes::NON_VOLATILE
        | VariableAttributes::BOOTSERVICE_ACCESS
        | VariableAttributes::RUNTIME_ACCESS;
    set_variable(
        cstr16!("RebootLastBoot"),
        &REBOOT_NVRAM_VENDOR,
        attrs,
        label.as_bytes(),
    )
}

/// Queries whether a previous Boot-Once attempt is still pending (indicating an unconfirmed boot).
pub fn query_boot_once_pending() -> Option<String> {
    let (bytes, _) = get_variable_boxed(cstr16!("RebootBootOnce"), &REBOOT_NVRAM_VENDOR).ok()?;
    core::str::from_utf8(&bytes)
        .ok()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

/// Clears the pending Boot-Once marker in Reboot's vendor NVRAM namespace.
pub fn clear_boot_once_pending() -> Result {
    let attrs = VariableAttributes::NON_VOLATILE
        | VariableAttributes::BOOTSERVICE_ACCESS
        | VariableAttributes::RUNTIME_ACCESS;
    set_variable(cstr16!("RebootBootOnce"), &REBOOT_NVRAM_VENDOR, attrs, &[])
}
