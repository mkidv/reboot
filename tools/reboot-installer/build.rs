// SPDX-License-Identifier: MIT

//! Embeds pre-built `x86_64` and `aarch64` `reboot.efi` binaries directly into
//! `reboot-installer` when present under `../../target/<triple>/release/reboot.efi`,
//! while staying CI-safe (emitting `None`) when built without UEFI targets.

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let repo_root = manifest_dir.join("../..");

    let x64_path = repo_root.join("target/x86_64-unknown-uefi/release/reboot.efi");
    let aa64_path = repo_root.join("target/aarch64-unknown-uefi/release/reboot.efi");

    println!("cargo:rerun-if-changed={}", x64_path.display());
    println!("cargo:rerun-if-changed={}", aa64_path.display());

    let x64_expr = if x64_path.is_file() {
        let canon = fs::canonicalize(&x64_path).unwrap_or(x64_path);
        format!("Some(include_bytes!(r#\"{}\"#))", canon.display())
    } else {
        String::from("None")
    };

    let aa64_expr = if aa64_path.is_file() {
        let canon = fs::canonicalize(&aa64_path).unwrap_or(aa64_path);
        format!("Some(include_bytes!(r#\"{}\"#))", canon.display())
    } else {
        String::from("None")
    };

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let generated = format!(
        "/// Embedded x86_64 `BOOTX64.EFI` binary (if built before `reboot-installer`).\n\
         pub const EMBEDDED_BOOT_X64: Option<&'static [u8]> = {x64_expr};\n\
         /// Embedded aarch64 `BOOTAA64.EFI` binary (if built before `reboot-installer`).\n\
         pub const EMBEDDED_BOOT_AA64: Option<&'static [u8]> = {aa64_expr};\n"
    );
    fs::write(out_dir.join("embedded_efi.rs"), generated).unwrap();
}
