// SPDX-License-Identifier: MIT

//! `reboot-installer`: cross-platform pure-Rust USB/disk flasher & non-destructive ESP updater
//! for Reboot, powered by RIM 0.12.1 (`rimhost::devices`, `rimgen`, `rimdisk`, `rimfs`).

mod tui;

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use reboot_installer::{
    RebootPayloads, detect_default_efi_binary, install_to_io, update_existing_esp,
};
use rimgen::builder::BuildEvent;
use rimhost::devices::{PhysicalDriveInfo, RawDeviceRimIO, RawOpenOptions, list_physical_drives};
use rimio::prelude::FileRimIO;

fn print_usage() {
    println!(
        r#"reboot-installer 0.5.0 -- Pure-Rust USB/Disk Installer for Reboot (RIM 0.12.1)

USAGE:
  reboot-installer           (launches interactive ratatui TUI wizard)
  reboot-installer tui       (launches interactive ratatui TUI wizard)
  reboot-installer list
  reboot-installer install (--device <PATH> | --image <FILE> [--size-mib <N>]) [OPTIONS]
  reboot-installer update  (--device <PATH> | --image <FILE>) [OPTIONS]

OPTIONS:
  --device <PATH>      Target physical drive (e.g. \\.\PhysicalDrive2, /dev/sdb, /dev/rdisk4)
  --image <FILE>       Target raw disk image file (no Admin required)
  --size-mib <N>       Size in MiB when creating a new --image (default: 256)
  --x64 <FILE>         Path to x86_64 reboot.efi (auto-detected if omitted)
  --aa64 <FILE>        Path to aarch64 reboot.efi (auto-detected if omitted)
  --config <FILE>      Optional reboot.toml to install onto the ESP root
  --iso <FILE>         Optional ISO file to stream into /ISO/ on the ExFAT partition (repeatable)
  --yes                Skip interactive confirmation prompt
  -h, --help           Show this help message
"#
    );
}

fn format_gib(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes as f64 >= GIB {
        format!("{:.1} GiB", (bytes as f64) / GIB)
    } else {
        format!("{:.0} MiB", (bytes as f64) / MIB)
    }
}

fn cmd_list() -> Result<()> {
    let drives = list_physical_drives()?;
    if drives.is_empty() {
        println!("No physical drives detected.");
        return Ok(());
    }

    println!(
        "{:<22} {:>10} {:>6} {:<8} {:<11} {:<12} MODEL",
        "DEVICE", "SIZE", "SECT", "BUS", "STATUS", "MOUNTS"
    );
    println!("{}", "-".repeat(92));
    for d in &drives {
        let status = if d.is_system_disk {
            "PROTECTED"
        } else if d.is_removable {
            "REMOVABLE"
        } else {
            "FIXED"
        };
        let mounts = if d.mountpoints.is_empty() {
            "-".to_string()
        } else {
            d.mountpoints.join(",")
        };
        println!(
            "{:<22} {:>10} {:>5}B {:<8} {:<11} {:<12} {}",
            d.device_path,
            format_gib(d.size_bytes),
            d.sector_size,
            d.bus_type,
            status,
            mounts,
            d.model
        );
    }
    Ok(())
}

struct CommonArgs {
    device: Option<String>,
    image: Option<PathBuf>,
    size_mib: u64,
    x64: Option<PathBuf>,
    aa64: Option<PathBuf>,
    config: Option<PathBuf>,
    isos: Vec<PathBuf>,
    yes: bool,
}

fn parse_common_args(args: &[String]) -> Result<CommonArgs> {
    let mut parsed = CommonArgs {
        device: None,
        image: None,
        size_mib: 256,
        x64: None,
        aa64: None,
        config: None,
        isos: Vec::new(),
        yes: false,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--device" => {
                i += 1;
                parsed.device = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow::anyhow!("--device requires a value"))?
                        .clone(),
                );
            }
            "--image" => {
                i += 1;
                parsed.image =
                    Some(PathBuf::from(args.get(i).ok_or_else(|| {
                        anyhow::anyhow!("--image requires a value")
                    })?));
            }
            "--size-mib" => {
                i += 1;
                parsed.size_mib = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--size-mib requires a value"))?
                    .parse()
                    .context("--size-mib must be an integer")?;
            }
            "--x64" => {
                i += 1;
                parsed.x64 = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| anyhow::anyhow!("--x64 requires a value"))?,
                ));
            }
            "--aa64" => {
                i += 1;
                parsed.aa64 = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| anyhow::anyhow!("--aa64 requires a value"))?,
                ));
            }
            "--config" => {
                i += 1;
                parsed.config =
                    Some(PathBuf::from(args.get(i).ok_or_else(|| {
                        anyhow::anyhow!("--config requires a value")
                    })?));
            }
            "--iso" => {
                i += 1;
                parsed.isos.push(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| anyhow::anyhow!("--iso requires a value"))?,
                ));
            }
            "--yes" | "-y" => parsed.yes = true,
            other => bail!("Unknown argument: {other}"),
        }
        i += 1;
    }

    if parsed.device.is_some() == parsed.image.is_some() {
        bail!("Specify exactly one of --device <PATH> or --image <FILE>");
    }

    Ok(parsed)
}

fn load_payloads(args: &CommonArgs) -> Result<RebootPayloads> {
    let x64_path = args
        .x64
        .clone()
        .or_else(|| detect_default_efi_binary("x86_64-unknown-uefi"));
    let aa64_path = args
        .aa64
        .clone()
        .or_else(|| detect_default_efi_binary("aarch64-unknown-uefi"));

    let boot_x64 = match x64_path {
        Some(ref p) => {
            println!("[*] x86_64 payload : {}", p.display());
            Some(std::fs::read(p).with_context(|| format!("Failed to read {}", p.display()))?)
        }
        None => None,
    };
    let boot_aa64 = match aa64_path {
        Some(ref p) => {
            println!("[*] aarch64 payload: {}", p.display());
            Some(std::fs::read(p).with_context(|| format!("Failed to read {}", p.display()))?)
        }
        None => None,
    };
    let reboot_toml = match args.config {
        Some(ref p) => {
            println!("[*] reboot.toml    : {}", p.display());
            Some(std::fs::read(p).with_context(|| format!("Failed to read {}", p.display()))?)
        }
        None => None,
    };

    Ok(RebootPayloads {
        boot_x64,
        boot_aa64,
        reboot_toml,
        iso_files: args.isos.clone(),
    })
}

fn find_drive(device_path: &str) -> Result<PhysicalDriveInfo> {
    let drives = list_physical_drives()?;
    drives
        .into_iter()
        .find(|d| d.device_path.eq_ignore_ascii_case(device_path))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Physical drive '{device_path}' not found (run `reboot-installer list`)"
            )
        })
}

fn confirm(prompt: &str, auto_yes: bool) -> Result<()> {
    if auto_yes {
        return Ok(());
    }
    print!("{prompt} [y/N]: ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    if matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        Ok(())
    } else {
        bail!("Cancelled by user")
    }
}

fn print_build_event(ev: BuildEvent<'_>) {
    match ev {
        BuildEvent::LayoutPlanned {
            total_bytes,
            total_sectors,
        } => {
            println!(
                "[*] Layout planned: {} ({total_sectors} sectors)",
                format_gib(total_bytes)
            );
        }
        BuildEvent::GptWritten { duration } => {
            println!("[*] GPT partition table written ({:.2?})", duration);
        }
        BuildEvent::PartitionStart { index, total, name } => {
            println!("[*] Formatting partition {index}/{total}: {name}...");
        }
        BuildEvent::PartitionFormatted(rep) => {
            println!(
                "[+] Partition '{}' formatted ({:?}, {})",
                rep.name,
                rep.fs,
                format_gib(rep.size_bytes)
            );
        }
        BuildEvent::PayloadProgress {
            current_bytes,
            total_bytes,
        } => {
            if let Some(pct) = current_bytes.saturating_mul(100).checked_div(total_bytes) {
                print!("\r    Progress: {pct}% ({current_bytes}/{total_bytes} bytes)");
                let _ = io::stdout().flush();
                if current_bytes >= total_bytes {
                    println!();
                }
            }
        }
    }
}

fn cmd_install(args: &CommonArgs) -> Result<()> {
    let payloads = load_payloads(args)?;
    payloads.ensure_has_efi()?;

    if let Some(ref dev_path) = args.device {
        let drive = find_drive(dev_path)?;
        if drive.is_system_disk {
            bail!(
                "Refusing to install onto active OS system disk '{}' ({})",
                drive.device_path,
                drive.model
            );
        }
        confirm(
            &format!(
                "DESTRUCTIVE: Erase ALL data on '{}' ({}, {}) and install Reboot?",
                drive.device_path,
                drive.model,
                format_gib(drive.size_bytes)
            ),
            args.yes,
        )?;

        let mut raw_io = RawDeviceRimIO::open(&drive, RawOpenOptions::read_write_removable())?;
        let rep = install_to_io(
            &mut raw_io,
            drive.size_bytes,
            drive.sector_size,
            &payloads,
            print_build_event,
        )?;
        println!(
            "[+] Reboot installed on '{}' ({} partitions, {:.2?})",
            drive.device_path,
            rep.partitions.len(),
            rep.total_duration
        );
    } else if let Some(ref img_path) = args.image {
        let total_bytes = args.size_mib.saturating_mul(1024 * 1024);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(img_path)
            .with_context(|| format!("Failed to create '{}'", img_path.display()))?;
        file.set_len(total_bytes)?;
        let mut io = FileRimIO::new(file);
        let rep = install_to_io(&mut io, total_bytes, 512, &payloads, print_build_event)?;
        println!(
            "[+] Reboot disk image created at '{}' ({}, {} partitions, {:.2?})",
            img_path.display(),
            format_gib(total_bytes),
            rep.partitions.len(),
            rep.total_duration
        );
    }

    Ok(())
}

fn cmd_update(args: &CommonArgs) -> Result<()> {
    let payloads = load_payloads(args)?;

    if let Some(ref dev_path) = args.device {
        let drive = find_drive(dev_path)?;
        if drive.is_system_disk {
            bail!(
                "Refusing raw write to system disk '{}' ({})",
                drive.device_path,
                drive.model
            );
        }
        confirm(
            &format!(
                "Update Reboot EFI binaries in-place on '{}' ({}) without erasing data?",
                drive.device_path, drive.model
            ),
            args.yes,
        )?;
        let mut raw_io = RawDeviceRimIO::open(&drive, RawOpenOptions::read_write_removable())?;
        let rep = update_existing_esp(&mut raw_io, &payloads)?;
        println!(
            "[+] Updated ESP partition {} on '{}': {:?}",
            rep.esp_partition_index, drive.device_path, rep.updated_files
        );
    } else if let Some(ref img_path) = args.image {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(img_path)
            .with_context(|| format!("Failed to open '{}'", img_path.display()))?;
        let mut io = FileRimIO::new(file);
        let rep = update_existing_esp(&mut io, &payloads)?;
        println!(
            "[+] Updated ESP partition {} in '{}': {:?}",
            rep.esp_partition_index,
            img_path.display(),
            rep.updated_files
        );
    }

    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return tui::run_tui();
    }
    if matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return Ok(());
    }

    match args[0].as_str() {
        "tui" => tui::run_tui(),
        "list" => cmd_list(),
        "install" => {
            let parsed = parse_common_args(&args[1..])?;
            cmd_install(&parsed)
        }
        "update" => {
            let parsed = parse_common_args(&args[1..])?;
            cmd_update(&parsed)
        }
        other => {
            print_usage();
            bail!("Unknown subcommand: {other}");
        }
    }
}
