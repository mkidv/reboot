# Reboot

**Reboot** is a pure-Rust, `no_std + alloc` **UEFI bootloader and pre-OS rescue environment** for **booting, exploring, inspecting, verifying, and rescuing** operating systems, live ISOs, Linux kernels, EFI executables, and nested disk containers — **directly from firmware, without GRUB or whole-ISO RAM buffering**.

Designed from the ground up for **lazy streaming I/O**, **read-only safety by default**, **bounded Copy-on-Write (CoW) sandboxing**, dual-architecture UEFI portability (**`x86_64`** & **`aarch64`**), and zero C dependencies, powered by [**RIM**](https://github.com/mkidv/rim) (`rimio`, `rimdisk`, `rimfs`, `rimgen` 0.12.0).

[![CI](https://github.com/mkidv/reboot/actions/workflows/ci.yml/badge.svg)](https://github.com/mkidv/reboot/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![no_std](https://img.shields.io/badge/no__std-alloc-green.svg)](#workspace-architecture)
[![UEFI](https://img.shields.io/badge/UEFI-x86__64%20%7C%20aarch64-00bcd4.svg)](#build--quick-start)

> ⚡ **Validated end-to-end in QEMU + OVMF on a real 1.09 GiB Linux Live ISO:**
> **Reboot** boots **SystemRescue 12.01** (`systemrescue-12.01-amd64.iso`) stored on an **ExFAT** partition mounted `readonly=on` — reading only **131.8 MiB** from firmware `BlockIO` (kernel + initrd + metadata, zero full-ISO buffering), delivering the 3-part initramfs natively via `EFI_LOAD_FILE2_PROTOCOL`, and reaching the live root shell with **0 disk writes**.

---

## 📦 Workspace Architecture

The project is split into a firmware-independent core (fully unit- and integration-tested on host `std`) and a lean UEFI 0.40 runtime:

| Crate / Module | Role & Capabilities |
|---|---|
| **[`reboot-core`](reboot-core)** | `no_std + alloc` core library (`cargo test -p reboot-core --features std`): architecture rules & PE/COFF validation, `DiskSession` discovery, Linux distro profiles & GPT `PARTUUID` formatting, `reboot.toml` parser, bounded LRU `HttpRangeRimRead`, and read-only/sandbox rescue helpers. |
| **[`src/`](src)** | Dual-arch UEFI 0.40 runtime (`x86_64-unknown-uefi` & `aarch64-unknown-uefi`): non-destructive `BlockIO` bridge, Direct EFI/UKI loader, Direct Linux EFI Stub (`EFI_LOAD_FILE2_PROTOCOL`), El Torito lazy loader, Virtual UEFI `BlockIO`, `EFI_HTTP_PROTOCOL` Range transport, NVRAM manager, GOP GUI, serial TUI, and RIM Explorer. |
| **[`tools/reboot-installer`](tools/reboot-installer)** | Cross-platform pure-Rust USB/disk installer and non-destructive ESP updater (`list`, `install`, `update`) powered by `rimhost::devices`, `rimgen`, and `rimdisk` 0.12.1. |
| **[`tools/mktestdisk`](tools/mktestdisk)** | Reproducible GPT test disk generator powered by RIM 0.12.0 (EXT4 minimal El Torito fixture or streaming ExFAT real-ISO disk). |
| **[`tools/test-stub`](tools/test-stub)** | Minimal `no_std` UEFI marker executable (`REBOOT ISO TEST OK`) for automated QEMU/OVMF verification. |
| **[`tools/run_qemu.ps1`](tools/run_qemu.ps1)** | Zero-Admin, zero-`Mount-VHD` build & QEMU/OVMF launcher (`-Gui` with `virtio-vga` or headless `-vga none` serial TUI). |

---

## ⚡ Key Features

- **Zero GRUB / Zero Whole-ISO Buffering**:
  - Opens UEFI `BlockIO` non-destructively (`GetProtocol`) in `SessionMode::ReadOnly`, preserving firmware `SimpleFileSystem` bindings on the active ESP.
  - Streams only the blocks actually needed through `rimdisk::DiskSession` and `FsVfs::open_file()` (`ExtentRimRead`).
  - Supports **GPT**, **MBR**, unpartitioned **RAW** volumes, and **512 B / 4096 B (`4Kn`)** logical sector geometries.
- **Universal Boot Engines**:
  - **Direct Linux EFI Stub (`EFI_LOAD_FILE2_PROTOCOL`)**: loads `vmlinuz` + `initrd` directly from live ISOs (**SystemRescue**, **Arch**, **Ubuntu**, **Debian Live**, **Alpine**) with automatic GPT `PARTUUID` loopback cmdline and sibling persistence detection (`casper-rw`, `persistence.img`, `cow.img`), or directly from host **`/boot/vmlinuz*`** kernels on **EXT4 / FAT / ExFAT / NTFS** with automatic `initramfs` matching and collapsible kernel grouping (`→` / `←`).
  - **Lazy El Torito EFI**: extracts and validates only the final PE/COFF `.efi` payload from El Torito FAT boot images across any RIM-supported host filesystem.
  - **Direct EFI & UKI**: auto-discovers Windows Boot Manager (`bootmgfw.efi`), `systemd-boot`, GRUB, `/EFI/Linux/*.efi` UKIs, and UEFI Shell, attaching the partition's native firmware `DevicePath` when available.
  - **Disk Image Boot & Virtual UEFI `BlockIO`**: lazily extracts internal `.efi` loaders from `.img`, `.vhd`, `.qcow2`, `.vdi`, and `.vmdk` images via `DiskSession<'_>` and exposes the image stream through RAII `VirtualBlockGuard` (`EFI_BLOCK_IO_PROTOCOL` + `DevicePath` + `connect_controller`).
  - **Experimental Windows `.wim` Boot**: discovers `/sources/*.wim` / `/WIM/*.wim`, lazily validates the 8-byte `MSWIM` magic, and chainloads `bootmgfw.efi`.
  - **PE/COFF Architecture Guard**: explicitly validates DOS/PE headers, UEFI subsystem, and target CPU architecture (`0x8664` / `0xAA64`) before calling `LoadImage`.
- **Dual UI (GOP Framebuffer + Headless Serial TUI)**:
  - Zero-bloat **GOP GUI** using `BltOp::VideoFill` and a built-in 8×8 bitmap font (`< 64 KiB` tile buffer, automatic HiDPI 1x/2x/3x scaling — never allocates a 63 MiB 4K software double buffer).
  - Automatic fallback to **Text/Serial TUI** when GOP is absent (`-vga none`, servers, IPMI) and instant live toggle via `[T]`.
  - Live `/` search filter, `[E]` temporary Linux `cmdline` editor, `[R]` hot-plug USB controller reconnect & rescan, and configurable auto-boot countdown.
- **RIM Explorer & Pre-OS Rescue (`[F2]` / `[X]`)**:
  - Browse **FAT12/16/32, ExFAT, EXT2/3/4, NTFS, ISO9660, ZIP, TAR** and recursively open nested **`.iso`, `.img`, `.vhd`, `.qcow2`, `.vdi`, `.vmdk`, `.tar`, `.zip`** containers without full extraction.
  - Bounded **4 KiB windowed viewer** with automatic UTF-8 text / hex+ASCII dump rendering.
  - **Read-Only `fsck` (`[C]`)**: runs `DiskSession::check_partition()` and displays structured `VerifyReport` findings without mutating storage.
  - **Bounded CoW Sandbox (`[S]`), Inline Text Editor (`[E]`) & Verified Inter-FS Copy (`[Y]`)**: edit config files or copy files across filesystems inside a 16 MiB RAM CoW overlay (`FsVfsMut`) with streaming 64-bit FNV-1a hash verification and zero physical disk writes.
- **Firmware, NVRAM (`[F3]` / `[F]`), Secure Boot & Optional Provisioning**:
  - Displays `SecureBoot` / `SetupMode`, `BootCurrent`, `BootNext`, `OsIndicationsSupported`, and decoded `BootOrder` (`BootXXXX`) entries.
  - Confirmed **`BootNext` (Boot-Once)**, `BootOrder` reordering (`[+]`/`[-]`), `BootXXXX` active toggle (`[A]`), last-boot memory (`RebootLastBoot`), Auto-Rollback detection, and **`OsIndications`** (Reboot to UEFI Firmware Setup).
  - Documented **Secure Boot (Shim + MOK)** signing workflow ([docs/secure-boot.md](docs/secure-boot.md) + [tools/sign_reboot.sh](tools/sign_reboot.sh)).
  - Optional **`rimgen` Self-Install (`[I]`)** gated behind `--features provisioning`, automatically excluding the active boot drive (`LoadedImage::device()`).
- **HTTP Range Streaming (`HttpRangeRimRead`)**:
  - `no_std + alloc` bounded LRU block-cached `RimRead` adapter over UEFI `EFI_HTTP_PROTOCOL` (`206 Partial Content` + `ETag` verification, explicit fail-closed refusal if the server ignores `Range`).

---

## 🚀 Build & Quick Start

### 1. Build UEFI Binaries (Rust stable)

```bash
rustup target add x86_64-unknown-uefi aarch64-unknown-uefi

# Default strictly read-only builds
cargo build --release --target x86_64-unknown-uefi
cargo build --release --target aarch64-unknown-uefi

# Optional: enable interactive rimgen self-installer in [F3]
cargo build --release --target x86_64-unknown-uefi --features provisioning
```

### 2. Run Host Test Suite (`reboot-core`)

```bash
cargo test -p reboot-core --features std
```

### 3. Boot in QEMU + OVMF (Windows + WSL)

```powershell
# Headless serial TUI with 128 MiB EXT4 El Torito test disk
.\tools\run_qemu.ps1

# Graphical GOP UI (virtio-vga)
.\tools\run_qemu.ps1 -Gui

# Boot a real Linux Live ISO (e.g. SystemRescue 12.01) from ExFAT in GOP GUI mode
.\tools\run_qemu.ps1 -Iso layout\ISO\systemrescue-12.01-amd64.iso -Gui
```

### 4. Install or Update a Reboot USB Drive (`reboot-installer`)

```bash
# Launch interactive ratatui TUI wizard (default when run with no arguments)
cargo run --manifest-path tools/reboot-installer/Cargo.toml

# Or use scriptable CLI subcommands:
cargo run --manifest-path tools/reboot-installer/Cargo.toml -- list

# Flash a dual-arch Reboot USB drive (GPT + FAT32 ESP + ExFAT ISOS) and stream an ISO
cargo run --manifest-path tools/reboot-installer/Cargo.toml -- install \
  --device \\.\PhysicalDrive2 \
  --iso layout/ISO/systemrescue-12.01-amd64.iso

# Non-destructive in-place ESP update (preserves ExFAT ISOS partition)
cargo run --manifest-path tools/reboot-installer/Cargo.toml -- update \
  --device \\.\PhysicalDrive2
```

---

## ⚙️ Configuration (`reboot.toml`)

Place an optional `reboot.toml` at `/reboot.toml` or `/EFI/BOOT/reboot.toml` on any readable partition:

```toml
timeout_seconds = 5               # 0 = instant boot, "none" = wait indefinitely
ui_mode = "auto"                  # "auto" | "gui" | "tui"
default_entry = "systemrescue"    # case-insensitive substring match
extra_cmdline = "setkmap=fr"      # appended to Linux EFI Stub profiles
extra_iso_dirs = ["/OS", "/LIVE"]
remote_urls = ["http://nas.local/isos/alpine.iso"]
```

---

## 🎮 Controls & Shortcuts

| Key | Action |
|---|---|
| `↑` / `↓` (`k` / `j`) | Navigate entries / directories |
| `Enter` | Boot selected entry (or open container in RIM Explorer) |
| `/` | Instant live filter across entries |
| `E` | Edit temporary extra Linux kernel `cmdline` |
| `T` | Toggle between GOP GUI and text/serial TUI |
| `F2` / `X` | Open **RIM Explorer** (`[C]` read-only `fsck`, `[S]` 16 MiB CoW Sandbox, `[Y]` verified copy) |
| `F3` / `F` | Open **Firmware & NVRAM** (`[B]` BootNext, `[U]` UEFI Setup, `[I]` Self-Install if enabled) |
| `R` | Reconnect firmware controllers & rescan disks (hot-plug USB) |
| `F12` / `F10` | Reboot / Poweroff |

---

## Support Matrix

| Capability | Status | Verification & Notes |
|---|---|---|
| `x86_64-unknown-uefi` & `aarch64-unknown-uefi` | Supported | Verified on Rust stable (`no_std + alloc`, default & `--features provisioning`). |
| GPT (`512` B / `4Kn`), MBR, RAW volumes | Supported | Corrupted GPT rejected fail-closed; `PARTUUID` extracted for Linux handoff. |
| FAT12/16/32, ExFAT, EXT2/3/4, NTFS, ISO9660, ZIP, TAR | Supported | Powered by RIM 0.12.0 `FsVfs`; zero full-file buffering on `open_file()`. |
| El Torito EFI boot | Supported | Verified in QEMU/OVMF (`readonly=on`, EXT4 → ISO → `BOOTX64.EFI`). |
| Direct Linux EFI Stub (ISO & host `/boot`) | Supported | Verified end-to-end on real SystemRescue 12.01 (1.09 GiB) over ExFAT. |
| Direct EFI & UKI (`DevicePath` passthrough) | Supported | Skips active `BOOTX64.EFI`/`BOOTAA64.EFI` to prevent self-chaining loops. |
| Virtual UEFI `BlockIO` | Pre-handoff | Exposes `RimRead` to UEFI Boot Services; does not survive `ExitBootServices()`. |
| HTTP Range streaming (`HttpRangeRimRead`) | Experimental | Verified over real TCP HTTP/1.1 (`192 KiB` / `8 MiB` ISO); UEFI `EFI_HTTP_PROTOCOL` client wired. |
| Self-Install (`rimgen` provisioning) | Opt-in | Behind `--features provisioning`; excludes active boot device via `LoadedImage::device()`. |

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
