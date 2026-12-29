# Changelog

All notable changes to the **Reboot** project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

*   **Disk Image Boot & VirtualBlock (`src/boot/disk_image.rs`, `reboot-core/src/discovery.rs`)**:
    *   Add `BootEngine::VirtualBlockEfi` and lazy `extract_disk_image_efi_payload` to boot `.img`, `.vhd`, `.qcow2`, `.vdi`, and `.vmdk` containers via `DiskSession<'_>` + `VirtualBlockGuard` without buffering the image in RAM.
*   **Windows WIM Boot (`src/boot/windows.rs`, `reboot-core/src/discovery.rs`)**:
    *   Add experimental `BootEngine::WindowsWim` discovery (`/sources/*.wim`, `/WIM/*.wim`), lazy 8-byte `MSWIM\0\0\0` header validation, and `bootmgfw.efi` chainloading.
*   **Linux Live Persistence & Collapsible Kernel Grouping (`reboot-core/src/distro.rs`, `reboot-core/src/entries.rs`, `src/ui/`)**:
    *   Add automatic sibling persistence detection (`casper-rw`, `persistence.img`, `cow.img` / `*.cow`) for Ubuntu, Debian Live, Arch, and SystemRescue ISOs.
    *   Add collapsible Linux kernel grouping (`→` / `←`) shared across both GOP GUI and Text/Serial TUI via `build_display_rows`.
*   **Full NVRAM Management & Sandbox CoW Editor (`src/nvram.rs`, `src/ui/firmware.rs`, `src/ui/explorer.rs`)**:
    *   Add confirmed `BootOrder` reordering (`[+]`/`[-]`), `BootXXXX` active toggle (`[A]`), last-boot label memory (`RebootLastBoot`), and `RebootBootOnce` Auto-Rollback detection.
    *   Add interactive line-oriented text editor (`[E]`) inside the 16 MiB CoW Sandbox Explorer writing exclusively to RAM via `FsVfsMut::write_file`.
*   **Cross-Platform Installer (`tools/reboot-installer`)**:
    *   Add standalone pure-Rust `reboot-installer` CLI powered by RIM 0.12.1 (`rimhost::devices`, `rimgen`, `rimdisk`, `rimfs`) with `list` (syscall-native physical drive discovery & system-disk protection), `install` (dual-arch `BOOTX64.EFI` + `BOOTAA64.EFI` GPT + FAT32 ESP + ExFAT `ISOS` synthesis with live `BuildEvent` progress and streaming `--iso` copy), and `update` (non-destructive in-place ESP update preserving existing ISOs).
*   **Secure Boot Tooling (`docs/secure-boot.md`, `tools/sign_reboot.sh`)**:
    *   Add Shim + MOK signing script (`openssl` + `sbsign`) and enrollment guide.

## [0.5.0] - 2026-12-29

### Added

*   **Virtual UEFI `BlockIO` (`src/boot/virtual_block.rs`)**:
    *   Add RAII `VirtualBlockGuard<'a>` exposing any `Box<dyn RimRead + 'a>` stream as a temporary pre-handoff read-only `EFI_BLOCK_IO_PROTOCOL` with a unique Vendor `DevicePath` and automatic `connect_controller` / `disconnect_controller` lifecycle management.
*   **HTTP Range Streaming (`reboot-core/src/http_range.rs`, `src/http_io.rs`)**:
    *   Add `HttpRangeRimRead` (`no_std + alloc` `RimRead` adapter with bounded 64 KiB × 64 LRU block cache, strict `206 Partial Content` enforcement, and `ETag` stability checks) and `UefiHttpRangeTransport` over UEFI `EFI_HTTP_PROTOCOL` / `ServiceBindingProtocol`, wired to `remote_urls` in `reboot.toml`.
    *   Add real TCP HTTP/1.1 Range integration tests verifying lazy El Torito extraction (`192 KiB` fetched for an `8 MiB` ISO) and fail-closed refusal when `Range` is ignored or `ETag` changes.
*   **Optional Self-Install Provisioning (`src/ui/firmware.rs`)**:
    *   Add interactive `[I]` Self-Install wizard gated behind `--features provisioning` using `rimgen 0.12.0` (`GPT + FAT32 ESP + ExFAT ISO_DATA`), automatically excluding the active boot device via `LoadedImage::device()`.
*   **CI & Tooling (`.github/workflows/ci.yml`, `tools/run_qemu.ps1`)**:
    *   Add GitHub Actions CI running host tests (`reboot-core`) and dual-arch UEFI builds (`x86_64-unknown-uefi` & `aarch64-unknown-uefi`, default + `--features provisioning`).
    *   Add `tools/run_qemu.ps1` (zero-Admin, zero-`Mount-VHD` launcher with `-Gui` `virtio-vga` and headless `-vga none` serial modes).

## [0.4.0] - 2026-12-29

### Added

*   **RIM Explorer & Pre-OS Rescue (`src/ui/explorer.rs`, `reboot-core/src/rescue.rs`)**:
    *   Add interactive **RIM Explorer (`[F2]` / `[X]`)** supporting 7 filesystems (**FAT12/16/32, ExFAT, EXT2/3/4, NTFS, ISO9660, ZIP, TAR**) and recursive nested container browsing (`.iso`, `.img`, `.vhd`, `.qcow2`, `.vdi`, `.vmdk`, `.tar`, `.zip`, depth-bounded to 4) without full extraction.
    *   Add bounded 4 KiB windowed file viewer with automatic UTF-8 text / hex+ASCII dump rendering.
    *   Add read-only filesystem integrity checking (`[C]` via `DiskSession::check_partition`) displaying structured `VerifyReport` findings without mutating storage.
    *   Add bounded 16 MiB CoW Sandbox mode (`[S]` via `SessionMode::Sandbox` + `discard_sandbox`) and interactive FNV-1a 64-bit verified inter-FS copy (`[Y]` via `rimdisk::copy_between_sessions`).
*   **Firmware & UEFI NVRAM Panel (`src/nvram.rs`, `src/ui/firmware.rs`)**:
    *   Add `[F3]` / `[F]` panel displaying `SecureBoot`/`SetupMode`, `BootCurrent`, `BootNext`, `OsIndicationsSupported`, and decoded `BootOrder` (`BootXXXX`) entries.
    *   Add explicitly confirmed `BootNext` (UEFI Boot-Once without altering `BootOrder`) and `OsIndications` (Reboot to UEFI Firmware Setup).

## [0.3.0] - 2026-12-29

### Added

*   **Direct Linux EFI Stub (`src/boot/linux.rs`, `reboot-core/src/distro.rs`)**:
    *   Implement official `EFI_LOAD_FILE2_PROTOCOL` (`LINUX_EFI_INITRD_MEDIA_GUID`) with RAII protocol teardown, 4-byte aligned cpio initrd concatenation, and mixed-endian GPT `PARTUUID` formatting.
    *   Add automatic Linux Live ISO distro profiles (**SystemRescue**, **Arch**, **Ubuntu**, **Debian Live**, **Alpine**) validated end-to-end on SystemRescue 12.01 (1.09 GiB ISO on ExFAT, `readonly=on`, 131.8 MiB I/O).
    *   Add direct host Linux kernel discovery and boot (`/boot/vmlinuz*` + automatic `initramfs`/`initrd` matching and `root=PARTUUID=... rw`) from EXT4/FAT/ExFAT/NTFS partitions.
*   **Direct EFI & UKI (`src/boot/efi.rs`)**:
    *   Auto-discover Windows Boot Manager (`bootmgfw.efi`), `systemd-boot`, GRUB, `/EFI/Linux/*.efi` UKIs, and UEFI Shell, skipping active `BOOTX64.EFI`/`BOOTAA64.EFI`, with native firmware partition `DevicePath` passthrough.
*   **Dual UI & Configuration (`src/ui/gui.rs`, `src/ui/tui.rs`, `reboot-core/src/config.rs`)**:
    *   Add zero-bloat **GOP Framebuffer GUI** (`BltOp::VideoFill`, built-in 8×8 bitmap font, HiDPI 1x/2x/3x scaling, `< 64 KiB` RAM) with automatic headless serial **TUI** fallback and live `[T]` toggle.
    *   Add `/` instant search filter, `[E]` temporary Linux `cmdline` editor, `[R]` hot-plug USB controller reconnect & rescan, configurable auto-boot countdown, and zero-dependency `no_std` `reboot.toml` parser.

## [0.2.0] - 2026-12-29

### Added

*   **Workspace & Portable Core (`reboot-core`)**:
    *   Split firmware-independent logic into `reboot-core` (`no_std + alloc`, host-testable via `cargo test -p reboot-core --features std`) and dual-architecture UEFI 0.40 runtime (`x86_64-unknown-uefi` & `aarch64-unknown-uefi`) on Rust stable with published **RIM 0.12.0** crates.
    *   Add non-destructive UEFI `BlockIO` bridge (`GetProtocol` → `UefiRimIO` → `SessionOptions::with_sector_size` → `DiskSession`) supporting GPT, MBR, RAW volumes, and 512 B / `4Kn` sector geometries.
    *   Add strict PE/COFF architecture & UEFI subsystem validator (`validate_efi_pe`) and lazy streaming **El Torito EFI** boot engine (`tools/test-stub` + `tools/mktestdisk`).

### Removed

*   Remove legacy custom `LockedHeap` allocator (`#![feature(alloc_error_handler)]`), `utf16` `c16f!` macros, manual per-FS resolver chains, and Windows `Mount-VHD` Admin scripts (`run_uefi.ps1`, `build.sh`).

## [0.1.0] - 2026-08-30

### Added

*   Initial UEFI `x86_64` bootloader prototype (`uefi 0.36`, custom `LockedHeap`, `SimpleFileSystem` ESP listing, and fallback GRUB chainloading).
