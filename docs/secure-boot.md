# Secure Boot Guide (Shim + MOK)

Reboot displays the live firmware Secure Boot status (`ON`, `OFF`, `SETUP`, `N/A`) in both the GOP GUI and TUI header as well as the Firmware panel (`F3`).

To run **Reboot** on a machine with **UEFI Secure Boot enabled** without disabling Secure Boot, use a Microsoft-signed `shim` (`shimx64.efi` / `shimaa64.efi`) together with your own **Machine Owner Key (MOK)**.

---

## Layout on the ESP (`FAT32`)

```text
/EFI/BOOT/
├── BOOTX64.EFI        # Microsoft-signed shimx64.efi (renamed)
├── mmx64.efi          # MokManager (from the same shim package)
├── grubx64.efi        # Signed Reboot binary (shim chains into grubx64.efi by default)
└── MOK.cer            # Your public MOK certificate (DER format, for one-time enrollment)
```

> [!NOTE]
> Most distro `shim` builds load `grubx64.efi` (or `grubaa64.efi` on ARM64) from the same directory. Placing the signed `reboot.efi` as `grubx64.efi` avoids rebuilding `shim` from source.

---

## Quick Start (Linux / WSL)

Install `sbsigntool` and `openssl`:

```bash
sudo apt install sbsigntool openssl
```

Build Reboot and sign it with the helper script:

```bash
cargo build --release --target x86_64-unknown-uefi
./tools/sign_reboot.sh target/x86_64-unknown-uefi/release/reboot.efi
```

This generates:
- `keys/MOK.key` (keep private!)
- `keys/MOK.crt` (PEM certificate)
- `keys/MOK.cer` (DER certificate to copy onto the ESP)
- `target/x86_64-unknown-uefi/release/reboot.signed.efi` (ready to copy as `/EFI/BOOT/grubx64.efi`)

---

## First Boot Enrollment

1. Copy `shimx64.efi` → `/EFI/BOOT/BOOTX64.EFI`, `mmx64.efi` → `/EFI/BOOT/mmx64.efi`, `reboot.signed.efi` → `/EFI/BOOT/grubx64.efi`, and `keys/MOK.cer` → `/EFI/BOOT/MOK.cer`.
2. Boot the drive with Secure Boot **ON**.
3. `shim` detects an unverified key and launches **MokManager** (`mmx64.efi`).
4. Choose **Enroll key from disk** → select `/EFI/BOOT/MOK.cer` → **Continue** → **Yes** → **Reboot**.
5. On the next boot, `shim` verifies `grubx64.efi` (Reboot) against your enrolled MOK and boots cleanly with `SecureBoot: ON`.
