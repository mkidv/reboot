#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Generate a local Machine Owner Key (MOK) if absent and sign a Reboot UEFI binary
# for Secure Boot chaining via shimx64.efi / shimaa64.efi.

set -euo pipefail

if [ $# -lt 1 ]; then
    echo "Usage: $0 <path/to/reboot.efi> [keys_dir]" >&2
    exit 1
fi

EFI_IN="$1"
KEYS_DIR="${2:-keys}"
EFI_OUT="${EFI_IN%.efi}.signed.efi"

if ! command -v sbsign >/dev/null 2>&1; then
    echo "Error: sbsign not found. Install sbsigntool first." >&2
    exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
    echo "Error: openssl not found." >&2
    exit 1
fi

mkdir -p "$KEYS_DIR"

if [ ! -f "$KEYS_DIR/MOK.key" ] || [ ! -f "$KEYS_DIR/MOK.crt" ]; then
    echo "[*] Generating new 2048-bit RSA Machine Owner Key in $KEYS_DIR..."
    openssl req -newkey rsa:2048 -nodes \
        -keyout "$KEYS_DIR/MOK.key" \
        -new -x509 -sha256 -days 3650 \
        -subj "/CN=Reboot Local MOK/" \
        -out "$KEYS_DIR/MOK.crt"
    openssl x509 -outform DER -in "$KEYS_DIR/MOK.crt" -out "$KEYS_DIR/MOK.cer"
    chmod 600 "$KEYS_DIR/MOK.key"
fi

echo "[*] Signing $EFI_IN -> $EFI_OUT..."
sbsign --key "$KEYS_DIR/MOK.key" \
       --cert "$KEYS_DIR/MOK.crt" \
       --output "$EFI_OUT" \
       "$EFI_IN"

echo "[+] Signed binary: $EFI_OUT"
echo "[+] MOK DER cert : $KEYS_DIR/MOK.cer"
