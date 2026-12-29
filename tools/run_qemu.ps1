<#
.SYNOPSIS
    Builds Reboot, generates a GPT test disk image via RIM 0.12.0 (no Admin, no Mount-VHD),
    and launches QEMU + OVMF in either GOP GUI mode (-Gui) or headless serial mode (default).

.EXAMPLE
    .\tools\run_qemu.ps1
    .\tools\run_qemu.ps1 -Gui
    .\tools\run_qemu.ps1 -Iso layout\ISO\systemrescue-12.01-amd64.iso -MemoryMB 2048 -Gui
#>
param(
    [string]$Iso = "",
    [switch]$Gui,
    [int]$MemoryMB = 512,
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

try {
    if (-not $SkipBuild) {
        Write-Host "[run_qemu] Building reboot.efi (x86_64-unknown-uefi)..."
        cargo build --release --target x86_64-unknown-uefi
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }

    if ($Iso -ne "") {
        $DiskRel = "target/sysrescue_disk.img"
        Write-Host "[run_qemu] Generating ExFAT GPT disk with real ISO: $Iso..."
        cargo run --release --manifest-path tools/mktestdisk/Cargo.toml -- --iso $Iso $DiskRel
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        if ($MemoryMB -lt 2048) { $MemoryMB = 2048 }
    } else {
        $DiskRel = "target/test_disk.img"
        if (-not (Test-Path "tools/test-stub/target/x86_64-unknown-uefi/release/test-stub.efi")) {
            cargo build --release --target x86_64-unknown-uefi --manifest-path tools/test-stub/Cargo.toml
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        Write-Host "[run_qemu] Generating 128 MiB EXT4 GPT test disk..."
        cargo run --release --manifest-path tools/mktestdisk/Cargo.toml
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }

    $FullDisk = (Resolve-Path $DiskRel).Path
    $DriveLetter = $FullDisk.Substring(0, 1).ToLower()
    $WslDisk = "/mnt/$DriveLetter" + $FullDisk.Substring(2).Replace('\', '/')
    $QemuArgs = @(
        "qemu-system-x86_64",
        "-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
        "-drive", "if=virtio,format=raw,readonly=on,file=$WslDisk",
        "-m", "$MemoryMB",
        "-smp", "2",
        "-net", "none",
        "-no-reboot"
    )
    if ($Gui) {
        $QemuArgs += @("-vga", "virtio")
    } else {
        $QemuArgs += @("-nographic", "-vga", "none")
    }

    Write-Host "[run_qemu] Launching QEMU/OVMF ($MemoryMB MiB, Gui=$Gui)..."
    & wsl -- @QemuArgs
} finally {
    Pop-Location
}
