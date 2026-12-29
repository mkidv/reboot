// SPDX-License-Identifier: MIT

//! Target UEFI architectures, standard EFI paths, and PE/COFF header validation.

/// Supported UEFI target architectures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetArch {
    X86_64,
    Aarch64,
}

impl TargetArch {
    /// Returns the architecture this binary was compiled for.
    #[inline]
    pub const fn current() -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            Self::Aarch64
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            Self::X86_64
        }
    }

    /// PE/COFF machine identifier (`IMAGE_FILE_MACHINE_*`).
    #[inline]
    pub const fn pe_machine(self) -> u16 {
        match self {
            Self::X86_64 => 0x8664,
            Self::Aarch64 => 0xAA64,
        }
    }

    /// Default removable-media UEFI bootloader filename for this architecture.
    #[inline]
    pub const fn default_boot_filename(self) -> &'static str {
        match self {
            Self::X86_64 => "BOOTX64.EFI",
            Self::Aarch64 => "BOOTAA64.EFI",
        }
    }

    /// Ordered candidate paths to search inside an ESP or El Torito EFI FAT image.
    #[inline]
    pub const fn standard_efi_paths(self) -> &'static [&'static str] {
        match self {
            Self::X86_64 => &[
                "/EFI/BOOT/BOOTX64.EFI",
                "/efi/boot/bootx64.efi",
                "/EFI/BOOT/bootx64.efi",
                "/efi/boot/BOOTX64.EFI",
                "/EFI/BOOT/grubx64.efi",
                "/efi/boot/grubx64.efi",
                "/BOOTX64.EFI",
                "/bootx64.efi",
            ],
            Self::Aarch64 => &[
                "/EFI/BOOT/BOOTAA64.EFI",
                "/efi/boot/bootaa64.efi",
                "/EFI/BOOT/bootaa64.efi",
                "/efi/boot/BOOTAA64.EFI",
                "/EFI/BOOT/grubaa64.efi",
                "/efi/boot/grubaa64.efi",
                "/BOOTAA64.EFI",
                "/bootaa64.efi",
            ],
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }
}

impl core::fmt::Display for TargetArch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors detected while validating a PE/COFF EFI executable header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeValidationError {
    TooSmall,
    InvalidDosMagic,
    InvalidPeOffset,
    InvalidPeSignature,
    IncompatibleArch { expected: u16, found: u16 },
    NotEfiSubsystem { found: u16 },
}

impl core::fmt::Display for PeValidationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooSmall => write!(f, "PE/COFF image is too small"),
            Self::InvalidDosMagic => write!(f, "Missing MZ DOS header"),
            Self::InvalidPeOffset => write!(f, "PE header offset out of bounds"),
            Self::InvalidPeSignature => write!(f, "Invalid PE\\0\\0 signature"),
            Self::IncompatibleArch { expected, found } => write!(
                f,
                "Incompatible EFI architecture (expected 0x{:04X}, found 0x{:04X})",
                expected, found
            ),
            Self::NotEfiSubsystem { found } => {
                write!(f, "PE image is not a UEFI subsystem (found {})", found)
            }
        }
    }
}

/// Validates that `image` is a structurally sound PE/COFF UEFI image matching `expected_arch`.
///
/// Rejects truncated headers, non-PE files, wrong CPU architectures (R05), and non-UEFI subsystems.
pub fn validate_efi_pe(image: &[u8], expected_arch: TargetArch) -> Result<(), PeValidationError> {
    // DOS header requires at least 64 bytes (e_lfanew is at 0x3C..0x40).
    if image.len() < 64 {
        return Err(PeValidationError::TooSmall);
    }
    if &image[0..2] != b"MZ" {
        return Err(PeValidationError::InvalidDosMagic);
    }

    let pe_offset = u32::from_le_bytes([image[0x3C], image[0x3D], image[0x3E], image[0x3F]]) as usize;
    // Need PE signature (4) + COFF header (20) + Optional Header magic & subsystem up to offset +68+2.
    let min_end = pe_offset
        .checked_add(4 + 20 + 70)
        .ok_or(PeValidationError::InvalidPeOffset)?;
    if min_end > image.len() {
        return Err(PeValidationError::InvalidPeOffset);
    }

    if &image[pe_offset..pe_offset + 4] != b"PE\0\0" {
        return Err(PeValidationError::InvalidPeSignature);
    }

    let coff = &image[pe_offset + 4..pe_offset + 24];
    let machine = u16::from_le_bytes([coff[0], coff[1]]);
    let expected = expected_arch.pe_machine();
    if machine != expected {
        return Err(PeValidationError::IncompatibleArch {
            expected,
            found: machine,
        });
    }

    // Optional Header starts at pe_offset + 24. Subsystem is at +68 in both PE32 and PE32+.
    let opt = &image[pe_offset + 24..];
    let subsystem = u16::from_le_bytes([opt[68], opt[69]]);
    // 10 = EFI_APPLICATION, 11 = EFI_BOOT_SERVICE_DRIVER, 12 = EFI_RUNTIME_DRIVER
    if !matches!(subsystem, 10..=12) {
        return Err(PeValidationError::NotEfiSubsystem { found: subsystem });
    }

    Ok(())
}
