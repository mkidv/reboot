// SPDX-License-Identifier: MIT

//! `reboot-core`: Portable `no_std + alloc` core for Reboot.
//!
//! Contains all firmware-independent logic: architecture rules and PE/COFF validation,
//! disk/partition/payload discovery over `rimdisk::DiskSession`, boot entry models,
//! distro profiles, configuration, and read-only VFS rescue helpers.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod arch;
pub mod config;
pub mod discovery;
pub mod distro;
pub mod entries;
pub mod http_range;
pub mod rescue;
