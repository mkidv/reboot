// SPDX-License-Identifier: MIT

#![no_main]
#![no_std]

use uefi::prelude::*;
use uefi::println;

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[entry]
fn main() -> Status {
    let _ = uefi::helpers::init();
    println!();
    println!("========================================");
    println!("REBOOT ISO TEST OK");
    println!("========================================");
    println!();
    // Shut down QEMU cleanly after printing the marker
    uefi::runtime::reset(uefi::runtime::ResetType::SHUTDOWN, Status::SUCCESS, None);
}
