//! One claimed PCI INTx line, acknowledged in the ISR before PIC EOI.
use super::io;
use crate::device::Error;
use core::{
    arch::global_asm,
    sync::atomic::{AtomicU64, Ordering},
};
static ISR: AtomicU64 = AtomicU64::new(0);
static COUNT: AtomicU64 = AtomicU64::new(0);
static CONFIG: AtomicU64 = AtomicU64::new(0);
static LINE: AtomicU64 = AtomicU64::new(0);
global_asm!(include_str!("irq.S"));
extern "C" {
    fn device_irq_entry();
}
#[no_mangle]
extern "C" fn device_irq() {
    let address = ISR.load(Ordering::Acquire);
    if address != 0 {
        let status = io::read8(address);
        if status & 1 != 0 {
            COUNT.fetch_add(1, Ordering::Relaxed);
        }
        if status & 2 != 0 {
            CONFIG.fetch_add(1, Ordering::Relaxed);
        }
    }
    if LINE.load(Ordering::Relaxed) >= 8 {
        io::out8(0xa0, 0x20);
    }
    io::out8(0x20, 0x20);
}
pub fn initialize(line: u8, isr: u64) -> Result<(), Error> {
    if !(3..16).contains(&line) {
        return Err(Error::Unsupported);
    }
    let enabled = io::disable();
    io::out8(0x21, 255);
    io::out8(0xa1, 255);
    for (p, v) in [
        (0x20, 0x11),
        (0xa0, 0x11),
        (0x21, 32),
        (0xa1, 40),
        (0x21, 4),
        (0xa1, 2),
        (0x21, 1),
        (0xa1, 1),
    ] {
        io::out8(p, v);
        io::out8(0x80, 0);
    }
    crate::machine::set_gate(
        32 + line as usize,
        device_irq_entry as *const () as usize,
        0,
    );
    ISR.store(isr, Ordering::Release);
    LINE.store(line as u64, Ordering::Relaxed);
    io::read8(isr);
    if line >= 8 {
        io::out8(0x21, !(1u8 << 2));
        io::out8(0xa1, !(1u8 << (line - 8)));
    } else {
        io::out8(0x21, !(1u8 << line));
        io::out8(0xa1, 255);
    }
    io::restore(enabled);
    Ok(())
}
pub fn mask() {
    let enabled = io::disable();
    io::out8(0x21, 255);
    io::out8(0xa1, 255);
    ISR.store(0, Ordering::Release);
    io::restore(enabled);
}
pub fn count() -> u64 {
    COUNT.load(Ordering::Acquire)
}
pub fn config_changes() -> u64 {
    CONFIG.load(Ordering::Acquire)
}
