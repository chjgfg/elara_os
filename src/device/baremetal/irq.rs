//! BSP-owned PIC domain with up to four PCI INTx sources. Shared lines are
//! acknowledged by reading every registered ISR before the controller EOI.
use super::io;
use crate::device::Error;
use core::{
    arch::global_asm,
    sync::atomic::{AtomicU64, Ordering},
};
const SOURCES: usize = 4;
static ISR: [AtomicU64; SOURCES] = [const { AtomicU64::new(0) }; SOURCES];
static EVENTS: [AtomicU64; SOURCES] = [const { AtomicU64::new(0) }; SOURCES];
static COUNT: AtomicU64 = AtomicU64::new(0);
static CONFIG: AtomicU64 = AtomicU64::new(0);
static LINE: AtomicU64 = AtomicU64::new(0);

fn increment(counter: &AtomicU64) {
    let _ = counter.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
        Some(n.saturating_add(1))
    });
}
global_asm!(include_str!("irq.S"));
extern "C" {
    fn device_irq_entry();
}
#[no_mangle]
extern "C" fn device_irq() {
    for (i, source) in ISR.iter().enumerate() {
        let address = source.load(Ordering::Acquire);
        if address != 0 {
            let status = io::read8(address);
            if status & 1 != 0 {
                increment(&EVENTS[i]);
                increment(&COUNT);
            }
            if status & 2 != 0 {
                increment(&CONFIG);
            }
        }
    }
    if LINE.load(Ordering::Relaxed) & 0xff00 != 0 {
        io::out8(0xa0, 0x20);
    }
    io::out8(0x20, 0x20);
}
pub fn initialize(line: u8, isr: u64) -> Result<(), Error> {
    initialize_many(&[(line, isr)])
}
/// The caller owns this PIC domain; this is not a live-controller handoff API.
/// Existing sources must be masked and their devices reset before reuse.
pub fn initialize_many(sources: &[(u8, u64)]) -> Result<(), Error> {
    if sources.is_empty() || sources.len() > SOURCES {
        return Err(Error::Unsupported);
    }
    let mut lines = 0u16;
    for (i, &(line, address)) in sources.iter().enumerate() {
        if !(3..16).contains(&line) || address == 0 {
            return Err(Error::Unsupported);
        }
        if sources[..i].iter().any(|&(_, old)| old == address) {
            return Err(Error::Invalid);
        }
        lines |= 1 << line;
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
    for slot in &ISR {
        slot.store(0, Ordering::Release);
    }
    for (i, &(line, address)) in sources.iter().enumerate() {
        crate::machine::set_gate(
            32 + line as usize,
            device_irq_entry as *const () as usize,
            0,
        );
        io::read8(address);
        ISR[i].store(address, Ordering::Release);
    }
    LINE.store(lines as u64, Ordering::Release);
    let master = lines as u8 | if lines & 0xff00 != 0 { 1 << 2 } else { 0 };
    io::out8(0x21, !master);
    io::out8(0xa1, !((lines >> 8) as u8));
    io::restore(enabled);
    Ok(())
}
pub fn mask() {
    let enabled = io::disable();
    io::out8(0x21, 255);
    io::out8(0xa1, 255);
    for source in &ISR {
        source.store(0, Ordering::Release);
    }
    LINE.store(0, Ordering::Release);
    io::restore(enabled);
}
pub fn count() -> u64 {
    COUNT.load(Ordering::Acquire)
}
pub fn config_changes() -> u64 {
    CONFIG.load(Ordering::Acquire)
}
pub fn source_count(index: usize) -> Result<u64, Error> {
    let source = ISR.get(index).ok_or(Error::Absent)?;
    if source.load(Ordering::Acquire) == 0 {
        return Err(Error::NotRunning);
    }
    Ok(EVENTS[index].load(Ordering::Acquire))
}
