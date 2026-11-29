//! Primary-master ATA PIO, exclusive scratch device supplied by the VM runner.
use crate::{
    machine::out8,
    memory::{BackendError, SectorDevice},
};
use core::{
    arch::asm,
    format_args,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
static TICKS_PER_MS: AtomicU64 = AtomicU64::new(0);
static FIRST_FLUSH: AtomicBool = AtomicBool::new(true);
const COMMAND_MS: u64 = 5_000;
const FLUSH_MS: u64 = 15_000;
#[derive(Clone, Copy, Debug)]
enum Phase {
    Ready,
    Data,
    Complete,
    Flush,
}
fn timestamp() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!("lfence", "rdtsc", out("eax")lo, out("edx")hi, options(nomem, nostack, preserves_flags));
    }
    (u64::from(hi) << 32) | u64::from(lo)
}
// PIT channel 2 is independent of scheduler channel 0 and works while IRQs
// are masked. Calibrate once; never assume CPU speed or count polling loops
// as elapsed time. Restore the speaker/gate bits after the measurement.
fn calibrate() -> Result<(), BackendError> {
    if TICKS_PER_MS.load(Ordering::Acquire) != 0 {
        return Ok(());
    }
    const COUNT: u16 = 11932;
    let saved = input(0x61);
    out8(0x61, saved & !3);
    out8(0x43, 0xb0);
    out8(0x42, COUNT as u8);
    out8(0x42, (COUNT >> 8) as u8);
    let start = timestamp();
    out8(0x61, (saved & !2) | 1);
    let mut elapsed = None;
    for _ in 0..10_000_000 {
        if input(0x61) & 0x20 != 0 {
            elapsed = Some(timestamp().wrapping_sub(start));
            break;
        }
        core::hint::spin_loop();
    }
    out8(0x61, saved);
    let ticks = elapsed.ok_or(BackendError::Unsupported)?;
    let per_ms = (u128::from(ticks) * 1_193_182 / u128::from(COUNT) / 1000) as u64;
    if per_ms == 0 || per_ms > u64::MAX / FLUSH_MS {
        return Err(BackendError::Unsupported);
    }
    TICKS_PER_MS.store(per_ms, Ordering::Release);
    Ok(())
}
fn input(port: u16) -> u8 {
    let v;
    unsafe {
        asm!("in al, dx",in("dx")port,out("al")v,options(nomem,nostack,preserves_flags));
    }
    v
}
fn wait(phase: Phase) -> Result<(), BackendError> {
    let (data, start, milliseconds) = match phase {
        Phase::Ready => (false, true, COMMAND_MS),
        Phase::Data => (true, false, COMMAND_MS),
        Phase::Complete => (false, false, COMMAND_MS),
        // Cache flush is a media operation, not another DRQ transition.
        // Linux v6.12 libata-eh.c likewise has a separate 15s first flush
        // budget. Do not retry an uncertain flush or acknowledge it early.
        Phase::Flush => (false, false, FLUSH_MS),
    };
    let ticks_per_ms = TICKS_PER_MS.load(Ordering::Acquire);
    let budget = ticks_per_ms * milliseconds;
    let began = timestamp();
    loop {
        let s = input(0x1f7);
        if s == 0 || s == 255 {
            crate::machine::print(format_args!("ATA_ERROR absent status={s:#x}\n"));
            return Err(BackendError::Io);
        }
        if s & 0x80 == 0 {
            if s & 0x20 != 0 || (!start && s & 1 != 0) {
                crate::machine::print(format_args!(
                    "ATA_ERROR status={s:#x} error={:#x} phase={phase:?}\n",
                    input(0x1f1)
                ));
                return Err(BackendError::Io);
            }
            if (s & 8 != 0) == data {
                return Ok(());
            }
        }
        if timestamp().wrapping_sub(began) >= budget {
            break;
        }
        core::hint::spin_loop();
    }
    crate::machine::print(format_args!(
        "ATA_ERROR timeout status={:#x} phase={phase:?} elapsed_ms={} budget_ms={milliseconds}\n",
        input(0x1f7),
        timestamp().wrapping_sub(began) / ticks_per_ms
    ));
    Err(BackendError::Io)
}
fn settle() {
    for _ in 0..4 {
        input(0x3f6);
    }
}
pub struct Ata {
    sectors: u64,
}
impl Ata {
    pub fn identify() -> Result<Self, BackendError> {
        calibrate()?;
        out8(0x1f6, 0xe0);
        settle();
        wait(Phase::Ready)?;
        out8(0x3f6, 2);
        out8(0x1f2, 0);
        out8(0x1f3, 0);
        out8(0x1f4, 0);
        out8(0x1f5, 0);
        out8(0x1f7, 0xec);
        settle();
        wait(Phase::Data)?;
        let mut words = [0u16; 256];
        for word in &mut words {
            unsafe {
                asm!("in ax, dx",in("dx")0x1f0u16,out("ax")*word,options(nomem,nostack,preserves_flags));
            }
        }
        wait(Phase::Complete)?;
        let sectors = words[60] as u64 | ((words[61] as u64) << 16);
        if sectors == 0 || words[83] & (1 << 12) == 0 {
            return Err(BackendError::Unsupported);
        }
        Ok(Self {
            sectors: sectors.min(1 << 28),
        })
    }
    fn command(&self, sector: u64, write: bool) -> Result<(), BackendError> {
        if sector >= self.sectors {
            return Err(BackendError::Capacity);
        }
        out8(0x1f6, 0xe0 | ((sector >> 24) as u8 & 15));
        settle();
        wait(Phase::Ready)?;
        out8(0x1f2, 1);
        out8(0x1f3, sector as u8);
        out8(0x1f4, (sector >> 8) as u8);
        out8(0x1f5, (sector >> 16) as u8);
        out8(0x1f7, if write { 0x30 } else { 0x20 });
        settle();
        wait(Phase::Data)
    }
}
impl SectorDevice for Ata {
    fn sectors(&self) -> u64 {
        self.sectors
    }
    fn read_sector(&mut self, sector: u64, data: &mut [u8; 512]) -> Result<(), BackendError> {
        self.command(sector, false)?;
        for chunk in data.chunks_exact_mut(2) {
            let v: u16;
            unsafe {
                asm!("in ax, dx",in("dx")0x1f0u16,out("ax")v,options(nomem,nostack,preserves_flags));
            }
            chunk.copy_from_slice(&v.to_le_bytes());
        }
        wait(Phase::Complete)
    }
    fn write_sector(&mut self, sector: u64, data: &[u8; 512]) -> Result<(), BackendError> {
        self.command(sector, true)?;
        for chunk in data.chunks_exact(2) {
            let v = u16::from_le_bytes(chunk.try_into().unwrap());
            unsafe {
                asm!("out dx, ax",in("dx")0x1f0u16,in("ax")v,options(nomem,nostack,preserves_flags));
            }
        }
        wait(Phase::Complete)
    }
    fn flush(&mut self) -> Result<(), BackendError> {
        wait(Phase::Ready)?;
        out8(0x1f7, 0xe7);
        settle();
        if FIRST_FLUSH.swap(false, Ordering::Relaxed) {
            crate::machine::print(format_args!("ATA_FLUSH_ISSUED\n"));
        }
        wait(Phase::Flush)
    }
}
