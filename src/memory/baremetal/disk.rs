//! ATA PIO. Each channel must be exclusively assigned by the platform.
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
// Independent of elapsed time: a stopped TSC must not trap panic persistence
// in an infinite status loop. Normal media operations retain their deadlines.
const EMERGENCY_STATUS_POLLS: u32 = 1_000_000;
enum PollBudget {
    DeadlineOnly,
    Emergency { remaining: u32 },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WaitDecision {
    Continue,
    Deadline,
    PollLimit,
}
impl PollBudget {
    fn for_channel(base: u16, quiet: bool, normal_flush: bool) -> Self {
        if base == 0x170 && quiet && !normal_flush {
            Self::Emergency {
                remaining: EMERGENCY_STATUS_POLLS,
            }
        } else {
            Self::DeadlineOnly
        }
    }
    fn after_status(&mut self, elapsed_ticks: u64, deadline_ticks: u64) -> WaitDecision {
        if elapsed_ticks >= deadline_ticks {
            return WaitDecision::Deadline;
        }
        match self {
            Self::DeadlineOnly => WaitDecision::Continue,
            Self::Emergency { remaining } => {
                *remaining = remaining.saturating_sub(1);
                if *remaining == 0 {
                    WaitDecision::PollLimit
                } else {
                    WaitDecision::Continue
                }
            }
        }
    }
}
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
fn wait(base: u16, quiet: bool, phase: Phase) -> Result<(), BackendError> {
    wait_with_normal_flush(base, quiet, phase, false)
}
fn wait_with_normal_flush(
    base: u16,
    quiet: bool,
    phase: Phase,
    normal_flush: bool,
) -> Result<(), BackendError> {
    // The timeout path must remain safe even if clock calibration is absent.
    if TICKS_PER_MS.load(Ordering::Acquire) == 0 {
        calibrate()?;
    }
    let (data, start, mut milliseconds) = match phase {
        Phase::Ready => (false, true, COMMAND_MS),
        Phase::Data => (true, false, COMMAND_MS),
        Phase::Complete => (false, false, COMMAND_MS),
        // Cache flush is a media operation, not another DRQ transition.
        // Linux v6.12 libata-eh.c likewise has a separate 15s first flush
        // budget. Do not retry an uncertain flush or acknowledge it early.
        Phase::Flush => (false, false, FLUSH_MS),
    };
    // The independent diagnostic channel defaults to the short emergency
    // budget. Ordinary diagnostics persistence opts into the normal media
    // flush budget explicitly; panic persistence keeps the bounded default.
    if quiet {
        milliseconds = match phase {
            Phase::Flush if normal_flush => FLUSH_MS,
            Phase::Flush => 500,
            Phase::Ready if normal_flush => COMMAND_MS,
            _ => 100,
        };
    }
    let ticks_per_ms = TICKS_PER_MS.load(Ordering::Acquire);
    if ticks_per_ms == 0 {
        return Err(BackendError::Unsupported);
    }
    let budget = ticks_per_ms * milliseconds;
    let began = timestamp();
    let mut polls = PollBudget::for_channel(base, quiet, normal_flush);
    let (status, limit) = loop {
        let s = input(base + 7);
        if s == 0 || s == 255 {
            crate::machine::print(format_args!(
                "{} absent status={s:#x} phase={phase:?}\n",
                if quiet && !normal_flush {
                    "ATA_EMERGENCY_ERROR"
                } else {
                    "ATA_ERROR"
                }
            ));
            return Err(BackendError::Io);
        }
        if s & 0x80 == 0 {
            if s & 0x20 != 0 || (!start && s & 1 != 0) {
                crate::machine::print(format_args!(
                    "{} status={s:#x} error={:#x} phase={phase:?}\n",
                    if quiet && !normal_flush {
                        "ATA_EMERGENCY_ERROR"
                    } else {
                        "ATA_ERROR"
                    },
                    input(base + 1)
                ));
                return Err(BackendError::Io);
            }
            if (s & 8 != 0) == data {
                return Ok(());
            }
        }
        let decision = polls.after_status(timestamp().wrapping_sub(began), budget);
        if decision != WaitDecision::Continue {
            break (s, decision);
        }
        core::hint::spin_loop();
    };
    crate::machine::print(format_args!(
        "{} timeout status={status:#x} phase={phase:?} elapsed_ms={} ticks_per_ms={} budget_ms={milliseconds} limit={limit:?}\n",
        if quiet && !normal_flush {
            "ATA_EMERGENCY_ERROR"
        } else {
            "ATA_ERROR"
        },
        timestamp().wrapping_sub(began) / ticks_per_ms,
        ticks_per_ms
    ));
    Err(BackendError::Io)
}
fn settle(control: u16) {
    for _ in 0..4 {
        input(control);
    }
}
pub struct Ata {
    sectors: u64,
    base: u16,
    control: u16,
    identity: u64,
    quiet: bool,
}
impl Ata {
    pub fn identify() -> Result<Self, BackendError> {
        Self::identify_channel(0x1f0, 0x3f6, false)
    }
    /// Dedicated secondary-master device; never shares the primary channel.
    pub fn identify_secondary() -> Result<Self, BackendError> {
        Self::identify_channel(0x170, 0x376, true)
    }
    /// Stable device descriptor fingerprint, not a cryptographic identity.
    pub fn identity(&self) -> u64 {
        self.identity
    }
    fn identify_channel(base: u16, control: u16, quiet: bool) -> Result<Self, BackendError> {
        calibrate()?;
        out8(base + 6, 0xe0);
        settle(control);
        wait(base, quiet, Phase::Ready)?;
        out8(control, 2);
        out8(base + 2, 0);
        out8(base + 3, 0);
        out8(base + 4, 0);
        out8(base + 5, 0);
        out8(base + 7, 0xec);
        settle(control);
        wait(base, quiet, Phase::Data)?;
        let mut words = [0u16; 256];
        for word in &mut words {
            unsafe {
                asm!("in ax, dx",in("dx")base,out("ax")*word,options(nomem,nostack,preserves_flags));
            }
        }
        wait(base, quiet, Phase::Complete)?;
        let sectors = words[60] as u64 | ((words[61] as u64) << 16);
        if sectors == 0 || words[83] & (1 << 12) == 0 {
            return Err(BackendError::Unsupported);
        }
        let mut identity = 0xcbf2_9ce4_8422_2325u64;
        for word in words[10..47].iter().chain(words[60..62].iter()) {
            for byte in word.to_le_bytes() {
                identity = (identity ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3);
            }
        }
        Ok(Self {
            sectors: sectors.min(1 << 28),
            base,
            control,
            identity,
            quiet,
        })
    }
    fn command(&self, sector: u64, write: bool) -> Result<(), BackendError> {
        if sector >= self.sectors {
            return Err(BackendError::Capacity);
        }
        out8(self.base + 6, 0xe0 | ((sector >> 24) as u8 & 15));
        settle(self.control);
        wait(self.base, self.quiet, Phase::Ready)?;
        out8(self.base + 2, 1);
        out8(self.base + 3, sector as u8);
        out8(self.base + 4, (sector >> 8) as u8);
        out8(self.base + 5, (sector >> 16) as u8);
        out8(self.base + 7, if write { 0x30 } else { 0x20 });
        settle(self.control);
        wait(self.base, self.quiet, Phase::Data)
    }
}

#[cfg(test)]
#[path = "../../../tests/diagnostics/disk_wait.rs"]
mod tests;
impl SectorDevice for Ata {
    fn sectors(&self) -> u64 {
        self.sectors
    }
    fn read_sector(&mut self, sector: u64, data: &mut [u8; 512]) -> Result<(), BackendError> {
        self.command(sector, false)?;
        for chunk in data.chunks_exact_mut(2) {
            let v: u16;
            unsafe {
                asm!("in ax, dx",in("dx")self.base,out("ax")v,options(nomem,nostack,preserves_flags));
            }
            chunk.copy_from_slice(&v.to_le_bytes());
        }
        wait(self.base, self.quiet, Phase::Complete)
    }
    fn write_sector(&mut self, sector: u64, data: &[u8; 512]) -> Result<(), BackendError> {
        self.command(sector, true)?;
        for chunk in data.chunks_exact(2) {
            let v = u16::from_le_bytes(chunk.try_into().unwrap());
            unsafe {
                asm!("out dx, ax",in("dx")self.base,in("ax")v,options(nomem,nostack,preserves_flags));
            }
        }
        wait(self.base, self.quiet, Phase::Complete)
    }
    fn flush(&mut self) -> Result<(), BackendError> {
        self.flush_emergency()
    }
    fn flush_normal(&mut self) -> Result<(), BackendError> {
        self.flush_with_budget(true)
    }
    fn flush_emergency(&mut self) -> Result<(), BackendError> {
        self.flush_with_budget(false)
    }
}
impl Ata {
    /// Flush ordinary diagnostic records using the normal media-operation
    /// budget. Fatal crash persistence deliberately uses the explicit
    /// emergency method and retains the independent secondary-device limit.
    fn flush_with_budget(&mut self, normal_flush: bool) -> Result<(), BackendError> {
        wait_with_normal_flush(self.base, self.quiet, Phase::Ready, normal_flush)?;
        out8(self.base + 7, 0xe7);
        settle(self.control);
        if !self.quiet && FIRST_FLUSH.swap(false, Ordering::Relaxed) {
            crate::machine::print(format_args!("ATA_FLUSH_ISSUED\n"));
        }
        wait_with_normal_flush(self.base, self.quiet, Phase::Flush, normal_flush)
    }
}
