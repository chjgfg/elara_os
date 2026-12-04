//! Fixed per-CPU inclusive interrupt timing. Clock domains are never combined.
//! Each gate is tried once; an interrupt may lose a measurement, never spin.
use super::{Distribution, Stamp, HISTOGRAM_BUCKETS, STAMP_VALID};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub const IRQ_BUSY: u64 = 1;
pub const IRQ_DEPTH_OVERFLOW: u64 = 2;
pub const IRQ_UNBALANCED: u64 = 4;
pub const IRQ_CLOCK_UNAVAILABLE: u64 = 8;
pub const IRQ_CLOCK_DOMAIN: u64 = 16;
pub const IRQ_CLOCK_REVERSED: u64 = 32;
pub const IRQ_EXHAUSTED: u64 = 64;
pub const IRQ_STALE: u64 = 128;
/// Missing is only a lower bound when a mutator could not acquire its gate.
pub const IRQ_MISSING_UNCOUNTED: u64 = 256;
pub const IRQ_ABANDONED: u64 = 512;
pub const IRQ_CPU_UNAVAILABLE: u64 = 1024;
pub const IRQ_FLAGS_ALL: u64 = 2047;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrqError {
    Disabled,
    Cpu,
    Capacity,
    Busy,
    Depth,
    Unbalanced,
    Stale,
    Instance,
    ClockUnavailable,
    ClockDomain,
    ClockReversed,
    Exhausted,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrqContext {
    pub depth: u64,
    pub flags: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrqSnapshot {
    /// Contention is a 0/1 lower bound. IRQ_MISSING_UNCOUNTED marks lost accounting.
    pub distribution: Distribution,
    pub depth: u64,
    pub max_depth: u64,
    pub nested: u64,
    pub missing: u64,
    pub flags: u64,
}
struct Gate<'a>(&'a AtomicBool);
impl Drop for Gate<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
struct Cpu<const DEPTH: usize> {
    gate: AtomicBool,
    poison: AtomicBool,
    flags: AtomicU64,
    depth: AtomicU64,
    max_depth: AtomicU64,
    nested: AtomicU64,
    missing: AtomicU64,
    serial: AtomicU64,
    stack: [AtomicU64; DEPTH],
    count: AtomicU64,
    total: AtomicU64,
    minimum: AtomicU64,
    maximum: AtomicU64,
    buckets: [AtomicU64; HISTOGRAM_BUCKETS],
}
impl<const DEPTH: usize> Cpu<DEPTH> {
    const fn new() -> Self {
        Self {
            gate: AtomicBool::new(false),
            poison: AtomicBool::new(false),
            flags: AtomicU64::new(0),
            depth: AtomicU64::new(0),
            max_depth: AtomicU64::new(0),
            nested: AtomicU64::new(0),
            missing: AtomicU64::new(0),
            serial: AtomicU64::new(0),
            stack: [const { AtomicU64::new(0) }; DEPTH],
            count: AtomicU64::new(0),
            total: AtomicU64::new(0),
            minimum: AtomicU64::new(u64::MAX),
            maximum: AtomicU64::new(0),
            buckets: [const { AtomicU64::new(0) }; HISTOGRAM_BUCKETS],
        }
    }
    fn lock(&self, mutator: bool) -> Result<Gate<'_>, IrqError> {
        if self
            .gate
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            if mutator {
                self.flags
                    .fetch_or(IRQ_BUSY | IRQ_MISSING_UNCOUNTED, Ordering::Relaxed);
            }
            return Err(IrqError::Busy);
        }
        Ok(Gate(&self.gate))
    }
    fn exhausted(&self) -> IrqError {
        self.flags.fetch_or(IRQ_EXHAUSTED, Ordering::Relaxed);
        IrqError::Exhausted
    }
    fn increment(&self, cell: &AtomicU64, amount: u64) -> Result<u64, IrqError> {
        let value = cell
            .load(Ordering::Relaxed)
            .checked_add(amount)
            .ok_or_else(|| self.exhausted())?;
        cell.store(value, Ordering::Relaxed);
        Ok(value)
    }
    fn failed(&self, flag: u64, missing: u64) -> Result<(), IrqError> {
        self.flags.fetch_or(flag, Ordering::Relaxed);
        self.increment(&self.missing, missing)?;
        Ok(())
    }
    fn invalidate(&self, flag: u64) -> Result<(), IrqError> {
        let depth = self.depth.swap(0, Ordering::AcqRel);
        for entry in &self.stack {
            entry.store(0, Ordering::Relaxed);
        }
        self.failed(flag, depth)
    }
    fn repair(&self) -> Result<(), IrqError> {
        if self.poison.swap(false, Ordering::AcqRel) {
            self.invalidate(IRQ_ABANDONED)?;
        }
        Ok(())
    }
    fn rejected(&self, flag: u64) {
        self.flags.fetch_or(flag, Ordering::Relaxed);
        if let Ok(_gate) = self.lock(true) {
            let _ = self.failed(flag, 1);
        }
    }
    fn observe(&self, ticks: u64) -> Result<(), IrqError> {
        let bucket = if ticks == 0 {
            0
        } else {
            (63 - ticks.leading_zeros() as usize).min(HISTOGRAM_BUCKETS - 1)
        };
        let count = self
            .count
            .load(Ordering::Relaxed)
            .checked_add(1)
            .ok_or_else(|| self.exhausted())?;
        let total = self
            .total
            .load(Ordering::Relaxed)
            .checked_add(ticks)
            .ok_or_else(|| self.exhausted())?;
        let bin = self.buckets[bucket]
            .load(Ordering::Relaxed)
            .checked_add(1)
            .ok_or_else(|| self.exhausted())?;
        self.count.store(count, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
        self.minimum.store(
            self.minimum.load(Ordering::Relaxed).min(ticks),
            Ordering::Relaxed,
        );
        self.maximum.store(
            self.maximum.load(Ordering::Relaxed).max(ticks),
            Ordering::Relaxed,
        );
        self.buckets[bucket].store(bin, Ordering::Relaxed);
        Ok(())
    }
}
/// Fixed reservation; no allocation, no hardware access and no unsafe code.
pub struct IrqTimings<const CPUS: usize, const DEPTH: usize> {
    cpus: [Cpu<DEPTH>; CPUS],
}
/// Instance-bound one-use token. Dropping without leave explicitly loses its span.
pub struct IrqToken<'a, const CPUS: usize, const DEPTH: usize> {
    owner: &'a IrqTimings<CPUS, DEPTH>,
    cpu: usize,
    depth: usize,
    serial: u64,
    start: Stamp,
    finished: bool,
}
impl<const CPUS: usize, const DEPTH: usize> Drop for IrqToken<'_, CPUS, DEPTH> {
    fn drop(&mut self) {
        if !self.finished {
            self.owner.abandon(self);
        }
    }
}
impl<const CPUS: usize, const DEPTH: usize> Default for IrqTimings<CPUS, DEPTH> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const CPUS: usize, const DEPTH: usize> IrqTimings<CPUS, DEPTH> {
    pub const fn new() -> Self {
        Self {
            cpus: [const { Cpu::new() }; CPUS],
        }
    }
    pub fn clock_domain(cpu: usize) -> Result<u64, IrqError> {
        if cpu >= CPUS {
            return Err(IrqError::Cpu);
        }
        (cpu as u64).checked_add(0x100).ok_or(IrqError::Cpu)
    }
    fn validate(cpu: usize, stamp: Stamp) -> Result<(), IrqError> {
        if stamp.flags & STAMP_VALID == 0 {
            return Err(IrqError::ClockUnavailable);
        }
        if stamp.domain != Self::clock_domain(cpu)? {
            return Err(IrqError::ClockDomain);
        }
        Ok(())
    }
    fn clock_flag(error: IrqError) -> u64 {
        match error {
            IrqError::ClockUnavailable => IRQ_CLOCK_UNAVAILABLE,
            IrqError::ClockDomain => IRQ_CLOCK_DOMAIN,
            _ => IRQ_CLOCK_REVERSED,
        }
    }
    pub fn enter(&self, cpu: usize, start: Stamp) -> Result<IrqToken<'_, CPUS, DEPTH>, IrqError> {
        if !super::enabled() {
            return Err(IrqError::Disabled);
        }
        let cell = self.cpus.get(cpu).ok_or(IrqError::Cpu)?;
        if DEPTH == 0 {
            cell.rejected(IRQ_DEPTH_OVERFLOW);
            return Err(IrqError::Capacity);
        }
        if let Err(error) = Self::validate(cpu, start) {
            cell.rejected(Self::clock_flag(error));
            return Err(error);
        }
        let _gate = cell.lock(true)?;
        cell.repair()?;
        let depth = cell.depth.load(Ordering::Relaxed) as usize;
        if depth >= DEPTH {
            cell.failed(IRQ_DEPTH_OVERFLOW, 1)?;
            return Err(IrqError::Depth);
        }
        let serial = match cell.increment(&cell.serial, 1) {
            Ok(serial) => serial,
            Err(error) => {
                let _ = cell.failed(IRQ_EXHAUSTED, 1);
                return Err(error);
            }
        };
        if depth > 0 {
            if let Err(error) = cell.increment(&cell.nested, 1) {
                let _ = cell.failed(IRQ_EXHAUSTED, 1);
                return Err(error);
            }
        }
        cell.stack[depth].store(serial, Ordering::Relaxed);
        cell.depth.store((depth + 1) as u64, Ordering::Release);
        cell.max_depth.store(
            cell.max_depth
                .load(Ordering::Relaxed)
                .max((depth + 1) as u64),
            Ordering::Relaxed,
        );
        Ok(IrqToken {
            owner: self,
            cpu,
            depth: depth + 1,
            serial,
            start,
            finished: false,
        })
    }
    /// Inclusive duration: an outer interrupt contains time spent in nested IRQs.
    pub fn leave(&self, mut token: IrqToken<'_, CPUS, DEPTH>, end: Stamp) -> Result<u64, IrqError> {
        if !core::ptr::eq(self, token.owner) {
            return Err(IrqError::Instance);
        }
        let cell = &self.cpus[token.cpu];
        let _gate = match cell.lock(true) {
            Ok(gate) => gate,
            Err(error) => {
                cell.poison.store(true, Ordering::Release);
                token.finished = true;
                return Err(error);
            }
        };
        token.finished = true;
        cell.repair()?;
        if cell.stack[token.depth - 1].load(Ordering::Relaxed) != token.serial {
            cell.flags.fetch_or(IRQ_STALE, Ordering::Relaxed);
            return Err(IrqError::Stale);
        }
        if cell.depth.load(Ordering::Relaxed) != token.depth as u64 {
            cell.invalidate(IRQ_UNBALANCED)?;
            return Err(IrqError::Unbalanced);
        }
        cell.stack[token.depth - 1].store(0, Ordering::Relaxed);
        cell.depth
            .store((token.depth - 1) as u64, Ordering::Release);
        if let Err(error) = Self::validate(token.cpu, end) {
            cell.failed(Self::clock_flag(error), 1)?;
            return Err(error);
        }
        let Some(ticks) = end.ticks.checked_sub(token.start.ticks) else {
            cell.failed(IRQ_CLOCK_REVERSED, 1)?;
            return Err(IrqError::ClockReversed);
        };
        if let Err(error) = cell.observe(ticks) {
            let _ = cell.failed(IRQ_EXHAUSTED, 1);
            return Err(error);
        }
        Ok(ticks)
    }
    fn abandon(&self, token: &IrqToken<'_, CPUS, DEPTH>) {
        let cell = &self.cpus[token.cpu];
        let Ok(_gate) = cell.lock(true) else {
            cell.poison.store(true, Ordering::Release);
            return;
        };
        if cell.repair().is_err() {
            return;
        }
        if cell.stack[token.depth - 1].load(Ordering::Relaxed) != token.serial {
            cell.flags.fetch_or(IRQ_STALE, Ordering::Relaxed);
            return;
        }
        // A missing outer exit also makes every still-active inner span unusable.
        let _ = cell.invalidate(IRQ_ABANDONED);
    }
    /// Best-effort event context, not an atomic transaction with event publication.
    pub fn context(&self, cpu: usize) -> IrqContext {
        match self.cpus.get(cpu) {
            Some(cell) => IrqContext {
                depth: cell.depth.load(Ordering::Acquire),
                flags: cell.flags.load(Ordering::Relaxed),
            },
            None => IrqContext {
                depth: 0,
                flags: IRQ_CPU_UNAVAILABLE,
            },
        }
    }
    pub fn snapshot(&self, cpu: usize) -> Result<IrqSnapshot, IrqError> {
        let cell = self.cpus.get(cpu).ok_or(IrqError::Cpu)?;
        let _gate = cell.lock(false)?;
        cell.repair()?;
        let count = cell.count.load(Ordering::Relaxed);
        let flags = cell.flags.load(Ordering::Relaxed);
        Ok(IrqSnapshot {
            distribution: Distribution {
                clock_domain: Self::clock_domain(cpu)?,
                count,
                total: cell.total.load(Ordering::Relaxed),
                minimum: if count == 0 {
                    0
                } else {
                    cell.minimum.load(Ordering::Relaxed)
                },
                maximum: cell.maximum.load(Ordering::Relaxed),
                buckets: core::array::from_fn(|i| cell.buckets[i].load(Ordering::Relaxed)),
                contention: u64::from(flags & IRQ_BUSY != 0),
                exhausted: flags & IRQ_EXHAUSTED != 0,
            },
            depth: cell.depth.load(Ordering::Relaxed),
            max_depth: cell.max_depth.load(Ordering::Relaxed),
            nested: cell.nested.load(Ordering::Relaxed),
            missing: cell.missing.load(Ordering::Relaxed),
            flags,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::matches;
    fn stamp(cpu: usize, ticks: u64) -> Stamp {
        Stamp {
            domain: 0x100 + cpu as u64,
            ticks,
            flags: STAMP_VALID,
        }
    }
    #[test]
    fn cpu_domains_and_inclusive_nesting_are_independent() {
        let t = IrqTimings::<2, 4>::new();
        let a = t.enter(0, stamp(0, 100)).unwrap();
        let b = t.enter(1, stamp(1, 9)).unwrap();
        let nested = t.enter(0, stamp(0, 110)).unwrap();
        assert_eq!(t.context(0).depth, 2);
        assert_eq!(t.context(1).depth, 1);
        assert_eq!(t.leave(nested, stamp(0, 120)), Ok(10));
        assert_eq!(t.leave(a, stamp(0, 140)), Ok(40));
        assert_eq!(t.leave(b, stamp(1, 12)), Ok(3));
        let a = t.snapshot(0).unwrap();
        let b = t.snapshot(1).unwrap();
        assert_eq!(
            (
                a.distribution.clock_domain,
                a.distribution.count,
                a.distribution.total
            ),
            (0x100, 2, 50)
        );
        assert_eq!(
            (
                b.distribution.clock_domain,
                b.distribution.count,
                b.distribution.total
            ),
            (0x101, 1, 3)
        );
        assert_eq!(
            (a.depth, a.max_depth, a.nested, a.missing, a.flags),
            (0, 2, 1, 0, 0)
        );
        assert_eq!(a.distribution.buckets.iter().sum::<u64>(), 2);
    }
    #[test]
    fn wrong_clock_does_not_become_zero_duration() {
        let t = IrqTimings::<2, 4>::new();
        assert!(matches!(
            t.enter(0, Stamp::UNKNOWN),
            Err(IrqError::ClockUnavailable)
        ));
        assert!(matches!(
            t.enter(0, stamp(1, 10)),
            Err(IrqError::ClockDomain)
        ));
        let token = t.enter(0, stamp(0, 10)).unwrap();
        assert_eq!(t.leave(token, stamp(0, 9)), Err(IrqError::ClockReversed));
        let token = t.enter(0, stamp(0, 10)).unwrap();
        assert_eq!(t.leave(token, stamp(1, 12)), Err(IrqError::ClockDomain));
        let s = t.snapshot(0).unwrap();
        assert_eq!((s.distribution.count, s.missing, s.depth), (0, 4, 0));
        assert_eq!(
            s.flags,
            IRQ_CLOCK_UNAVAILABLE | IRQ_CLOCK_DOMAIN | IRQ_CLOCK_REVERSED
        );
    }
    #[test]
    fn bounded_depth_and_out_of_order_tokens_are_explicit() {
        let t = IrqTimings::<1, 2>::new();
        let a = t.enter(0, stamp(0, 1)).unwrap();
        let b = t.enter(0, stamp(0, 2)).unwrap();
        assert!(matches!(t.enter(0, stamp(0, 3)), Err(IrqError::Depth)));
        assert_eq!(t.leave(a, stamp(0, 4)), Err(IrqError::Unbalanced));
        assert_eq!(t.leave(b, stamp(0, 5)), Err(IrqError::Stale));
        let c = t.enter(0, stamp(0, 6)).unwrap();
        assert_eq!(t.leave(c, stamp(0, 7)), Ok(1));
        let s = t.snapshot(0).unwrap();
        assert_eq!((s.depth, s.missing, s.distribution.count), (0, 3, 1));
        assert_eq!(s.flags, IRQ_DEPTH_OVERFLOW | IRQ_UNBALANCED | IRQ_STALE);
    }
    #[test]
    fn abandoned_and_foreign_tokens_cannot_silently_measure() {
        let a = IrqTimings::<1, 2>::new();
        let b = IrqTimings::<1, 2>::new();
        let token = a.enter(0, stamp(0, 1)).unwrap();
        assert_eq!(b.leave(token, stamp(0, 2)), Err(IrqError::Instance));
        let token = a.enter(0, stamp(0, 3)).unwrap();
        drop(token);
        assert_eq!((a.snapshot(0).unwrap().missing, a.context(0).depth), (2, 0));
        assert_eq!(b.snapshot(0).unwrap().distribution.count, 0);
        assert_eq!(a.context(0).flags, IRQ_ABANDONED);
    }
    #[test]
    fn busy_paths_try_once_and_recover_missing_exits() {
        let t = IrqTimings::<1, 2>::new();
        let token = t.enter(0, stamp(0, 1)).unwrap();
        let gate = t.cpus[0].lock(false).unwrap();
        assert!(matches!(t.enter(0, stamp(0, 2)), Err(IrqError::Busy)));
        assert_eq!(t.snapshot(0), Err(IrqError::Busy));
        assert_eq!(t.leave(token, stamp(0, 3)), Err(IrqError::Busy));
        drop(gate);
        let s = t.snapshot(0).unwrap();
        assert_eq!((s.depth, s.missing, s.distribution.count), (0, 1, 0));
        assert_eq!(s.flags, IRQ_BUSY | IRQ_MISSING_UNCOUNTED | IRQ_ABANDONED);
    }
    #[test]
    fn counters_and_sequences_do_not_wrap() {
        let t = IrqTimings::<1, 2>::new();
        let token = t.enter(0, stamp(0, 1)).unwrap();
        t.cpus[0].total.store(u64::MAX, Ordering::Relaxed);
        assert_eq!(t.leave(token, stamp(0, 2)), Err(IrqError::Exhausted));
        let s = t.snapshot(0).unwrap();
        assert_eq!(
            (s.distribution.count, s.distribution.total, s.missing),
            (0, u64::MAX, 1)
        );
        assert!(s.distribution.exhausted);
        t.cpus[0].serial.store(u64::MAX, Ordering::Relaxed);
        assert!(matches!(t.enter(0, stamp(0, 3)), Err(IrqError::Exhausted)));
        assert_eq!(t.context(0).depth, 0);
        assert_eq!(t.snapshot(0).unwrap().missing, 2);
    }
    #[test]
    fn each_counter_exhaustion_preserves_the_last_valid_state() {
        for bucket in [false, true] {
            let t = IrqTimings::<1, 2>::new();
            let token = t.enter(0, stamp(0, 10)).unwrap();
            if bucket {
                t.cpus[0].buckets[0].store(u64::MAX, Ordering::Relaxed);
            } else {
                t.cpus[0].count.store(u64::MAX, Ordering::Relaxed);
            }
            assert_eq!(t.leave(token, stamp(0, 11)), Err(IrqError::Exhausted));
            let s = t.snapshot(0).unwrap();
            assert_eq!(s.distribution.total, 0);
            assert_eq!(s.depth, 0);
            assert_eq!(s.missing, 1);
            assert_eq!(s.distribution.count, if bucket { 0 } else { u64::MAX });
            assert_eq!(s.distribution.buckets[0], if bucket { u64::MAX } else { 0 });
            assert!(s.distribution.exhausted);
        }
        let t = IrqTimings::<1, 2>::new();
        let token = t.enter(0, stamp(0, 10)).unwrap();
        t.cpus[0].nested.store(u64::MAX, Ordering::Relaxed);
        assert!(matches!(t.enter(0, stamp(0, 11)), Err(IrqError::Exhausted)));
        assert_eq!(t.context(0).depth, 1);
        assert_eq!(t.leave(token, stamp(0, 12)), Ok(2));
        assert_eq!(t.snapshot(0).unwrap().missing, 1);
        t.cpus[0].missing.store(u64::MAX, Ordering::Relaxed);
        let token = t.enter(0, stamp(0, 20)).unwrap();
        assert_eq!(t.leave(token, stamp(0, 19)), Err(IrqError::Exhausted));
        assert_eq!(t.snapshot(0).unwrap().missing, u64::MAX);
    }
    #[test]
    fn absent_cpu_and_zero_capacity_are_typed() {
        let t = IrqTimings::<1, 0>::new();
        assert!(matches!(t.enter(0, stamp(0, 1)), Err(IrqError::Capacity)));
        assert!(matches!(t.enter(1, stamp(1, 1)), Err(IrqError::Cpu)));
        assert_eq!(t.snapshot(1), Err(IrqError::Cpu));
        assert_eq!(
            t.context(1),
            IrqContext {
                depth: 0,
                flags: IRQ_CPU_UNAVAILABLE
            }
        );
    }
}
