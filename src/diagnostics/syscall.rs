//! Bounded synchronous service spans. Separate ledgers share one algorithm,
//! while every CPU binds one source and never mixes TSC with Runtime ticks.
use super::{buffer::Gate, Distribution, Stamp, StatError, HISTOGRAM_BUCKETS, STAMP_VALID};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub const SYSCALL_CLOCK_BASE: u64 = 0x200;
/// Coarse delta unit/source tag, not a shared absolute clock across Runtimes.
/// Both endpoints must come from the same Runtime service invocation.
pub const SERVICE_COARSE_CLOCK_BASE: u64 = 0x400;
pub const SYSCALL_BUSY: u64 = 1;
pub const SYSCALL_CLOCK_UNAVAILABLE: u64 = 2;
pub const SYSCALL_CLOCK_DOMAIN: u64 = 4;
pub const SYSCALL_CLOCK_REVERSED: u64 = 8;
pub const SYSCALL_EXHAUSTED: u64 = 16;
/// Missing is a lower bound when the single-attempt gate was unavailable.
pub const SYSCALL_MISSING_UNCOUNTED: u64 = 32;
pub const SYSCALL_ZERO_DELTA: u64 = 64;
pub const SYSCALL_FLAGS_ALL: u64 = 127;
pub const SYSCALL_TIMING_COARSE_RUNTIME_TICKS: u64 = 1 << 16;
pub const SYSCALL_TIMING_HARDWARE_TSC: u64 = 1 << 17;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceSource {
    HardwareTsc,
    CoarseRuntimeTicks,
}
impl ServiceSource {
    const fn code(self) -> u64 {
        match self {
            Self::HardwareTsc => 1,
            Self::CoarseRuntimeTicks => 2,
        }
    }
    const fn flags(code: u64) -> u64 {
        match code {
            1 => SYSCALL_TIMING_HARDWARE_TSC,
            2 => SYSCALL_TIMING_COARSE_RUNTIME_TICKS,
            _ => 0,
        }
    }
    const fn domain(code: u64, cpu: usize) -> u64 {
        match code {
            1 => SYSCALL_CLOCK_BASE + cpu as u64,
            2 => SERVICE_COARSE_CLOCK_BASE + cpu as u64,
            _ => 0,
        }
    }
}
/// A platform result never silently substitutes Runtime ticks for lost hardware.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceStamp {
    Hardware { cpu: usize, stamp: Stamp },
    CoarseRuntimeTicks,
    Unavailable(StatError),
}
impl ServiceStamp {
    pub const fn sample(self, cpu: usize, ticks: u64) -> ServiceSample {
        match self {
            Self::Hardware { cpu, stamp } => ServiceSample::Hardware { cpu, stamp },
            Self::CoarseRuntimeTicks => ServiceSample::Coarse { cpu, ticks },
            Self::Unavailable(error) => ServiceSample::Unavailable(error),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceSample {
    Hardware { cpu: usize, stamp: Stamp },
    Coarse { cpu: usize, ticks: u64 },
    Unavailable(StatError),
}
impl ServiceSample {
    const fn source(self) -> Option<ServiceSource> {
        match self {
            Self::Hardware { .. } => Some(ServiceSource::HardwareTsc),
            Self::Coarse { .. } => Some(ServiceSource::CoarseRuntimeTicks),
            Self::Unavailable(_) => None,
        }
    }
    fn resolve(self, requested: usize) -> Result<Stamp, StatError> {
        match self {
            Self::Hardware { cpu, stamp } if cpu == requested => Ok(stamp),
            Self::Coarse { cpu, ticks } if cpu == requested => Ok(Stamp {
                domain: SERVICE_COARSE_CLOCK_BASE + cpu as u64,
                ticks,
                flags: STAMP_VALID,
            }),
            Self::Unavailable(error) => Err(error),
            _ => Err(StatError::ClockDomain),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceSnapshot {
    pub distribution: Distribution,
    pub missing: u64,
    pub flags: u64,
}
pub type SyscallSnapshot = ServiceSnapshot;

struct Histogram {
    count: AtomicU64,
    total: AtomicU64,
    minimum: AtomicU64,
    maximum: AtomicU64,
    buckets: [AtomicU64; HISTOGRAM_BUCKETS],
    missing: AtomicU64,
    flags: AtomicU64,
}
impl Histogram {
    const fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            total: AtomicU64::new(0),
            minimum: AtomicU64::new(u64::MAX),
            maximum: AtomicU64::new(0),
            buckets: [const { AtomicU64::new(0) }; HISTOGRAM_BUCKETS],
            missing: AtomicU64::new(0),
            flags: AtomicU64::new(0),
        }
    }
    fn bucket(ticks: u64) -> usize {
        if ticks == 0 {
            0
        } else {
            (63 - ticks.leading_zeros() as usize).min(HISTOGRAM_BUCKETS - 1)
        }
    }
    fn fits(&self, ticks: u64) -> bool {
        self.count.load(Ordering::Relaxed).checked_add(1).is_some()
            && self
                .total
                .load(Ordering::Relaxed)
                .checked_add(ticks)
                .is_some()
            && self.buckets[Self::bucket(ticks)]
                .load(Ordering::Relaxed)
                .checked_add(1)
                .is_some()
    }
    fn observe(&self, ticks: u64) {
        self.count.fetch_add(1, Ordering::Relaxed);
        self.total.fetch_add(ticks, Ordering::Relaxed);
        self.minimum.store(
            self.minimum.load(Ordering::Relaxed).min(ticks),
            Ordering::Relaxed,
        );
        self.maximum.store(
            self.maximum.load(Ordering::Relaxed).max(ticks),
            Ordering::Relaxed,
        );
        self.buckets[Self::bucket(ticks)].fetch_add(1, Ordering::Relaxed);
    }
    fn failed(&self, flag: u64) {
        self.flags.fetch_or(flag, Ordering::Relaxed);
        if let Some(missing) = self.missing.load(Ordering::Relaxed).checked_add(1) {
            self.missing.store(missing, Ordering::Relaxed);
        } else {
            self.flags.fetch_or(
                SYSCALL_EXHAUSTED | SYSCALL_MISSING_UNCOUNTED,
                Ordering::Relaxed,
            );
        }
    }
    fn busy(&self) {
        self.flags
            .fetch_or(SYSCALL_BUSY | SYSCALL_MISSING_UNCOUNTED, Ordering::Relaxed);
    }
    fn snapshot(&self, cpu: usize, source: u64) -> ServiceSnapshot {
        let count = self.count.load(Ordering::Relaxed);
        let flags = self.flags.load(Ordering::Relaxed);
        ServiceSnapshot {
            distribution: Distribution {
                clock_domain: ServiceSource::domain(source, cpu),
                count,
                total: self.total.load(Ordering::Relaxed),
                minimum: if count == 0 {
                    0
                } else {
                    self.minimum.load(Ordering::Relaxed)
                },
                maximum: self.maximum.load(Ordering::Relaxed),
                buckets: core::array::from_fn(|i| self.buckets[i].load(Ordering::Relaxed)),
                contention: u64::from(flags & SYSCALL_BUSY != 0),
                exhausted: flags & SYSCALL_EXHAUSTED != 0,
            },
            missing: self.missing.load(Ordering::Relaxed),
            flags: flags | ServiceSource::flags(source),
        }
    }
}
struct Cpu {
    gate: AtomicBool,
    source: AtomicU64,
    all: Histogram,
    errors: Histogram,
}
impl Cpu {
    const fn new() -> Self {
        Self {
            gate: AtomicBool::new(false),
            source: AtomicU64::new(0),
            all: Histogram::new(),
            errors: Histogram::new(),
        }
    }
    fn failed(&self, flag: u64, is_error: bool) {
        self.all.failed(flag);
        if is_error {
            self.errors.failed(flag);
        }
    }
}
/// Fixed-size no_std storage; no allocation, hardware access or waiting loop.
pub struct ServiceTimings<const CPUS: usize> {
    cpus: [Cpu; CPUS],
}
pub type SyscallTimings<const CPUS: usize> = ServiceTimings<CPUS>;
impl<const CPUS: usize> Default for ServiceTimings<CPUS> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const CPUS: usize> ServiceTimings<CPUS> {
    pub const fn new() -> Self {
        Self {
            cpus: [const { Cpu::new() }; CPUS],
        }
    }
    pub fn record(
        &self,
        cpu: usize,
        start: Stamp,
        end: Stamp,
        is_error: bool,
    ) -> Result<(), StatError> {
        self.record_service(
            cpu,
            ServiceSample::Hardware { cpu, stamp: start },
            ServiceSample::Hardware { cpu, stamp: end },
            is_error,
        )
    }
    pub fn record_service(
        &self,
        cpu: usize,
        start: ServiceSample,
        end: ServiceSample,
        is_error: bool,
    ) -> Result<(), StatError> {
        if !super::enabled() {
            return Err(StatError::Disabled);
        }
        let row = self.cpus.get(cpu).ok_or(StatError::Cpu)?;
        let _gate = Gate::take(&row.gate).map_err(|_| {
            row.all.busy();
            if is_error {
                row.errors.busy();
            }
            StatError::Busy
        })?;
        let proposed = start
            .source()
            .or(end.source())
            .map_or(0, ServiceSource::code);
        let source = row.source.load(Ordering::Relaxed);
        if source == 0 && proposed != 0 {
            row.source.store(proposed, Ordering::Relaxed);
        }
        if source != 0 && proposed != 0 && source != proposed
            || start.source().is_some() && end.source().is_some() && start.source() != end.source()
        {
            row.failed(SYSCALL_CLOCK_DOMAIN, is_error);
            return Err(StatError::ClockDomain);
        }
        let resolved = start
            .resolve(cpu)
            .and_then(|start| end.resolve(cpu).map(|end| (start, end)));
        let (start, end) = match resolved {
            Ok(points) => points,
            Err(error) => {
                let flag = match error {
                    StatError::ClockDomain | StatError::Cpu => SYSCALL_CLOCK_DOMAIN,
                    StatError::ClockReversed => SYSCALL_CLOCK_REVERSED,
                    StatError::Exhausted => SYSCALL_EXHAUSTED,
                    StatError::Busy => SYSCALL_BUSY,
                    _ => SYSCALL_CLOCK_UNAVAILABLE,
                };
                row.failed(flag, is_error);
                return Err(error);
            }
        };
        let expected_domain = ServiceSource::domain(proposed, cpu);
        let failure = if start.flags & STAMP_VALID == 0 || end.flags & STAMP_VALID == 0 {
            Some((StatError::ClockUnavailable, SYSCALL_CLOCK_UNAVAILABLE))
        } else if start.domain != expected_domain || end.domain != start.domain {
            Some((StatError::ClockDomain, SYSCALL_CLOCK_DOMAIN))
        } else if end.ticks < start.ticks {
            Some((StatError::ClockReversed, SYSCALL_CLOCK_REVERSED))
        } else if end.ticks == start.ticks {
            Some((StatError::ClockUnavailable, SYSCALL_ZERO_DELTA))
        } else {
            None
        };
        if let Some((error, flag)) = failure {
            row.failed(flag, is_error);
            return Err(error);
        }
        let ticks = end.ticks - start.ticks;
        // Both ledgers must fit before either changes; errors are a true subset.
        if !row.all.fits(ticks) || is_error && !row.errors.fits(ticks) {
            row.failed(SYSCALL_EXHAUSTED, is_error);
            return Err(StatError::Exhausted);
        }
        row.all.observe(ticks);
        if is_error {
            row.errors.observe(ticks);
        }
        Ok(())
    }
    pub fn snapshot(&self, cpu: usize, error: bool) -> Result<ServiceSnapshot, StatError> {
        let row = self.cpus.get(cpu).ok_or(StatError::Cpu)?;
        let _gate = Gate::take(&row.gate).map_err(|_| StatError::Busy)?;
        Ok(if error { &row.errors } else { &row.all }
            .snapshot(cpu, row.source.load(Ordering::Relaxed)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn stamp(cpu: usize, ticks: u64) -> Stamp {
        Stamp {
            domain: SYSCALL_CLOCK_BASE + cpu as u64,
            ticks,
            flags: STAMP_VALID,
        }
    }
    #[test]
    fn actual_elapsed_ticks_and_error_subset_are_per_cpu() {
        let t = SyscallTimings::<2>::new();
        t.record(0, stamp(0, 100), stamp(0, 119), false).unwrap();
        t.record(0, stamp(0, 200), stamp(0, 211), true).unwrap();
        t.record(1, stamp(1, 500), stamp(1, 507), true).unwrap();
        let a = t.snapshot(0, false).unwrap();
        assert_eq!(
            (
                a.distribution.clock_domain,
                a.distribution.count,
                a.distribution.total
            ),
            (0x200, 2, 30)
        );
        assert_eq!((a.distribution.minimum, a.distribution.maximum), (11, 19));
        assert_eq!(
            (a.distribution.buckets[3], a.distribution.buckets[4]),
            (1, 1)
        );
        let e = t.snapshot(0, true).unwrap();
        assert_eq!((e.distribution.count, e.distribution.total), (1, 11));
        let b = t.snapshot(1, true).unwrap();
        assert_eq!(
            (
                b.distribution.clock_domain,
                b.distribution.count,
                b.distribution.total
            ),
            (0x201, 1, 7)
        );
        assert_eq!(
            (a.missing, a.flags, e.missing, e.flags),
            (
                0,
                SYSCALL_TIMING_HARDWARE_TSC,
                0,
                SYSCALL_TIMING_HARDWARE_TSC
            )
        );
    }
    #[test]
    fn invalid_zero_cross_cpu_and_reversed_measurements_are_missing() {
        let t = SyscallTimings::<2>::new();
        assert_eq!(
            t.record(0, Stamp::UNKNOWN, stamp(0, 9), true),
            Err(StatError::ClockUnavailable)
        );
        assert_eq!(
            t.record(0, stamp(0, 9), stamp(0, 9), true),
            Err(StatError::ClockUnavailable)
        );
        assert_eq!(
            t.record(0, stamp(0, 9), stamp(1, 10), true),
            Err(StatError::ClockDomain)
        );
        assert_eq!(
            t.record(0, stamp(1, 9), stamp(1, 10), true),
            Err(StatError::ClockDomain)
        );
        assert_eq!(
            t.record(0, stamp(0, 9), stamp(0, 8), true),
            Err(StatError::ClockReversed)
        );
        for error in [false, true] {
            let s = t.snapshot(0, error).unwrap();
            assert_eq!(
                (s.distribution.count, s.distribution.total, s.missing),
                (0, 0, 5)
            );
            assert_eq!(
                s.flags & SYSCALL_FLAGS_ALL,
                SYSCALL_CLOCK_UNAVAILABLE
                    | SYSCALL_ZERO_DELTA
                    | SYSCALL_CLOCK_DOMAIN
                    | SYSCALL_CLOCK_REVERSED
            );
        }
        assert_eq!(t.snapshot(1, false).unwrap().missing, 0);
        assert_eq!(
            t.record(2, stamp(0, 1), stamp(0, 2), false),
            Err(StatError::Cpu)
        );
        assert_eq!(t.snapshot(2, false), Err(StatError::Cpu));
    }
    #[test]
    fn busy_is_bounded_and_marks_missing_lower_bound() {
        let t = SyscallTimings::<1>::new();
        let gate = Gate::take(&t.cpus[0].gate).unwrap();
        assert_eq!(
            t.record(0, stamp(0, 1), stamp(0, 3), true),
            Err(StatError::Busy)
        );
        assert_eq!(t.snapshot(0, false), Err(StatError::Busy));
        drop(gate);
        for error in [false, true] {
            let s = t.snapshot(0, error).unwrap();
            assert_eq!(
                (s.distribution.count, s.missing, s.distribution.contention),
                (0, 0, 1)
            );
            assert_eq!(s.flags, SYSCALL_BUSY | SYSCALL_MISSING_UNCOUNTED);
        }
    }
    #[test]
    fn error_overflow_leaves_both_distributions_unchanged() {
        let t = SyscallTimings::<1>::new();
        t.cpus[0].errors.total.store(u64::MAX, Ordering::Relaxed);
        let all = t.snapshot(0, false).unwrap().distribution;
        let errors = t.snapshot(0, true).unwrap().distribution;
        assert_eq!(
            t.record(0, stamp(0, 1), stamp(0, 4), true),
            Err(StatError::Exhausted)
        );
        for (error, mut before) in [(false, all), (true, errors)] {
            let after = t.snapshot(0, error).unwrap();
            before.exhausted = true;
            before.clock_domain = SYSCALL_CLOCK_BASE;
            assert_eq!(after.distribution, before);
            assert_eq!(
                (after.missing, after.flags),
                (1, SYSCALL_EXHAUSTED | SYSCALL_TIMING_HARDWARE_TSC)
            );
        }
    }
    #[test]
    fn missing_overflow_is_explicit_and_never_wraps() {
        let t = SyscallTimings::<1>::new();
        t.cpus[0].all.missing.store(u64::MAX, Ordering::Relaxed);
        assert_eq!(
            t.record(0, stamp(0, 1), stamp(0, 1), false),
            Err(StatError::ClockUnavailable)
        );
        let s = t.snapshot(0, false).unwrap();
        assert_eq!(s.missing, u64::MAX);
        assert_eq!(
            s.flags & SYSCALL_FLAGS_ALL,
            SYSCALL_ZERO_DELTA | SYSCALL_EXHAUSTED | SYSCALL_MISSING_UNCOUNTED
        );
    }
    #[test]
    fn service_sources_bind_and_never_mix_units_or_ledgers() {
        let sync = ServiceTimings::<2>::new();
        let syscall = SyscallTimings::<2>::new();
        let coarse = |cpu, ticks| ServiceStamp::CoarseRuntimeTicks.sample(cpu, ticks);
        sync.record_service(0, coarse(0, 10), coarse(0, 17), true)
            .unwrap();
        let before = sync.snapshot(0, false).unwrap();
        assert_eq!(
            (
                before.distribution.clock_domain,
                before.distribution.count,
                before.distribution.total,
                before.flags
            ),
            (
                SERVICE_COARSE_CLOCK_BASE,
                1,
                7,
                SYSCALL_TIMING_COARSE_RUNTIME_TICKS
            )
        );
        assert_eq!(
            sync.record(0, stamp(0, 100), stamp(0, 119), true),
            Err(StatError::ClockDomain)
        );
        assert_eq!(
            sync.record_service(0, coarse(0, 20), coarse(0, 20), true),
            Err(StatError::ClockUnavailable)
        );
        let after = sync.snapshot(0, false).unwrap();
        assert_eq!(after.distribution, before.distribution);
        assert_eq!(after.missing, 2);
        assert_eq!(
            after.flags,
            SYSCALL_TIMING_COARSE_RUNTIME_TICKS | SYSCALL_CLOCK_DOMAIN | SYSCALL_ZERO_DELTA
        );
        assert_eq!(sync.snapshot(0, true).unwrap(), after);
        assert_eq!(
            (
                syscall.snapshot(0, false).unwrap().distribution.count,
                syscall.snapshot(0, false).unwrap().missing
            ),
            (0, 0)
        );
        sync.record(1, stamp(1, 300), stamp(1, 329), false).unwrap();
        assert_eq!(sync.snapshot(1, false).unwrap().distribution.total, 29);
        assert_eq!(
            sync.record_service(1, coarse(1, 1), coarse(1, 2), false),
            Err(StatError::ClockDomain)
        );
        let after = sync.snapshot(1, false).unwrap();
        assert_eq!(
            (
                after.distribution.clock_domain,
                after.distribution.total,
                after.missing,
                after.flags
            ),
            (
                SYSCALL_CLOCK_BASE + 1,
                29,
                1,
                SYSCALL_TIMING_HARDWARE_TSC | SYSCALL_CLOCK_DOMAIN
            )
        );
    }
    #[test]
    fn service_platform_unavailable_cpu_and_mixed_endpoints_are_missing() {
        let t = ServiceTimings::<2>::new();
        let hardware = |cpu, ticks| {
            ServiceStamp::Hardware {
                cpu,
                stamp: stamp(cpu, ticks),
            }
            .sample(0, 0)
        };
        let unavailable = ServiceStamp::Unavailable(StatError::ClockUnavailable).sample(0, 999);
        assert_eq!(
            t.record_service(0, unavailable, unavailable, true),
            Err(StatError::ClockUnavailable)
        );
        let empty = t.snapshot(0, false).unwrap();
        assert_eq!(
            (
                empty.distribution.clock_domain,
                empty.distribution.count,
                empty.missing,
                empty.flags
            ),
            (0, 0, 1, SYSCALL_CLOCK_UNAVAILABLE)
        );
        assert_eq!(
            t.record_service(0, hardware(1, 10), hardware(1, 19), true),
            Err(StatError::ClockDomain)
        );
        assert_eq!(
            t.record_service(
                0,
                ServiceSample::Hardware {
                    cpu: 1,
                    stamp: stamp(0, 10)
                },
                ServiceSample::Hardware {
                    cpu: 1,
                    stamp: stamp(0, 19)
                },
                true
            ),
            Err(StatError::ClockDomain)
        );
        assert_eq!(
            t.record_service(
                0,
                hardware(0, 10),
                ServiceStamp::CoarseRuntimeTicks.sample(0, 19),
                true
            ),
            Err(StatError::ClockDomain)
        );
        let after = t.snapshot(0, false).unwrap();
        assert_eq!(
            (
                after.distribution.count,
                after.distribution.total,
                after.missing
            ),
            (0, 0, 4)
        );
        assert_eq!(
            after.flags,
            SYSCALL_CLOCK_UNAVAILABLE | SYSCALL_CLOCK_DOMAIN | SYSCALL_TIMING_HARDWARE_TSC
        );
        assert_eq!(t.snapshot(0, true).unwrap(), after);
        assert_eq!(t.snapshot(1, false).unwrap().missing, 0);
    }
}
