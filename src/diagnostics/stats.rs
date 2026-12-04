//! Histograms are powers-of-two bounds in original clock ticks, not percentiles.
use super::{buffer::Gate, Stamp, STAMP_VALID};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
pub const HISTOGRAM_BUCKETS: usize = 16;
#[repr(usize)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Metric {
    Runtime = 0,
    Wait = 1,
    Syscall = 2,
    SyscallError = 3,
    Irq = 4,
    IoQueue = 5,
    IoComplete = 6,
    PageFault = 7,
    Reclaim = 8,
    AllocationFailure = 9,
    UserLog = 10,
    Drop = 11,
    SyncIoService = 12,
}
pub const METRIC_COUNT: usize = 13;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatError {
    Disabled,
    Cpu,
    Busy,
    ClockUnavailable,
    ClockDomain,
    ClockReversed,
    Exhausted,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Distribution {
    pub clock_domain: u64,
    pub count: u64,
    pub total: u64,
    pub minimum: u64,
    pub maximum: u64,
    pub buckets: [u64; HISTOGRAM_BUCKETS],
    pub contention: u64,
    pub exhausted: bool,
}
impl Distribution {
    /// Inclusive upper bound; last bucket includes every duration >=32768.
    pub const fn bucket_upper(bucket: usize) -> u64 {
        if bucket >= HISTOGRAM_BUCKETS - 1 {
            u64::MAX
        } else {
            (1u64 << (bucket + 1)) - 1
        }
    }
}
struct Histogram {
    gate: AtomicBool,
    domain: AtomicU64,
    count: AtomicU64,
    total: AtomicU64,
    minimum: AtomicU64,
    maximum: AtomicU64,
    buckets: [AtomicU64; HISTOGRAM_BUCKETS],
    contention: AtomicU64,
    exhausted: AtomicBool,
}
impl Histogram {
    const fn new() -> Self {
        Self {
            gate: AtomicBool::new(false),
            domain: AtomicU64::new(0),
            count: AtomicU64::new(0),
            total: AtomicU64::new(0),
            minimum: AtomicU64::new(u64::MAX),
            maximum: AtomicU64::new(0),
            buckets: [const { AtomicU64::new(0) }; HISTOGRAM_BUCKETS],
            contention: AtomicU64::new(0),
            exhausted: AtomicBool::new(false),
        }
    }
    fn lock(&self) -> Result<Gate<'_>, StatError> {
        Gate::take(&self.gate).map_err(|_| {
            self.contention.fetch_add(1, Ordering::Relaxed);
            StatError::Busy
        })
    }
    fn observe(&self, domain: u64, ticks: u64) -> Result<(), StatError> {
        if domain == 0 {
            return Err(StatError::ClockUnavailable);
        }
        let _gate = self.lock()?;
        let old_domain = self.domain.load(Ordering::Relaxed);
        if old_domain != 0 && old_domain != domain {
            return Err(StatError::ClockDomain);
        }
        let count = self.count.load(Ordering::Relaxed);
        let total = self.total.load(Ordering::Relaxed);
        let (Some(count), Some(total)) = (count.checked_add(1), total.checked_add(ticks)) else {
            self.exhausted.store(true, Ordering::Relaxed);
            return Err(StatError::Exhausted);
        };
        self.count.store(count, Ordering::Relaxed);
        self.domain.store(domain, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
        self.minimum.store(
            self.minimum.load(Ordering::Relaxed).min(ticks),
            Ordering::Relaxed,
        );
        self.maximum.store(
            self.maximum.load(Ordering::Relaxed).max(ticks),
            Ordering::Relaxed,
        );
        let bucket = if ticks == 0 {
            0
        } else {
            (63 - ticks.leading_zeros() as usize).min(HISTOGRAM_BUCKETS - 1)
        };
        self.buckets[bucket].fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn snapshot(&self) -> Result<Distribution, StatError> {
        let _gate = self.lock()?;
        let count = self.count.load(Ordering::Relaxed);
        Ok(Distribution {
            clock_domain: self.domain.load(Ordering::Relaxed),
            count,
            total: self.total.load(Ordering::Relaxed),
            minimum: if count == 0 {
                0
            } else {
                self.minimum.load(Ordering::Relaxed)
            },
            maximum: self.maximum.load(Ordering::Relaxed),
            buckets: core::array::from_fn(|i| self.buckets[i].load(Ordering::Relaxed)),
            contention: self.contention.load(Ordering::Relaxed),
            exhausted: self.exhausted.load(Ordering::Relaxed),
        })
    }
}
pub struct Metrics {
    entries: [Histogram; METRIC_COUNT],
}
impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}
impl Metrics {
    pub const fn new() -> Self {
        Self {
            entries: [const { Histogram::new() }; METRIC_COUNT],
        }
    }
    pub fn observe_ticks(&self, metric: Metric, ticks: u64) -> Result<(), StatError> {
        self.observe_domain(metric, 1, ticks)
    }
    pub fn observe_domain(&self, metric: Metric, domain: u64, ticks: u64) -> Result<(), StatError> {
        if !super::enabled() {
            return Err(StatError::Disabled);
        }
        self.entries[metric as usize].observe(domain, ticks)
    }
    pub fn observe(&self, metric: Metric, start: Stamp, end: Stamp) -> Result<(), StatError> {
        if start.flags & STAMP_VALID == 0 || end.flags & STAMP_VALID == 0 {
            return Err(StatError::ClockUnavailable);
        }
        if start.domain != end.domain {
            return Err(StatError::ClockDomain);
        }
        let elapsed = end
            .ticks
            .checked_sub(start.ticks)
            .ok_or(StatError::ClockReversed)?;
        self.observe_domain(metric, start.domain, elapsed)
    }
    pub fn snapshot(&self, metric: Metric) -> Result<Distribution, StatError> {
        self.entries[metric as usize].snapshot()
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HealthThresholds {
    pub queue_depth: u64,
    pub lost_per_check: u64,
    pub free_pages: u64,
    pub stalled_ticks: u64,
    pub consecutive: u32,
    pub cooldown_ticks: u64,
}
impl HealthThresholds {
    pub const DEFAULT: Self = Self {
        queue_depth: 8,
        lost_per_check: 8,
        free_pages: 16,
        stalled_ticks: 100,
        consecutive: 3,
        cooldown_ticks: 100,
    };
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HealthInput {
    pub stamp: Stamp,
    pub queue_depth: u64,
    pub total_lost: u64,
    pub free_pages: u64,
    pub oldest_request: Stamp,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthResult {
    Healthy,
    Pending { flags: u8, consecutive: u32 },
    Alert { flags: u8 },
    Cooldown { flags: u8 },
    Unavailable(StatError),
}
pub const HEALTH_BACKLOG: u8 = 1;
pub const HEALTH_LOSS: u8 = 2;
pub const HEALTH_PRESSURE: u8 = 4;
pub const HEALTH_STALLED: u8 = 8;
/// Reports only; never terminates processes, resets devices, or changes scheduling.
pub struct HealthDetector {
    pub thresholds: HealthThresholds,
    previous: Stamp,
    lost: u64,
    streak: u32,
    last_alert: Stamp,
}
impl HealthDetector {
    pub const fn new(thresholds: HealthThresholds) -> Self {
        Self {
            thresholds,
            previous: Stamp::UNKNOWN,
            lost: 0,
            streak: 0,
            last_alert: Stamp::UNKNOWN,
        }
    }
    pub fn check(&mut self, input: HealthInput) -> HealthResult {
        if input.stamp.flags & STAMP_VALID == 0 || input.stamp.domain == 0 {
            return HealthResult::Unavailable(StatError::ClockUnavailable);
        }
        if self.previous.flags & STAMP_VALID != 0 {
            if input.stamp.domain != self.previous.domain {
                return HealthResult::Unavailable(StatError::ClockDomain);
            }
            if input.stamp.ticks < self.previous.ticks {
                return HealthResult::Unavailable(StatError::ClockReversed);
            }
        }
        let delta = if input.total_lost >= self.lost {
            input.total_lost - self.lost
        } else {
            return HealthResult::Unavailable(StatError::Exhausted);
        };
        let mut flags = 0;
        if input.queue_depth >= self.thresholds.queue_depth {
            flags |= HEALTH_BACKLOG;
        }
        if delta >= self.thresholds.lost_per_check {
            flags |= HEALTH_LOSS;
        }
        if input.free_pages <= self.thresholds.free_pages {
            flags |= HEALTH_PRESSURE;
        }
        if input.oldest_request.flags & STAMP_VALID != 0
            && input.oldest_request.domain == input.stamp.domain
            && input
                .stamp
                .ticks
                .checked_sub(input.oldest_request.ticks)
                .is_some_and(|n| n >= self.thresholds.stalled_ticks)
        {
            flags |= HEALTH_STALLED;
        }
        self.previous = input.stamp;
        self.lost = input.total_lost;
        if flags == 0 {
            self.streak = 0;
            return HealthResult::Healthy;
        }
        self.streak = self.streak.saturating_add(1);
        if self.streak < self.thresholds.consecutive.max(1) {
            return HealthResult::Pending {
                flags,
                consecutive: self.streak,
            };
        }
        if self.last_alert.flags & STAMP_VALID != 0
            && input.stamp.ticks - self.last_alert.ticks < self.thresholds.cooldown_ticks
        {
            return HealthResult::Cooldown { flags };
        }
        self.last_alert = input.stamp;
        HealthResult::Alert { flags }
    }
}
/// Bounded shared detector; reconstruction under one try-gate needs no allocation.
pub struct HealthMonitor {
    pub thresholds: HealthThresholds,
    gate: AtomicBool,
    state: [AtomicU64; 8],
}
impl HealthMonitor {
    pub const fn new(thresholds: HealthThresholds) -> Self {
        Self {
            thresholds,
            gate: AtomicBool::new(false),
            state: [const { AtomicU64::new(0) }; 8],
        }
    }
    pub fn check(&self, input: HealthInput) -> Result<HealthResult, StatError> {
        if !super::enabled() {
            return Err(StatError::Disabled);
        }
        let _gate = Gate::take(&self.gate).map_err(|_| StatError::Busy)?;
        let words = core::array::from_fn::<_, 8, _>(|i| self.state[i].load(Ordering::Relaxed));
        let mut detector = HealthDetector {
            thresholds: self.thresholds,
            previous: Stamp {
                domain: words[0],
                ticks: words[1],
                flags: words[2] as u16,
            },
            lost: words[3],
            streak: words[4] as u32,
            last_alert: Stamp {
                domain: words[5],
                ticks: words[6],
                flags: words[7] as u16,
            },
        };
        let result = detector.check(input);
        let words = [
            detector.previous.domain,
            detector.previous.ticks,
            u64::from(detector.previous.flags),
            detector.lost,
            u64::from(detector.streak),
            detector.last_alert.domain,
            detector.last_alert.ticks,
            u64::from(detector.last_alert.flags),
        ];
        for (word, value) in self.state.iter().zip(words) {
            word.store(value, Ordering::Relaxed);
        }
        Ok(result)
    }
}
