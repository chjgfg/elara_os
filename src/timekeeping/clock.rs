use super::{CalendarError, UtcTimestamp};
use core::matches;
use core::sync::atomic::{AtomicU64, Ordering};
static NEXT: AtomicU64 = AtomicU64::new(1);

/// Rational tick frequency. PIT: 1193182 / 11932 Hz, never implicitly milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TickRate {
    numerator: u32,
    denominator: u32,
}
impl TickRate {
    pub fn new(numerator: u32, denominator: u32) -> Result<Self, ClockError> {
        if numerator == 0 || denominator == 0 {
            return Err(ClockError::InvalidFrequency);
        }
        Ok(Self {
            numerator,
            denominator,
        })
    }
    pub const fn numerator(self) -> u32 {
        self.numerator
    }
    pub const fn denominator(self) -> u32 {
        self.denominator
    }
    pub fn resolution_ns(self) -> u64 {
        (u64::from(self.denominator) * 1_000_000_000).div_ceil(u64::from(self.numerator))
    }
}
#[derive(Debug)]
pub struct ClockDomain {
    instance: u64,
    rate: TickRate,
}
impl ClockDomain {
    /// Trusted existing monotonic-source owner calls this once per source/boot.
    pub fn new(rate: TickRate) -> Result<Self, ClockError> {
        let instance = NEXT
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| ClockError::Overflow)?;
        Ok(Self { instance, rate })
    }
    pub const fn sample(&self, ticks: u64) -> MonotonicSample {
        MonotonicSample {
            instance: self.instance,
            ticks,
            rate: self.rate,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MonotonicSample {
    instance: u64,
    ticks: u64,
    rate: TickRate,
}
impl MonotonicSample {
    pub const fn ticks(self) -> u64 {
        self.ticks
    }
    pub const fn rate(self) -> TickRate {
        self.rate
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockSource {
    Manual,
    Rtc,
    External,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockQuality {
    Uninitialized,
    RtcUnverified,
    ManuallySet,
    ExternalUnverified,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockError {
    Uninitialized,
    WrongClock,
    InvalidFrequency,
    Reversed,
    Overflow,
    InvalidNanosecond,
    AlreadyInitialized,
    Calendar(CalendarError),
}
impl From<CalendarError> for ClockError {
    fn from(e: CalendarError) -> Self {
        Self::Calendar(e)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Correction {
    None,
    Applied {
        sequence: u64,
        old: UtcTimestamp,
        old_nanosecond: u32,
        new: UtcTimestamp,
        new_nanosecond: u32,
        previous_source: ClockSource,
        at: MonotonicSample,
        source: ClockSource,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockReading {
    pub utc: UtcTimestamp,
    pub nanosecond: u32,
    pub source: ClockSource,
    pub quality: ClockQuality,
    pub resolution_ns: u64,
    pub source_resolution_ns: u64,
    pub correction: Correction,
}
#[derive(Clone, Copy, Debug)]
enum State {
    Uninitialized,
    Anchored {
        sample: MonotonicSample,
        utc: UtcTimestamp,
        nanosecond: u32,
        source: ClockSource,
        source_resolution_ns: u64,
    },
}
/// Exclusive updates and copyable readings give whole-anchor snapshots. Integration
/// serializes the whole object (one mutex or exclusive owner), never each field.
#[derive(Clone)]
pub struct WallClock {
    state: State,
    last: MonotonicSample,
    correction: Correction,
    sequence: u64,
}
impl WallClock {
    pub fn new(domain: &ClockDomain) -> Self {
        Self {
            state: State::Uninitialized,
            last: domain.sample(0),
            correction: Correction::None,
            sequence: 0,
        }
    }
    pub(super) fn validate(&self, s: MonotonicSample) -> Result<(), ClockError> {
        if s.instance != self.last.instance || s.rate != self.last.rate {
            return Err(ClockError::WrongClock);
        }
        if s.ticks < self.last.ticks {
            return Err(ClockError::Reversed);
        }
        Ok(())
    }
    fn reading(&self, s: MonotonicSample) -> Result<ClockReading, ClockError> {
        self.validate(s)?;
        let State::Anchored {
            sample,
            utc,
            nanosecond,
            source,
            source_resolution_ns,
        } = self.state
        else {
            return Err(ClockError::Uninitialized);
        };
        // Total elapsed from the fixed anchor retains fractions across reads; the
        // bounded u64*u32*1e9 product fits u128, including maximum input values.
        let elapsed =
            u128::from(s.ticks - sample.ticks) * u128::from(s.rate.denominator) * 1_000_000_000
                / u128::from(s.rate.numerator);
        let total = i128::from(utc.unix_seconds()) * 1_000_000_000
            + i128::from(nanosecond)
            + i128::try_from(elapsed).map_err(|_| ClockError::Overflow)?;
        let secs =
            i64::try_from(total.div_euclid(1_000_000_000)).map_err(|_| ClockError::Overflow)?;
        Ok(ClockReading {
            utc: UtcTimestamp::from_unix_seconds(secs)?,
            nanosecond: total.rem_euclid(1_000_000_000) as u32,
            source,
            quality: match source {
                ClockSource::Manual => ClockQuality::ManuallySet,
                ClockSource::Rtc => ClockQuality::RtcUnverified,
                ClockSource::External => ClockQuality::ExternalUnverified,
            },
            resolution_ns: s.rate.resolution_ns(),
            source_resolution_ns,
            correction: self.correction,
        })
    }
    pub fn read(&mut self, s: MonotonicSample) -> Result<ClockReading, ClockError> {
        let r = self.reading(s)?;
        self.last = s;
        Ok(r)
    }
    pub(super) fn initialize(
        &mut self,
        s: MonotonicSample,
        utc: UtcTimestamp,
        source: ClockSource,
        resolution: u64,
    ) -> Result<(), ClockError> {
        self.validate(s)?;
        if !matches!(self.state, State::Uninitialized) {
            return Err(ClockError::AlreadyInitialized);
        }
        self.state = State::Anchored {
            sample: s,
            utc,
            nanosecond: 0,
            source,
            source_resolution_ns: resolution,
        };
        self.last = s;
        Ok(())
    }
    pub(super) fn set(
        &mut self,
        s: MonotonicSample,
        utc: UtcTimestamp,
        nanosecond: u32,
        source: ClockSource,
        resolution: u64,
    ) -> Result<Correction, ClockError> {
        if nanosecond >= 1_000_000_000 {
            return Err(ClockError::InvalidNanosecond);
        }
        let old = self.reading(s)?;
        let sequence = self.sequence.checked_add(1).ok_or(ClockError::Overflow)?;
        let correction = Correction::Applied {
            sequence,
            old: old.utc,
            old_nanosecond: old.nanosecond,
            new: utc,
            new_nanosecond: nanosecond,
            previous_source: old.source,
            at: s,
            source,
        };
        self.state = State::Anchored {
            sample: s,
            utc,
            nanosecond,
            source,
            source_resolution_ns: resolution,
        };
        self.sequence = sequence;
        self.last = s;
        self.correction = correction;
        Ok(correction)
    }
}
