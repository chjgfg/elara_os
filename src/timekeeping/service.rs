use super::{
    ClockDomain, ClockError, ClockReading, ClockSource, Correction, MonotonicSample, UtcTimestamp,
    WallClock,
};
use core::sync::atomic::{AtomicU64, Ordering};
static NEXT: AtomicU64 = AtomicU64::new(1);
/// Non-forgeable per-service authority. The boot composition owner holds this,
/// never a username or data supplied by the command parser.
pub struct ClockControl {
    instance: u64,
}
pub struct RtcWritePermit {
    instance: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceError {
    Unauthorized,
    Clock(ClockError),
    OffsetRange,
}
impl From<ClockError> for ServiceError {
    fn from(e: ClockError) -> Self {
        Self::Clock(e)
    }
}
pub struct TimeService {
    instance: u64,
    clock: WallClock,
    offset: i16,
}
impl TimeService {
    /// Creates an isolated clock and capabilities for composition or a test fixture.
    /// It does not grant authority over another service instance or a global device.
    /// The OS must keep this service and its capabilities inside kernel composition;
    /// this crate exposes no user identity or Ring3 authority mapping.
    pub fn bootstrap(
        domain: &ClockDomain,
    ) -> Result<(Self, ClockControl, RtcWritePermit), ClockError> {
        let id = NEXT
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| ClockError::Overflow)?;
        Ok((
            Self {
                instance: id,
                clock: WallClock::new(domain),
                offset: 0,
            },
            ClockControl { instance: id },
            RtcWritePermit { instance: id },
        ))
    }
    fn authorize(&self, control: &ClockControl) -> Result<(), ServiceError> {
        if control.instance != self.instance {
            return Err(ServiceError::Unauthorized);
        }
        Ok(())
    }
    pub fn authorize_rtc(&self, permit: &RtcWritePermit) -> Result<(), ServiceError> {
        if permit.instance != self.instance {
            return Err(ServiceError::Unauthorized);
        }
        Ok(())
    }
    pub fn initialize(
        &mut self,
        sample: MonotonicSample,
        utc: UtcTimestamp,
        source: ClockSource,
        control: &ClockControl,
    ) -> Result<(), ServiceError> {
        self.authorize(control)?;
        self.clock.initialize(sample, utc, source, 1_000_000_000)?;
        Ok(())
    }
    pub fn read(&mut self, sample: MonotonicSample) -> Result<ClockReading, ServiceError> {
        Ok(self.clock.read(sample)?)
    }
    pub fn set(
        &mut self,
        sample: MonotonicSample,
        utc: UtcTimestamp,
        ns: u32,
        source: ClockSource,
        control: &ClockControl,
    ) -> Result<Correction, ServiceError> {
        self.authorize(control)?;
        Ok(self.clock.set(
            sample,
            utc,
            ns,
            source,
            if ns == 0 || source == ClockSource::Rtc {
                1_000_000_000
            } else {
                1
            },
        )?)
    }
    pub fn set_offset(&mut self, minutes: i16, control: &ClockControl) -> Result<(), ServiceError> {
        self.authorize(control)?;
        if !(-840..=840).contains(&minutes) {
            return Err(ServiceError::OffsetRange);
        }
        self.offset = minutes;
        Ok(())
    }
    pub const fn offset(&self) -> i16 {
        self.offset
    }
}
