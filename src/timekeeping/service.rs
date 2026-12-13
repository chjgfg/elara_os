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
    pub(super) clock: WallClock,
    offset: i16,
    pub(super) trust: super::trust::State,
    #[cfg(feature = "authenticated-time")]
    pub(super) authenticated: super::authenticated::State,
}
impl TimeService {
    pub const fn tls_time_object(&self) -> u64 {
        0x5000_0000_0000_0000 | self.instance
    }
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
        if id >= 0x1000_0000_0000_0000 {
            return Err(ClockError::Overflow);
        }
        Ok((
            Self {
                instance: id,
                clock: WallClock::new(domain),
                offset: 0,
                trust: super::trust::State::new(),
                #[cfg(feature = "authenticated-time")]
                authenticated: super::authenticated::State::new(),
            },
            ClockControl { instance: id },
            RtcWritePermit { instance: id },
        ))
    }
    pub(super) fn authorize(&self, control: &ClockControl) -> Result<(), ServiceError> {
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
        let correction = self.clock.set(
            sample,
            utc,
            ns,
            source,
            if ns == 0 || source == ClockSource::Rtc {
                1_000_000_000
            } else {
                1
            },
        )?;
        // Any successful correction invalidates the previous accuracy assertion,
        // including a same-value set. Failed or unauthorized writes leave it live.
        self.trust.revoke();
        Ok(correction)
    }
    pub fn approve_tls_time(
        &mut self,
        sample: MonotonicSample,
        policy: super::TlsTimePolicy,
        control: &ClockControl,
    ) -> Result<(), super::TlsTimeError> {
        self.authorize(control)
            .map_err(|_| super::TlsTimeError::Unauthorized)?;
        let reading = self
            .clock
            .read(sample)
            .map_err(super::TlsTimeError::Clock)?;
        self.trust.approve(sample, reading, policy)
    }
    pub fn revoke_tls_time(&mut self, control: &ClockControl) -> Result<(), super::TlsTimeError> {
        self.authorize(control)
            .map_err(|_| super::TlsTimeError::Unauthorized)?;
        self.trust.revoke();
        Ok(())
    }
    pub fn tls_time(
        &mut self,
        sample: MonotonicSample,
        max_uncertainty_ns: u64,
    ) -> Result<super::TlsTimeReading, super::TlsTimeError> {
        let reading = self
            .clock
            .read(sample)
            .map_err(super::TlsTimeError::Clock)?;
        self.trust
            .read(self.instance, sample, reading, max_uncertainty_ns)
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
