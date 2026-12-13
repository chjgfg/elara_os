//! Explicit, expiring operator assertions about the existing wall clock.
//! This module authenticates no network source and never approves RTC by itself.
use super::{
    ClockError, ClockReading, ClockSource, MonotonicSample, MAX_UNIX_SECONDS, MIN_UNIX_SECONDS,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsTimeError {
    Unauthorized,
    Unapproved,
    Expired,
    InvalidPolicy,
    Uncertain,
    Overflow,
    Clock(ClockError),
}

/// The kernel composition owner must substantiate every assertion. Nonzero
/// provenance is an audit identifier, not a signature or proof of accuracy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsTimePolicy {
    pub uncertainty_ns: u64,
    pub drift_ppm: u32,
    pub valid_for_ticks: u64,
    pub provenance: [u8; 32],
}

/// An interval, rather than a guessed exact second. A certificate's entire
/// validity check must contain this interval. Ordinary clock reads stay unverified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsTimeReading {
    pub instance: u64,
    pub generation: u64,
    pub utc_seconds: i64,
    pub nanosecond: u32,
    pub source: ClockSource,
    pub uncertainty_ns: u64,
    pub drift_ppm: u32,
    pub observed_ticks: u64,
    pub expires_ticks: u64,
    pub rate_numerator: u32,
    pub rate_denominator: u32,
    pub provenance: [u8; 32],
    pub earliest_second: i64,
    pub latest_second: i64,
}
impl TlsTimeReading {
    /// ETM1 is a kernel-authorized snapshot. Parsing bytes alone grants no trust.
    pub fn packet(&self, object: u64) -> [u8; 160] {
        let mut out = [0; 160];
        out[..4].copy_from_slice(b"ETM1");
        out[4..6].copy_from_slice(&1u16.to_le_bytes());
        out[6..8].copy_from_slice(&160u16.to_le_bytes());
        for (at, value) in [
            (8, self.instance),
            (16, self.generation),
            (24, object),
            (32, self.utc_seconds as u64),
            (48, self.uncertainty_ns),
            (56, self.observed_ticks),
            (64, self.expires_ticks),
            (112, self.earliest_second as u64),
            (120, self.latest_second as u64),
        ] {
            out[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        out[128..132].copy_from_slice(&self.drift_ppm.to_le_bytes());
        out[40..44].copy_from_slice(&self.nanosecond.to_le_bytes());
        let source = match self.source {
            ClockSource::Manual => 1u32,
            ClockSource::Rtc => 2,
            ClockSource::External => 3,
        };
        out[44..48].copy_from_slice(&source.to_le_bytes());
        out[72..76].copy_from_slice(&self.rate_numerator.to_le_bytes());
        out[76..80].copy_from_slice(&self.rate_denominator.to_le_bytes());
        out[80..112].copy_from_slice(&self.provenance);
        out
    }
    pub fn contains_validity(&self, not_before: i64, not_after: i64) -> bool {
        not_before <= not_after
            && not_before <= self.earliest_second
            && self.latest_second <= not_after
    }
}

#[derive(Clone, Copy)]
struct Lease {
    at: MonotonicSample,
    expires: u64,
    policy: TlsTimePolicy,
}
#[derive(Clone)]
pub(super) struct State {
    generation: u64,
    lease: Option<Lease>,
}
impl State {
    pub const fn new() -> Self {
        Self {
            generation: 0,
            lease: None,
        }
    }
    pub fn revoke(&mut self) {
        self.lease = None;
    }
    pub fn approve(
        &mut self,
        at: MonotonicSample,
        reading: ClockReading,
        policy: TlsTimePolicy,
    ) -> Result<(), TlsTimeError> {
        let rate = at.rate();
        // Limit one assertion to a day, force reapproval, and include source
        // quantization in the asserted absolute error. No wall-clock age arithmetic.
        if policy.valid_for_ticks == 0
            || policy.drift_ppm > 1_000_000
            || policy.provenance == [0; 32]
            || policy.uncertainty_ns < reading.source_resolution_ns
            || u128::from(policy.valid_for_ticks) * u128::from(rate.denominator())
                > 86400 * u128::from(rate.numerator())
        {
            return Err(TlsTimeError::InvalidPolicy);
        }
        let expires = at
            .ticks()
            .checked_add(policy.valid_for_ticks)
            .ok_or(TlsTimeError::Overflow)?;
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(TlsTimeError::Overflow)?;
        self.generation = generation;
        self.lease = Some(Lease {
            at,
            expires,
            policy,
        });
        Ok(())
    }
    pub fn read(
        &self,
        instance: u64,
        at: MonotonicSample,
        reading: ClockReading,
        max_uncertainty_ns: u64,
    ) -> Result<TlsTimeReading, TlsTimeError> {
        let lease = self.lease.ok_or(TlsTimeError::Unapproved)?;
        if at.ticks() >= lease.expires {
            return Err(TlsTimeError::Expired);
        }
        let elapsed = at
            .ticks()
            .checked_sub(lease.at.ticks())
            .ok_or(TlsTimeError::Clock(ClockError::Reversed))?;
        let rate = at.rate();
        // Ceil once after multiplying; even a fraction of a nanosecond of
        // possible drift must widen the interval. All products fit u128.
        let drift = (u128::from(elapsed)
            * u128::from(rate.denominator())
            * 1000
            * u128::from(lease.policy.drift_ppm))
        .div_ceil(u128::from(rate.numerator()));
        let error =
            u128::from(lease.policy.uncertainty_ns) + drift + u128::from(reading.resolution_ns);
        let error = u64::try_from(error).map_err(|_| TlsTimeError::Overflow)?;
        if error > max_uncertainty_ns {
            return Err(TlsTimeError::Uncertain);
        }
        let center =
            i128::from(reading.utc.unix_seconds()) * 1_000_000_000 + i128::from(reading.nanosecond);
        let earliest = (center - i128::from(error)).div_euclid(1_000_000_000);
        let upper = center + i128::from(error);
        let latest =
            upper.div_euclid(1_000_000_000) + i128::from(upper.rem_euclid(1_000_000_000) != 0);
        if earliest < i128::from(MIN_UNIX_SECONDS) || latest > i128::from(MAX_UNIX_SECONDS) {
            return Err(TlsTimeError::Overflow);
        }
        Ok(TlsTimeReading {
            instance,
            generation: self.generation,
            utc_seconds: reading.utc.unix_seconds(),
            nanosecond: reading.nanosecond,
            source: reading.source,
            uncertainty_ns: error,
            drift_ppm: lease.policy.drift_ppm,
            observed_ticks: at.ticks(),
            expires_ticks: lease.expires,
            rate_numerator: rate.numerator(),
            rate_denominator: rate.denominator(),
            provenance: lease.policy.provenance,
            earliest_second: earliest as i64,
            latest_second: latest as i64,
        })
    }
}

#[cfg(test)]
mod tests;
