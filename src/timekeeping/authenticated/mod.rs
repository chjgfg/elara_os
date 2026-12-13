//! Pinned Roughtime request ownership and atomic clock/trust installation.
//! ClockControl stays with trusted composition; network bytes grant no authority.
use super::{
    ClockControl, ClockError, ClockSource, MonotonicSample, TimeService, TlsTimeError,
    TlsTimePolicy, UtcTimestamp,
};
use elara_roughtime::{Policy, REQUEST_BYTES};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthenticatedTimeError {
    Unauthorized,
    NoRequest,
    NonceReuse,
    InvalidPolicy,
    Clock(ClockError),
    Protocol(elara_roughtime::Error),
    Trust(TlsTimeError),
    Overflow,
}

#[derive(Clone, Copy, Debug)]
pub struct AuthenticatedPolicy {
    pub public_key: [u8; 32],
    pub max_radius_seconds: u32,
    pub max_round_trip_ns: u64,
    pub drift_ppm: u32,
    pub valid_for_ticks: u64,
}

/// A new request replaces a pending request, never silently reuses its nonce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestDisposition {
    New,
    Replaced,
}
#[derive(Clone, Copy)]
struct Pending {
    sent: MonotonicSample,
    nonce: [u8; 32],
    policy: AuthenticatedPolicy,
}
pub(super) struct State {
    pending: Option<Pending>,
    last_nonce: [u8; 32],
}
impl State {
    pub const fn new() -> Self {
        Self {
            pending: None,
            last_nonce: [0; 32],
        }
    }
}

impl TimeService {
    /// `nonce` must be freshly obtained by the composition owner from its
    /// approved entropy service. No userspace-selected nonce or elapsed time.
    pub fn begin_authenticated_time(
        &mut self,
        at: MonotonicSample,
        nonce: [u8; 32],
        policy: AuthenticatedPolicy,
        control: &ClockControl,
    ) -> Result<(RequestDisposition, [u8; REQUEST_BYTES]), AuthenticatedTimeError> {
        self.authorize(control)
            .map_err(|_| AuthenticatedTimeError::Unauthorized)?;
        self.clock
            .validate(at)
            .map_err(AuthenticatedTimeError::Clock)?;
        if policy.valid_for_ticks == 0
            || policy.drift_ppm >= 1_000_000
            || policy.max_round_trip_ns == 0
            || policy.max_radius_seconds > 60
            || at.ticks().checked_add(policy.valid_for_ticks).is_none()
            || u128::from(policy.valid_for_ticks) * u128::from(at.rate().denominator())
                > 86400 * u128::from(at.rate().numerator())
        {
            return Err(AuthenticatedTimeError::InvalidPolicy);
        }
        if nonce == self.authenticated.last_nonce {
            return Err(AuthenticatedTimeError::NonceReuse);
        }
        let packet = elara_roughtime::request(&policy.public_key, &nonce)
            .map_err(AuthenticatedTimeError::Protocol)?;
        let disposition = if self.authenticated.pending.is_some() {
            RequestDisposition::Replaced
        } else {
            RequestDisposition::New
        };
        self.authenticated.pending = Some(Pending {
            sent: at,
            nonce,
            policy,
        });
        self.authenticated.last_nonce = nonce;
        Ok((disposition, packet))
    }

    /// One response consumes one request, including on invalid input. A network
    /// failure cannot install an anchor or extend an existing trust lease.
    pub fn complete_authenticated_time(
        &mut self,
        at: MonotonicSample,
        packet: &[u8],
        control: &ClockControl,
    ) -> Result<elara_roughtime::Verified, AuthenticatedTimeError> {
        self.authorize(control)
            .map_err(|_| AuthenticatedTimeError::Unauthorized)?;
        self.clock
            .validate(at)
            .map_err(AuthenticatedTimeError::Clock)?;
        let pending = self
            .authenticated
            .pending
            .take()
            .ok_or(AuthenticatedTimeError::NoRequest)?;
        // Equal sample after substituting the receive ticks proves same domain/rate.
        if at.rate() != pending.sent.rate() {
            return Err(AuthenticatedTimeError::Clock(ClockError::WrongClock));
        }
        let elapsed = at
            .ticks()
            .checked_sub(pending.sent.ticks())
            .ok_or(AuthenticatedTimeError::Clock(ClockError::Reversed))?;
        let round_trip_ns =
            (u128::from(elapsed) * u128::from(at.rate().denominator()) * 1_000_000_000)
                .div_ceil(u128::from(at.rate().numerator()));
        // Account for both timestamp quantization edges, even at equal ticks.
        let policy = pending.policy;
        let quantized_ns = round_trip_ns
            .checked_add(u128::from(at.rate().resolution_ns()) * 2)
            .ok_or(AuthenticatedTimeError::Overflow)?;
        let quantized_ns =
            u64::try_from(quantized_ns).map_err(|_| AuthenticatedTimeError::Overflow)?;
        // A slow local oscillator can understate the real network delay. Bound
        // the whole request interval using the same explicit drift assumption
        // as the subsequent TLS lease, including both quantization edges.
        let round_trip_ns = u64::try_from(
            (u128::from(quantized_ns) * 1_000_000)
                .div_ceil(u128::from(1_000_000 - policy.drift_ppm)),
        )
        .map_err(|_| AuthenticatedTimeError::Overflow)?;
        let verified = elara_roughtime::verify(
            &policy.public_key,
            &pending.nonce,
            packet,
            round_trip_ns,
            Policy {
                max_radius_seconds: policy.max_radius_seconds,
                max_round_trip_ns: policy.max_round_trip_ns,
            },
        )
        .map_err(AuthenticatedTimeError::Protocol)?;
        let uncertainty_ns = verified
            .uncertainty_ns()
            .map_err(AuthenticatedTimeError::Protocol)?;
        let seconds = i64::try_from(verified.midpoint_seconds())
            .map_err(|_| AuthenticatedTimeError::Overflow)?;
        let utc = UtcTimestamp::from_unix_seconds(seconds)
            .map_err(|_| AuthenticatedTimeError::Overflow)?;
        // Stage both objects. Invalid calendar bounds, expiry or trust policy
        // leave the previous clock and approval byte-for-byte semantically intact.
        let mut clock = self.clock.clone();
        match clock.read(at) {
            Ok(_) => {
                clock
                    .set(at, utc, 0, ClockSource::External, 1)
                    .map_err(AuthenticatedTimeError::Clock)?;
            }
            Err(ClockError::Uninitialized) => {
                clock
                    .initialize(at, utc, ClockSource::External, 1)
                    .map_err(AuthenticatedTimeError::Clock)?;
            }
            Err(error) => return Err(AuthenticatedTimeError::Clock(error)),
        }
        let mut trust = self.trust.clone();
        trust.revoke();
        let reading = clock.read(at).map_err(AuthenticatedTimeError::Clock)?;
        trust
            .approve(
                at,
                reading,
                TlsTimePolicy {
                    uncertainty_ns,
                    drift_ppm: policy.drift_ppm,
                    valid_for_ticks: policy.valid_for_ticks,
                    provenance: verified.provenance(),
                },
            )
            .map_err(AuthenticatedTimeError::Trust)?;
        trust
            .read(1, at, reading, u64::MAX)
            .map_err(AuthenticatedTimeError::Trust)?;
        self.clock = clock;
        self.trust = trust;
        Ok(verified)
    }
}

#[cfg(test)]
mod tests;
