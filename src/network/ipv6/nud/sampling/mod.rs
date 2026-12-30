//! RFC 4861 per-interface parameters; entropy acquisition stays with the owner.
use super::Timers;
use crate::network::Error;

/// Our explicit two-hour recomputation policy, not an RFC exact constant.
pub const RESAMPLE_MS: u64 = 2 * 60 * 60 * 1000;
const MAX_BASE_MS: u32 = 3_600_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parameters {
    base_ms: u32,
    retransmit_ms: u32,
}
impl Parameters {
    pub fn new(base_ms: u32, retransmit_ms: u32) -> Result<Self, Error> {
        if base_ms == 0 || base_ms > MAX_BASE_MS || retransmit_ms == 0 {
            return Err(Error::InvalidConfig);
        }
        Ok(Self {
            base_ms,
            retransmit_ms,
        })
    }
    pub fn base_ms(self) -> u32 {
        self.base_ms
    }
    pub fn retransmit_ms(self) -> u32 {
        self.retransmit_ms
    }

    /// One uniformly distributed full-width word. Reject the short remainder
    /// rather than introducing modulo bias; the owner bounds fresh retries.
    /// Zero is a valid word and is never replaced with a default timer.
    pub fn sample(self, word: u64, now: u64) -> Result<SampleResult, Error> {
        let refresh_at = now.checked_add(RESAMPLE_MS).ok_or(Error::TimeOverflow)?;
        let base = u64::from(self.base_ms);
        let low = base.div_ceil(2);
        let high = base + base / 2;
        let width = high - low + 1;
        let threshold = width.wrapping_neg() % width;
        if word < threshold {
            return Ok(SampleResult::Retry);
        }
        Ok(SampleResult::Sampled(Timers {
            reachable_ms: low + word % width,
            retransmit_ms: u64::from(self.retransmit_ms),
            sampling: SamplingStatus::Sampled {
                parameters: self,
                sampled_at: now,
                refresh_at,
            },
        }))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SampleResult {
    Sampled(Timers),
    Retry,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SamplingStatus {
    /// Deliberate compatibility/test input; not an entropy-backed sample.
    CallerProvided,
    Sampled {
        parameters: Parameters,
        sampled_at: u64,
        refresh_at: u64,
    },
    Required {
        parameters: Parameters,
    },
}

impl Timers {
    pub fn reachable_ms(self) -> u64 {
        self.reachable_ms
    }
    pub fn sampling_status(self, now: u64) -> Result<SamplingStatus, Error> {
        Ok(match self.sampling {
            SamplingStatus::Sampled { sampled_at, .. } if now < sampled_at => {
                return Err(Error::ClockReversed)
            }
            SamplingStatus::Sampled {
                parameters,
                refresh_at,
                ..
            } if now >= refresh_at => SamplingStatus::Required { parameters },
            state => state,
        })
    }
    pub(crate) fn confirmation_interval(self, now: u64) -> Result<u64, Error> {
        match self.sampling_status(now)? {
            SamplingStatus::Required { .. } => Err(Error::NeighborTimersExpired),
            _ => Ok(self.reachable_ms),
        }
    }
    /// Only a validated, admitted RA reaches this method. Unspecified (zero)
    /// fields preserve prior values. Caller-provided fixtures remain explicit.
    pub(crate) fn advertised(self, base_ms: u32, retransmit_ms: u32) -> Result<Self, Error> {
        let previous = match self.sampling {
            SamplingStatus::CallerProvided => return Ok(self),
            SamplingStatus::Sampled { parameters, .. }
            | SamplingStatus::Required { parameters } => parameters,
        };
        let parameters = Parameters::new(
            if base_ms == 0 {
                previous.base_ms
            } else {
                base_ms
            },
            if retransmit_ms == 0 {
                previous.retransmit_ms
            } else {
                retransmit_ms
            },
        )?;
        let sampling = if parameters.base_ms != previous.base_ms {
            SamplingStatus::Required { parameters }
        } else {
            match self.sampling {
                SamplingStatus::Sampled {
                    sampled_at,
                    refresh_at,
                    ..
                } => SamplingStatus::Sampled {
                    parameters,
                    sampled_at,
                    refresh_at,
                },
                _ => SamplingStatus::Required { parameters },
            }
        };
        Ok(Self {
            retransmit_ms: u64::from(parameters.retransmit_ms),
            sampling,
            ..self
        })
    }
}

#[cfg(test)]
mod tests;
