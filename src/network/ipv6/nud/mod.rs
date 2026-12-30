//! Caller-driven neighbor reachability after initial address resolution.
//!
//! RFC 4861 sections 7.3.2/7.3.3. This owns no clock, queue, address, task or
//! random source. The owning Network must validate monotonic time and the
//! received NA, retain interface identity, and supply its sampled timers.
//! In particular, queueing and backend acceptance are different transitions.
use crate::network::{Error, Mac};
mod sampling;
pub use sampling::{Parameters, SampleResult, SamplingStatus, RESAMPLE_MS};

pub const DELAY_FIRST_PROBE_MS: u64 = 5000;
pub const MAX_UNICAST_PROBES: u8 = 3;

/// The compatibility branch has finite address resolution only, not NUD.
/// No unsupported random timer or successful detection is implied by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    ResolutionOnly,
    Detect(Timers),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timers {
    reachable_ms: u64,
    retransmit_ms: u64,
    sampling: SamplingStatus,
}
impl Timers {
    /// Explicit caller-provided compatibility/fixture interval. This constructor
    /// does not prove entropy or manage periodic sampling; use Parameters for it.
    pub fn new(reachable_ms: u64, retransmit_ms: u64) -> Result<Self, Error> {
        if reachable_ms == 0 || retransmit_ms == 0 {
            return Err(Error::InvalidConfig);
        }
        Ok(Self {
            reachable_ms,
            retransmit_ms,
            sampling: SamplingStatus::CallerProvided,
        })
    }
    pub(crate) fn retransmit_ms(self) -> u64 {
        self.retransmit_ms
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbePhase {
    Ready,
    Queued,
    /// No fresh time accompanies the original untimed backend handoff. The
    /// next explicit poll starts a conservative retransmission interval.
    Submitted,
    Waiting {
        retry_at: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Reachable { until: u64 },
    Stale,
    Delay { until: u64 },
    Probe { accepted: u8, phase: ProbePhase },
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendDecision {
    Cached { mac: Mac },
    Unreachable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeAction {
    Idle,
    Queue { mac: Mac },
    InFlight,
    Unreachable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reachability {
    mac: Mac,
    state: State,
}
impl Reachability {
    pub fn confirmed(mac: Mac, now: u64, timers: Timers) -> Result<Self, Error> {
        if !mac.unicast() {
            return Err(Error::InvalidConfig);
        }
        Ok(Self {
            mac,
            state: State::Reachable {
                until: now
                    .checked_add(timers.confirmation_interval(now)?)
                    .ok_or(Error::TimeOverflow)?,
            },
        })
    }

    pub fn stale(mac: Mac) -> Result<Self, Error> {
        if !mac.unicast() {
            return Err(Error::InvalidConfig);
        }
        Ok(Self {
            mac,
            state: State::Stale,
        })
    }

    pub fn state(self) -> State {
        self.state
    }

    /// Only the validated ND receive path or a separately proven upper-layer
    /// forward-progress indication may call this. Ordinary RX is not proof.
    pub fn confirm(&mut self, mac: Mac, now: u64, timers: Timers) -> Result<(), Error> {
        *self = Self::confirmed(mac, now, timers)?;
        Ok(())
    }

    /// A validated changed link-layer address is usable but not a reachability
    /// confirmation. The receive path still owns Override/Router flag policy.
    pub fn mark_stale(&mut self, mac: Mac) -> Result<(), Error> {
        if !mac.unicast() {
            return Err(Error::InvalidConfig);
        }
        self.mac = mac;
        self.state = State::Stale;
        Ok(())
    }

    /// STALE is passive until a packet actually needs this neighbor. Merely
    /// reading status or polling a timer must never start DELAY or send NS.
    pub fn for_send(&mut self, now: u64, timers: Timers) -> Result<SendDecision, Error> {
        let mut next = *self;
        next.advance(now, timers)?;
        if next.state == State::Stale {
            next.state = State::Delay {
                until: now
                    .checked_add(DELAY_FIRST_PROBE_MS)
                    .ok_or(Error::TimeOverflow)?,
            };
        }
        let result = match next.state {
            State::Failed => SendDecision::Unreachable,
            _ => SendDecision::Cached { mac: next.mac },
        };
        *self = next;
        Ok(result)
    }

    pub fn poll(&mut self, now: u64, timers: Timers) -> Result<ProbeAction, Error> {
        let mut next = *self;
        next.advance(now, timers)?;
        let action = match next.state {
            State::Probe {
                phase: ProbePhase::Ready,
                ..
            } => ProbeAction::Queue { mac: next.mac },
            State::Probe { .. } => ProbeAction::InFlight,
            State::Failed => ProbeAction::Unreachable,
            _ => ProbeAction::Idle,
        };
        *self = next;
        Ok(action)
    }

    fn advance(&mut self, now: u64, timers: Timers) -> Result<(), Error> {
        self.state = advance_state(self.state, now, timers)?;
        Ok(())
    }

    pub fn queued(&mut self) -> Result<(), Error> {
        self.state = transition(self.state, Event::Queued)?;
        Ok(())
    }
    pub fn accepted(&mut self) -> Result<(), Error> {
        self.state = transition(self.state, Event::Accepted)?;
        Ok(())
    }
    pub fn discarded(&mut self) -> Result<(), Error> {
        self.state = transition(self.state, Event::Discarded)?;
        Ok(())
    }
    pub(crate) fn mac(self) -> Mac {
        self.mac
    }
}

/// Initial multicast resolution uses the exact same submission/retry machine
/// as PROBE, but never invents a cached MAC or permits data transmission.
#[derive(Clone, Copy)]
pub(crate) struct Resolution {
    state: State,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolutionStatus {
    Ready { accepted: u8 },
    Queued { accepted: u8 },
    Submitted { accepted: u8 },
    Waiting { accepted: u8, retry_at: u64 },
    Failed,
}
impl Resolution {
    pub fn new() -> Self {
        Self {
            state: State::Probe {
                accepted: 0,
                phase: ProbePhase::Ready,
            },
        }
    }
    pub fn status(self) -> ResolutionStatus {
        match self.state {
            State::Probe {
                accepted,
                phase: ProbePhase::Ready,
            } => ResolutionStatus::Ready { accepted },
            State::Probe {
                accepted,
                phase: ProbePhase::Queued,
            } => ResolutionStatus::Queued { accepted },
            State::Probe {
                accepted,
                phase: ProbePhase::Submitted,
            } => ResolutionStatus::Submitted { accepted },
            State::Probe {
                accepted,
                phase: ProbePhase::Waiting { retry_at },
            } => ResolutionStatus::Waiting { accepted, retry_at },
            State::Failed => ResolutionStatus::Failed,
            _ => unreachable!("initial resolution cannot contain a cached neighbor"),
        }
    }
    pub fn poll(&mut self, now: u64, timers: Timers) -> Result<ResolutionStatus, Error> {
        self.state = advance_state(self.state, now, timers)?;
        Ok(self.status())
    }
    pub fn queued(&mut self) -> Result<(), Error> {
        self.state = transition(self.state, Event::Queued)?;
        Ok(())
    }
    pub fn accepted(&mut self) -> Result<(), Error> {
        self.state = transition(self.state, Event::Accepted)?;
        Ok(())
    }
    pub fn discarded(&mut self) -> Result<(), Error> {
        self.state = transition(self.state, Event::Discarded)?;
        Ok(())
    }
}

fn advance_state(state: State, now: u64, timers: Timers) -> Result<State, Error> {
    Ok(match state {
        State::Reachable { until } if now >= until => State::Stale,
        State::Delay { until } if now >= until => State::Probe {
            accepted: 0,
            phase: ProbePhase::Ready,
        },
        State::Probe {
            accepted,
            phase: ProbePhase::Submitted,
        } => State::Probe {
            accepted,
            phase: ProbePhase::Waiting {
                retry_at: now
                    .checked_add(timers.retransmit_ms)
                    .ok_or(Error::TimeOverflow)?,
            },
        },
        State::Probe {
            accepted,
            phase: ProbePhase::Waiting { retry_at },
        } if now >= retry_at => {
            if accepted == MAX_UNICAST_PROBES {
                State::Failed
            } else {
                State::Probe {
                    accepted,
                    phase: ProbePhase::Ready,
                }
            }
        }
        state => state,
    })
}

enum Event {
    Queued,
    Accepted,
    Discarded,
}
fn transition(state: State, event: Event) -> Result<State, Error> {
    match (state, event) {
        // Call only after enqueue succeeds. Budget/filter/queue failure leaves
        // Ready unchanged and must not consume a probe or start a timer.
        (
            State::Probe {
                accepted,
                phase: ProbePhase::Ready,
            },
            Event::Queued,
        ) => Ok(State::Probe {
            accepted,
            phase: ProbePhase::Queued,
        }),

        // The original accepted-transmit callback, never enqueue or inspection.
        (
            State::Probe {
                accepted,
                phase: ProbePhase::Queued,
            },
            Event::Accepted,
        ) if accepted < MAX_UNICAST_PROBES => Ok(State::Probe {
            accepted: accepted + 1,
            phase: ProbePhase::Submitted,
        }),

        // A purged queued probe was never sent. Preserve the already accepted
        // count but permit replacement; never reset a genuinely submitted probe.
        (
            State::Probe {
                accepted,
                phase: ProbePhase::Queued,
            },
            Event::Discarded,
        ) => Ok(State::Probe {
            accepted,
            phase: ProbePhase::Ready,
        }),
        _ => Err(Error::InvalidConfig),
    }
}

#[cfg(test)]
mod tests;
