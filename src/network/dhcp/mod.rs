//! Caller-driven, bounded DHCPv4. This core never creates a socket, worker,
//! clock, RNG, host adapter or privileged configuration service. UDP/68 is
//! reserved while enabled; control frames use the original filtered TX FIFO.
pub(crate) mod wire;
use super::{Error, Ipv4};
use core::matches;

pub const CLIENT_PORT: u16 = 68;
pub const SERVER_PORT: u16 = 67;
pub const DHCP_BYTES: usize = 548;
pub(crate) const ZERO: Ipv4 = Ipv4([0; 4]);
pub(crate) const BROADCAST: Ipv4 = Ipv4([255; 4]);

/// Transaction identity/initial jitter are supplied by the trusted caller.
/// No claim is made that a predictable ID authenticates a DHCP server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub transaction_id: u32,
    pub initial_delay_ms: u64,
    pub retry_ms: u64,
    pub max_attempts: u8,
    pub probe_wait_ms: u64,
    pub decline_wait_ms: u64,
    pub route_metric: u16,
}
impl Config {
    pub fn bounded(transaction_id: u32) -> Self {
        Self {
            transaction_id,
            initial_delay_ms: 0,
            retry_ms: 4_000,
            max_attempts: 4,
            probe_wait_ms: 1_000,
            decline_wait_ms: 10_000,
            route_metric: 100,
        }
    }
    pub(crate) fn validate(self) -> Result<Self, Error> {
        if self.transaction_id == 0
            || self.initial_delay_ms > 1_000
            || self.retry_ms < 1_000
            || self.max_attempts == 0
            || self.max_attempts > 8
            || self.probe_wait_ms < 1_000
            || self.decline_wait_ms < 10_000
        {
            return Err(Error::InvalidConfig);
        }
        Ok(self)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    pub address: Ipv4,
    pub prefix: u8,
    pub router: Option<Ipv4>,
    /// Candidates only: not an NSS or system resolver configuration.
    pub dns: [Option<Ipv4>; 2],
    pub server: Ipv4,
    pub obtained_at: u64,
    pub renew_at: u64,
    pub rebind_at: u64,
    pub expires_at: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Selecting,
    Requesting,
    Probing,
    Bound,
    Renewing,
    Rebinding,
    Declining,
    Backoff,
    ApplyBlocked,
    Failed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Loss {
    Expired,
    NegativeAcknowledgement,
    AddressConflict,
    Stopped,
    LinkDown,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    AttemptsExhausted,
    IdentityExhausted,
    ClockExhausted,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    OfferAccepted,
    LeaseAcknowledged,
    Renewed,
    AddressConflict,
    LeaseLost(Loss),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub phase: Phase,
    pub transaction_id: u32,
    pub transmissions: u8,
    pub next_at: u64,
    pub lease: Option<Lease>,
    pub candidate: Option<Lease>,
    pub last_loss: Option<Loss>,
    pub failure: Option<Failure>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Disabled,
    Active(State),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    Queued {
        phase: Phase,
    },
    AwaitingBackend {
        phase: Phase,
    },
    Waiting {
        phase: Phase,
        until: u64,
    },
    Resolving {
        next_hop: Ipv4,
        retry_at: u64,
        probes_sent: u8,
    },
    Bound(Lease),
    ApplyBlocked(Error),
    Failed(Failure),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Discover,
    Request,
    Renew,
    Rebind,
    Probe,
    Decline,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tx {
    Idle,
    Queued(Kind),
    Submitted(Kind),
}
/// Evidence for the pending candidate, separate from resource/application state.
/// Only new configurations monitor probe conflicts; an unchanged renewal keeps
/// the existing address and does not claim new address-defense support.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CandidateCheck {
    None,
    UnchangedConfiguration,
    ProbeNeeded,
    ProbeComplete,
}
impl CandidateCheck {
    pub fn monitors_conflicts(self) -> bool {
        matches!(self, Self::ProbeNeeded | Self::ProbeComplete)
    }
}
#[derive(Clone, Copy)]
pub(crate) struct Client {
    pub config: Config,
    pub state: State,
    pub tx: Tx,
    pub offered: Option<(Ipv4, Ipv4)>,
    /// Untrusted reboot hint, sent only as option 50 in a fresh DISCOVER.
    /// It never becomes a configured address or an acknowledged candidate.
    pub preferred: Option<Ipv4>,
    pub route: Option<usize>,
    pub candidate_check: CandidateCheck,
}
impl Client {
    pub fn new(config: Config, now: u64) -> Result<Self, Error> {
        let config = config.validate()?;
        Ok(Self {
            config,
            tx: Tx::Idle,
            offered: None,
            preferred: None,
            route: None,
            candidate_check: CandidateCheck::None,
            state: State {
                phase: Phase::Selecting,
                transaction_id: config.transaction_id,
                transmissions: 0,
                next_at: now
                    .checked_add(config.initial_delay_ms)
                    .ok_or(Error::TimeOverflow)?,
                lease: None,
                candidate: None,
                last_loss: None,
                failure: None,
            },
        })
    }
    pub fn phase(&mut self, phase: Phase, now: u64) {
        self.state.phase = phase;
        self.state.next_at = now;
        self.state.transmissions = 0;
        self.tx = Tx::Idle;
    }
    pub fn restart(&mut self, now: u64) {
        if let Some(xid) = self.state.transaction_id.checked_add(1) {
            self.state.transaction_id = xid;
            self.offered = None;
            self.state.candidate = None;
            self.candidate_check = CandidateCheck::None;
            self.phase(Phase::Selecting, now);
        } else {
            self.fail(Failure::IdentityExhausted);
        }
    }
    pub fn fail(&mut self, failure: Failure) {
        self.state.phase = Phase::Failed;
        self.state.failure = Some(failure);
        self.tx = Tx::Idle;
    }
}
#[cfg(test)]
mod tests;
