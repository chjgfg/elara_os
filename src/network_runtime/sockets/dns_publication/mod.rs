//! Trusted publication of applied DHCP DNS configuration, never a user grant.
use super::*;
use crate::network::{
    dhcp::{Failure, Lease, Loss, Phase, Status},
    INTERFACES,
};

static PUBLISHERS: AtomicU64 = AtomicU64::new(1);

/// A copyable configuration identity. Only its original live Service validates it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsPublication {
    publisher: u64,
    interface: InterfaceId,
    generation: u64,
    lease: Lease,
}
impl DnsPublication {
    pub fn publisher(self) -> u64 {
        self.publisher
    }
    pub fn interface(self) -> InterfaceId {
        self.interface
    }
    pub fn generation(self) -> u64 {
        self.generation
    }
    /// Includes DNS servers, source address, server identity and absolute expiry.
    pub fn lease(self) -> Lease {
        self.lease
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsUpdate {
    Stable,
    Renewing,
    Rebinding,
    CandidateBlocked,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsUnavailable {
    Disabled,
    Pending { phase: Phase },
    Lost(Loss),
    Failed(Failure),
    NoServers,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsBlocked {
    Interface(Error),
    LinkDown,
    CandidateNotApplied,
    AddressMismatch,
    LeaseExpired,
    ClockBeforeLease,
    GenerationExhausted,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsSnapshot {
    Ready {
        publication: DnsPublication,
        update: DnsUpdate,
    },
    Unavailable(DnsUnavailable),
    Blocked(DnsBlocked),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsValidation {
    Current,
    Stale,
    ForeignService,
    Unavailable(DnsUnavailable),
    Blocked(DnsBlocked),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Observed {
    Ready(Lease),
    Unavailable(DnsUnavailable),
    Blocked(DnsBlocked),
}
#[derive(Clone, Copy)]
struct Entry {
    interface: InterfaceId,
    observed: Observed,
}
pub(super) struct Publisher {
    identity: u64,
    generations: [u64; INTERFACES],
    entries: [Option<Entry>; INTERFACES],
    exhausted: [bool; INTERFACES],
}
impl Publisher {
    pub(super) fn identity(&self) -> u64 {
        self.identity
    }
    pub(super) fn new() -> Result<Self, Errno> {
        let identity = PUBLISHERS
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Errno::Again)?;
        Ok(Self {
            identity,
            generations: [0; INTERFACES],
            entries: [None; INTERFACES],
            exhausted: [false; INTERFACES],
        })
    }
    fn observe(&mut self, interface: InterfaceId, observed: Observed) -> bool {
        let at = interface.slot;
        if self.exhausted[at] {
            return false;
        }
        if self.entries[at].is_some_and(|e| e.interface == interface && e.observed == observed) {
            return true;
        }
        let Some(next) = self.generations[at].checked_add(1) else {
            self.exhausted[at] = true;
            self.entries[at] = None;
            return false;
        };
        self.generations[at] = next;
        self.entries[at] = Some(Entry {
            interface,
            observed,
        });
        true
    }
}
fn observe(network: &Network, interface: InterfaceId, now: u64) -> (Observed, DnsUpdate) {
    let current = match network.interface_snapshot(interface) {
        Ok(value) => value,
        Err(error) => {
            return (
                Observed::Blocked(DnsBlocked::Interface(error)),
                DnsUpdate::Stable,
            )
        }
    };
    if !current.up {
        return (Observed::Blocked(DnsBlocked::LinkDown), DnsUpdate::Stable);
    }
    let state = match network.dhcp_status(interface) {
        Ok(Status::Active(value)) => value,
        Ok(Status::Disabled) => {
            return (
                Observed::Unavailable(DnsUnavailable::Disabled),
                DnsUpdate::Stable,
            )
        }
        Err(error) => {
            return (
                Observed::Blocked(DnsBlocked::Interface(error)),
                DnsUpdate::Stable,
            )
        }
    };
    if let Some(lease) = state.lease {
        if now < lease.obtained_at {
            return (
                Observed::Blocked(DnsBlocked::ClockBeforeLease),
                DnsUpdate::Stable,
            );
        }
        if now >= lease.expires_at {
            return (
                Observed::Blocked(DnsBlocked::LeaseExpired),
                DnsUpdate::Stable,
            );
        }
        if current.config.address() != lease.address || current.config.prefix != lease.prefix {
            return (
                Observed::Blocked(DnsBlocked::AddressMismatch),
                DnsUpdate::Stable,
            );
        }
        if lease.dns == [None; 2] {
            return (
                Observed::Unavailable(DnsUnavailable::NoServers),
                DnsUpdate::Stable,
            );
        }
        let update = match state.phase {
            Phase::Renewing => DnsUpdate::Renewing,
            Phase::Rebinding => DnsUpdate::Rebinding,
            Phase::ApplyBlocked => DnsUpdate::CandidateBlocked,
            _ => DnsUpdate::Stable,
        };
        return (Observed::Ready(lease), update);
    }
    let observed = if state.phase == Phase::ApplyBlocked {
        Observed::Blocked(DnsBlocked::CandidateNotApplied)
    } else if let Some(failure) = state.failure {
        Observed::Unavailable(DnsUnavailable::Failed(failure))
    } else if let Some(loss) = state.last_loss {
        Observed::Unavailable(DnsUnavailable::Lost(loss))
    } else {
        Observed::Unavailable(DnsUnavailable::Pending { phase: state.phase })
    };
    (observed, DnsUpdate::Stable)
}
impl Service<'_> {
    /// No Runtime/grant/syscall is created. The caller is trusted service wiring.
    /// Reading neither advances time nor polls DHCP; advance() owns that clock.
    pub fn dns_snapshot(&mut self, interface: InterfaceId) -> DnsSnapshot {
        // Validate before indexing: a foreign caller cannot choose an array slot.
        if let Err(error) = self.network.config(interface) {
            return DnsSnapshot::Blocked(DnsBlocked::Interface(error));
        }
        let (observed, update) = observe(&self.network, interface, self.now_ms);
        if !self.dns_publications.observe(interface, observed) {
            return DnsSnapshot::Blocked(DnsBlocked::GenerationExhausted);
        }
        match observed {
            Observed::Ready(lease) => DnsSnapshot::Ready {
                publication: DnsPublication {
                    publisher: self.dns_publications.identity,
                    interface,
                    generation: self.dns_publications.generations[interface.slot],
                    lease,
                },
                update,
            },
            Observed::Unavailable(reason) => DnsSnapshot::Unavailable(reason),
            Observed::Blocked(reason) => DnsSnapshot::Blocked(reason),
        }
    }
    /// Old copies must be revalidated before admitting new resolver work.
    pub fn validate_dns(&mut self, publication: DnsPublication) -> DnsValidation {
        if publication.publisher != self.dns_publications.identity {
            return DnsValidation::ForeignService;
        }
        match self.dns_snapshot(publication.interface) {
            DnsSnapshot::Ready {
                publication: current,
                ..
            } if current == publication => DnsValidation::Current,
            DnsSnapshot::Ready { .. } => DnsValidation::Stale,
            DnsSnapshot::Unavailable(reason) => DnsValidation::Unavailable(reason),
            DnsSnapshot::Blocked(reason) => DnsValidation::Blocked(reason),
        }
    }
    pub(super) fn refresh_dns_publications(&mut self) {
        for at in 0..INTERFACES {
            if let Some(entry) = self.dns_publications.entries[at] {
                let (observed, _) = observe(&self.network, entry.interface, self.now_ms);
                self.dns_publications.observe(entry.interface, observed);
            }
        }
        self.refresh_bindings();
        self.refresh_echoes();
        self.refresh_echoes6();
    }
}
#[cfg(test)]
mod tests;
