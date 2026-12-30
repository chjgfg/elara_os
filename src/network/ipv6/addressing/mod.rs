//! One autonomous candidate beside the static control address. Acquisition
//! requires explicit policy; data use requires a separate DAD-checked activation.
use super::{nd::Address6, ra::Advertisement, ra::Lifetime6, AddressState6, Ipv6, Ipv6Config};
use crate::network::{Error, InterfaceId};

pub const SLAAC_CANDIDATES: usize = 1;
pub const IPV6_ADDRESSES: usize = 1 + SLAAC_CANDIDATES;
pub const TWO_HOURS_MS: u64 = 7_200_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourcePolicy6 {
    StaticOnly,
    /// Explicitly activated, still preferred autonomous address. Existing
    /// sockets retain their own identity instead of following this selection.
    StaticThenAutonomous,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressInfo6 {
    pub id: AddressId6,
    pub dad: AddressState6,
    pub preferred: Lifetime6,
    pub valid: Lifetime6,
    pub active: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressSlot6 {
    Static,
    Autonomous,
}
/// Scoped identity, retained when lifetimes refresh and retired on replacement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressId6 {
    pub(crate) interface: InterfaceId,
    pub(crate) slot: AddressSlot6,
    pub(crate) generation: u64,
    pub(crate) address: Ipv6,
}
impl AddressId6 {
    pub fn interface(self) -> InterfaceId {
        self.interface
    }
    pub fn slot(self) -> AddressSlot6 {
        self.slot
    }
    pub fn generation(self) -> u64 {
        self.generation
    }
    pub fn address(self) -> Ipv6 {
        self.address
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlaacPolicy6 {
    Disabled,
    /// The caller owns identifier generation and initial DAD jitter.
    CandidateOnly {
        identifier: [u8; 8],
        initial_delay_ms: u64,
    },
}
impl SlaacPolicy6 {
    pub(crate) fn validate(self) -> Result<(), Error> {
        if let Self::CandidateOnly {
            identifier,
            initial_delay_ms,
        } = self
        {
            if identifier == [0; 8] || initial_delay_ms > super::DAD_WAIT_MS {
                return Err(Error::InvalidConfig);
            }
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidLifetimeUpdate6 {
    Advertised,
    TwoHourGuard,
    RetainedShortRemainder,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlaacUpdate6 {
    NoUsablePrefix,
    Created,
    Refreshed(ValidLifetimeUpdate6),
    AtCapacity,
    Withdrawn,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlaacRetirement6 {
    ValidLifetimeExpired,
    AdvertisedWithdrawal,
    PolicyChanged,
    RouterDiscoveryDisabled,
    LinkCycle,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlaacCandidate6 {
    pub id: AddressId6,
    pub prefix: Ipv6,
    pub preferred: Lifetime6,
    pub valid: Lifetime6,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlaacState6 {
    Disabled,
    AwaitingRouterDiscovery,
    AwaitingControlAddress,
    AwaitingPrefix,
    Tentative {
        candidate: SlaacCandidate6,
        dad: AddressState6,
    },
    CandidatePreferred(SlaacCandidate6),
    CandidateDeprecated(SlaacCandidate6),
    Duplicate(SlaacCandidate6),
    ClockExhausted(SlaacCandidate6),
    Retired {
        id: AddressId6,
        reason: SlaacRetirement6,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlaacProgress6 {
    pub state: SlaacState6,
    pub update: SlaacUpdate6,
}
#[derive(Clone, Copy)]
pub(crate) struct Candidate {
    pub address: Address6,
    pub generation: u64,
    pub prefix: Ipv6,
    pub preferred: Lifetime6,
    pub valid: Lifetime6,
}
impl Candidate {
    fn snapshot(self, interface: InterfaceId) -> SlaacCandidate6 {
        SlaacCandidate6 {
            id: AddressId6 {
                interface,
                slot: AddressSlot6::Autonomous,
                generation: self.generation,
                address: self.address.config.address(),
            },
            prefix: self.prefix,
            preferred: self.preferred,
            valid: self.valid,
        }
    }
}
#[derive(Clone, Copy)]
pub(crate) enum Slot {
    Empty,
    Live(Candidate),
    Retired {
        address: Ipv6,
        generation: u64,
        reason: SlaacRetirement6,
    },
}
/// One recovery opportunity per previously activated epoch, never per poll.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrefixRefresh {
    Idle,
    Due,
    Soliciting,
}
#[derive(Clone, Copy)]
pub(crate) struct State {
    pub refresh: PrefixRefresh,
    pub policy: SlaacPolicy6,
    pub generation: u64,
    pub slot: Slot,
    pub active: Option<u64>,
    update: SlaacUpdate6,
}
impl State {
    pub const fn new() -> Self {
        Self {
            policy: SlaacPolicy6::Disabled,
            refresh: PrefixRefresh::Idle,
            generation: 0,
            slot: Slot::Empty,
            active: None,
            update: SlaacUpdate6::NoUsablePrefix,
        }
    }
    pub fn retire(&mut self, reason: SlaacRetirement6) {
        self.refresh = if reason == SlaacRetirement6::ValidLifetimeExpired && self.active.is_some()
        {
            PrefixRefresh::Due
        } else {
            PrefixRefresh::Idle
        };
        self.active = None;
        if let Slot::Live(c) = self.slot {
            self.slot = Slot::Retired {
                address: c.address.config.address(),
                generation: c.generation,
                reason,
            };
        }
    }
    pub fn expire(&mut self, now: u64) {
        if let Slot::Live(c) = self.slot {
            if !c.valid.live(now) {
                self.retire(SlaacRetirement6::ValidLifetimeExpired);
            }
        }
    }
    pub fn owns(self, address: Ipv6, now: u64) -> bool {
        if let Slot::Live(c) = self.slot {
            c.valid.live(now) && c.address.config.address() == address
        } else {
            false
        }
    }
    pub fn status(mut self, interface: InterfaceId, now: u64) -> SlaacProgress6 {
        self.expire(now);
        let state = if self.policy == SlaacPolicy6::Disabled {
            SlaacState6::Disabled
        } else {
            match self.slot {
                Slot::Empty => SlaacState6::AwaitingPrefix,
                Slot::Retired {
                    address,
                    generation,
                    reason,
                } => SlaacState6::Retired {
                    id: AddressId6 {
                        interface,
                        slot: AddressSlot6::Autonomous,
                        generation,
                        address,
                    },
                    reason,
                },
                Slot::Live(c) => {
                    let candidate = c.snapshot(interface);
                    match c.address.state {
                        AddressState6::Preferred if c.preferred.live(now) => {
                            SlaacState6::CandidatePreferred(candidate)
                        }
                        AddressState6::Preferred => SlaacState6::CandidateDeprecated(candidate),
                        AddressState6::Duplicate => SlaacState6::Duplicate(candidate),
                        AddressState6::ClockExhausted => SlaacState6::ClockExhausted(candidate),
                        dad => SlaacState6::Tentative { candidate, dad },
                    }
                }
            }
        };
        SlaacProgress6 {
            state,
            update: self.update,
        }
    }
    /// Called only after original RA validation. A value copy keeps RA routes
    /// and the candidate atomic when capacity, identity or clock checks fail.
    pub fn apply(mut self, advertisement: &Advertisement<'_>, now: u64) -> Result<Self, Error> {
        let SlaacPolicy6::CandidateOnly {
            identifier,
            initial_delay_ms,
        } = self.policy
        else {
            return Ok(self);
        };
        self.expire(now);
        self.update = SlaacUpdate6::NoUsablePrefix;
        let mut at = 0;
        let options = advertisement.options();
        while at < options.len() {
            let option = &options[at..];
            let size = usize::from(option[1]) * 8;
            if option[0] == 3 && option[3] & 0x40 != 0 && option[2] == 64 {
                let mut bytes: [u8; 16] = option[16..32].try_into().expect("validated PIO");
                bytes[8..].fill(0);
                let prefix = Ipv6(bytes);
                let valid = u32::from_be_bytes(option[4..8].try_into().expect("PIO valid"));
                let preferred =
                    u32::from_be_bytes(option[8..12].try_into().expect("PIO preferred"));
                // RFC 4862 5.5.3: A, /64 for this explicit 64-bit IID, global
                // prefix and preferred <= valid are independent of the L bit.
                if !prefix.link_local()
                    && prefix.0[0] != 0xff
                    && prefix.0[..8] != [0; 8]
                    && preferred <= valid
                {
                    bytes[8..].copy_from_slice(&identifier);
                    let address = Ipv6(bytes);
                    match self.slot {
                        Slot::Live(mut c) if c.prefix == prefix => {
                            if valid == 0 && c.address.state != AddressState6::Preferred {
                                self.retire(SlaacRetirement6::AdvertisedWithdrawal);
                                self.update = SlaacUpdate6::Withdrawn;
                            } else {
                                let (valid, policy) = if c.address.state == AddressState6::Preferred
                                {
                                    valid_lifetime(c.valid, valid, now)?
                                } else {
                                    (
                                        Lifetime6::seconds(valid, now, true)?,
                                        ValidLifetimeUpdate6::Advertised,
                                    )
                                };
                                c.preferred = Lifetime6::seconds(preferred, now, true)?;
                                c.valid = valid;
                                self.slot = Slot::Live(c);
                                self.update = SlaacUpdate6::Refreshed(policy);
                            }
                        }
                        Slot::Live(_) => self.update = SlaacUpdate6::AtCapacity,
                        _ if valid != 0 => {
                            let generation = self
                                .generation
                                .checked_add(1)
                                .ok_or(Error::IdentityExhausted)?;
                            let not_before = now
                                .checked_add(initial_delay_ms)
                                .ok_or(Error::TimeOverflow)?;
                            let c = Candidate {
                                address: Address6 {
                                    config: Ipv6Config::new(address, 128, None)?,
                                    state: AddressState6::ProbeNeeded { not_before },
                                },
                                generation,
                                prefix,
                                preferred: Lifetime6::seconds(preferred, now, true)?,
                                valid: Lifetime6::seconds(valid, now, true)?,
                            };
                            self.slot = Slot::Live(c);
                            self.generation = generation;
                            self.refresh = PrefixRefresh::Idle;
                            self.update = SlaacUpdate6::Created;
                        }
                        _ => {}
                    }
                }
            }
            at += size;
        }
        Ok(self)
    }
}
fn valid_lifetime(
    previous: Lifetime6,
    advertised: u32,
    now: u64,
) -> Result<(Lifetime6, ValidLifetimeUpdate6), Error> {
    let millis = u64::from(advertised) * 1000;
    let remaining = match previous {
        Lifetime6::Infinite => u64::MAX,
        Lifetime6::Until(until) => until.saturating_sub(now),
    };
    if advertised == u32::MAX || millis > TWO_HOURS_MS || millis > remaining {
        Ok((
            Lifetime6::seconds(advertised, now, true)?,
            ValidLifetimeUpdate6::Advertised,
        ))
    } else if remaining <= TWO_HOURS_MS {
        Ok((previous, ValidLifetimeUpdate6::RetainedShortRemainder))
    } else {
        Ok((
            Lifetime6::Until(now.checked_add(TWO_HOURS_MS).ok_or(Error::TimeOverflow)?),
            ValidLifetimeUpdate6::TwoHourGuard,
        ))
    }
}
