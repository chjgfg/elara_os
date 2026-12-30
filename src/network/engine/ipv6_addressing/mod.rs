//! Bounded autonomous candidates use the original DAD wire and admission gates.
use super::*;
use crate::network::ipv6::{
    addressing::{self, SlaacPolicy6, SlaacProgress6, SlaacRetirement6, SlaacState6, Slot},
    nd::{self, Message},
    ra::Advertisement,
    wire as wire6,
};
mod data;

pub(super) enum CandidateNd {
    NotCandidate,
    Handled(Receive),
}
impl Network {
    /// Candidate-only policy. It cannot replace the static control/data source.
    pub fn set_ipv6_slaac(
        &mut self,
        id: InterfaceId,
        policy: SlaacPolicy6,
        now: u64,
    ) -> Result<SlaacProgress6, Error> {
        policy.validate()?;
        let at = self.interface_index(id)?;
        let i = self.interface(at);
        if !i.up {
            return Err(Error::LinkDown);
        }
        if !matches!(i.config.link, Link::Ethernet(_)) || i.ipv6.is_none() {
            return Err(Error::InvalidConfig);
        }
        if policy != SlaacPolicy6::Disabled {
            if !i.router_discovery.enabled {
                return Err(Error::InvalidConfig);
            }
            self.ipv6_source(at)?;
        }
        self.time(now)?;
        let i = self.interface_mut(at);
        let state = &mut i.addressing;
        if state.policy != policy {
            if state.refresh == addressing::PrefixRefresh::Soliciting {
                i.router_discovery.expire(now);
                if i.router_discovery.has_router() {
                    i.router_discovery.stop_soliciting();
                }
            }
            state.retire(SlaacRetirement6::PolicyChanged);
            state.policy = policy;
        }
        self.purge_slaac_transmit(at);
        self.ipv6_slaac(id)
    }
    /// Pure snapshot; expiration is observed without purging or moving DAD.
    pub fn ipv6_slaac(&self, id: InterfaceId) -> Result<SlaacProgress6, Error> {
        let i = self.interface(self.interface_index(id)?);
        let mut progress = i.addressing.status(id, self.now);
        if i.addressing.policy != SlaacPolicy6::Disabled {
            if !i.router_discovery.enabled {
                progress.state = SlaacState6::AwaitingRouterDiscovery;
            } else if !i.up
                || i.ipv6
                    .is_none_or(|a| a.state != super::super::AddressState6::Preferred)
            {
                progress.state = SlaacState6::AwaitingControlAddress;
            }
        }
        Ok(progress)
    }
    pub fn poll_ipv6_slaac(&mut self, id: InterfaceId, now: u64) -> Result<SlaacProgress6, Error> {
        let at = self.interface_index(id)?;
        if !self.interface(at).up {
            return Err(Error::LinkDown);
        }
        self.time(now)?;
        self.interface_mut(at).addressing.expire(now);
        self.purge_slaac_transmit(at);
        let i = self.interface(at);
        if i.addressing.policy != SlaacPolicy6::Disabled
            && i.router_discovery.enabled
            && self.ipv6_source(at).is_ok()
        {
            if let Slot::Live(candidate) = i.addressing.slot {
                let state = self.poll_dad_address(at, candidate.address, now)?;
                if let Slot::Live(c) = &mut self.interface_mut(at).addressing.slot {
                    c.address.state = state;
                }
            }
        }
        self.ipv6_slaac(id)
    }
    pub(super) fn prepare_slaac_advertisement(
        &self,
        at: usize,
        advertisement: &Advertisement<'_>,
        now: u64,
    ) -> Result<addressing::State, Error> {
        let i = self.interface(at);
        if i.ipv6
            .is_none_or(|a| a.state != super::super::AddressState6::Preferred)
        {
            return Ok(i.addressing);
        }
        let next = i.addressing.apply(advertisement, now)?;
        if let Slot::Live(candidate) = next.slot {
            let address = candidate.address.config.address();
            for (slot, other) in self.interfaces.iter().enumerate() {
                if let Some(other) = other {
                    if other.ipv6.is_some_and(|a| a.config.address() == address)
                        || (slot != at && other.addressing.owns(address, now))
                    {
                        return Err(Error::AddressInUse);
                    }
                }
            }
        }
        Ok(next)
    }
    pub(super) fn receive_slaac_dad(
        &mut self,
        at: usize,
        ip: &wire6::Packet<'_>,
        message: &Message,
        now: u64,
    ) -> CandidateNd {
        let Slot::Live(c) = self.interface(at).addressing.slot else {
            return CandidateNd::NotCandidate;
        };
        if !c.valid.live(now) {
            return CandidateNd::NotCandidate;
        }
        let address = c.address.config.address();
        let target = match message {
            Message::Solicitation { target, .. } | Message::Advertisement { target, .. } => *target,
        };
        if target != address {
            return CandidateNd::NotCandidate;
        }
        let tentative = !matches!(
            c.address.state,
            super::super::AddressState6::Preferred
                | super::super::AddressState6::Duplicate
                | super::super::AddressState6::ClockExhausted
        );
        let conflict = match message {
            Message::Solicitation { .. } => {
                ip.source == Ipv6::UNSPECIFIED && ip.destination == address.solicited_node()
            }
            Message::Advertisement { .. } => {
                ip.destination == Ipv6::ALL_NODES
                    || ip.destination == address
                    || self
                        .interface(at)
                        .ipv6
                        .is_some_and(|a| ip.destination == a.config.address())
            }
        };
        if tentative && conflict {
            if let Slot::Live(c) = &mut self.interface_mut(at).addressing.slot {
                c.address.state = super::super::AddressState6::Duplicate;
            }
            self.purge_slaac_transmit(at);
            CandidateNd::Handled(Receive::DuplicateAddress)
        } else if tentative || self.data_address6(at, address).is_err() {
            CandidateNd::Handled(Receive::Ignored(Ignore::TentativeAddress))
        } else {
            CandidateNd::NotCandidate
        }
    }
    /// Recheck both original and candidate DAD probes at the final TX gate.
    pub(super) fn validate_slaac_transmit(&self, at: usize, frame: &Frame) -> Result<(), Error> {
        let Some(target) = dad_target(frame.as_bytes()) else {
            return Ok(());
        };
        let i = self.interface(at);
        let static_queued = i.ipv6.is_some_and(|a| {
            a.config.address() == target && a.state == super::super::AddressState6::ProbeQueued
        });
        let candidate_queued = match i.addressing.slot {
            Slot::Live(c) => {
                i.router_discovery.enabled
                    && i.addressing.policy != SlaacPolicy6::Disabled
                    && c.valid.live(self.now)
                    && c.address.config.address() == target
                    && c.address.state == super::super::AddressState6::ProbeQueued
            }
            _ => false,
        };
        if !static_queued && !candidate_queued {
            return Err(Error::NoRoute);
        }
        let Link::Ethernet(mac) = i.config.link else {
            return Err(Error::InvalidConfig);
        };
        let expected = wire::wrap_ethernet(
            nd::solicitation(Ipv6::UNSPECIFIED, target, mac),
            mac,
            target.solicited_node().multicast_mac(),
        );
        if frame.as_bytes() != expected.as_bytes() {
            return Err(Error::NoRoute);
        }
        Ok(())
    }
    pub(super) fn purge_slaac_transmit(&mut self, at: usize) -> usize {
        let mut purged = self.purge_address_bindings6(at);
        let count = self.interface(at).transmit.len();
        let mut position = 0;
        for _ in 0..count {
            let frame = self
                .interface(at)
                .transmit
                .get(position)
                .expect("original bounded queue");
            if self.validate_slaac_transmit(at, frame).is_err()
                || self.validate_rs_transmit(at, frame).is_err()
            {
                let i = self.interface_mut(at);
                let frame = i
                    .transmit
                    .remove(position)
                    .expect("invalid original DAD or RS frame");
                super::ipv6_rs::discarded(i, frame.as_bytes());
                let (frames, _) = frame.cost(i.config.link, i.config.mtu);
                i.stats.tx_discarded = i.stats.tx_discarded.saturating_add(frames as u64);
                purged += 1;
            } else {
                position += 1;
            }
        }
        purged
    }
}
fn dad_target(bytes: &[u8]) -> Option<Ipv6> {
    let frame = wire::ethernet(bytes).ok()?;
    if frame.protocol != 0x86dd {
        return None;
    }
    let ip = wire6::packet(frame.data).ok()?;
    if ip.source != Ipv6::UNSPECIFIED {
        return None;
    }
    match nd::parse(&ip, frame.source).ok()? {
        Message::Solicitation { target, .. } => Some(target),
        _ => None,
    }
}

#[cfg(test)]
mod data_tests;
#[cfg(test)]
mod tests;
