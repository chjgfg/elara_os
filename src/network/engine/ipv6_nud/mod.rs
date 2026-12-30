//! NUD on the original eight shared neighbor entries and original TX FIFO.
use super::*;
use crate::network::ipv6::{
    nd,
    nud::{
        Mode, ProbeAction, ProbePhase, Reachability, Resolution, ResolutionStatus, SamplingStatus,
        SendDecision, State, Timers,
    },
    wire as wire6,
};
use crate::network::AddressState6;
use core::matches;
mod learning;
pub(super) use learning::Observation6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NeighborSnapshot6 {
    ResolutionOnly,
    Absent,
    Incomplete(ResolutionStatus),
    Cached {
        mac: Mac,
        state: State,
        router: bool,
    },
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NeighborPoll6 {
    pub queued: usize,
    pub deferred: usize,
    pub failed: usize,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NeighborMaintenance6 {
    ResolutionOnly,
    Detect(NeighborPoll6),
}

impl Network {
    /// Privileged configuration before the first neighbor resolution. Timers
    /// are caller-sampled; enabling does not approve or generate entropy.
    /// Changing mode with live entries would invent confirmations, so reject.
    pub fn set_ipv6_neighbor_detection(
        &mut self,
        id: InterfaceId,
        mode: Mode,
        now: u64,
    ) -> Result<(), Error> {
        let at = self.interface_index(id)?;
        let i = self.interface(at);
        if !i.up {
            return Err(Error::LinkDown);
        }
        if i.ipv6.is_none() || !matches!(i.config.link, Link::Ethernet(_)) {
            return Err(Error::InvalidConfig);
        }
        if let Mode::Detect(timers) = mode {
            timers.confirmation_interval(now)?;
        }
        if mode != i.neighbor_detection6
            && i.neighbors
                .iter()
                .flatten()
                .any(|n| matches!(n.address, NeighborAddress::Ipv6(_)))
        {
            return Err(Error::TransportInUse);
        }
        self.time(now)?;
        self.interface_mut(at).neighbor_detection6 = mode;
        Ok(())
    }

    pub fn ipv6_neighbor_timers(&self, id: InterfaceId) -> Result<Mode, Error> {
        Ok(self
            .interface(self.interface_index(id)?)
            .neighbor_detection6)
    }

    /// A synchronous privileged refresh, not a confirmation or mode migration.
    /// Expected-value checking rejects stale RA/parameter snapshots. The caller
    /// must acquire a fresh word while exclusively owning this Network.
    pub fn refresh_ipv6_neighbor_timers(
        &mut self,
        id: InterfaceId,
        expected: Timers,
        sampled: Timers,
        now: u64,
    ) -> Result<(), Error> {
        let at = self.interface_index(id)?;
        let i = self.interface(at);
        if !i.up {
            return Err(Error::LinkDown);
        }
        if i.neighbor_detection6 != Mode::Detect(expected) {
            return Err(Error::StaleNeighborTimers);
        }
        let parameters = match expected.sampling_status(now)? {
            SamplingStatus::CallerProvided => return Err(Error::InvalidConfig),
            SamplingStatus::Sampled { parameters, .. }
            | SamplingStatus::Required { parameters } => parameters,
        };
        match sampled.sampling_status(now)? {
            SamplingStatus::Sampled {
                parameters: actual,
                sampled_at,
                ..
            } if actual == parameters && sampled_at == now => {}
            _ => return Err(Error::StaleNeighborTimers),
        }
        self.time(now)?;
        self.interface_mut(at).neighbor_detection6 = Mode::Detect(sampled);
        Ok(())
    }

    pub fn ipv6_neighbor(&self, id: InterfaceId, target: Ipv6) -> Result<NeighborSnapshot6, Error> {
        let i = self.interface(self.interface_index(id)?);
        if !target.unicast() {
            return Err(Error::InvalidEndpoint);
        }
        if i.neighbor_detection6 == Mode::ResolutionOnly {
            return Ok(NeighborSnapshot6::ResolutionOnly);
        }
        Ok(
            match i.neighbors.iter().flatten().find(|n| n.address == target) {
                None => NeighborSnapshot6::Absent,
                Some(Neighbor {
                    state: NeighborState::Incomplete6 { resolution, .. },
                    ..
                }) => NeighborSnapshot6::Incomplete(resolution.status()),
                Some(Neighbor {
                    state:
                        NeighborState::Nud6 {
                            reachable, router, ..
                        },
                    ..
                }) => NeighborSnapshot6::Cached {
                    mac: reachable.mac(),
                    state: reachable.state(),
                    router: *router,
                },
                _ => unreachable!("NUD configuration rejects legacy live IPv6 entries"),
            },
        )
    }

    /// Poll even without new application sends. All frames still require the
    /// existing worker/Runtime wire budget and exact backend Accepted callback.
    pub fn poll_ipv6_neighbors(
        &mut self,
        id: InterfaceId,
        now: u64,
    ) -> Result<NeighborMaintenance6, Error> {
        let at = self.interface_index(id)?;
        if !self.interface(at).up {
            return Err(Error::LinkDown);
        }
        self.time(now)?;
        let Mode::Detect(timers) = self.interface(at).neighbor_detection6 else {
            return Ok(NeighborMaintenance6::ResolutionOnly);
        };
        let mut report = NeighborPoll6::default();
        for slot in 0..NEIGHBORS {
            match self.poll_neighbor6(at, slot, now, timers) {
                Ok(SlotPoll::Queued) => report.queued += 1,
                Ok(SlotPoll::Failed) => report.failed += 1,
                Ok(SlotPoll::Idle) => {}
                Err(Error::TransmitFull | Error::Filtered) => report.deferred += 1,
                Err(error) => return Err(error),
            }
        }
        Ok(NeighborMaintenance6::Detect(report))
    }

    pub fn maintain_neighbors6(&mut self, now: u64) -> Result<(), Error> {
        for at in 0..INTERFACES {
            let Some(i) = &self.interfaces[at] else {
                continue;
            };
            if !i.up || !matches!(i.neighbor_detection6, Mode::Detect(_)) {
                continue;
            }
            let id = InterfaceId {
                instance: self.instance,
                slot: at,
                generation: self.interface_generations[at],
            };
            self.poll_ipv6_neighbors(id, now)?;
        }
        Ok(())
    }

    pub(super) fn send_nud6(
        &mut self,
        at: usize,
        hop: Ipv6,
        packet: Frame,
        now: u64,
        timers: Timers,
    ) -> Result<SendOutcome<Ipv6>, Error> {
        let slot = self.neighbor_slot(at, hop, now, Direction::Egress)?;
        let bytes = packet.len;
        if let Some(mut neighbor) = self.interface(at).neighbors[slot].filter(|n| n.address == hop)
        {
            if let NeighborState::Nud6 {
                reachable, usage, ..
            } = &mut neighbor.state
            {
                match reachable.for_send(now, timers)? {
                    SendDecision::Cached { mac: target } => {
                        let Link::Ethernet(mac) = self.interface(at).config.link else {
                            return Err(Error::InvalidConfig);
                        };
                        self.enqueue(at, wire::wrap_ethernet(packet, mac, target))?;
                        *usage = NeighborUse6::Demand;
                        self.interface_mut(at).neighbors[slot] = Some(neighbor);
                        return Ok(SendOutcome::Queued { bytes });
                    }
                    SendDecision::Unreachable => {
                        self.retire_neighbor6(at, slot, Retirement6::Unreachable)?;
                        return Err(Error::NeighborTimeout);
                    }
                }
            }
        } else {
            // A failed first NS must not allocate or replace an original cache
            // slot. Complete every fallible preflight before publishing either
            // the frame or its neighbor; only enqueue success installs both.
            let retry_at = now
                .checked_add(timers.retransmit_ms())
                .ok_or(Error::TimeOverflow)?;
            let source = wire6::packet(packet.as_bytes())?.source;
            let interface = self.neighbor_interface6(at);
            let binding = self
                .ipv6_address_table(interface)?
                .into_iter()
                .flatten()
                .find(|info| info.id.address() == source)
                .ok_or(Error::NoRoute)?
                .id;
            self.address_binding6(binding)?;
            let Link::Ethernet(mac) = self.interface(at).config.link else {
                return Err(Error::InvalidConfig);
            };
            self.enqueue(
                at,
                wire::wrap_ethernet(
                    nd::solicitation(source, hop, mac),
                    mac,
                    hop.solicited_node().multicast_mac(),
                ),
            )?;
            let mut resolution = Resolution::new();
            resolution.queued()?;
            self.interface_mut(at).neighbors[slot] = Some(Neighbor {
                address: hop.into(),
                published: false,
                queued: true,
                state: NeighborState::Incomplete6 {
                    resolution,
                    source: binding,
                    router: self.interface(at).router_discovery.is_router(hop, now),
                },
            });
            return Ok(SendOutcome::Resolving {
                next_hop: hop,
                retry_at,
                probes_sent: 0,
            });
        }
        // Preflight the returned deadline on a copy, before poll can publish a
        // retry. Overflow must not enqueue an NS then return an error to send.
        let NeighborState::Incomplete6 {
            mut resolution,
            source,
            ..
        } = self.interface(at).neighbors[slot]
            .expect("pending original entry")
            .state
        else {
            unreachable!("uncached IPv6 send must retain initial resolution");
        };
        if self.address_binding6(source).is_err() {
            self.retire_neighbor6(at, slot, Retirement6::SourceRetired)?;
            return Err(Error::NoRoute);
        }
        let (probes_sent, retry_at) = match resolution.poll(now, timers)? {
            ResolutionStatus::Waiting { accepted, retry_at } => (accepted, retry_at),
            ResolutionStatus::Ready { accepted }
            | ResolutionStatus::Queued { accepted }
            | ResolutionStatus::Submitted { accepted } => (
                accepted,
                now.checked_add(timers.retransmit_ms())
                    .ok_or(Error::TimeOverflow)?,
            ),
            ResolutionStatus::Failed => {
                self.retire_neighbor6(at, slot, Retirement6::Unreachable)?;
                return Err(Error::NeighborTimeout);
            }
        };
        if self.poll_neighbor6(at, slot, now, timers)? == SlotPoll::Failed {
            return Err(Error::NeighborTimeout);
        }
        Ok(SendOutcome::Resolving {
            next_hop: hop,
            retry_at,
            probes_sent,
        })
    }

    fn poll_neighbor6(
        &mut self,
        at: usize,
        slot: usize,
        now: u64,
        timers: Timers,
    ) -> Result<SlotPoll, Error> {
        let Some(mut neighbor) = self.interface(at).neighbors[slot] else {
            return Ok(SlotPoll::Idle);
        };
        let NeighborAddress::Ipv6(target) = neighbor.address else {
            return Ok(SlotPoll::Idle);
        };
        if let NeighborState::Incomplete6 { source, .. } = neighbor.state {
            if self.address_binding6(source).is_err() {
                self.retire_neighbor6(at, slot, Retirement6::SourceRetired)?;
                return Ok(SlotPoll::Failed);
            }
        }
        let action = match &mut neighbor.state {
            NeighborState::Incomplete6 { resolution, .. } => match resolution.poll(now, timers)? {
                ResolutionStatus::Ready { .. } => QueueProbe::Multicast,
                ResolutionStatus::Failed => QueueProbe::Failed,
                _ => QueueProbe::None,
            },
            NeighborState::Nud6 { reachable, .. } => match reachable.poll(now, timers)? {
                ProbeAction::Queue { mac } => QueueProbe::Unicast(mac),
                ProbeAction::Unreachable => QueueProbe::Failed,
                _ => QueueProbe::None,
            },
            _ => return Ok(SlotPoll::Idle),
        };
        let outcome = match action {
            QueueProbe::Failed => {
                self.retire_neighbor6(at, slot, Retirement6::Unreachable)?;
                return Ok(SlotPoll::Failed);
            }
            QueueProbe::None => SlotPoll::Idle,
            QueueProbe::Multicast | QueueProbe::Unicast(_) => {
                // Maintenance must not publish a probe whose subsequent full
                // retransmission wait cannot be represented at this clock.
                now.checked_add(timers.retransmit_ms())
                    .ok_or(Error::TimeOverflow)?;
                // Initial resolution remains bound to its exact address epoch,
                // including a deprecated but still valid established source.
                // Later NUD probes are neighbor-scoped and select a currently
                // authorized source; an expired epoch is never resurrected.
                let source = match neighbor.state {
                    NeighborState::Incomplete6 { source, .. } => source.address(),
                    NeighborState::Nud6 { .. } => match self.nud_probe_source6(at, target) {
                        Ok(source) => source,
                        Err(Error::NoRoute | Error::AddressTentative | Error::DuplicateAddress) => {
                            self.retire_neighbor6(at, slot, Retirement6::SourceRetired)?;
                            return Ok(SlotPoll::Failed);
                        }
                        Err(error) => return Err(error),
                    },
                    _ => unreachable!("only original IPv6 entries queue NUD probes"),
                };
                let Link::Ethernet(mac) = self.interface(at).config.link else {
                    return Err(Error::InvalidConfig);
                };
                let (packet, destination) = match action {
                    QueueProbe::Multicast => (
                        nd::solicitation(source, target, mac),
                        target.solicited_node().multicast_mac(),
                    ),
                    QueueProbe::Unicast(destination) => {
                        (nd::unicast_solicitation(source, target, mac), destination)
                    }
                    _ => unreachable!("only explicit probe actions enqueue"),
                };
                self.enqueue(at, wire::wrap_ethernet(packet, mac, destination))?;
                match &mut neighbor.state {
                    NeighborState::Incomplete6 { resolution, .. } => resolution.queued()?,
                    NeighborState::Nud6 { reachable, .. } => reachable.queued()?,
                    _ => unreachable!("original neighbor was selected before enqueue"),
                }
                neighbor.queued = true;
                SlotPoll::Queued
            }
        };
        self.interface_mut(at).neighbors[slot] = Some(neighbor);
        Ok(outcome)
    }

    fn neighbor_interface6(&self, at: usize) -> InterfaceId {
        InterfaceId {
            instance: self.instance,
            slot: at,
            generation: self.interface_generations[at],
        }
    }

    fn nud_probe_source6(&self, at: usize, target: Ipv6) -> Result<Ipv6, Error> {
        let source = self.ipv6_source(at)?;
        if target.link_local() || !source.link_local() {
            return Ok(source);
        }
        // Probing an existing neighbor is not permission to open a new flow:
        // an active, deprecated address may still serve its existing flows.
        // The original binding gate checks activation, DAD, valid lifetime
        // and the full current epoch before this source can be used.
        let source = self.ipv6_address_table(self.neighbor_interface6(at))?[1]
            .ok_or(Error::NoRoute)?
            .id;
        self.address_binding6(source)?;
        Ok(source.address())
    }

    fn retire_neighbor6(
        &mut self,
        at: usize,
        slot: usize,
        reason: Retirement6,
    ) -> Result<(), Error> {
        let neighbor = self.interface(at).neighbors[slot].expect("selected original neighbor");
        let NeighborAddress::Ipv6(target) = neighbor.address else {
            unreachable!("IPv6 retirement only");
        };
        self.interface_mut(at).neighbors[slot] = None;
        if reason == Retirement6::Unreachable {
            self.interface_mut(at)
                .router_discovery
                .remove_router(target);
        }
        self.purge_nud_transmit(at)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn receive_nud6(
        &mut self,
        at: usize,
        ip: &wire6::Packet<'_>,
        target: Ipv6,
        target_mac: Option<Mac>,
        solicited: bool,
        override_mac: bool,
        router: bool,
        now: u64,
        timers: Timers,
    ) -> Result<Receive, Error> {
        let a = self.interface(at).ipv6.ok_or(Error::InvalidConfig)?;
        if target == a.config.address && a.state != AddressState6::Preferred {
            self.duplicate_ipv6(at);
            return Ok(Receive::DuplicateAddress);
        }
        if a.state != AddressState6::Preferred
            || (ip.destination != Ipv6::ALL_NODES
                && self.data_address6(at, ip.destination).is_err())
        {
            return Ok(Receive::Ignored(Ignore::NotForUs));
        }
        let Some(slot) = self
            .interface(at)
            .neighbors
            .iter()
            .position(|n| n.is_some_and(|n| n.address == target))
        else {
            return Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor));
        };
        let mut neighbor = self.interface(at).neighbors[slot].expect("located original neighbor");
        if !neighbor.published
            && (solicited || matches!(neighbor.state, NeighborState::Incomplete6 { .. }))
        {
            return Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor));
        }
        let mut remove_router = false;
        let mut replace = true;
        let mut cancel_probe = true;
        let new_reachable = match neighbor.state {
            NeighborState::Incomplete6 {
                mut resolution,
                source,
                ..
            } => {
                if self.address_binding6(source).is_err() {
                    self.retire_neighbor6(at, slot, Retirement6::SourceRetired)?;
                    return Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor));
                }
                if resolution.poll(now, timers)? == ResolutionStatus::Failed {
                    self.retire_neighbor6(at, slot, Retirement6::Unreachable)?;
                    return Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor));
                }
                let Some(mac) = target_mac else {
                    return Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor));
                };
                if solicited {
                    Reachability::confirmed(mac, now, timers)?
                } else {
                    Reachability::stale(mac)?
                }
            }
            NeighborState::Nud6 {
                mut reachable,
                router: was_router,
                ..
            } => {
                let mac = target_mac.unwrap_or(reachable.mac());
                let changed = mac != reachable.mac();
                if !override_mac && changed {
                    if !matches!(reachable.state(), State::Reachable { .. }) {
                        return Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor));
                    }
                    reachable.mark_stale(reachable.mac())?;
                    replace = false;
                } else {
                    if solicited {
                        reachable.confirm(mac, now, timers)?;
                    } else if changed {
                        reachable.mark_stale(mac)?;
                    } else {
                        cancel_probe = false;
                    }
                    remove_router = was_router && !router;
                }
                reachable
            }
            _ => unreachable!("NUD mode rejects legacy entries"),
        };
        // Purge old queued NS before replacing its state: the original discard
        // hook must see the exact Queued machine which owned that frame.
        if cancel_probe {
            self.purge_neighbor_probes6(at, target);
        }
        let (previous_router, usage) = match neighbor.state {
            NeighborState::Nud6 { router, usage, .. } => (router, usage),
            NeighborState::Incomplete6 { router, .. } => (router, NeighborUse6::Demand),
            _ => unreachable!("NUD mode rejects legacy entries"),
        };
        neighbor.state = NeighborState::Nud6 {
            reachable: new_reachable,
            router: if replace { router } else { previous_router },
            usage,
        };
        if cancel_probe {
            neighbor.queued = false;
        }
        self.interface_mut(at).neighbors[slot] = Some(neighbor);
        if replace
            && !router
            && (remove_router || self.interface(at).router_discovery.is_router(target, now))
        {
            self.interface_mut(at)
                .router_discovery
                .remove_router(target);
        }
        self.purge_nud_transmit(at)?;
        Ok(Receive::NeighborLearned)
    }

    fn purge_neighbor_probes6(&mut self, at: usize, target: Ipv6) {
        let mut position = 0;
        let count = self.interface(at).transmit.len();
        for _ in 0..count {
            let frame = self
                .interface(at)
                .transmit
                .get(position)
                .expect("bounded original queue");
            let remove = super::ipv6_nd::solicitation_target(frame.as_bytes())
                .is_some_and(|(source, subject)| source != Ipv6::UNSPECIFIED && subject == target);
            if remove {
                let i = self.interface_mut(at);
                let frame = i
                    .transmit
                    .remove(position)
                    .expect("selected original probe");
                super::ipv6_nd::discarded(i, frame.as_bytes());
                i.stats.tx_discarded = i.stats.tx_discarded.saturating_add(1);
            } else {
                position += 1;
            }
        }
    }

    pub(super) fn validate_nud_transmit(&self, at: usize, frame: &Frame) -> Result<(), Error> {
        let i = self.interface(at);
        if !matches!(i.neighbor_detection6, Mode::Detect(_)) {
            return Ok(());
        }
        let Ok(wire::NetworkPayload::Ipv6(bytes)) =
            wire::network_payload(i.config.link, frame.as_bytes())
        else {
            return Ok(());
        };
        let ip = wire6::packet(bytes)?;
        let ethernet = wire::ethernet(frame.as_bytes())?;
        if let Some((source, target)) = super::ipv6_nd::solicitation_target(frame.as_bytes()) {
            if source == Ipv6::UNSPECIFIED {
                return Ok(());
            }
            let valid = i.neighbors.iter().flatten().any(|n| {
                n.address == target
                    && n.queued
                    && match n.state {
                        NeighborState::Incomplete6 {
                            resolution, source, ..
                        } => {
                            matches!(resolution.status(), ResolutionStatus::Queued { .. })
                                && self.address_binding6(source).is_ok()
                                && ip.source == source.address()
                                && ip.destination == target.solicited_node()
                                && ethernet.destination == target.solicited_node().multicast_mac()
                        }
                        NeighborState::Nud6 { reachable, .. } => {
                            matches!(
                                reachable.state(),
                                State::Probe {
                                    phase: ProbePhase::Queued,
                                    ..
                                }
                            ) && ip.destination == target
                                && ethernet.destination == reachable.mac()
                        }
                        _ => false,
                    }
            });
            return if valid { Ok(()) } else { Err(Error::NoRoute) };
        }
        if !(matches!(ip.protocol, 6 | 17)
            || ip.protocol == 58 && matches!(ip.data.first(), Some(128 | 129)))
        {
            return Ok(());
        }
        let hop = self.ipv6_next_hop_from(at, ip.source, ip.destination)?;
        if self.data_address6(at, hop).is_ok() {
            return Ok(());
        }
        if i.neighbors.iter().flatten().any(|n| {
            n.address == hop
                && match n.state {
                    NeighborState::Nud6 { reachable, .. } => {
                        reachable.state() != State::Failed
                            && reachable.mac() == ethernet.destination
                    }
                    _ => false,
                }
        }) {
            Ok(())
        } else {
            Err(Error::NoRoute)
        }
    }

    fn purge_nud_transmit(&mut self, at: usize) -> Result<(), Error> {
        let count = self.interface(at).transmit.len();
        let mut position = 0;
        for _ in 0..count {
            let invalid = self
                .validate_nud_transmit(
                    at,
                    self.interface(at)
                        .transmit
                        .get(position)
                        .expect("bounded original FIFO"),
                )
                .is_err();
            if invalid {
                let i = self.interface_mut(at);
                let frame = i.transmit.remove(position).expect("invalid original frame");
                super::ipv6_nd::discarded(i, frame.as_bytes());
                i.stats.tx_discarded = i.stats.tx_discarded.saturating_add(1);
            } else {
                position += 1;
            }
        }
        Ok(())
    }
}

#[derive(PartialEq, Eq)]
enum SlotPoll {
    Idle,
    Queued,
    Failed,
}
enum QueueProbe {
    None,
    Multicast,
    Unicast(Mac),
    Failed,
}

#[cfg(test)]
mod tests;

#[derive(PartialEq, Eq)]
enum Retirement6 {
    Unreachable,
    SourceRetired,
}
