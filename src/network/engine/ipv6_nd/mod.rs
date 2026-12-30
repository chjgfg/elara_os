use super::*;
use crate::network::{
    ipv6::{
        nd::{self, Address6, Message},
        wire as wire6,
    },
    AddressState6, DadProgress6, Ipv6Config, DAD_WAIT_MS,
};

impl Network {
    /// Configure one static IPv6 address on an existing Ethernet interface.
    /// Caller supplies initial random delay in 0..=1000ms; no RNG/worker exists.
    /// Replacement requires removing/recreating the interface and its handles.
    pub fn configure_ipv6(
        &mut self,
        id: InterfaceId,
        config: Ipv6Config,
        now: u64,
        initial_delay_ms: u64,
    ) -> Result<(), Error> {
        let at = self.interface_index(id)?;
        let i = self.interface(at);
        if !matches!(i.config.link, Link::Ethernet(_))
            || i.config.mtu < 1280
            || initial_delay_ms > DAD_WAIT_MS
        {
            return Err(Error::InvalidConfig);
        }
        if i.ipv6.is_some()
            || self.interfaces.iter().flatten().any(|i| {
                i.ipv6.is_some_and(|a| a.config.address == config.address)
                    || i.addressing.owns(config.address, self.now)
            })
        {
            return Err(Error::AddressInUse);
        }
        let not_before = now
            .checked_add(initial_delay_ms)
            .ok_or(Error::TimeOverflow)?;
        self.time(now)?;
        self.interface_mut(at).ipv6 = Some(Address6 {
            config,
            state: AddressState6::ProbeNeeded { not_before },
        });
        Ok(())
    }
    pub fn ipv6_address(&self, id: InterfaceId) -> Result<DadProgress6, Error> {
        let a = self
            .interface(self.interface_index(id)?)
            .ipv6
            .ok_or(Error::InvalidConfig)?;
        Ok(DadProgress6 {
            address: a.config.address,
            state: a.state,
        })
    }
    /// Drive the one-probe DAD lifecycle. The clock is anchored *after* backend
    /// acceptance on the following poll: an untimed TX API cannot start a wait
    /// using an old enqueue timestamp. Backpressure never starts that wait.
    pub fn poll_ipv6_dad(&mut self, id: InterfaceId, now: u64) -> Result<DadProgress6, Error> {
        let at = self.interface_index(id)?;
        if !self.interface(at).up {
            return Err(Error::LinkDown);
        }
        let a = self.interface(at).ipv6.ok_or(Error::InvalidConfig)?;
        self.time(now)?;
        let state = self.poll_dad_address(at, a, now)?;
        self.interface_mut(at)
            .ipv6
            .as_mut()
            .expect("configured IPv6")
            .state = state;
        self.ipv6_address(id)
    }
    /// Shared unchanged one-probe transition for static and autonomous slots.
    pub(super) fn poll_dad_address(
        &mut self,
        at: usize,
        a: Address6,
        now: u64,
    ) -> Result<AddressState6, Error> {
        Ok(match a.state {
            AddressState6::ProbeNeeded { not_before } if now >= not_before => {
                let Link::Ethernet(mac) = self.interface(at).config.link else {
                    return Err(Error::InvalidConfig);
                };
                let packet = nd::solicitation(Ipv6::UNSPECIFIED, a.config.address, mac);
                self.enqueue(
                    at,
                    wire::wrap_ethernet(
                        packet,
                        mac,
                        a.config.address.solicited_node().multicast_mac(),
                    ),
                )?;
                AddressState6::ProbeQueued
            }
            AddressState6::ProbeSubmitted => match now.checked_add(DAD_WAIT_MS) {
                Some(until) => AddressState6::Waiting { until },
                None => AddressState6::ClockExhausted,
            },
            AddressState6::Waiting { until } if now >= until => AddressState6::Preferred,
            state => state,
        })
    }
    pub(super) fn ipv6_source(&self, at: usize) -> Result<Ipv6, Error> {
        if self.interface(at).config.link == Link::Loopback {
            return Ok(Ipv6::LOOPBACK);
        }
        let a = self.interface(at).ipv6.ok_or(Error::InvalidConfig)?;
        match a.state {
            AddressState6::Preferred => Ok(a.config.address),
            AddressState6::Duplicate => Err(Error::DuplicateAddress),
            AddressState6::ClockExhausted => Err(Error::TimeOverflow),
            _ => Err(Error::AddressTentative),
        }
    }
    pub(super) fn ipv6_ethernet_destination(
        &self,
        at: usize,
        frame: &wire::Ethernet<'_>,
    ) -> Result<bool, Error> {
        let Link::Ethernet(mac) = self.interface(at).config.link else {
            return Ok(false);
        };
        let ip = wire6::packet(frame.data)?;
        if ip.destination.0[0] != 0xff {
            return Ok(frame.destination == mac);
        }
        let Some(a) = self.interface(at).ipv6 else {
            return Ok(false);
        };
        Ok(ip.protocol == 58
            && (ip.destination == a.config.address.solicited_node()
                || ip.destination == Ipv6::ALL_NODES
                || match self.interface(at).addressing.slot {
                    crate::network::ipv6::addressing::Slot::Live(c) => {
                        c.valid.live(self.now)
                            && ip.destination == c.address.config.address().solicited_node()
                    }
                    _ => false,
                })
            && frame.destination == ip.destination.multicast_mac())
    }
    pub(super) fn ipv6_next_hop_from(
        &self,
        at: usize,
        source: Ipv6,
        destination: Ipv6,
    ) -> Result<Ipv6, Error> {
        if self.interface(at).config.link == Link::Loopback {
            return if destination == Ipv6::LOOPBACK {
                Ok(destination)
            } else {
                Err(Error::NoRoute)
            };
        }
        let a = self.data_address6(at, source)?.config;
        if !destination.unicast() || (a.address.link_local() && !destination.link_local()) {
            return Err(Error::NoRoute);
        }
        self.interface(at)
            .router_discovery
            .route(a, destination, self.now)
            .next_hop()
    }
    pub(super) fn send_ethernet6(
        &mut self,
        at: usize,
        destination: Ipv6,
        packet: Frame,
        now: u64,
    ) -> Result<SendOutcome<Ipv6>, Error> {
        let i = self.interface(at);
        let source = wire6::packet(packet.as_bytes())?.source;
        let a = self.data_address6(at, source)?.config;
        let Link::Ethernet(mac) = i.config.link else {
            return Err(Error::InvalidConfig);
        };
        let hop = self.ipv6_next_hop_from(at, source, destination)?;
        if packet.len > i.config.mtu {
            return Err(Error::MessageTooLarge);
        }
        let decision = i.filter.decide(
            Direction::Egress,
            filter::frame(Link::Loopback, packet.as_bytes())?,
        );
        if decision.action == Action::Drop {
            let stats = &mut self.interface_mut(at).filter_stats;
            stats.blocked_sends = stats.blocked_sends.saturating_add(1);
            return Err(Error::Filtered);
        }
        let bytes = packet.len;
        if self.data_address6(at, hop).is_ok() {
            self.enqueue(at, wire::wrap_ethernet(packet, mac, mac))?;
            return Ok(SendOutcome::Queued { bytes });
        }
        if let crate::network::ipv6::nud::Mode::Detect(timers) = i.neighbor_detection6 {
            return self.send_nud6(at, hop, packet, now, timers);
        }
        let slot = self.neighbor_slot(at, hop, now, Direction::Egress)?;
        let (attempts, expires) = match self.interface(at).neighbors[slot] {
            Some(n) if n.address == hop => match n.state {
                NeighborState::Reachable {
                    mac: target,
                    expires,
                } if now < expires => {
                    self.enqueue(at, wire::wrap_ethernet(packet, mac, target))?;
                    return Ok(SendOutcome::Queued { bytes });
                }
                NeighborState::Pending { expires, .. } if now >= expires => {
                    self.interface_mut(at).neighbors[slot] = None;
                    return Err(Error::NeighborTimeout);
                }
                NeighborState::Pending {
                    attempts, retry_at, ..
                } if now < retry_at || n.queued => {
                    return Ok(SendOutcome::Resolving {
                        next_hop: hop,
                        retry_at,
                        probes_sent: attempts,
                    });
                }
                NeighborState::Pending {
                    attempts, expires, ..
                } if attempts < ARP_ATTEMPTS => (attempts + 1, expires),
                NeighborState::Pending { .. } => {
                    self.interface_mut(at).neighbors[slot] = None;
                    return Err(Error::NeighborTimeout);
                }
                _ => (
                    1,
                    now.checked_add(ARP_RETRY_MS * u64::from(ARP_ATTEMPTS))
                        .ok_or(Error::TimeOverflow)?,
                ),
            },
            _ => (
                1,
                now.checked_add(ARP_RETRY_MS * u64::from(ARP_ATTEMPTS))
                    .ok_or(Error::TimeOverflow)?,
            ),
        };
        let retry_at = now
            .checked_add(ARP_RETRY_MS)
            .ok_or(Error::TimeOverflow)?
            .min(expires);
        let probe = nd::solicitation(a.address, hop, mac);
        self.enqueue(
            at,
            wire::wrap_ethernet(probe, mac, hop.solicited_node().multicast_mac()),
        )?;
        let published = self.interface(at).neighbors[slot]
            .is_some_and(|n| n.address == hop && n.published && attempts > 1);
        self.interface_mut(at).neighbors[slot] = Some(Neighbor {
            address: hop.into(),
            published,
            queued: true,
            state: NeighborState::Pending {
                attempts,
                retry_at,
                expires,
            },
        });
        Ok(SendOutcome::Resolving {
            next_hop: hop,
            retry_at,
            probes_sent: attempts,
        })
    }
    pub(super) fn receive_nd(
        &mut self,
        at: usize,
        ip: &wire6::Packet<'_>,
        source: Mac,
        now: u64,
    ) -> Result<Receive, Error> {
        let a = self.interface(at).ipv6.ok_or(Error::InvalidConfig)?;
        let Link::Ethernet(mac) = self.interface(at).config.link else {
            return Err(PacketError::Source.into());
        };
        if self.interface(at).router_discovery.enabled && ip.data.first() == Some(&134) {
            return self.receive_router_advertisement(at, ip, source, now);
        }
        let message = nd::parse(ip, source)?;
        if source == mac {
            return Ok(Receive::Ignored(Ignore::NotForUs));
        }
        if let super::ipv6_addressing::CandidateNd::Handled(received) =
            self.receive_slaac_dad(at, ip, &message, now)
        {
            return Ok(received);
        }
        match message {
            Message::Solicitation { target, source_mac } => {
                let a = self.data_address6(at, target).unwrap_or(a);
                if target != a.config.address
                    || (ip.destination != target && ip.destination != target.solicited_node())
                {
                    return Ok(Receive::Ignored(Ignore::NotForUs));
                }
                if a.state != AddressState6::Preferred {
                    if ip.source == Ipv6::UNSPECIFIED {
                        self.duplicate_ipv6(at);
                        return Ok(Receive::DuplicateAddress);
                    }
                    return Ok(Receive::Ignored(Ignore::TentativeAddress));
                }
                let (destination, target_mac, solicited) = if ip.source == Ipv6::UNSPECIFIED {
                    (Ipv6::ALL_NODES, Ipv6::ALL_NODES.multicast_mac(), false)
                } else {
                    let i = self.interface(at);
                    if i.ipv6.is_some_and(|own| own.config.address == ip.source)
                        || i.addressing.owns(ip.source, now)
                    {
                        return Err(PacketError::Source.into());
                    }
                    if let Some(sender) = source_mac {
                        // An admitted observation is independent of NA egress:
                        // backpressure must not resurrect a superseded MAC.
                        self.observe_neighbor6(
                            at,
                            ip.source,
                            super::ipv6_nud::Observation6::Solicitation(sender),
                        )?;
                    }
                    (ip.source, source_mac.unwrap_or(source), true)
                };
                let reply = nd::advertisement(a.config.address, destination, mac, solicited);
                self.enqueue(at, wire::wrap_ethernet(reply, mac, target_mac))?;
                Ok(Receive::ReplyQueued)
            }
            Message::Advertisement {
                target,
                target_mac,
                solicited,
                override_mac,
                router,
            } => {
                if let crate::network::ipv6::nud::Mode::Detect(timers) =
                    self.interface(at).neighbor_detection6
                {
                    return self.receive_nud6(
                        at,
                        ip,
                        target,
                        target_mac,
                        solicited,
                        override_mac,
                        router,
                        now,
                        timers,
                    );
                }
                if ip.destination != a.config.address
                    && ip.destination != Ipv6::ALL_NODES
                    && self.data_address6(at, ip.destination).is_err()
                {
                    return Ok(Receive::Ignored(Ignore::NotForUs));
                }
                if target == a.config.address && a.state != AddressState6::Preferred {
                    self.duplicate_ipv6(at);
                    return Ok(Receive::DuplicateAddress);
                }
                if a.state != AddressState6::Preferred
                    || !solicited
                    || self.data_address6(at, ip.destination).is_err()
                {
                    return Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor));
                }
                let Some(target_mac) = target_mac else {
                    return Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor));
                };
                let Some(slot) = self.interface(at).neighbors.iter().position(|n| n.is_some_and(|n|
                    n.address == target && n.published && matches!(n.state, NeighborState::Pending { expires, .. } if now < expires))) else {
                    return Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor));
                };
                let expires = now
                    .checked_add(NEIGHBOR_TTL_MS)
                    .ok_or(Error::TimeOverflow)?;
                self.interface_mut(at).neighbors[slot] = Some(Neighbor {
                    address: target.into(),
                    published: true,
                    queued: false,
                    state: NeighborState::Reachable {
                        mac: target_mac,
                        expires,
                    },
                });
                Ok(Receive::NeighborLearned)
            }
        }
    }
    pub(super) fn duplicate_ipv6(&mut self, at: usize) {
        self.retire_echo6(at);
        let i = self.interface_mut(at);
        i.ipv6.as_mut().expect("configured IPv6").state = AddressState6::Duplicate;
        i.router_discovery.solicitation =
            crate::network::ipv6::rs::RouterSolicitation6::Ready { accepted: 0 };
        let count = i.transmit.len();
        for _ in 0..count {
            let packet = i.transmit.pop().expect("bounded queue");
            if matches!(
                wire::network_payload(i.config.link, packet.as_bytes()),
                Ok(wire::NetworkPayload::Ipv6(_))
            ) {
                i.stats.tx_discarded = i.stats.tx_discarded.saturating_add(1);
            } else {
                assert!(i.transmit.push(packet).is_ok());
            }
        }
        for n in &mut i.neighbors {
            if n.is_some_and(|n| matches!(n.address, NeighborAddress::Ipv6(_))) {
                *n = None;
            }
        }
    }
}
pub(super) fn solicitation_target(bytes: &[u8]) -> Option<(Ipv6, Ipv6)> {
    let ethernet = wire::ethernet(bytes).ok()?;
    if ethernet.protocol != 0x86dd {
        return None;
    }
    let ip = wire6::packet(ethernet.data).ok()?;
    match nd::parse(&ip, ethernet.source).ok()? {
        Message::Solicitation { target, .. } => Some((ip.source, target)),
        _ => None,
    }
}
pub(super) fn committed(i: &mut Interface, bytes: &[u8]) {
    let Some((source, target)) = solicitation_target(bytes) else {
        return;
    };
    if source == Ipv6::UNSPECIFIED {
        let submitted = |a: &mut Address6| {
            if a.config.address == target && a.state == AddressState6::ProbeQueued {
                a.state = AddressState6::ProbeSubmitted;
            }
        };
        if let Some(a) = &mut i.ipv6 {
            submitted(a);
        }
        if let crate::network::ipv6::addressing::Slot::Live(c) = &mut i.addressing.slot {
            submitted(&mut c.address);
        }
    } else {
        for n in i.neighbors.iter_mut().flatten() {
            if n.address != target || !n.queued {
                continue;
            }
            if let NeighborState::Incomplete6 { resolution, .. } = &mut n.state {
                resolution.accepted().expect("original queued multicast NS");
                n.published = true;
                n.queued = false;
            } else if let NeighborState::Nud6 { reachable, .. } = &mut n.state {
                reachable.accepted().expect("original queued unicast NS");
                n.published = true;
                n.queued = false;
            } else if matches!(n.state, NeighborState::Pending { .. }) {
                n.published = true;
                n.queued = false;
            }
        }
    }
}
pub(super) fn discarded(i: &mut Interface, bytes: &[u8]) {
    let Some((source, target)) = solicitation_target(bytes) else {
        return;
    };
    if source == Ipv6::UNSPECIFIED {
        let discarded = |a: &mut Address6| {
            if a.config.address == target && a.state == AddressState6::ProbeQueued {
                a.state = AddressState6::ProbeNeeded { not_before: 0 };
            }
        };
        if let Some(a) = &mut i.ipv6 {
            discarded(a);
        }
        if let crate::network::ipv6::addressing::Slot::Live(c) = &mut i.addressing.slot {
            discarded(&mut c.address);
        }
    } else {
        for n in &mut i.neighbors {
            if let Some(entry) = n {
                if entry.address == target && entry.queued {
                    if let NeighborState::Incomplete6 { resolution, .. } = &mut entry.state {
                        resolution.discarded().expect("queued multicast NS purge");
                        entry.queued = false;
                    } else if let NeighborState::Nud6 { reachable, .. } = &mut entry.state {
                        reachable.discarded().expect("queued unicast NS purge");
                        entry.queued = false;
                    } else if entry.published {
                        entry.queued = false;
                    } else {
                        *n = None;
                    }
                }
            }
        }
    }
}
