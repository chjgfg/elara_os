//! Learned IPv6 routing shares the original frame queue and neighbor cache.
use super::*;
use crate::network::ipv6::{
    addressing::PrefixRefresh,
    ra::{self, Route6, RouterDiscovery6},
    wire as wire6,
};
use core::matches;

impl Network {
    /// Owner exit is not allowed to wait for link-up, a timer or another
    /// admission. Link-down already drains the queue but preserves policies.
    /// Withdraw both policies at the last processed instant, retaining the
    /// static link-local address, NUD mode and address generation counter.
    pub fn withdraw_ipv6_autoconfiguration(&mut self, id: InterfaceId) -> Result<(), Error> {
        use crate::network::ipv6::addressing::{SlaacPolicy6, SlaacRetirement6};
        let at = self.interface_index(id)?;
        let i = self.interface_mut(at);
        let control = i.ipv6.as_mut().ok_or(Error::InvalidConfig)?;
        if !control.config.address().link_local() || control.config.gateway().is_some() {
            return Err(Error::InvalidConfig);
        }
        // A queued probe has not been accepted. Do not leave that frame
        // eligible for transmission after the driving service disappears.
        if control.state == crate::network::AddressState6::ProbeQueued {
            control.state = crate::network::AddressState6::ProbeNeeded { not_before: 0 };
        }
        i.addressing.retire(SlaacRetirement6::PolicyChanged);
        i.addressing.policy = SlaacPolicy6::Disabled;
        i.router_discovery.enabled = false;
        i.router_discovery.clear();
        // Only the autonomous slot could use learned global routes here.
        // Keep unrelated link-local traffic and the original FIFO positions.
        self.purge_slaac_transmit(at);
        Ok(())
    }

    /// Explicit kernel policy on an existing static Ethernet address. Disabling
    /// removes learned routes and conservatively retires queued IPv6 data.
    pub fn set_ipv6_router_discovery(
        &mut self,
        id: InterfaceId,
        enabled: bool,
        now: u64,
    ) -> Result<usize, Error> {
        let at = self.interface_index(id)?;
        let i = self.interface(at);
        if !matches!(i.config.link, Link::Ethernet(_)) || i.ipv6.is_none() {
            return Err(Error::InvalidConfig);
        }
        if !i.up {
            return Err(Error::LinkDown);
        }
        self.time(now)?;
        let changed = self.interface(at).router_discovery.enabled != enabled;
        let state = &mut self.interface_mut(at).router_discovery;
        state.enabled = enabled;
        if changed {
            state.clear();
        }
        if !enabled {
            self.interface_mut(at).addressing.retire(
                crate::network::ipv6::addressing::SlaacRetirement6::RouterDiscoveryDisabled,
            );
        }
        let retired = self.purge_address_bindings6(at);
        Ok(retired + self.purge_ra_transmit(at, !enabled && changed)?)
    }
    pub fn ipv6_router_discovery(&self, id: InterfaceId) -> Result<RouterDiscovery6, Error> {
        Ok(self
            .interface(self.interface_index(id)?)
            .router_discovery
            .status(self.now))
    }
    /// No clock source or worker is created. Maintenance preserves all surviving
    /// FIFO positions; expiry never happens between candidate lookup and commit.
    pub fn poll_ipv6_router_discovery(
        &mut self,
        id: InterfaceId,
        now: u64,
    ) -> Result<usize, Error> {
        let at = self.interface_index(id)?;
        if !self.interface(at).up {
            return Err(Error::LinkDown);
        }
        self.time(now)?;
        self.interface_mut(at).router_discovery.expire(now);
        self.purge_ra_transmit(at, false)
    }
    pub fn ipv6_route(&self, id: InterfaceId, destination: Ipv6) -> Result<Route6, Error> {
        let at = self.interface_index(id)?;
        if !self.interface(at).up {
            return Err(Error::LinkDown);
        }
        if !destination.unicast() {
            return Err(Error::InvalidEndpoint);
        }
        let i = self.interface(at);
        let mut config = i.ipv6.ok_or(Error::InvalidConfig)?.config;
        if config.address.link_local() && !destination.link_local() {
            let Ok(source) = self.select_ipv6_source(id, destination) else {
                return Ok(Route6::Unavailable);
            };
            config = self.address_binding6(source)?;
        }
        Ok(i.router_discovery.route(config, destination, self.now))
    }
    pub(super) fn receive_router_advertisement(
        &mut self,
        at: usize,
        ip: &wire6::Packet<'_>,
        source: Mac,
        now: u64,
    ) -> Result<Receive, Error> {
        let i = self.interface(at);
        let Link::Ethernet(mac) = i.config.link else {
            return Err(PacketError::Source.into());
        };
        let a = i.ipv6.ok_or(Error::InvalidConfig)?;
        let advertisement = ra::parse(ip, source)?;
        if ip.source == a.config.address {
            return Err(PacketError::Source.into());
        }
        if source == mac
            || (ip.destination != Ipv6::ALL_NODES
                && ip.destination != a.config.address
                && self.data_address6(at, ip.destination).is_err())
        {
            return Ok(Receive::Ignored(Ignore::NotForUs));
        }
        let addressing = self.prepare_slaac_advertisement(at, &advertisement, now)?;
        let neighbor_detection6 = match i.neighbor_detection6 {
            crate::network::ipv6::nud::Mode::ResolutionOnly => i.neighbor_detection6,
            crate::network::ipv6::nud::Mode::Detect(timers) => {
                let (base, retransmit) = advertisement.neighbor_timers();
                crate::network::ipv6::nud::Mode::Detect(timers.advertised(base, retransmit)?)
            }
        };
        let source_mac = advertisement.source_mac;
        let updated = i.router_discovery.apply(advertisement, now)?;
        self.interface_mut(at).router_discovery = updated;
        self.interface_mut(at).addressing = addressing;
        self.interface_mut(at).neighbor_detection6 = neighbor_detection6;
        let i = self.interface_mut(at);
        let state = &mut i.router_discovery;
        // apply() has expired old routers and processed withdrawals. Prefixes
        // alone are not a default route (RFC 7559 §2.1).
        if state.has_router() {
            // A router-only advertisement cannot answer a refresh that
            // has not left the NIC. A new candidate already cleared it.
            if i.addressing.refresh != PrefixRefresh::Soliciting {
                state.stop_soliciting();
            } else if state.solicitation.accepted() != 0 {
                i.addressing.refresh = PrefixRefresh::Idle;
                state.stop_soliciting();
            }
        } else {
            i.addressing.refresh = PrefixRefresh::Idle;
        }
        self.observe_neighbor6(
            at,
            ip.source,
            super::ipv6_nud::Observation6::Router(source_mac),
        )?;
        self.purge_ra_transmit(at, false)?;
        Ok(Receive::RouterAdvertisement)
    }
    /// Recheck at the final original handoff, after its explicit now update.
    /// Reading candidates does not mutate state or grant a route lease.
    pub(super) fn validate_ra_transmit(&self, at: usize, frame: &Frame) -> Result<(), Error> {
        self.validate_address_transmit6(at, frame)?;
        self.validate_slaac_transmit(at, frame)?;
        self.validate_rs_transmit(at, frame)?;
        self.validate_nud_transmit(at, frame)?;
        let i = self.interface(at);
        if !i.router_discovery.enabled {
            return Ok(());
        }
        let Some((packet, ethernet)) = data_frame(i, frame)? else {
            return Ok(());
        };
        let hop = self.ipv6_next_hop_from(at, packet.source, packet.destination)?;
        let Link::Ethernet(mac) = i.config.link else {
            return Err(Error::InvalidConfig);
        };
        if self.data_address6(at, hop).is_ok() {
            return if ethernet.destination == mac {
                Ok(())
            } else {
                Err(Error::NoRoute)
            };
        }
        if i.neighbors.iter().flatten().any(|n| {
            n.address == hop
                && match n.state {
                    NeighborState::Reachable { mac, expires } => {
                        self.now < expires && mac == ethernet.destination
                    }
                    NeighborState::Nud6 { reachable, .. } => {
                        reachable.state() != crate::network::ipv6::nud::State::Failed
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
    fn purge_ra_transmit(&mut self, at: usize, force: bool) -> Result<usize, Error> {
        let count = self.interface(at).transmit.len();
        let mut purged = 0;
        let mut position = 0;
        for _ in 0..count {
            let i = self.interface(at);
            let original = i.transmit.get(position).expect("bounded original queue");
            let discard = self.validate_rs_transmit(at, original).is_err()
                || self.validate_slaac_transmit(at, original).is_err()
                || if force {
                    data_frame(i, original)?.is_some()
                } else {
                    self.validate_ra_transmit(at, original).is_err()
                };
            if discard {
                let i = self.interface_mut(at);
                let original = i.transmit.remove(position).expect("selected invalid frame");
                super::ipv6_nd::discarded(i, original.as_bytes());
                super::ipv6_rs::discarded(i, original.as_bytes());
                let (frames, _) = original.cost(i.config.link, i.config.mtu);
                i.stats.tx_discarded = i.stats.tx_discarded.saturating_add(frames as u64);
                purged += 1;
            } else {
                position += 1;
            }
        }
        Ok(purged)
    }
}
fn data_frame<'a>(
    i: &Interface,
    frame: &'a Frame,
) -> Result<Option<(wire6::Packet<'a>, wire::Ethernet<'a>)>, Error> {
    if !matches!(i.config.link, Link::Ethernet(_)) {
        return Ok(None);
    }
    let ethernet = wire::ethernet(frame.as_bytes())?;
    if ethernet.protocol != 0x86dd {
        return Ok(None);
    }
    let ip = wire6::packet(ethernet.data)?;
    if !(matches!(ip.protocol, 6 | 17)
        || ip.protocol == 58 && matches!(ip.data.first(), Some(128 | 129)))
    {
        return Ok(None);
    }
    Ok(Some((ip, ethernet)))
}

#[cfg(test)]
mod tests;
