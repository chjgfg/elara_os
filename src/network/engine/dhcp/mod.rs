use super::*;
use crate::network::dhcp::{
    self, CandidateCheck, Client, Event, Failure, Kind, Lease, Loss, Phase, Progress, Status, Tx,
    ZERO,
};

impl Network {
    /// Trusted-core management entry, not a user capability or a host service.
    /// Enabling DHCP never changes a static address implicitly.
    pub fn start_dhcp(
        &mut self,
        id: InterfaceId,
        config: dhcp::Config,
        now: u64,
    ) -> Result<(), Error> {
        let at = self.interface_index(id)?;
        let i = self.interface(at);
        if matches!(
            i.ipv4_configuration,
            Configuration::Manual { .. } | Configuration::PendingManual { .. }
        ) || !matches!(i.config.link, Link::Ethernet(_))
            || i.config.mtu < 576
            || i.config.address != ZERO
        {
            return Err(Error::InvalidConfig);
        }
        if i.dhcp().is_some()
            || self.sockets.iter().flatten().any(|s| {
                s.interface == id && s.family == AddressFamily::Ipv4 && s.port == dhcp::CLIENT_PORT
            })
        {
            return Err(Error::AddressInUse);
        }
        let client = Client::new(config, now)?;
        self.time(now)?;
        self.interface_mut(at).ipv4_configuration = Configuration::Dhcp(client);
        Ok(())
    }
    pub fn dhcp_status(&self, id: InterfaceId) -> Result<Status, Error> {
        Ok(self
            .interface(self.interface_index(id)?)
            .dhcp()
            .map_or(Status::Disabled, |client| Status::Active(client.state)))
    }
    /// Reconfirm an untrusted saved address through ordinary DORA and ARP.
    /// Old lease times, routes and DNS are never installed from disk.
    pub fn start_dhcp_preferred(
        &mut self,
        id: InterfaceId,
        config: dhcp::Config,
        preferred: Ipv4,
        now: u64,
    ) -> Result<(), Error> {
        if !preferred.unicast() || preferred.0[0] == 127 {
            return Err(Error::InvalidConfig);
        }
        self.start_dhcp(id, config, now)?;
        let at = self.interface_index(id)?;
        self.interface_mut(at)
            .dhcp_mut()
            .expect("started DHCP client")
            .preferred = Some(preferred);
        Ok(())
    }
    /// Revokes DHCP-owned IPv4 traffic/handles and its route, retaining IPv6.
    /// Already accepted backend copies remain subject to backend completion.
    pub fn stop_dhcp(&mut self, id: InterfaceId, now: u64) -> Result<(), Error> {
        let at = self.interface_index(id)?;
        self.time(now)?;
        if self.interface(at).dhcp().is_none() {
            return Ok(());
        }
        self.lose_dhcp(at, id, Loss::Stopped, now);
        self.interface_mut(at).ipv4_configuration = Configuration::Unmanaged;
        Ok(())
    }
    pub fn poll_dhcp(&mut self, id: InterfaceId, now: u64) -> Result<Progress, Error> {
        let at = self.interface_index(id)?;
        self.time(now)?;
        if !self.interface(at).up {
            return Err(Error::LinkDown);
        }
        for _ in 0..4 {
            let mut client = self.interface(at).dhcp().ok_or(Error::InvalidConfig)?;
            let phase = client.state.phase;
            if let Tx::Submitted(kind) = client.tx {
                // Untimed TX APIs cannot anchor a wait to their old enqueue
                // timestamp. Start conservatively on the next supplied clock.
                let wait = match kind {
                    Kind::Probe => client.config.probe_wait_ms,
                    Kind::Decline => client.config.decline_wait_ms,
                    _ => client.config.retry_ms,
                };
                if let Some(until) = now.checked_add(wait) {
                    client.tx = Tx::Idle;
                    client.state.next_at = until;
                    if kind == Kind::Decline {
                        client.state.phase = Phase::Backoff;
                    }
                } else {
                    client.fail(Failure::ClockExhausted);
                }
                self.interface_mut(at).ipv4_configuration = Configuration::Dhcp(client);
                continue;
            }
            if let Some(failure) = client.state.failure {
                return Ok(Progress::Failed(failure));
            }
            if phase == Phase::Bound {
                let lease = client.state.lease.expect("bound DHCP lease");
                if now < lease.renew_at {
                    return Ok(Progress::Bound(lease));
                }
                self.purge_dhcp(at);
                if let Some(xid) = client.state.transaction_id.checked_add(1) {
                    client.state.transaction_id = xid;
                    client.phase(Phase::Renewing, now);
                } else {
                    client.fail(Failure::IdentityExhausted);
                }
                self.interface_mut(at).ipv4_configuration = Configuration::Dhcp(client);
                continue;
            }
            if phase == Phase::Renewing
                && client
                    .state
                    .lease
                    .is_some_and(|lease| now >= lease.rebind_at)
            {
                self.purge_dhcp(at);
                client.phase(Phase::Rebinding, now);
                self.interface_mut(at).ipv4_configuration = Configuration::Dhcp(client);
                continue;
            }
            if phase == Phase::ApplyBlocked
                || (phase == Phase::Probing
                    && client.state.transmissions != 0
                    && now >= client.state.next_at)
            {
                let lease = client.state.candidate.expect("acknowledged DHCP candidate");
                if phase == Phase::Probing {
                    // The probe was accepted and its complete wait elapsed.
                    // Resource failure must retain both this proof and the
                    // candidate conflict monitor until application or discard.
                    client.candidate_check = CandidateCheck::ProbeComplete;
                    self.interface_mut(at).ipv4_configuration = Configuration::Dhcp(client);
                }
                return match self.apply_dhcp(at, id, lease) {
                    Ok(()) => Ok(Progress::Bound(lease)),
                    Err(error) => {
                        self.interface_mut(at)
                            .dhcp_mut()
                            .expect("DHCP client")
                            .state
                            .phase = Phase::ApplyBlocked;
                        Ok(Progress::ApplyBlocked(error))
                    }
                };
            }
            if let Tx::Queued(_) = client.tx {
                return Ok(Progress::AwaitingBackend { phase });
            }
            if now < client.state.next_at {
                return Ok(Progress::Waiting {
                    phase,
                    until: client.state.next_at,
                });
            }
            if phase == Phase::Backoff {
                self.purge_dhcp(at);
                client.restart(now);
                self.interface_mut(at).ipv4_configuration = Configuration::Dhcp(client);
                continue;
            }
            if client.state.transmissions >= client.config.max_attempts {
                if let Some(lease) = client.state.lease {
                    let until = if phase == Phase::Renewing {
                        lease.rebind_at
                    } else {
                        lease.expires_at
                    };
                    return Ok(Progress::Waiting { phase, until });
                }
                client.fail(Failure::AttemptsExhausted);
                self.interface_mut(at).ipv4_configuration = Configuration::Dhcp(client);
                return Ok(Progress::Failed(Failure::AttemptsExhausted));
            }
            let kind = match phase {
                Phase::Selecting => Kind::Discover,
                Phase::Requesting => Kind::Request,
                Phase::Probing => Kind::Probe,
                Phase::Renewing => Kind::Renew,
                Phase::Rebinding => Kind::Rebind,
                Phase::Declining => Kind::Decline,
                _ => return Err(Error::InvalidConfig),
            };
            let Link::Ethernet(mac) = self.interface(at).config.link else {
                return Err(Error::InvalidConfig);
            };
            if kind == Kind::Probe {
                self.enqueue(
                    at,
                    wire::arp_packet(
                        1,
                        mac,
                        ZERO,
                        Mac([0; 6]),
                        client
                            .state
                            .candidate
                            .expect("DHCP probe candidate")
                            .address,
                    ),
                )?;
            } else {
                let packet = dhcp::wire::request(client, mac, kind);
                if kind == Kind::Renew {
                    match self.send_ip(
                        at,
                        client.state.lease.expect("renewing lease").server,
                        packet,
                        now,
                    )? {
                        SendOutcome::Queued { .. } => {}
                        SendOutcome::Resolving {
                            next_hop,
                            retry_at,
                            probes_sent,
                        } => {
                            return Ok(Progress::Resolving {
                                next_hop,
                                retry_at,
                                probes_sent,
                            })
                        }
                    }
                } else {
                    self.enqueue(at, wire::wrap_ethernet(packet, mac, Mac::BROADCAST))?;
                }
            }
            self.interface_mut(at).dhcp_mut().expect("DHCP client").tx = Tx::Queued(kind);
            return Ok(Progress::Queued { phase });
        }
        Err(Error::WouldBlock)
    }
    pub(super) fn expire_dhcp(&mut self, now: u64) {
        for at in 0..INTERFACES {
            let Some(i) = &self.interfaces[at] else {
                continue;
            };
            let Some(client) = i.dhcp() else {
                continue;
            };
            if client.state.lease.is_some_and(|l| now >= l.expires_at)
                || client.state.candidate.is_some_and(|l| now >= l.expires_at)
            {
                let id = InterfaceId {
                    instance: self.instance,
                    slot: at,
                    generation: self.interface_generations[at],
                };
                self.lose_dhcp(at, id, Loss::Expired, now);
            }
        }
    }
    pub(super) fn lose_dhcp(&mut self, at: usize, id: InterfaceId, reason: Loss, now: u64) {
        let mut client = self.interface(at).dhcp().expect("DHCP loss has a client");
        self.clear_ipv4(at, id, true);
        if let Some(slot) = client.route {
            self.routes[slot] = None;
        }
        let i = self.interface_mut(at);
        // Revocation has its own identity: IPv6 shares the TCP transport epoch.
        // Exhaustion is permanent for new TCP4 bindings, never a wrapped epoch.
        i.tcp_ipv4_generation = i.tcp_ipv4_generation.and_then(|value| value.checked_add(1));
        i.tcp_ipv4_retired = false;
        // A suspended pool still owns this epoch. A new DHCP client or a
        // same-address lease must not make its lost IPv4 binding usable again.
        if i.tcp_epoch != 0 {
            i.tcp_ipv4_lost = true;
        }
        i.config.address = ZERO;
        i.config.prefix = 0;
        client.route = None;
        client.state.lease = None;
        client.state.candidate = None;
        client.candidate_check = CandidateCheck::None;
        client.offered = None;
        client.state.last_loss = Some(reason);
        client.phase(Phase::Backoff, now);
        if let Some(until) = now.checked_add(client.config.retry_ms) {
            client.state.next_at = until;
        } else {
            client.fail(Failure::ClockExhausted);
        }
        self.interface_mut(at).ipv4_configuration = Configuration::Dhcp(client);
    }
    fn apply_dhcp(&mut self, at: usize, id: InterfaceId, lease: Lease) -> Result<(), Error> {
        let mut client = self
            .interface(at)
            .dhcp()
            .expect("DHCP application has a client");
        let current = self.interface(at).config;
        let Link::Ethernet(mac) = current.link else {
            return Err(Error::InvalidConfig);
        };
        let config = InterfaceConfig::ethernet(mac, lease.address, lease.prefix, current.mtu)?;
        let changed = current.address != config.address || current.prefix != config.prefix;
        if client.state.candidate != Some(lease)
            || !match client.candidate_check {
                CandidateCheck::UnchangedConfiguration => !changed,
                CandidateCheck::ProbeComplete => true,
                CandidateCheck::None | CandidateCheck::ProbeNeeded => false,
            }
        {
            return Err(Error::WouldBlock);
        }
        if changed
            && self.interface(at).tcp_active
            && !(self.interface(at).tcp_ipv4_lost && self.interface(at).tcp_ipv4_retired)
        {
            return Err(Error::TransportInUse);
        }
        if self.interfaces.iter().enumerate().any(|(slot, i)| {
            slot != at
                && i.as_ref()
                    .is_some_and(|i| i.config.address == lease.address)
        }) {
            return Err(Error::AddressInUse);
        }
        // A static route remains caller-owned. Do not silently invalidate its
        // gateway, steal an identical route, or delete it during later expiry.
        if self.routes.iter().enumerate().any(|(slot, r)| {
            Some(slot) != client.route
                && r.is_some_and(|r| {
                    r.interface == id
                        && r.gateway.is_some_and(|ip| {
                            !config.host(ip)
                                || ip == config.address
                                || !config.address.contains(ip, config.prefix)
                        })
                })
        }) {
            return Err(Error::InvalidRoute);
        }
        let route = lease.router.map(|gateway| Route {
            interface: id,
            network: ZERO,
            prefix: 0,
            gateway: Some(gateway),
            metric: client.config.route_metric,
        });
        if route.is_some()
            && self
                .routes
                .iter()
                .enumerate()
                .any(|(slot, r)| Some(slot) != client.route && *r == route)
        {
            return Err(Error::AddressInUse);
        }
        let new_slot = if route.is_some() {
            Some(
                client
                    .route
                    .or_else(|| self.routes.iter().position(Option::is_none))
                    .ok_or(Error::RouteFull)?,
            )
        } else {
            None
        };
        let route_changed = client.route.and_then(|slot| self.routes[slot]) != route;
        // Every possible failure above precedes the first visible mutation.
        if changed || route_changed {
            self.clear_ipv4(at, id, changed);
        } else {
            self.purge_dhcp(at);
        }
        if let Some(old) = client.route {
            self.routes[old] = None;
        }
        if let Some(slot) = new_slot {
            self.routes[slot] = route;
        }
        let interface = self.interface_mut(at);
        interface.config = config;
        if interface.tcp_active && interface.tcp_ipv4_lost && interface.tcp_ipv4_retired {
            // Only the same active pool proved every old IPv4 descriptor and
            // staged frame retired. Old per-entry binding generations stay old.
            interface.tcp_ipv4_lost = false;
            interface.tcp_ipv4_retired = false;
        }
        client.route = new_slot;
        client.state.lease = Some(lease);
        client.state.candidate = None;
        client.candidate_check = CandidateCheck::None;
        client.offered = None;
        client.phase(Phase::Bound, lease.renew_at);
        self.interface_mut(at).ipv4_configuration = Configuration::Dhcp(client);
        Ok(())
    }
    pub(super) fn clear_ipv4(&mut self, at: usize, id: InterfaceId, revoke_sockets: bool) {
        self.sent_history.revoke(id, |_| true, false);
        self.revoke_deferred(id, icmp::ErrorRevocation::Ipv4Reconfigured);
        self.revoke_errors(at);
        self.reassembly.clear(id, None);
        if revoke_sockets {
            for socket in &mut self.sockets {
                if socket
                    .as_ref()
                    .is_some_and(|s| s.interface == id && s.family == AddressFamily::Ipv4)
                {
                    *socket = None;
                }
            }
        }
        let i = self.interface_mut(at);
        i.echoes.clear();
        for neighbor in &mut i.neighbors {
            if neighbor.is_some_and(|n| matches!(n.address, NeighborAddress::Ipv4(_))) {
                *neighbor = None;
            }
        }
        for _ in 0..i.transmit.len() {
            let packet = i.transmit.pop().expect("bounded TX queue");
            let keep = matches!(
                wire::network_payload(i.config.link, packet.as_bytes()),
                Ok(wire::NetworkPayload::Ipv6(_))
            );
            if keep {
                assert!(i.transmit.push(packet).is_ok(), "vacated TX slot");
            } else {
                let (frames, _) = packet.cost(i.config.link, i.config.mtu);
                i.stats.tx_discarded = i.stats.tx_discarded.saturating_add(frames as u64);
            }
        }
        for _ in 0..i.tcp_receive.len() {
            let packet = i.tcp_receive.pop().expect("bounded TCP RX queue");
            if packet.as_bytes().first().is_some_and(|v| v >> 4 == 6) {
                assert!(i.tcp_receive.push(packet).is_ok(), "vacated TCP RX slot");
            }
        }
    }
    fn purge_dhcp(&mut self, at: usize) {
        let i = self.interface_mut(at);
        let Some(client) = i.dhcp() else {
            return;
        };
        for _ in 0..i.transmit.len() {
            let packet = i.transmit.pop().expect("bounded TX queue");
            if matches_tx(client, packet.as_bytes()) {
                let (frames, _) = packet.cost(i.config.link, i.config.mtu);
                i.stats.tx_discarded = i.stats.tx_discarded.saturating_add(frames as u64);
            } else {
                assert!(i.transmit.push(packet).is_ok(), "vacated TX slot");
            }
        }
        i.dhcp_mut().expect("DHCP client").tx = Tx::Idle;
    }
    pub(super) fn receive_dhcp(
        &mut self,
        at: usize,
        id: InterfaceId,
        bytes: &[u8],
        now: u64,
    ) -> Result<Receive, Error> {
        let mut client = self.interface(at).dhcp().ok_or(Error::InvalidConfig)?;
        let config = self.interface(at).config;
        let Link::Ethernet(mac) = config.link else {
            return Err(Error::InvalidConfig);
        };
        if bytes.len() > config.mtu {
            return Err(PacketError::Oversize.into());
        }
        let reply = dhcp::wire::parse(bytes, mac, client, config.address)?;
        let bad = Error::Packet(PacketError::Dhcp);
        if client.state.transmissions == 0 {
            return Err(bad);
        }
        match (client.state.phase, reply.message) {
            (Phase::Selecting, 2) => {
                // Offers do not configure anything. ACK must repeat the selected
                // address and server and carry a complete, validated lease.
                if !reply.address.unicast() || reply.address.0[0] == 127 {
                    return Err(bad);
                }
                self.purge_dhcp(at);
                client.offered = Some((reply.address, reply.server));
                client.phase(Phase::Requesting, now);
                self.interface_mut(at).ipv4_configuration = Configuration::Dhcp(client);
                Ok(Receive::Dhcp(Event::OfferAccepted))
            }
            (Phase::Requesting | Phase::Renewing | Phase::Rebinding, 5 | 6) => {
                let expected = if client.state.phase == Phase::Requesting {
                    client.offered.ok_or(bad)?.1
                } else {
                    client.state.lease.ok_or(bad)?.server
                };
                if client.state.phase != Phase::Rebinding && reply.server != expected {
                    return Err(bad);
                }
                if reply.message == 6 {
                    self.lose_dhcp(at, id, Loss::NegativeAcknowledgement, now);
                    return Ok(Receive::Dhcp(Event::LeaseLost(
                        Loss::NegativeAcknowledgement,
                    )));
                }
                if client.state.phase == Phase::Requesting
                    && client.offered.ok_or(bad)?.0 != reply.address
                {
                    return Err(bad);
                }
                let lease = reply.lease(mac, config.mtu, now)?;
                self.purge_dhcp(at);
                client.state.candidate = Some(lease);
                let same = lease.address == config.address && lease.prefix == config.prefix;
                client.candidate_check = if same {
                    CandidateCheck::UnchangedConfiguration
                } else {
                    CandidateCheck::ProbeNeeded
                };
                client.phase(
                    if same {
                        Phase::ApplyBlocked
                    } else {
                        Phase::Probing
                    },
                    now,
                );
                self.interface_mut(at).ipv4_configuration = Configuration::Dhcp(client);
                if same && self.apply_dhcp(at, id, lease).is_ok() {
                    Ok(Receive::Dhcp(Event::Renewed))
                } else {
                    Ok(Receive::Dhcp(Event::LeaseAcknowledged))
                }
            }
            _ => Err(bad),
        }
    }
    pub(super) fn dhcp_arp_conflict(
        &mut self,
        at: usize,
        source: Mac,
        arp: &wire::Arp,
        now: u64,
    ) -> Result<bool, Error> {
        let Some(mut client) = self.interface(at).dhcp() else {
            return Ok(false);
        };
        if !matches!(client.state.phase, Phase::Probing | Phase::ApplyBlocked)
            || !client.candidate_check.monitors_conflicts()
        {
            return Ok(false);
        }
        let address = client
            .state
            .candidate
            .expect("DHCP probe candidate")
            .address;
        let Link::Ethernet(mac) = self.interface(at).config.link else {
            return Ok(false);
        };
        if arp.sender_mac != source || !source.unicast() {
            return Err(PacketError::Source.into());
        }
        if source == mac
            || !(arp.sender_ip == address
                || (arp.operation == 1 && arp.sender_ip == ZERO && arp.target_ip == address))
        {
            return Ok(false);
        }
        self.purge_dhcp(at);
        client.state.last_loss = Some(Loss::AddressConflict);
        client.phase(Phase::Declining, now);
        self.interface_mut(at).ipv4_configuration = Configuration::Dhcp(client);
        Ok(true)
    }
}
fn matches_tx(client: Client, bytes: &[u8]) -> bool {
    if dhcp::wire::is_control(bytes, client.state.transaction_id) {
        return true;
    }
    let Ok(frame) = wire::ethernet(bytes) else {
        return false;
    };
    if frame.protocol != 0x0806 {
        return false;
    }
    let Ok(arp) = wire::arp(frame.data) else {
        return false;
    };
    arp.operation == 1
        && arp.sender_ip == ZERO
        && client
            .state
            .candidate
            .is_some_and(|l| arp.target_ip == l.address)
}
pub(super) fn committed(i: &mut Interface, bytes: &[u8]) {
    let Some(client) = i.dhcp_mut() else {
        return;
    };
    if let Tx::Queued(kind) = client.tx {
        if matches_tx(*client, bytes) {
            client.tx = Tx::Submitted(kind);
            client.state.transmissions = client.state.transmissions.saturating_add(1);
        }
    }
}
pub(super) fn discarded(i: &mut Interface, bytes: &[u8]) {
    let Some(client) = i.dhcp_mut() else {
        return;
    };
    if matches_tx(*client, bytes) {
        client.tx = Tx::Idle;
    }
}
pub(super) fn link_down(i: &mut Interface) {
    if let Some(client) = i.dhcp_mut() {
        client.tx = Tx::Idle;
        if matches!(client.state.phase, Phase::Probing | Phase::ApplyBlocked)
            && client.candidate_check.monitors_conflicts()
        {
            // A different link may now hold the candidate. Re-establish actual
            // backend handoff and a full wait before any new configuration.
            client.candidate_check = CandidateCheck::ProbeNeeded;
            client.phase(Phase::Probing, 0);
        }
    }
}
