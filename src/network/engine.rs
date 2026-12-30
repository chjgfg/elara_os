use super::{
    filter::{self, Action, Direction, FilterStats, Policy},
    fragment::{self, Assembly, Outbound, Reassembly, ReassemblyStats},
    history::IcmpNotification,
    icmp::{
        self, ErrorReply, ErrorSuppression, ExpiryReport, FragmentExpiry, IcmpErrorKind, IcmpStats,
        UnverifiedIcmpError,
    },
    queue::Queue,
    types::*,
    wire,
};
use core::{
    matches,
    sync::atomic::{AtomicU64, Ordering},
};
mod deferred;
mod dhcp;
mod echo6;
mod egress;
mod history;
mod ingress;
mod ipv4_tcp;
mod ipv6;
mod ipv6_addressing;
mod ipv6_nd;
mod ipv6_nud;
pub use ipv6_nud::{NeighborMaintenance6, NeighborPoll6, NeighborSnapshot6};
mod ipv6_ra;
mod ipv6_rs;
mod ipv6_tcp;
mod manual_config;
use manual_config::Configuration;
mod query;
pub use query::InterfaceSnapshot;
mod selection;
mod tcp_lifecycle;
use super::{ipv6::nd::Address6, Ipv6};
static INSTANCES: AtomicU64 = AtomicU64::new(1);
#[derive(Clone, Copy)]
enum NeighborUse6 {
    Passive,
    Demand,
}
#[derive(Clone, Copy)]
enum NeighborState {
    Incomplete6 {
        resolution: super::ipv6::nud::Resolution,
        source: super::ipv6::addressing::AddressId6,
        router: bool,
    },
    Nud6 {
        reachable: super::ipv6::nud::Reachability,
        router: bool,
        usage: NeighborUse6,
    },
    Pending {
        attempts: u8,
        retry_at: u64,
        expires: u64,
    },
    Reachable {
        mac: Mac,
        expires: u64,
    },
}
#[derive(Clone, Copy)]
enum NeighborAddress {
    Ipv4(Ipv4),
    Ipv6(Ipv6),
}
impl From<Ipv4> for NeighborAddress {
    fn from(v: Ipv4) -> Self {
        Self::Ipv4(v)
    }
}
impl From<Ipv6> for NeighborAddress {
    fn from(v: Ipv6) -> Self {
        Self::Ipv6(v)
    }
}
impl PartialEq<Ipv4> for NeighborAddress {
    fn eq(&self, rhs: &Ipv4) -> bool {
        matches!(self, Self::Ipv4(v) if v == rhs)
    }
}
impl PartialEq<Ipv6> for NeighborAddress {
    fn eq(&self, rhs: &Ipv6) -> bool {
        matches!(self, Self::Ipv6(v) if v == rhs)
    }
}
impl PartialEq for NeighborAddress {
    fn eq(&self, rhs: &Self) -> bool {
        match rhs {
            Self::Ipv4(v) => self == v,
            Self::Ipv6(v) => self == v,
        }
    }
}
#[derive(Clone, Copy)]
struct Neighbor {
    address: NeighborAddress,
    published: bool,
    queued: bool,
    state: NeighborState,
}
struct Interface {
    neighbor_detection6: super::ipv6::nud::Mode,
    ipv4_configuration: Configuration,
    ipv6: Option<Address6>,
    addressing: super::ipv6::addressing::State,
    router_discovery: super::ipv6::ra::State,
    errors: Queue<IcmpNotification, QUEUE_DEPTH>,
    tcp_active: bool,
    tcp_epoch: u64,
    tcp_ipv4_lost: bool,
    tcp_ipv4_generation: Option<u64>,
    tcp_ipv4_retired: bool,
    tcp_receive: Queue<Frame, QUEUE_DEPTH>,
    filter: Policy,
    filter_stats: FilterStats,
    config: InterfaceConfig,
    up: bool,
    transmit: Queue<Outbound, QUEUE_DEPTH>,
    echoes: Queue<Echo, QUEUE_DEPTH>,
    echoes6: Queue<super::echo6::Queued, QUEUE_DEPTH>,
    echo6_epoch: Option<u64>,
    neighbors: [Option<Neighbor>; NEIGHBORS],
    stats: InterfaceStats,
}
struct Socket {
    ipv6_address: Option<super::ipv6::addressing::AddressId6>,
    family: AddressFamily,
    interface: InterfaceId,
    port: u16,
    receive: Queue<Datagram, QUEUE_DEPTH>,
}
/// A caller-owned endpoint stack. No worker, clock source, host socket or hidden
/// runtime is created. It must be serialized by its eventual owning runtime.
pub struct Network {
    sent_history: super::history::History,
    pending_errors: [Option<icmp::PendingError>; icmp::DEFERRED_ERRORS],
    pending_error_generations: [u64; icmp::DEFERRED_ERRORS],
    pending_error_cursor: usize,
    error_limiter: icmp::Limiter,
    icmp_stats: IcmpStats,
    instance: u64,
    interfaces: [Option<Interface>; INTERFACES],
    interface_generations: [u64; INTERFACES],
    sockets: [Option<Socket>; SOCKETS],
    socket_generations: [u64; SOCKETS],
    routes: [Option<Route>; ROUTES],
    now: u64,
    reassembly: Reassembly,
}

struct UdpIngressBinding<'a> {
    socket: SocketId,
    local: Endpoint,
    peer: Endpoint,
    payload: &'a [u8],
}
impl Network {
    pub(crate) fn instance_id(&self) -> u64 {
        self.instance
    }
    pub fn new() -> Result<Self, Error> {
        let instance = INSTANCES
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::IdentityExhausted)?;
        Ok(Self {
            sent_history: super::history::History::new(),
            pending_errors: [None; icmp::DEFERRED_ERRORS],
            pending_error_generations: [0; icmp::DEFERRED_ERRORS],
            pending_error_cursor: 0,
            error_limiter: icmp::Limiter::new(),
            icmp_stats: IcmpStats::default(),
            instance,
            interfaces: [const { None }; INTERFACES],
            interface_generations: [0; INTERFACES],
            sockets: [const { None }; SOCKETS],
            socket_generations: [0; SOCKETS],
            routes: [None; ROUTES],
            now: 0,
            reassembly: Reassembly::new(),
        })
    }
    fn interface_index(&self, id: InterfaceId) -> Result<usize, Error> {
        if id.instance != self.instance
            || self.interface_generations.get(id.slot) != Some(&id.generation)
            || self
                .interfaces
                .get(id.slot)
                .and_then(Option::as_ref)
                .is_none()
        {
            return Err(Error::StaleInterface);
        }
        Ok(id.slot)
    }
    fn socket_index(&self, id: SocketId) -> Result<usize, Error> {
        if id.instance != self.instance
            || self.socket_generations.get(id.slot) != Some(&id.generation)
            || self.sockets.get(id.slot).and_then(Option::as_ref).is_none()
        {
            return Err(Error::StaleSocket);
        }
        if self.sockets[id.slot]
            .as_ref()
            .and_then(|s| s.ipv6_address)
            .is_some_and(|address| self.address_binding6(address).is_err())
        {
            return Err(Error::StaleSocket);
        }
        Ok(id.slot)
    }
    fn time(&mut self, now: u64) -> Result<(), Error> {
        if now < self.now {
            return Err(Error::ClockReversed);
        }
        self.now = now;
        self.expire_dhcp(now);
        for at in 0..self.interfaces.len() {
            if self.interfaces[at].is_some() {
                self.interface_mut(at).addressing.expire(now);
                self.purge_address_sockets6(at);
            }
        }
        Ok(())
    }
    fn interface(&self, at: usize) -> &Interface {
        self.interfaces[at].as_ref().expect("validated interface")
    }
    fn interface_mut(&mut self, at: usize) -> &mut Interface {
        self.interfaces[at].as_mut().expect("validated interface")
    }
    pub fn add_interface(&mut self, config: InterfaceConfig) -> Result<InterfaceId, Error> {
        if self.interfaces.iter().flatten().any(|i| {
            (config.address.unicast() && i.config.address == config.address)
                || (i.config.link == config.link && config.link != Link::Loopback)
        }) {
            return Err(Error::AddressInUse);
        }
        let at = self
            .interfaces
            .iter()
            .position(Option::is_none)
            .ok_or(Error::InterfaceFull)?;
        let generation = self.interface_generations[at]
            .checked_add(1)
            .ok_or(Error::IdentityExhausted)?;
        self.interfaces[at] = Some(Interface {
            ipv4_configuration: Configuration::Unmanaged,
            ipv6: None,
            addressing: super::ipv6::addressing::State::new(),
            router_discovery: super::ipv6::ra::State::new(),
            errors: Queue::new(),
            tcp_active: false,
            tcp_epoch: 0,
            tcp_ipv4_lost: false,
            tcp_ipv4_generation: Some(0),
            tcp_ipv4_retired: false,
            tcp_receive: Queue::new(),
            filter: Policy::new(Action::Allow, Action::Allow),
            filter_stats: FilterStats::default(),
            config,
            up: true,
            transmit: Queue::new(),
            echoes: Queue::new(),
            echoes6: Queue::new(),
            echo6_epoch: Some(1),
            neighbors: [None; NEIGHBORS],
            neighbor_detection6: super::ipv6::nud::Mode::ResolutionOnly,
            stats: InterfaceStats::default(),
        });
        self.interface_generations[at] = generation;
        Ok(InterfaceId {
            instance: self.instance,
            slot: at,
            generation,
        })
    }
    pub fn remove_interface(&mut self, id: InterfaceId) -> Result<(), Error> {
        let at = self.interface_index(id)?;
        self.sent_history.revoke(id, |_| true, false);
        self.revoke_deferred(id, icmp::ErrorRevocation::InterfaceRemoved);
        self.revoke_errors(at);
        self.reassembly.clear(id, None);
        for slot in &mut self.sockets {
            if slot.as_ref().is_some_and(|s| s.interface == id) {
                *slot = None;
            }
        }
        for route in &mut self.routes {
            if route.is_some_and(|r| r.interface == id) {
                *route = None;
            }
        }
        self.interfaces[at] = None;
        Ok(())
    }
    pub fn set_link(&mut self, id: InterfaceId, up: bool) -> Result<(), Error> {
        let at = self.interface_index(id)?;
        let was_up = self.interface(at).up;
        if !up && was_up {
            self.retire_echo6(at);
            self.sent_history.revoke(id, |_| true, false);
            self.revoke_deferred(id, icmp::ErrorRevocation::LinkDown);
            self.revoke_errors(at);
            self.reassembly.clear(id, None);
            if self
                .interface(at)
                .dhcp()
                .is_some_and(|client| client.state.lease.is_some())
            {
                self.lose_dhcp(at, id, crate::network::dhcp::Loss::LinkDown, self.now);
            } else {
                dhcp::link_down(self.interface_mut(at));
            }
        }
        let interface = self.interface_mut(at);
        if !up {
            while let Some(packet) = interface.transmit.pop() {
                let (frames, _) = packet.cost(interface.config.link, interface.config.mtu);
                interface.stats.tx_discarded =
                    interface.stats.tx_discarded.saturating_add(frames as u64);
            }
            interface.tcp_receive.clear();
            interface.neighbors.fill(None);
            interface.router_discovery.clear();
            interface
                .addressing
                .retire(super::ipv6::addressing::SlaacRetirement6::LinkCycle);
            if let Some(address) = &mut interface.ipv6 {
                address.state = super::AddressState6::ProbeNeeded { not_before: 0 };
            }
            for socket in self
                .sockets
                .iter_mut()
                .flatten()
                .filter(|s| s.interface == id && s.family == AddressFamily::Ipv6)
            {
                socket.receive.clear();
            }
        }
        self.interface_mut(at).up = up;
        Ok(())
    }
    pub fn config(&self, id: InterfaceId) -> Result<InterfaceConfig, Error> {
        Ok(self.interface(self.interface_index(id)?).config)
    }
    pub fn reassembly_stats(&self) -> ReassemblyStats {
        self.reassembly.stats()
    }
    /// Explicit maintenance for an idle caller; traffic cannot extend a record's
    /// first-fragment deadline. No timer or worker is created.
    pub fn expire_fragments(&mut self, now: u64) -> Result<ExpiryReport, Error> {
        self.time(now)?;
        Ok(self.expire_reassemblies(now))
    }
    pub fn icmp_stats(&self) -> IcmpStats {
        self.icmp_stats
    }
    pub fn receive_icmp_error(&mut self, id: InterfaceId) -> Result<UnverifiedIcmpError, Error> {
        Ok(self.receive_icmp_notification(id)?.error)
    }
    fn revoke_errors(&mut self, at: usize) {
        self.icmp_stats.notifications_revoked = self
            .icmp_stats
            .notifications_revoked
            .saturating_add(self.interface(at).errors.len() as u64);
        self.interface_mut(at).errors.clear();
    }
    fn expire_reassemblies(&mut self, now: u64) -> ExpiryReport {
        let mut report = ExpiryReport {
            expired: 0,
            entries: [FragmentExpiry::Idle; super::REASSEMBLIES],
        };
        for slot in 0..super::REASSEMBLIES {
            if let fragment::Expired::Removed { interface, quote } =
                self.reassembly.expire_at(slot, now)
            {
                let reply = match quote {
                    Ok(quote) => match self.interface_index(interface) {
                        Ok(at) => self.error_reply(
                            at,
                            IcmpErrorKind::TimeExceeded { reassembly: true },
                            &quote,
                        ),
                        Err(error) => {
                            let reply = ErrorReply::Failed(error);
                            self.icmp_stats.record(reply);
                            reply
                        }
                    },
                    Err(reason) => {
                        let reply = ErrorReply::Suppressed(reason);
                        self.icmp_stats.record(reply);
                        reply
                    }
                };
                report.entries[slot] = FragmentExpiry::Removed { interface, reply };
                report.expired += 1;
            }
        }
        report
    }
    fn error_reply(&mut self, at: usize, kind: IcmpErrorKind, quote: &[u8]) -> ErrorReply {
        let attempt = self.try_error_reply(at, kind, quote);
        let result = match attempt {
            icmp::Attempt::Queued { bytes } => ErrorReply::Queued { bytes },
            icmp::Attempt::Suppressed(reason) => ErrorReply::Suppressed(reason),
            icmp::Attempt::RateLimited { retry_after_ms } => {
                ErrorReply::RateLimited { retry_after_ms }
            }
            icmp::Attempt::Failed(error)
                if !matches!(error, Error::TransmitFull | Error::NeighborFull) =>
            {
                ErrorReply::Failed(error)
            }
            waiting => self.defer_error(at, kind, quote, waiting),
        };
        self.icmp_stats.record(result);
        result
    }
    fn try_error_reply(&mut self, at: usize, kind: IcmpErrorKind, quote: &[u8]) -> icmp::Attempt {
        if let Err(reason) = icmp::suppression(quote) {
            return icmp::Attempt::Suppressed(reason);
        }
        let config = self.interface(at).config;
        let source = Ipv4(quote[12..16].try_into().expect("IPv4 source"));
        if !config.host(source) || (config.link != Link::Loopback && source.0[0] == 127) {
            return icmp::Attempt::Suppressed(ErrorSuppression::InvalidAddress);
        }
        if let Err(retry_after_ms) = self.error_limiter.admit(self.now) {
            return icmp::Attempt::RateLimited { retry_after_ms };
        }
        let error = icmp::packet(kind, quote);
        let packet = match output_ip(config, source, 1, error.as_bytes()) {
            Ok(packet) => packet,
            Err(error) => return icmp::Attempt::Failed(error),
        };
        match self.send_ip(at, source, packet, self.now) {
            Ok(SendOutcome::Queued { bytes }) => icmp::Attempt::Queued { bytes },
            Ok(SendOutcome::Resolving {
                next_hop,
                retry_at,
                probes_sent,
            }) => icmp::Attempt::Resolving {
                next_hop,
                retry_at,
                probes_sent,
            },
            Err(error) => icmp::Attempt::Failed(error),
        }
    }
    pub fn stats(&self, id: InterfaceId) -> Result<InterfaceStats, Error> {
        Ok(self.interface(self.interface_index(id)?).stats)
    }
    pub fn filter_policy(&self, id: InterfaceId) -> Result<&Policy, Error> {
        Ok(&self.interface(self.interface_index(id)?).filter)
    }
    pub fn filter_stats(&self, id: InterfaceId) -> Result<FilterStats, Error> {
        Ok(self.interface(self.interface_index(id)?).filter_stats)
    }
    /// Atomically replace policy and reset its counters. Purge newly forbidden
    /// queued frames, retaining the order of the survivors. Return purged count.
    pub fn set_filter(&mut self, id: InterfaceId, policy: Policy) -> Result<usize, Error> {
        let at = self.interface_index(id)?;
        self.sent_history.revoke(id, |_| true, false);
        self.revoke_deferred(id, icmp::ErrorRevocation::PolicyChanged);
        self.revoke_errors(at);
        self.reassembly.clear(id, None);
        let i = self.interface_mut(at);
        i.filter = policy;
        i.filter_stats = FilterStats::default();
        let count = i.transmit.len();
        let mut purged = 0;
        for _ in 0..count {
            let frame = i.transmit.pop().expect("bounded queue count");
            let decision = filter::frame(i.config.link, frame.as_bytes())
                .map(|view| i.filter.decide(Direction::Egress, view))
                .unwrap_or(filter::Decision {
                    action: Action::Drop,
                    rule: None,
                });
            if decision.action == Action::Allow {
                assert!(i.transmit.push(frame).is_ok(), "vacated queue slot");
            } else {
                ipv6_nd::discarded(i, frame.as_bytes());
                dhcp::discarded(i, frame.as_bytes());
                ipv6_rs::discarded(i, frame.as_bytes());
                let (frames, bytes) = frame.cost(i.config.link, i.config.mtu);
                i.filter_stats
                    .record_many(Direction::Egress, decision, bytes, frames);
                i.stats.tx_discarded = i.stats.tx_discarded.saturating_add(frames as u64);
                purged += 1;
            }
        }
        Ok(purged)
    }
    pub fn add_route(&mut self, route: Route) -> Result<(), Error> {
        let at = self.interface_index(route.interface)?;
        let config = self.interface(at).config;
        if route.prefix > 32
            || route.network.bits() & !Ipv4::mask(route.prefix) != 0
            || config.link == Link::Loopback
            || route.gateway.is_some_and(|gateway| {
                !config.host(gateway)
                    || gateway == config.address
                    || gateway.0[0] == 127
                    || !config.address.contains(gateway, config.prefix)
            })
        {
            return Err(Error::InvalidRoute);
        }
        if self.routes.contains(&Some(route)) {
            return Err(Error::AddressInUse);
        }
        let slot = self
            .routes
            .iter_mut()
            .find(|r| r.is_none())
            .ok_or(Error::RouteFull)?;
        *slot = Some(route);
        Ok(())
    }
    pub fn remove_route(&mut self, route: Route) -> Result<(), Error> {
        let at = self.interface_index(route.interface)?;
        let position = self
            .routes
            .iter()
            .position(|entry| *entry == Some(route))
            .ok_or(Error::NoRoute)?;
        if self.interface(at).manual_route_positions()[position].is_some() {
            return Err(Error::InvalidRoute);
        }
        self.routes[position] = None;
        if let Some(client) = self.interface_mut(route.interface.slot).dhcp_mut() {
            if client.route == Some(position) {
                client.route = None;
            }
        }
        Ok(())
    }
    fn next_hop(&self, at: usize, destination: Ipv4) -> Result<Ipv4, Error> {
        let config = self.interface(at).config;
        if !config.address.unicast() {
            return Err(Error::NoRoute);
        }
        if !config.host(destination) || (config.link != Link::Loopback && destination.0[0] == 127) {
            return Err(Error::InvalidEndpoint);
        }
        if config.link == Link::Loopback {
            return if destination == config.address {
                Ok(destination)
            } else {
                Err(Error::NoRoute)
            };
        }
        let mut best = config
            .address
            .contains(destination, config.prefix)
            .then_some((config.prefix, 0, destination));
        for route in self.routes.iter().flatten() {
            if route.interface.slot != at || !route.network.contains(destination, route.prefix) {
                continue;
            }
            if best.is_none_or(|(prefix, metric, _)| {
                route.prefix > prefix || (route.prefix == prefix && route.metric < metric)
            }) {
                best = Some((
                    route.prefix,
                    route.metric,
                    route.gateway.unwrap_or(destination),
                ));
            }
        }
        best.map(|(_, _, hop)| hop).ok_or(Error::NoRoute)
    }
    pub(crate) fn tcp_open(
        &mut self,
        id: InterfaceId,
        now: u64,
    ) -> Result<super::tcp::Lease, Error> {
        let at = self.interface_index(id)?;
        let i = self.interface(at);
        if i.tcp_active {
            return Err(Error::TransportInUse);
        }
        if matches!(i.ipv4_configuration, Configuration::PendingManual { .. }) {
            return Err(Error::WouldBlock);
        }
        if !i.up {
            return Err(Error::LinkDown);
        }
        let epoch = i.tcp_epoch.checked_add(1).ok_or(Error::IdentityExhausted)?;
        self.time(now)?;
        let i = self.interface_mut(at);
        i.tcp_epoch = epoch;
        i.tcp_active = true;
        i.tcp_ipv4_lost = false;
        i.tcp_ipv4_retired = false;
        Ok(super::tcp::Lease {
            interface: id,
            epoch: i.tcp_epoch,
        })
    }
    fn tcp_index(&self, lease: super::tcp::Lease) -> Result<usize, Error> {
        let at = self.interface_index(lease.interface)?;
        let i = self.interface(at);
        if !i.tcp_active || i.tcp_epoch != lease.epoch {
            return Err(Error::StaleTransport);
        }
        Ok(at)
    }
    pub(crate) fn tcp_config(&self, lease: super::tcp::Lease) -> Result<InterfaceConfig, Error> {
        Ok(self.interface(self.tcp_index(lease)?).config)
    }
    pub(crate) fn tcp_poll_start(
        &mut self,
        lease: super::tcp::Lease,
        now: u64,
    ) -> Result<(), Error> {
        let at = self.tcp_index(lease)?;
        if !self.interface(at).up {
            return Err(Error::LinkDown);
        }
        self.time(now)
    }
    pub(crate) fn tcp_take(&mut self, lease: super::tcp::Lease) -> Result<Frame, Error> {
        let at = self.tcp_index(lease)?;
        if !self.interface(at).up {
            return Err(Error::LinkDown);
        }
        self.interface_mut(at)
            .tcp_receive
            .pop()
            .ok_or(Error::WouldBlock)
    }
    pub(crate) fn tcp_send(
        &mut self,
        lease: super::tcp::Lease,
        frame: Frame,
        now: u64,
    ) -> Result<SendOutcome, Error> {
        let at = self.tcp_index(lease)?;
        let ip = wire::ip(frame.as_bytes())?;
        if ip.protocol != 6 || ip.source != self.tcp_address4(lease)?.address() {
            return Err(PacketError::Source.into());
        }
        wire::tcp(&ip)?;
        let destination = ip.destination;
        if frame.len > self.interface(at).config.mtu {
            return Err(Error::MessageTooLarge);
        }
        self.time(now)?;
        // Time may expire DHCP and revoke this family after the read-only check.
        if ip.source != self.tcp_address4(lease)?.address() {
            return Err(PacketError::Source.into());
        }
        self.send_ip(at, destination, frame, now)
    }
    pub(crate) fn tcp_route(
        &self,
        lease: super::tcp::Lease,
        destination: Ipv4,
    ) -> Result<(), Error> {
        self.tcp_address4(lease)?;
        self.next_hop(self.tcp_index(lease)?, destination)?;
        Ok(())
    }
    pub(crate) fn tcp_purge(
        &mut self,
        lease: super::tcp::Lease,
        port: Option<u16>,
    ) -> Result<usize, Error> {
        let at = self.tcp_index(lease)?;
        self.revoke_sent_origin(lease.interface, |origin| {
            matches!(origin,
            super::history::SentOrigin::Tcp { transport_epoch, local_port, .. }
                if transport_epoch == lease.epoch && port.is_none_or(|p| p == local_port))
        });
        self.reassembly.clear(lease.interface, Some(6));
        let i = self.interface_mut(at);
        let mut purged = 0;
        for _ in 0..i.transmit.len() {
            let frame = i.transmit.pop().expect("bounded queue");
            let remove = super::tcp::flow::packet(i.config.link, frame.as_bytes())
                .is_some_and(|(source, _)| port.is_none_or(|p| p == source.port));
            if remove {
                purged += 1;
                let (frames, _) = frame.cost(i.config.link, i.config.mtu);
                i.stats.tx_discarded = i.stats.tx_discarded.saturating_add(frames as u64);
            } else {
                assert!(i.transmit.push(frame).is_ok(), "vacated queue slot");
            }
        }
        for _ in 0..i.tcp_receive.len() {
            let frame = i.tcp_receive.pop().expect("bounded receive queue");
            let remove = super::tcp::flow::packet(Link::Loopback, frame.as_bytes())
                .is_some_and(|(_, destination)| port.is_none_or(|p| p == destination.port));
            if !remove {
                assert!(i.tcp_receive.push(frame).is_ok(), "vacated receive slot");
            }
        }
        Ok(purged)
    }
    pub(crate) fn tcp_close(&mut self, lease: super::tcp::Lease) -> Result<(), Error> {
        let at = self.tcp_index(lease)?;
        self.reassembly.clear(lease.interface, Some(6));
        self.tcp_purge(lease, None)?;
        let i = self.interface_mut(at);
        i.tcp_receive.clear();
        i.tcp_active = false;
        Ok(())
    }
    /// Observe only complete frames still owned by this core for one typed flow.
    pub(crate) fn tcp_flow_pending(
        &self,
        lease: super::tcp::Lease,
        port: u16,
        peer: impl Into<super::tcp::flow::Peer>,
    ) -> Result<bool, Error> {
        let peer = peer.into();
        let i = self.interface(self.tcp_index(lease)?);
        let tx = i.transmit.iter().any(|frame| {
            super::tcp::flow::packet(i.config.link, frame.as_bytes())
                .is_some_and(|(source, destination)| source.port == port && destination == peer)
        });
        let rx = i.tcp_receive.iter().any(|frame| {
            super::tcp::flow::packet(Link::Loopback, frame.as_bytes())
                .is_some_and(|(source, destination)| source == peer && destination.port == port)
        });
        Ok(tx || rx)
    }
    /// Revoke a shared-port flow without crossing family, peer, or epoch.
    pub(crate) fn tcp_purge_flow(
        &mut self,
        lease: super::tcp::Lease,
        port: u16,
        peer: impl Into<super::tcp::flow::Peer>,
    ) -> Result<(), Error> {
        let peer = peer.into();
        let at = self.tcp_index(lease)?;
        if let Some(peer) = peer.v4() {
            self.revoke_sent_origin_matching(lease.interface,
                |origin| matches!(origin, super::history::SentOrigin::Tcp { transport_epoch, local_port, peer: remote }
                    if transport_epoch==lease.epoch && local_port==port && remote==peer),
                |quote| quote.protocol()==6 && quote.destination()==peer.address
                    && wire::word(quote.transport_prefix(),0)==port
                    && wire::word(quote.transport_prefix(),2)==peer.port);
            // Preserve the original conservative IPv4 fragment revocation.
            self.reassembly.clear(lease.interface, Some(6));
        }
        let i = self.interface_mut(at);
        for _ in 0..i.transmit.len() {
            let frame = i.transmit.pop().expect("bounded queue");
            let remove = super::tcp::flow::packet(i.config.link, frame.as_bytes())
                .is_some_and(|(source, destination)| source.port == port && destination == peer);
            if remove {
                let (frames, _) = frame.cost(i.config.link, i.config.mtu);
                i.stats.tx_discarded = i.stats.tx_discarded.saturating_add(frames as u64);
            } else {
                assert!(i.transmit.push(frame).is_ok(), "vacated queue slot");
            }
        }
        for _ in 0..i.tcp_receive.len() {
            let frame = i.tcp_receive.pop().expect("bounded receive queue");
            let remove = super::tcp::flow::packet(Link::Loopback, frame.as_bytes())
                .is_some_and(|(source, destination)| source == peer && destination.port == port);
            if !remove {
                assert!(i.tcp_receive.push(frame).is_ok(), "vacated receive slot");
            }
        }
        Ok(())
    }
    pub fn bind_udp(&mut self, interface: InterfaceId, port: u16) -> Result<SocketId, Error> {
        self.bind_udp_family(interface, port, AddressFamily::Ipv4)
    }
    fn bind_udp_family(
        &mut self,
        interface: InterfaceId,
        port: u16,
        family: AddressFamily,
    ) -> Result<SocketId, Error> {
        let address = if family == AddressFamily::Ipv6 {
            Some(self.static_address_id6(interface)?)
        } else {
            None
        };
        self.bind_udp_family_address(interface, port, family, address)
    }
    fn bind_udp_family_address(
        &mut self,
        interface: InterfaceId,
        port: u16,
        family: AddressFamily,
        address: Option<super::ipv6::addressing::AddressId6>,
    ) -> Result<SocketId, Error> {
        let interface_at = self.interface_index(interface)?;
        if port == 0 {
            return Err(Error::InvalidEndpoint);
        }
        if family == AddressFamily::Ipv4
            && port == super::dhcp::CLIENT_PORT
            && self.interface(interface_at).dhcp().is_some()
        {
            return Err(Error::AddressInUse);
        }
        if self.sockets.iter().flatten().any(|s| {
            s.interface == interface
                && s.family == family
                && s.port == port
                && s.ipv6_address == address
        }) {
            return Err(Error::AddressInUse);
        }
        let at = self
            .sockets
            .iter()
            .position(Option::is_none)
            .ok_or(Error::SocketFull)?;
        let generation = self.socket_generations[at]
            .checked_add(1)
            .ok_or(Error::IdentityExhausted)?;
        self.sockets[at] = Some(Socket {
            ipv6_address: address,
            family,
            interface,
            port,
            receive: Queue::new(),
        });
        self.socket_generations[at] = generation;
        Ok(SocketId {
            instance: self.instance,
            slot: at,
            generation,
        })
    }
    pub fn close_udp(&mut self, socket: SocketId) -> Result<(), Error> {
        let at = self.socket_index(socket)?;
        let id = self.sockets[at]
            .as_ref()
            .expect("validated socket")
            .interface;
        self.revoke_sent_origin(id, |origin| {
            matches!(origin,
            super::history::SentOrigin::Udp(owner) if owner == socket)
        });
        self.purge_udp_transmit(socket, |_| true)?;
        let original = self.sockets[at].as_ref().expect("validated socket");
        let interface = original.interface;
        if original.family == AddressFamily::Ipv4 {
            self.reassembly.clear(interface, Some(17));
        }
        self.sockets[at] = None;
        Ok(())
    }
    /// Retire matching datagrams still owned by this stack, preserving other
    /// queue entries in FIFO order. Already handed-off copies cannot be revoked.
    pub fn purge_udp_transmit(
        &mut self,
        socket: SocketId,
        mut discard: impl FnMut(&[u8]) -> bool,
    ) -> Result<usize, Error> {
        let socket = self.sockets[self.socket_index(socket)?]
            .as_ref()
            .expect("validated socket");
        let port = socket.port;
        let family = socket.family;
        let address6 = socket.ipv6_address.map(|id| id.address());
        let at = self.interface_index(socket.interface)?;
        let i = self.interface_mut(at);
        let mut purged = 0;
        for _ in 0..i.transmit.len() {
            let frame = i.transmit.pop().expect("bounded queue");
            let remove = match (
                family,
                wire::network_payload(i.config.link, frame.as_bytes())?,
            ) {
                (AddressFamily::Ipv4, wire::NetworkPayload::Ipv4(bytes)) => wire::ip(bytes)
                    .ok()
                    .filter(|p| p.protocol == 17)
                    .and_then(|p| wire::udp(&p).ok())
                    .is_some_and(|p| p.source == port && discard(p.data)),
                (AddressFamily::Ipv6, wire::NetworkPayload::Ipv6(bytes)) => {
                    super::ipv6::wire::packet(bytes)
                        .ok()
                        .filter(|p| p.protocol == 17 && Some(p.source) == address6)
                        .and_then(|p| super::ipv6::wire::udp(&p).ok())
                        .is_some_and(|p| p.source == port && discard(p.data))
                }
                _ => false,
            };
            if remove {
                purged += 1;
                let (frames, _) = frame.cost(i.config.link, i.config.mtu);
                i.stats.tx_discarded = i.stats.tx_discarded.saturating_add(frames as u64);
            } else {
                assert!(i.transmit.push(frame).is_ok(), "vacated queue slot");
            }
        }
        Ok(purged)
    }
    /// Query an existing capability; this grants no access to another socket.
    pub fn udp_endpoint(&self, socket: SocketId) -> Result<Endpoint, Error> {
        let socket = self.sockets[self.udp_family_index(socket, AddressFamily::Ipv4)?]
            .as_ref()
            .expect("validated socket");
        let interface = self.interface(self.interface_index(socket.interface)?);
        Ok(Endpoint {
            address: interface.config.address,
            port: socket.port,
        })
    }
    pub fn send_udp(
        &mut self,
        socket: SocketId,
        destination: Endpoint,
        payload: &[u8],
        now: u64,
    ) -> Result<SendOutcome, Error> {
        self.send_udp_mode(socket, destination, payload, now, false)
    }
    /// Explicitly allow IPv4 fragmentation up to this core's 1500-byte
    /// datagram bound. Resolving still never retains the caller's payload.
    pub fn send_udp_fragmented(
        &mut self,
        socket: SocketId,
        destination: Endpoint,
        payload: &[u8],
        now: u64,
    ) -> Result<SendOutcome, Error> {
        self.send_udp_mode(socket, destination, payload, now, true)
    }
    fn send_udp_mode(
        &mut self,
        socket: SocketId,
        destination: Endpoint,
        payload: &[u8],
        now: u64,
        allow_fragmentation: bool,
    ) -> Result<SendOutcome, Error> {
        let s = self.udp_family_index(socket, AddressFamily::Ipv4)?;
        let socket = self.sockets[s].as_ref().expect("validated socket");
        let at = self.interface_index(socket.interface)?;
        if destination.port == 0 {
            return Err(Error::InvalidEndpoint);
        }
        if payload.len() > UDP_BYTES {
            return Err(Error::MessageTooLarge);
        }
        let udp = wire::udp_packet(
            self.interface(at).config.address,
            destination.address,
            socket.port,
            destination.port,
            payload,
        );
        let packet = if allow_fragmentation {
            fragment::allow(wire::ipv4(
                self.interface(at).config.address,
                destination.address,
                17,
                udp.as_bytes(),
            ))
        } else {
            output_ip(
                self.interface(at).config,
                destination.address,
                17,
                udp.as_bytes(),
            )?
        };
        self.time(now)?;
        self.send_ip(at, destination.address, packet, now)
    }
    pub fn send_echo(
        &mut self,
        interface: InterfaceId,
        destination: Ipv4,
        identifier: u16,
        sequence: u16,
        payload: &[u8],
        now: u64,
    ) -> Result<SendOutcome, Error> {
        let at = self.interface_index(interface)?;
        if payload.len() > UDP_BYTES {
            return Err(Error::MessageTooLarge);
        }
        let echo = wire::echo(8, identifier, sequence, payload);
        let packet = output_ip(self.interface(at).config, destination, 1, echo.as_bytes())?;
        self.time(now)?;
        self.send_ip(at, destination, packet, now)
    }
    /// Fragmentable Echo has the same explicit caller-owned time and payload.
    pub fn send_echo_fragmented(
        &mut self,
        interface: InterfaceId,
        destination: Ipv4,
        identifier: u16,
        sequence: u16,
        payload: &[u8],
        now: u64,
    ) -> Result<SendOutcome, Error> {
        let at = self.interface_index(interface)?;
        if payload.len() > UDP_BYTES {
            return Err(Error::MessageTooLarge);
        }
        let echo = wire::echo(8, identifier, sequence, payload);
        let packet = fragment::allow(wire::ipv4(
            self.interface(at).config.address,
            destination,
            1,
            echo.as_bytes(),
        ));
        self.time(now)?;
        self.send_ip(at, destination, packet, now)
    }
    fn enqueue(&mut self, at: usize, frame: Frame) -> Result<(), Error> {
        let i = self.interface(at);
        let decision = i.filter.decide(
            Direction::Egress,
            filter::frame(i.config.link, frame.as_bytes())?,
        );
        let (frames, len) = Outbound::wire_cost(&frame, i.config.link, i.config.mtu, 0);
        if decision.action == Action::Drop {
            self.interface_mut(at).filter_stats.record_many(
                Direction::Egress,
                decision,
                len,
                frames,
            );
            return Err(Error::Filtered);
        }
        if self.interface(at).transmit.full() {
            return Err(Error::TransmitFull);
        }
        let config = self.interface(at).config;
        let packet = Outbound::new(frame, config.link, config.mtu)?;
        self.interface_mut(at)
            .transmit
            .push(packet)
            .map_err(|_| Error::TransmitFull)?;
        self.interface_mut(at)
            .filter_stats
            .record_many(Direction::Egress, decision, len, frames);
        Ok(())
    }
    fn send_ip(
        &mut self,
        at: usize,
        destination: Ipv4,
        packet: Frame,
        now: u64,
    ) -> Result<SendOutcome, Error> {
        if !self.interface(at).up {
            return Err(Error::LinkDown);
        }
        let hop = self.next_hop(at, destination)?;
        // Reject the intended IP packet before resolving its neighbor. An ARP
        // probe must not reveal a destination forbidden by the IP policy.
        let decision = self
            .interface(at)
            .filter
            .decide(Direction::Egress, filter::ip(packet.as_bytes())?);
        if decision.action == Action::Drop {
            let stats = &mut self.interface_mut(at).filter_stats;
            stats.blocked_sends = stats.blocked_sends.saturating_add(1);
            return Err(Error::Filtered);
        }
        let config = self.interface(at).config;
        let bytes = packet.len;
        let mac = match config.link {
            Link::Loopback => {
                self.enqueue(at, packet)?;
                return Ok(SendOutcome::Queued { bytes });
            }
            Link::Ethernet(mac) => mac,
        };
        if hop == config.address {
            self.enqueue(at, wire::wrap_ethernet(packet, mac, mac))?;
            return Ok(SendOutcome::Queued { bytes });
        }
        let existing = self
            .interface(at)
            .neighbors
            .iter()
            .position(|n| n.is_some_and(|n| n.address == hop));
        if let Some(slot) = existing {
            match self.interface(at).neighbors[slot]
                .expect("located neighbor")
                .state
            {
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
                } if now < retry_at => {
                    return Ok(SendOutcome::Resolving {
                        next_hop: hop,
                        retry_at,
                        probes_sent: attempts,
                    });
                }
                NeighborState::Pending { attempts, .. } if attempts == ARP_ATTEMPTS => {
                    self.interface_mut(at).neighbors[slot] = None;
                    return Err(Error::NeighborTimeout);
                }
                _ => {}
            }
        }
        let slot = match existing {
            Some(slot) => slot,
            None => self.neighbor_slot(at, hop, now, Direction::Egress)?,
        };
        let (attempts, expires) = match self.interface(at).neighbors[slot] {
            Some(Neighbor {
                address,
                state:
                    NeighborState::Pending {
                        attempts, expires, ..
                    },
                ..
            }) if address == hop && now < expires => (attempts + 1, expires),
            _ => (
                1,
                now.checked_add(ARP_RETRY_MS * ARP_ATTEMPTS as u64)
                    .ok_or(Error::TimeOverflow)?,
            ),
        };
        let retry_at = now
            .checked_add(ARP_RETRY_MS)
            .ok_or(Error::TimeOverflow)?
            .min(expires);
        self.enqueue(
            at,
            wire::arp_packet(1, mac, config.address, Mac([0; 6]), hop),
        )?;
        self.interface_mut(at).neighbors[slot] = Some(Neighbor {
            address: hop.into(),
            published: true,
            queued: false,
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
    fn neighbor_slot(
        &self,
        at: usize,
        address: impl Into<NeighborAddress>,
        now: u64,
        direction: Direction,
    ) -> Result<usize, Error> {
        let address = address.into();
        let entries = &self.interface(at).neighbors;
        entries
            .iter()
            .position(|n| n.is_some_and(|n| n.address == address))
            .or_else(|| {
                entries.iter().position(|n| match n {
                    None => true,
                    Some(Neighbor {
                        state: NeighborState::Reachable { expires, .. },
                        ..
                    }) => now >= *expires,
                    Some(Neighbor {
                        state: NeighborState::Pending { expires, .. },
                        ..
                    }) => now >= *expires,
                    Some(Neighbor {
                        state: NeighborState::Incomplete6 { .. } | NeighborState::Nud6 { .. },
                        ..
                    }) => false,
                })
            })
            // Only unused passive hints yield to an actual resolution. They
            // cannot own data or probes. Never evict a live ARP or NUD flow.
            .or_else(|| {
                if direction == Direction::Ingress {
                    return None;
                }
                entries.iter().position(|entry| {
                    matches!(
                        entry,
                        Some(Neighbor {
                            queued: false,
                            state: NeighborState::Nud6 {
                                usage: NeighborUse6::Passive,
                                ..
                            },
                            ..
                        })
                    )
                })
            })
            .ok_or(Error::NeighborFull)
    }
    fn transmit_head(&self, interface: InterfaceId, budget: &Budget) -> Result<Frame, Error> {
        self.transmit_at(interface, 0, budget)
    }
    fn transmit_at(
        &self,
        interface: InterfaceId,
        position: usize,
        budget: &Budget,
    ) -> Result<Frame, Error> {
        let at = self.interface_index(interface)?;
        if !self.interface(at).up {
            return Err(Error::LinkDown);
        }
        let i = self.interface(at);
        let (frame, _) = i
            .transmit
            .get(position)
            .ok_or(Error::WouldBlock)?
            .next(i.config.link, i.config.mtu);
        self.validate_ra_transmit(at, &frame)?;
        budget.check(false, frame.len)?;
        Ok(frame)
    }
    /// The callback must own a copy before returning Accepted. It must not
    /// publish on Backpressured/Rejected, or unwind after publication.
    /// The borrowed frame cannot be retained for asynchronous DMA.
    pub fn transmit_with<E>(
        &mut self,
        interface: InterfaceId,
        budget: &mut Budget,
        submit: impl FnOnce(&[u8]) -> TransmitStatus<E>,
    ) -> Result<TransmitStatus<E>, Error> {
        let frame = self.transmit_head(interface, budget)?;
        let status = submit(frame.as_bytes());
        if matches!(status, TransmitStatus::Accepted) {
            self.take_transmit(interface, budget)?;
        }
        Ok(status)
    }

    pub fn take_transmit(
        &mut self,
        interface: InterfaceId,
        budget: &mut Budget,
    ) -> Result<Frame, Error> {
        let frame = self.commit_transmit(interface, budget)?;
        self.invalidate_sent(interface);
        Ok(frame)
    }
    fn commit_transmit(
        &mut self,
        interface: InterfaceId,
        budget: &mut Budget,
    ) -> Result<Frame, Error> {
        self.commit_transmit_at(interface, 0, budget)
    }
    fn commit_transmit_at(
        &mut self,
        interface: InterfaceId,
        position: usize,
        budget: &mut Budget,
    ) -> Result<Frame, Error> {
        let at = self.interface_index(interface)?;
        if !self.interface(at).up {
            return Err(Error::LinkDown);
        }
        let i = self.interface(at);
        let (frame, next) = i
            .transmit
            .get(position)
            .ok_or(Error::WouldBlock)?
            .next(i.config.link, i.config.mtu);
        let len = frame.len;
        self.validate_ra_transmit(at, &frame)?;
        budget.charge(false, len)?;
        let interface = self.interface_mut(at);
        ipv6_nd::committed(interface, frame.as_bytes());
        dhcp::committed(interface, frame.as_bytes());
        ipv6_rs::committed(interface, frame.as_bytes());
        interface.stats.tx_frames = interface.stats.tx_frames.saturating_add(1);
        interface.stats.tx_bytes = interface.stats.tx_bytes.saturating_add(len as u64);
        if next == 0 {
            interface.transmit.remove(position);
        } else {
            interface
                .transmit
                .get_mut(position)
                .expect("selected entry was present")
                .advance(next);
        }
        Ok(frame)
    }
    pub fn peek_udp(&self, socket: SocketId) -> Result<DatagramInfo, Error> {
        let socket = self.sockets[self.udp_family_index(socket, AddressFamily::Ipv4)?]
            .as_ref()
            .expect("validated socket");
        let data = socket.receive.front().ok_or(Error::WouldBlock)?;
        Ok(DatagramInfo {
            source: data.source.v4()?,
            bytes: data.len,
        })
    }
    pub fn receive_udp(
        &mut self,
        socket: SocketId,
        output: &mut [u8],
    ) -> Result<DatagramInfo, Error> {
        let at = self.udp_family_index(socket, AddressFamily::Ipv4)?;
        let socket = self.sockets[at].as_mut().expect("validated socket");
        let data = socket.receive.front().ok_or(Error::WouldBlock)?;
        if output.len() < data.len {
            return Err(Error::BufferTooSmall { needed: data.len });
        }
        let data = socket.receive.pop().expect("front was present");
        output[..data.len].copy_from_slice(&data.bytes[..data.len]);
        Ok(DatagramInfo {
            source: data.source.v4()?,
            bytes: data.len,
        })
    }
    pub fn peek_echo(&self, interface: InterfaceId) -> Result<EchoInfo, Error> {
        let at = self.interface_index(interface)?;
        let data = self.interface(at).echoes.front().ok_or(Error::WouldBlock)?;
        Ok(EchoInfo {
            source: data.source,
            identifier: data.identifier,
            sequence: data.sequence,
            bytes: data.len,
        })
    }
    /// Retire one kernel-allocated Echo identifier from queues and history.
    /// Backend-accepted copies cannot be recalled; identifiers are not reused.
    pub fn purge_echo(&mut self, interface: InterfaceId, identifier: u16) -> Result<(), Error> {
        let at = self.interface_index(interface)?;
        let i = self.interface_mut(at);
        for _ in 0..i.transmit.len() {
            let frame = i.transmit.pop().expect("bounded transmit queue");
            let remove = match wire::network_payload(i.config.link, frame.as_bytes())? {
                wire::NetworkPayload::Ipv4(bytes) => wire::ip(bytes).ok().is_some_and(|p| {
                    p.protocol == 1
                        && p.data.len() >= 8
                        && p.data[0] == 8
                        && u16::from_be_bytes([p.data[4], p.data[5]]) == identifier
                }),
                _ => false,
            };
            if remove {
                let (frames, _) = frame.cost(i.config.link, i.config.mtu);
                i.stats.tx_discarded = i.stats.tx_discarded.saturating_add(frames as u64);
            } else {
                assert!(i.transmit.push(frame).is_ok(), "vacated queue slot");
            }
        }
        for _ in 0..i.echoes.len() {
            let reply = i.echoes.pop().expect("bounded Echo queue");
            if reply.identifier != identifier {
                assert!(i.echoes.push(reply).is_ok(), "vacated queue slot");
            }
        }
        self.revoke_sent_origin(interface, |origin| {
            matches!(origin,
            super::history::SentOrigin::Echo { kind: 8, identifier: id, .. } if id == identifier)
        });
        Ok(())
    }
    pub fn receive_echo(
        &mut self,
        interface: InterfaceId,
        output: &mut [u8],
    ) -> Result<EchoInfo, Error> {
        let at = self.interface_index(interface)?;
        let queue = &mut self.interface_mut(at).echoes;
        let data = queue.front().ok_or(Error::WouldBlock)?;
        if output.len() < data.len {
            return Err(Error::BufferTooSmall { needed: data.len });
        }
        let data = queue.pop().expect("front was present");
        output[..data.len].copy_from_slice(&data.bytes[..data.len]);
        Ok(EchoInfo {
            source: data.source,
            identifier: data.identifier,
            sequence: data.sequence,
            bytes: data.len,
        })
    }
    pub(crate) fn preflight_ingest(
        &mut self,
        interface: InterfaceId,
        bytes: usize,
        now: u64,
        budget: &Budget,
    ) -> Result<usize, Error> {
        let at = self.interface_index(interface)?;
        if !self.interface(at).up {
            return Err(Error::LinkDown);
        }
        self.time(now)?;
        budget.check(true, bytes)?;
        Ok(at)
    }
    /// Read-only preview for connected IPv4 UDP ownership. It deliberately
    /// declines fragments and every non-local/non-UDP path; those remain
    /// charged to the interface worker until reassembly has an explicit
    /// ownership contract. The committed path uses udp_ingress_binding
    /// below for the exact socket and tuple decision. This hint neither grants
    /// Runtime permission nor consumes the frame; the serialized owner must
    /// still use the original authorized ingest and I/O budget gates.
    pub fn preview_udp_ingress(
        &self,
        interface: InterfaceId,
        bytes: &[u8],
    ) -> Result<Option<(SocketId, Endpoint, Endpoint)>, Error> {
        let Some(ip) = self.preview_local_ipv4_ingress(interface, bytes)? else {
            return Ok(None);
        };
        if ip.protocol != 17 {
            return Ok(None);
        }
        let Some(binding) = self.udp_ingress_binding(interface, &ip)? else {
            return Ok(None);
        };
        Ok(Some((binding.socket, binding.local, binding.peer)))
    }
    fn preview_local_ipv4_ingress<'a>(
        &self,
        interface: InterfaceId,
        bytes: &'a [u8],
    ) -> Result<Option<wire::Ip<'a>>, Error> {
        Ok(
            match self.preview_local_ipv4_ingress_typed(interface, bytes)? {
                ingress::LocalIpv4Ingress::Candidate(ip) => Some(ip),
                ingress::LocalIpv4Ingress::Worker(_) => None,
            },
        )
    }
    fn preview_local_ipv4_ingress_typed<'a>(
        &self,
        interface: InterfaceId,
        bytes: &'a [u8],
    ) -> Result<ingress::LocalIpv4Ingress<'a>, Error> {
        use super::ingress::Echo4Skip;
        use ingress::LocalIpv4Ingress::{Candidate, Worker};
        let at = self.interface_index(interface)?;
        let state = self.interface(at);
        if !state.up {
            return Ok(Worker(Echo4Skip::InterfaceDown));
        }
        if bytes.len() > FRAME_BYTES {
            return Ok(Worker(Echo4Skip::Oversized));
        }
        let config = state.config;
        let (ip_bytes, source_mac) = match config.link {
            Link::Loopback => match wire::network_payload(config.link, bytes)? {
                wire::NetworkPayload::Ipv4(packet) => (packet, None),
                _ => return Ok(Worker(Echo4Skip::NotEcho)),
            },
            Link::Ethernet(mac) => {
                let frame = wire::ethernet(bytes)?;
                if frame.protocol != 0x0800 {
                    return Ok(Worker(Echo4Skip::NotEcho));
                }
                if frame.destination != mac {
                    return Ok(Worker(Echo4Skip::WrongDestination));
                }
                (frame.data, Some(frame.source))
            }
        };
        let header = wire::ip_header(ip_bytes)?;
        if header.fragmented() {
            return Ok(Worker(Echo4Skip::Fragmented));
        }
        let decision = state
            .filter
            .decide(Direction::Ingress, filter::frame(config.link, bytes)?);
        if decision.action == Action::Drop {
            return Ok(Worker(Echo4Skip::Filtered));
        }
        let ip = wire::ip(ip_bytes)?;
        if !self.validate_ip(at, &ip, source_mac)? {
            return Ok(Worker(Echo4Skip::NotLocal));
        }
        Ok(Candidate(ip))
    }
    fn udp_ingress_binding<'a>(
        &self,
        interface: InterfaceId,
        ip: &wire::Ip<'a>,
    ) -> Result<Option<UdpIngressBinding<'a>>, Error> {
        if ip.protocol != 17 {
            return Ok(None);
        }
        let udp = wire::udp(ip)?;
        let Some(slot) = self.sockets.iter().enumerate().find_map(|(slot, socket)| {
            let socket = socket.as_ref()?;
            (socket.interface == interface
                && socket.family == AddressFamily::Ipv4
                && socket.port == udp.destination)
                .then_some(slot)
        }) else {
            return Ok(None);
        };
        let socket_id = SocketId {
            instance: self.instance,
            slot,
            generation: self.socket_generations[slot],
        };
        self.socket_index(socket_id)?;
        Ok(Some(UdpIngressBinding {
            socket: socket_id,
            local: Endpoint {
                address: ip.destination,
                port: udp.destination,
            },
            peer: Endpoint {
                address: ip.source,
                port: udp.source,
            },
            payload: udp.data,
        }))
    }
    pub fn ingest(
        &mut self,
        interface: InterfaceId,
        bytes: &[u8],
        now: u64,
        budget: &mut Budget,
    ) -> Result<Receive, Error> {
        let at = self.preflight_ingest(interface, bytes.len(), now, budget)?;
        // Credit is charged before parsing, including malformed input. Exhausted
        // credit leaves queues and counters untouched; the caller still owns it.
        budget.charge(true, bytes.len())?;
        self.expire_reassemblies(now);
        let i = self.interface_mut(at);
        i.stats.rx_frames = i.stats.rx_frames.saturating_add(1);
        i.stats.rx_bytes = i.stats.rx_bytes.saturating_add(bytes.len() as u64);
        let result = self.filtered_receive(at, interface, bytes, now);
        if result.is_err() || matches!(result, Ok(Receive::Ignored(_) | Receive::ErrorReply { .. }))
        {
            let stats = &mut self.interface_mut(at).stats;
            stats.rx_rejected = stats.rx_rejected.saturating_add(1);
        }
        result
    }
    fn filtered_receive(
        &mut self,
        at: usize,
        id: InterfaceId,
        bytes: &[u8],
        now: u64,
    ) -> Result<Receive, Error> {
        if bytes.len() > FRAME_BYTES {
            return Err(PacketError::Oversize.into());
        }
        let config = self.interface(at).config;
        let candidate = match config.link {
            Link::Loopback => match wire::network_payload(config.link, bytes)? {
                wire::NetworkPayload::Ipv4(bytes) => Some((bytes, None)),
                _ => None,
            },
            Link::Ethernet(mac) => {
                let frame = wire::ethernet(bytes)?;
                let dhcp_broadcast = self.interface(at).dhcp().is_some()
                    && frame.destination == Mac::BROADCAST
                    && frame.protocol == 0x0800
                    && super::dhcp::wire::reply_ports(frame.data);
                if (frame.protocol == 0x0800 && frame.destination != mac && !dhcp_broadcast)
                    || (frame.protocol == 0x86dd && !self.ipv6_ethernet_destination(at, &frame)?)
                {
                    return Ok(Receive::Ignored(Ignore::NotForUs));
                }
                if frame.protocol == 0x0800 && frame.destination == mac {
                    Some((frame.data, Some(frame.source)))
                } else {
                    None
                }
            }
        };
        if let Some((ip_bytes, source_mac)) = candidate {
            let ip = wire::ip_header(ip_bytes)?;
            if ip.fragmented() {
                if !self.validate_ip(at, &ip, source_mac)? {
                    return Ok(Receive::Ignored(Ignore::NotForUs));
                }
                if let filter::PartialDecision::Drop(decision) =
                    self.interface(at).filter.fragment(&ip)
                {
                    self.interface_mut(at).filter_stats.record(
                        Direction::Ingress,
                        decision,
                        bytes.len(),
                    );
                    return Ok(Receive::Ignored(Ignore::Filtered));
                }
                let assembly =
                    self.reassembly
                        .insert(id, ip_bytes, source_mac, now, bytes.len())?;
                return match assembly {
                    Assembly::Pending(progress) => Ok(Receive::FragmentBuffered(progress)),
                    Assembly::Complete {
                        packet,
                        quote,
                        wire_bytes,
                        wire_frames,
                    } => {
                        let decision = self
                            .interface(at)
                            .filter
                            .decide(Direction::Ingress, filter::ip(packet.as_bytes())?);
                        self.interface_mut(at).filter_stats.record_many(
                            Direction::Ingress,
                            decision,
                            wire_bytes,
                            wire_frames,
                        );
                        if decision.action == Action::Drop {
                            Ok(Receive::Ignored(Ignore::Filtered))
                        } else {
                            self.receive_transport(
                                at,
                                id,
                                packet.as_bytes(),
                                source_mac,
                                Some(&quote),
                            )
                        }
                    }
                };
            }
        }
        let i = self.interface(at);
        let decision = i
            .filter
            .decide(Direction::Ingress, filter::frame(i.config.link, bytes)?);
        self.interface_mut(at)
            .filter_stats
            .record(Direction::Ingress, decision, bytes.len());
        if decision.action == Action::Drop {
            return Ok(Receive::Ignored(Ignore::Filtered));
        }
        self.receive_frame(at, id, bytes, now)
    }
    fn receive_frame(
        &mut self,
        at: usize,
        id: InterfaceId,
        bytes: &[u8],
        now: u64,
    ) -> Result<Receive, Error> {
        if bytes.len() > FRAME_BYTES {
            return Err(PacketError::Oversize.into());
        }
        match self.interface(at).config.link {
            Link::Loopback => match wire::network_payload(Link::Loopback, bytes)? {
                wire::NetworkPayload::Ipv6(bytes) => self.receive_ipv6(at, id, bytes, None, now),
                _ => self.receive_ip(at, id, bytes, None),
            },
            Link::Ethernet(mac) => {
                let frame = wire::ethernet(bytes)?;
                let dhcp_reply = self.interface(at).dhcp().is_some()
                    && frame.protocol == 0x0800
                    && super::dhcp::wire::reply_ports(frame.data)
                    && (frame.destination == mac || frame.destination == Mac::BROADCAST);
                if (frame.destination != mac
                    && !(frame.destination == Mac::BROADCAST && frame.protocol == 0x0806)
                    && !dhcp_reply
                    && frame.protocol != 0x86dd)
                    || (frame.protocol == 0x86dd && !self.ipv6_ethernet_destination(at, &frame)?)
                {
                    return Ok(Receive::Ignored(Ignore::NotForUs));
                }
                if dhcp_reply {
                    return self.receive_dhcp(at, id, frame.data, now);
                }
                match frame.protocol {
                    0x0806 => self.receive_arp(at, frame.source, frame.data, now),
                    0x0800 => self.receive_ip(at, id, frame.data, Some(frame.source)),
                    0x86dd => self.receive_ipv6(at, id, frame.data, Some(frame.source), now),
                    _ => Ok(Receive::Ignored(Ignore::UnsupportedProtocol)),
                }
            }
        }
    }
    fn on_link(&self, at: usize, address: Ipv4) -> bool {
        let config = self.interface(at).config;
        config.address.contains(address, config.prefix)
            || self.routes.iter().flatten().any(|route| {
                route.interface.slot == at
                    && route.gateway.is_none()
                    && route.network.contains(address, route.prefix)
            })
    }
    fn receive_arp(
        &mut self,
        at: usize,
        source: Mac,
        bytes: &[u8],
        now: u64,
    ) -> Result<Receive, Error> {
        let arp = wire::arp(bytes)?;
        if self.dhcp_arp_conflict(at, source, &arp, now)? {
            return Ok(Receive::Dhcp(super::dhcp::Event::AddressConflict));
        }
        let config = self.interface(at).config;
        let Link::Ethernet(mac) = config.link else {
            return Err(PacketError::Arp.into());
        };
        if !config.address.unicast() {
            return Ok(Receive::Ignored(Ignore::NotForUs));
        }
        if arp.sender_mac != source
            || !source.unicast()
            || !config.host(arp.sender_ip)
            || arp.sender_ip.0[0] == 127
            || arp.sender_ip == config.address
            || !self.on_link(at, arp.sender_ip)
        {
            return Err(PacketError::Source.into());
        }
        if arp.target_ip != config.address {
            return Ok(Receive::Ignored(Ignore::NotForUs));
        }
        if arp.operation == 2
            && (arp.target_mac != mac || !self.interface(at).neighbors.iter().flatten().any(|n| {
                n.address == arp.sender_ip
                    && matches!(n.state, NeighborState::Pending { expires, .. } if now < expires)
            }))
        {
            return Ok(Receive::Ignored(Ignore::UnsolicitedArp));
        }
        let expires = now
            .checked_add(NEIGHBOR_TTL_MS)
            .ok_or(Error::TimeOverflow)?;
        let slot = self.neighbor_slot(at, arp.sender_ip, now, Direction::Ingress)?;
        if arp.operation == 1 {
            self.enqueue(
                at,
                wire::arp_packet(2, mac, config.address, source, arp.sender_ip),
            )?;
        }
        self.interface_mut(at).neighbors[slot] = Some(Neighbor {
            address: arp.sender_ip.into(),
            published: true,
            queued: false,
            state: NeighborState::Reachable {
                mac: source,
                expires,
            },
        });
        Ok(if arp.operation == 1 {
            Receive::ReplyQueued
        } else {
            Receive::NeighborLearned
        })
    }
    fn receive_ip(
        &mut self,
        at: usize,
        id: InterfaceId,
        bytes: &[u8],
        source_mac: Option<Mac>,
    ) -> Result<Receive, Error> {
        let ip = wire::ip(bytes)?;
        if !self.validate_ip(at, &ip, source_mac)? {
            return Ok(Receive::Ignored(Ignore::NotForUs));
        }
        self.receive_transport(at, id, bytes, source_mac, None)
    }
    fn validate_ip(
        &self,
        at: usize,
        ip: &wire::Ip<'_>,
        source_mac: Option<Mac>,
    ) -> Result<bool, Error> {
        let config = self.interface(at).config;
        if ip.data.len() + 20 > config.mtu {
            return Err(PacketError::Oversize.into());
        }
        if !config.address.unicast() {
            return Ok(false);
        }
        if !config.host(ip.source)
            || (source_mac.is_some() && ip.source.0[0] == 127)
            || (source_mac.is_none() && ip.source.0[0] != 127)
        {
            return Err(PacketError::Source.into());
        }
        Ok(ip.destination == config.address)
    }
    fn receive_transport(
        &mut self,
        at: usize,
        id: InterfaceId,
        bytes: &[u8],
        source_mac: Option<Mac>,
        original_quote: Option<&[u8]>,
    ) -> Result<Receive, Error> {
        let ip = wire::ip(bytes)?;
        let config = self.interface(at).config;
        match ip.protocol {
            6 => {
                wire::tcp(&ip)?;
                let i = self.interface_mut(at);
                if !i.tcp_active {
                    return Ok(Receive::Ignored(Ignore::UnsupportedProtocol));
                }
                i.tcp_receive
                    .push(Frame::from_bytes(&bytes[..20 + ip.data.len()])?)
                    .map_err(|_| Error::ReceiveFull)?;
                Ok(Receive::Tcp)
            }
            17 => {
                let Some(binding) = self.udp_ingress_binding(id, &ip)? else {
                    let reply = self.error_reply(
                        at,
                        IcmpErrorKind::DestinationUnreachable {
                            code: 3,
                            next_hop_mtu: 0,
                        },
                        original_quote.unwrap_or(bytes),
                    );
                    return Ok(Receive::ErrorReply {
                        reason: Ignore::UnboundPort,
                        reply,
                    });
                };
                let socket_at = self.socket_index(binding.socket)?;
                let socket = self.sockets[socket_at]
                    .as_mut()
                    .expect("validated UDP socket");
                let datagram = Datagram {
                    source: DatagramSource::Ipv4(binding.peer),
                    len: binding.payload.len(),
                    bytes: copy_payload(binding.payload),
                };
                socket
                    .receive
                    .push(datagram)
                    .map_err(|_| Error::ReceiveFull)?;
                Ok(Receive::Udp)
            }
            1 => {
                if ip.data.len() < 8 {
                    return Err(PacketError::Truncated.into());
                }
                if wire::checksum(ip.data) != 0 {
                    return Err(PacketError::Checksum.into());
                }
                if matches!(ip.data[0], 3 | 11 | 12) {
                    let error = icmp::decode(&ip, config.address)?;
                    let notification = IcmpNotification {
                        association: self.sent_history.associate(id, error.quote, self.now),
                        error,
                    };
                    if self.interface_mut(at).errors.push(notification).is_err() {
                        self.icmp_stats.notification_overflow =
                            self.icmp_stats.notification_overflow.saturating_add(1);
                        return Err(Error::ReceiveFull);
                    }
                    self.icmp_stats.notifications = self.icmp_stats.notifications.saturating_add(1);
                    return Ok(Receive::IcmpError);
                }
                if ip.data[1] != 0 {
                    return Err(PacketError::Icmp.into());
                }
                let identifier = wire::word(ip.data, 4);
                let sequence = wire::word(ip.data, 6);
                let payload = &ip.data[8..];
                match ip.data[0] {
                    8 => {
                        self.next_hop(at, ip.source)?;
                        let echo = wire::echo(0, identifier, sequence, payload);
                        let packet = if original_quote.is_some() {
                            fragment::allow(wire::ipv4(
                                config.address,
                                ip.source,
                                1,
                                echo.as_bytes(),
                            ))
                        } else {
                            output_ip(config, ip.source, 1, echo.as_bytes())?
                        };
                        let packet = match (config.link, source_mac) {
                            (Link::Ethernet(mac), Some(target)) => {
                                wire::wrap_ethernet(packet, mac, target)
                            }
                            _ => packet,
                        };
                        self.enqueue(at, packet)?;
                        Ok(Receive::ReplyQueued)
                    }
                    0 => {
                        let echo = Echo {
                            source: ip.source,
                            identifier,
                            sequence,
                            len: payload.len(),
                            bytes: copy_payload(payload),
                        };
                        self.interface_mut(at)
                            .echoes
                            .push(echo)
                            .map_err(|_| Error::ReceiveFull)?;
                        Ok(Receive::EchoReply)
                    }
                    _ => Ok(Receive::Ignored(Ignore::UnsupportedProtocol)),
                }
            }
            _ => {
                let reply = self.error_reply(
                    at,
                    IcmpErrorKind::DestinationUnreachable {
                        code: 2,
                        next_hop_mtu: 0,
                    },
                    original_quote.unwrap_or(bytes),
                );
                Ok(Receive::ErrorReply {
                    reason: Ignore::UnsupportedProtocol,
                    reply,
                })
            }
        }
    }
}
