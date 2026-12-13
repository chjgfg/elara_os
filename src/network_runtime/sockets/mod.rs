//! Connected UDP descriptions and explicit per-process network domains.
//! The original Network is moved in, never replaced or exposed to user numbers.
use super::{Ingest, OpenError, Session, Transmit};
mod dhcp;
mod dhcp_control;
mod diagnostic;
mod dns_binding;
mod dns_publication;
mod dns_query;
mod echo;
mod echo6;
mod fair;
mod listeners;
mod policy_set;
mod query;
mod retirement;
mod tcp6;
mod tcp_attachment;
mod tcp_lifecycle;
mod tcp_ports;
mod tcp_rx;
pub use tcp_lifecycle::TcpLifecycleError;
pub use tcp_ports::{CLI_TCP_PORTS, DHCP_CLI_TCP_PORTS};
pub(crate) use tcp_rx::TcpRxControl;
#[cfg(test)]
#[path = "retirement/tests.rs"]
mod retirement_tests;
#[cfg(test)]
#[path = "tcp_lifecycle/fixture.rs"]
mod tcp_lifecycle_fixture;
#[cfg(test)]
#[path = "tcp_lifecycle/tests.rs"]
mod tcp_lifecycle_tests;
mod udp6;
mod wire;
use crate::{
    memory::Backend,
    network::{
        tcp::{
            channels::{Channel, Pool, Release as TcpRelease},
            Accept as TcpAccept, Failure as TcpFailure, Read as TcpRead, Remove as TcpRemove,
        },
        Budget, Endpoint, Endpoint6, Error, InterfaceId, Ipv4, Ipv6, Network, SendOutcome,
        SocketId, TransmitStatus, QUEUE_DEPTH, SOCKETS, UDP_BYTES,
    },
    user_runtime::{
        sockets::{SocketIoKind, SocketIoOwner},
        Echo6Open, EchoOpen, Errno, IoOwner, Pid, Runtime, ServiceKey, SocketServices, Tcp6Open,
        TcpAccepted, TcpAccepted6, TcpBoundedError, TcpBoundedOpen, TcpListen, TcpOpen,
        TcpQuiescence, Udp6Open, UdpOpen,
    },
};
use core::{
    matches,
    sync::atomic::{AtomicU64, Ordering},
};
use dns_binding::Binding as DnsBinding;
pub use dns_publication::{
    DnsBlocked, DnsPublication, DnsSnapshot, DnsUnavailable, DnsUpdate, DnsValidation,
};
pub(crate) use echo::rx::EchoRxControl;
pub use echo::rx::EchoRxState;
use echo::Description as EchoDescription;
pub(crate) use echo6::rx::Echo6RxControl;
pub use echo6::rx::Echo6RxState;
use echo6::Description as Echo6Description;
pub use fair::{
    BlockedFlow, FairAttempt, FairBlock, FairError, FairIdle, FairStateUpdate, FairTransmit,
};
use listeners::Description as ListenerDescription;
pub use policy_set::PolicySet;
pub use tcp_attachment::{TcpAttachError, TcpAttachment};
pub use wire::{OwnedTransmit, WireCharge, WireControl, WireError, WireStats};
static OBJECTS: AtomicU64 = AtomicU64::new(1);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protocol {
    Udp,
    UdpTime,
    Tcp,
    Tcp443,
    Udp6,
    Tcp6,
    Echo,
    Echo6,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PolicyAddress {
    V4(Ipv4),
    V6(Ipv6),
}
#[derive(Clone, Copy)]
enum Peer {
    V4(Endpoint),
    V6(Endpoint6),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    protocol: Protocol,
    interface: InterfaceId,
    local: [u16; 2],
    network: PolicyAddress,
    prefix: u8,
    remote: [u16; 2],
    read: bool,
    write: bool,
}
impl Policy {
    pub fn udp(
        interface: InterfaceId,
        local: [u16; 2],
        network: Ipv4,
        prefix: u8,
        remote: [u16; 2],
        rights: [bool; 2],
    ) -> Result<Self, Errno> {
        if prefix > 32
            || local[0] == 0
            || local[0] > local[1]
            || remote[0] == 0
            || remote[0] > remote[1]
            || rights == [false; 2]
            || (u32::from_be_bytes(network.0) & !Ipv4::mask(prefix)) != 0
        {
            return Err(Errno::Invalid);
        }
        Ok(Self {
            protocol: Protocol::Udp,
            interface,
            local,
            network: PolicyAddress::V4(network),
            prefix,
            remote,
            read: rights[0],
            write: rights[1],
        })
    }
    pub fn tcp(
        interface: InterfaceId,
        local: [u16; 2],
        network: Ipv4,
        prefix: u8,
        remote: [u16; 2],
        rights: [bool; 2],
    ) -> Result<Self, Errno> {
        let mut policy = Self::udp(interface, local, network, prefix, remote, rights)?;
        policy.protocol = Protocol::Tcp;
        Ok(policy)
    }
    /// Independently bounded authenticated-time transport. Does not widen DNS
    /// UDP authority into a 53..2002 interval or confer clock-control authority.
    pub fn udp_time(
        interface: InterfaceId,
        local: [u16; 2],
        network: Ipv4,
        prefix: u8,
        rights: [bool; 2],
    ) -> Result<Self, Errno> {
        let mut policy = Self::udp(interface, local, network, prefix, [2002; 2], rights)?;
        policy.protocol = Protocol::UdpTime;
        Ok(policy)
    }
    /// A separate, exact remote-port grant for TLS-capable clients.
    /// It cannot widen the ordinary TCP policy to an interval containing 443.
    pub fn tcp_443(
        interface: InterfaceId,
        local: [u16; 2],
        network: Ipv4,
        prefix: u8,
        rights: [bool; 2],
    ) -> Result<Self, Errno> {
        let mut policy = Self::tcp(interface, local, network, prefix, [443; 2], rights)?;
        policy.protocol = Protocol::Tcp443;
        Ok(policy)
    }
    pub fn echo(
        interface: InterfaceId,
        network: Ipv4,
        prefix: u8,
        rights: [bool; 2],
    ) -> Result<Self, Errno> {
        if prefix > 32
            || rights == [false; 2]
            || (u32::from_be_bytes(network.0) & !Ipv4::mask(prefix)) != 0
        {
            return Err(Errno::Invalid);
        }
        Ok(Self {
            protocol: Protocol::Echo,
            interface,
            local: [1, 1],
            network: PolicyAddress::V4(network),
            prefix,
            remote: [1, 1],
            read: rights[0],
            write: rights[1],
        })
    }
    fn allows(self, request: UdpOpen) -> bool {
        matches!(self.protocol, Protocol::Udp | Protocol::UdpTime)
            && (self.local[0]..=self.local[1]).contains(&request.local_port)
            && (self.remote[0]..=self.remote[1]).contains(&request.peer.port)
            && matches!(self.network, PolicyAddress::V4(network) if network.contains(Ipv4(request.peer.ipv4), self.prefix))
            && Ipv4(request.peer.ipv4).unicast()
            && (request.read || request.write)
            && (!request.read || self.read)
            && (!request.write || self.write)
    }
    fn allows_tcp(self, request: TcpOpen) -> bool {
        matches!(self.protocol, Protocol::Tcp | Protocol::Tcp443)
            && (self.local[0]..=self.local[1]).contains(&request.local_port)
            && (request.read || request.write)
            && (!request.read || self.read)
            && (!request.write || self.write)
            && request.peer.is_none_or(|peer| {
                self.allows_endpoint(Endpoint {
                    address: Ipv4(peer.ipv4),
                    port: peer.port,
                })
            })
    }
    fn allows_echo(self, request: EchoOpen) -> bool {
        self.protocol == Protocol::Echo
            && request.peer.port == 0
            && matches!(self.network, PolicyAddress::V4(network) if network.contains(Ipv4(request.peer.ipv4), self.prefix))
            && Ipv4(request.peer.ipv4).unicast()
            && (request.read || request.write)
            && (!request.read || self.read)
            && (!request.write || self.write)
    }
    fn allows_endpoint(self, peer: Endpoint) -> bool {
        (self.remote[0]..=self.remote[1]).contains(&peer.port)
            && matches!(self.network, PolicyAddress::V4(network) if network.contains(peer.address, self.prefix))
            && peer.address.unicast()
    }
}
#[derive(Clone, Copy)]
struct Domain {
    pid: Pid,
    policies: Option<PolicySet>,
    query: Option<query::Grant>,
    diagnostic: Option<diagnostic::Grant>,
    dhcp: Option<InterfaceId>,
}
#[derive(Clone, Copy)]
struct Description {
    id: u64,
    creator: wire::Creator,
    socket: SocketId,
    interface: InterfaceId,
    peer: Peer,
    references: usize,
    read: bool,
    write: bool,
    dns_binding: DnsBinding,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RxAttribution {
    Echo6 {
        object: u64,
        binding: crate::network::Echo6Binding,
        peer: Ipv6,
        identifier: u16,
        sequence: u16,
        owner: IoOwner,
        inherited: bool,
    },
    Echo6Control {
        owner: IoOwner,
        reason: Echo6RxControl,
    },
    Echo {
        object: u64,
        interface: InterfaceId,
        local: Ipv4,
        peer: Ipv4,
        identifier: u16,
        sequence: u16,
        owner: IoOwner,
        inherited: bool,
    },
    EchoControl {
        owner: IoOwner,
        reason: EchoRxControl,
    },
    Datagram6 {
        object: u64,
        socket: SocketId,
        local: Endpoint6,
        peer: Endpoint6,
        owner: IoOwner,
        inherited: bool,
    },
    Control6 {
        owner: IoOwner,
        candidate: (SocketId, Endpoint6, Endpoint6),
        reason: udp6::rx::ControlReason6,
    },
    Creator {
        object: u64,
        socket: SocketId,
        local: Endpoint,
        peer: Endpoint,
        owner: IoOwner,
    },
    Inherited {
        object: u64,
        socket: SocketId,
        local: Endpoint,
        peer: Endpoint,
        owner: IoOwner,
    },
    Stream {
        object: u64,
        channel: Channel,
        local: Endpoint,
        peer: Endpoint,
        owner: IoOwner,
        inherited: bool,
    },
    StreamControl {
        owner: IoOwner,
        local: Endpoint,
        peer: Endpoint,
        reason: TcpRxControl,
    },
    Stream6 {
        object: u64,
        channel: Channel,
        local: Endpoint6,
        peer: Endpoint6,
        owner: IoOwner,
        inherited: bool,
    },
    StreamControl6 {
        owner: IoOwner,
        local: Endpoint6,
        peer: Endpoint6,
        reason: TcpRxControl,
    },
    Control {
        owner: IoOwner,
        candidate: Option<(SocketId, Endpoint, Endpoint)>,
    },
}
impl RxAttribution {
    pub(crate) fn owner(self) -> IoOwner {
        match self {
            Self::Echo6 { owner, .. }
            | Self::Echo6Control { owner, .. }
            | Self::Echo { owner, .. }
            | Self::EchoControl { owner, .. }
            | Self::Datagram6 { owner, .. }
            | Self::Control6 { owner, .. }
            | Self::Creator { owner, .. }
            | Self::Inherited { owner, .. }
            | Self::Stream { owner, .. }
            | Self::StreamControl { owner, .. }
            | Self::Stream6 { owner, .. }
            | Self::StreamControl6 { owner, .. }
            | Self::Control { owner, .. } => owner,
        }
    }
}
#[derive(Clone, Copy)]
struct TcpDescription {
    id: u64,
    creator: wire::Creator,
    channel: Channel,
    interface: InterfaceId,
    references: usize,
    read: bool,
    write: bool,
    policy: Policy,
    access: TcpAccess,
    backend: retirement::Backend,
}
#[derive(Clone, Copy)]
enum TcpAccess {
    Pending,
    Allowed,
    Denied,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retirement {
    Closed,
    AlreadyRemoved,
    Retained { references: usize },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stats {
    pub actors: usize,
    pub sockets: usize,
    pub references: usize,
    pub filtered_datagrams: u64,
}
pub struct Service<'a> {
    key: ServiceKey,
    network: Network,
    domains: [Option<Domain>; 16],
    dhcp_controls: [Option<dhcp_control::Controller>; crate::network::INTERFACES],
    dns_publications: dns_publication::Publisher,
    descriptions: [Option<Description>; SOCKETS],
    echoes: [Option<EchoDescription>; SOCKETS],
    echoes6: [Option<Echo6Description>; SOCKETS],
    tcp_pools: [Option<(InterfaceId, Pool<'a>)>; crate::network::INTERFACES],
    tcp_descriptions: [Option<TcpDescription>; SOCKETS],
    listeners: [Option<ListenerDescription>; SOCKETS],
    now_ms: u64,
    filtered: u64,
    wire_stats: WireStats,
    fair: fair::State,
}
impl<'a> Service<'a> {
    /// Observe the original protocol state without previewing or advancing I/O.
    pub fn tcp_state(&self, object: u64) -> Result<crate::network::tcp::State, Errno> {
        let at = self.tcp_index(object)?;
        let description = self.tcp_descriptions[at].ok_or(Errno::Invalid)?;
        let pool_at = self.tcp_pool_index(description.interface)?;
        self.tcp_pools[pool_at]
            .as_ref()
            .map(|(_, pool)| pool)
            .ok_or(Errno::NotImplemented)?
            .state(&self.network, description.channel)
            .map_err(tcp_errno)
    }
    pub fn new(network: Network) -> Result<Self, Errno> {
        Ok(Self {
            key: ServiceKey::new()?,
            network,
            domains: [None; 16],
            dhcp_controls: [None; crate::network::INTERFACES],
            dns_publications: dns_publication::Publisher::new()?,
            descriptions: [None; SOCKETS],
            echoes: [None; SOCKETS],
            echoes6: [None; SOCKETS],
            tcp_pools: [const { None }; crate::network::INTERFACES],
            tcp_descriptions: [None; SOCKETS],
            listeners: [None; SOCKETS],
            now_ms: 0,
            filtered: 0,
            wire_stats: WireStats::default(),
            fair: fair::State::new(),
        })
    }
    pub fn with_tcp_pools<const N: usize>(
        network: Network,
        pools: [(InterfaceId, Pool<'a>); N],
    ) -> Result<Self, Errno> {
        let mut service = Self::new(network)?;
        if N == 0 || N > crate::network::INTERFACES {
            return Err(Errno::Invalid);
        }
        for (id, pool) in pools {
            service.attach_tcp_pool(id, pool)?;
        }
        Ok(service)
    }
    /// Attach caller-owned storage without moving the existing network again.
    /// The pool must belong to this network instance and interface.
    /// Compatibility API: an error consumes the pool. Retryable callers should
    /// use try_attach_tcp_pool(), which returns the rejected original pool.
    pub fn attach_tcp_pool(&mut self, id: InterfaceId, pool: Pool<'a>) -> Result<(), Errno> {
        match self.try_attach_tcp_pool(id, pool) {
            TcpAttachment::Attached => Ok(()),
            TcpAttachment::Rejected { reason, .. } => Err(reason.errno()),
        }
    }
    fn tcp_pool_index(&self, interface: InterfaceId) -> Result<usize, Errno> {
        self.tcp_pools
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|(id, _)| *id == interface))
            .ok_or(Errno::NotImplemented)
    }
    /// Privileged policy assignment to a live process in the supplied Runtime.
    /// No default allow-domain, implicit public DNS or host network is created.
    pub fn authorize<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>(
        &mut self,
        runtime: &mut Runtime<B, F, V, M, C>,
        pid: Pid,
        policy: Policy,
    ) -> Result<(), Errno> {
        self.authorize_policies(runtime, pid, PolicySet::single(policy))
    }
    /// Atomically assign explicit, bounded UDP/TCP grants to one live process.
    /// Existing socket grants cannot be enlarged or replaced. A domain with
    /// only a read-only query grant may receive its first explicit socket grant.
    pub fn authorize_policies<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &mut self,
        runtime: &mut Runtime<B, F, V, M, C>,
        pid: Pid,
        policies: PolicySet,
    ) -> Result<(), Errno> {
        runtime.io_owner(pid).map_err(|_| Errno::Permission)?;
        for policy in policies.iter() {
            self.network.config(policy.interface).map_err(errno)?;
        }
        if self
            .domains
            .iter()
            .flatten()
            .any(|d| d.pid == pid && d.policies.is_some())
        {
            return Err(Errno::Busy);
        }
        let at = self
            .domains
            .iter()
            .position(|d| d.is_some_and(|d| d.pid == pid))
            .or_else(|| self.domains.iter().position(Option::is_none))
            .ok_or(Errno::Again)?;
        runtime.bind_socket_service(pid, &self.key)?;
        let query = self.domains[at].and_then(|d| d.query);
        let dhcp = self.domains[at].and_then(|d| d.dhcp);
        let diagnostic = self.domains[at].and_then(|d| d.diagnostic);
        self.domains[at] = Some(Domain {
            pid,
            policies: Some(policies),
            query,
            diagnostic,
            dhcp,
        });
        Ok(())
    }
    fn policy(&self, caller: Pid, protocol: Protocol) -> Result<Policy, Errno> {
        self.domains
            .iter()
            .flatten()
            .find(|domain| domain.pid == caller)
            .ok_or(Errno::Permission)?
            .policies
            .ok_or(Errno::Permission)?
            .get(protocol)
    }
    fn tcp_policy(&self, caller: Pid, peer_port: Option<u16>) -> Result<Policy, Errno> {
        if peer_port == Some(443) {
            return self.policy(caller, Protocol::Tcp443);
        }
        self.policy(caller, Protocol::Tcp)
    }
    pub fn advance(&mut self, now_ms: u64) -> Result<(), Error> {
        if now_ms < self.now_ms {
            return Err(Error::ClockReversed);
        }
        self.network.expire_fragments(now_ms)?;
        self.now_ms = now_ms;
        self.refresh_dns_publications();
        Ok(())
    }
    /// Apply the physical interface state observed by the device worker.
    /// The core owns the transition so link-down retires the existing
    /// configuration, sockets and deferred work before DNS publication is
    /// refreshed.
    pub fn set_link(&mut self, interface: InterfaceId, up: bool) -> Result<(), Errno> {
        self.network.set_link(interface, up).map_err(errno)?;
        self.refresh_dns_publications();
        Ok(())
    }
    pub fn stats(&self) -> Stats {
        Stats {
            actors: self.domains.iter().flatten().count(),
            sockets: self.descriptions.iter().flatten().count()
                + self.echoes.iter().flatten().count()
                + self.echoes6.iter().flatten().count()
                + self.tcp_descriptions.iter().flatten().count()
                + self.listeners.iter().flatten().count(),
            references: self
                .descriptions
                .iter()
                .flatten()
                .map(|s| s.references)
                .sum::<usize>()
                + self
                    .echoes6
                    .iter()
                    .flatten()
                    .map(|s| s.references)
                    .sum::<usize>()
                + self
                    .echoes
                    .iter()
                    .flatten()
                    .map(|s| s.references)
                    .sum::<usize>()
                + self
                    .tcp_descriptions
                    .iter()
                    .flatten()
                    .map(|s| s.references)
                    .sum::<usize>()
                + self
                    .listeners
                    .iter()
                    .flatten()
                    .map(|s| s.references)
                    .sum::<usize>(),
            filtered_datagrams: self.filtered,
        }
    }
    /// Advance the bounded TCP service on the same Network used by UDP and the
    /// existing interface worker. Actual frames still pass through transmit().
    pub fn poll_tcp(&mut self, limit: usize) -> Result<(), Errno> {
        self.poll_tcp_observed(limit, |_, _| {})
    }
    /// Observe each successful original pool poll, after it consumes ingress.
    /// Suspended pools and failed polls produce no report; no extra work runs.
    pub(crate) fn poll_tcp_observed(
        &mut self,
        limit: usize,
        mut observed: impl FnMut(InterfaceId, crate::network::tcp::PollReport),
    ) -> Result<(), Errno> {
        self.reconcile_tcp_retirement()?;
        for (interface, pool) in self.tcp_pools.iter_mut().flatten() {
            if matches!(
                pool.attachment(&self.network).map_err(tcp_errno)?,
                crate::network::tcp::channels::Attachment::Suspended { .. }
            ) {
                continue;
            }
            let report = pool
                .poll(&mut self.network, self.now_ms, limit)
                .map_err(tcp_errno)?;
            observed(*interface, report);
        }
        for at in 0..self.tcp_descriptions.len() {
            let Some(description) = self.tcp_descriptions[at] else {
                continue;
            };
            if matches!(description.access, TcpAccess::Denied) || description.backend.retired() {
                continue;
            }
            let pool_at = self.tcp_pool_index(description.interface)?;
            let state = self.tcp_pools[pool_at]
                .as_ref()
                .map(|(_, pool)| pool)
                .ok_or(Errno::NotImplemented)?
                .state(&self.network, description.channel)
                .map_err(tcp_errno)?;
            if matches!(
                state,
                crate::network::tcp::State::Established | crate::network::tcp::State::CloseWait
            ) && matches!(description.access, TcpAccess::Pending)
            {
                match self.stream_peer_access(description)? {
                    TcpAccess::Allowed => {
                        self.tcp_descriptions[at]
                            .as_mut()
                            .expect("description")
                            .access = TcpAccess::Allowed;
                    }
                    TcpAccess::Denied => self.deny_tcp(at)?,
                    TcpAccess::Pending => {}
                }
            }
        }
        Ok(())
    }
    fn tcp_index(&self, object: u64) -> Result<usize, Errno> {
        self.tcp_descriptions
            .iter()
            .position(|s| s.is_some_and(|s| s.id == object))
            .ok_or(Errno::BadHandle)
    }
    fn deny_tcp(&mut self, at: usize) -> Result<(), Errno> {
        let description = self.tcp_descriptions[at].ok_or(Errno::BadHandle)?;
        let pool_at = self.tcp_pool_index(description.interface)?;
        match self.tcp_pools[pool_at]
            .as_mut()
            .map(|(_, pool)| pool)
            .ok_or(Errno::NotImplemented)?
            .release(
                &mut self.network,
                description.channel,
                TcpRemove::AbortUnconfirmed,
            ) {
            Ok(TcpRelease::Reusable | TcpRelease::IdentityExhausted | TcpRelease::Revoked)
            | Err(TcpFailure::StaleSocket) => {
                self.tcp_descriptions[at]
                    .as_mut()
                    .expect("description")
                    .access = TcpAccess::Denied;
                Ok(())
            }
            Err(error) => Err(tcp_errno(error)),
        }
    }
    #[cfg(test)]
    pub(crate) fn deny_tcp_for_test(&mut self, object: u64) -> Result<(), Errno> {
        let at = self.tcp_index(object)?;
        self.deny_tcp(at)
    }
    fn tcp_ready(&mut self, at: usize, read: bool) -> Result<TcpDescription, Errno> {
        let mut description = self.tcp_descriptions[at].ok_or(Errno::BadHandle)?;
        if description.backend.retired() {
            return Err(Errno::BadHandle);
        }
        if matches!(description.access, TcpAccess::Denied) {
            return Err(Errno::Permission);
        }
        let pool_at = self.tcp_pool_index(description.interface)?;
        let state = self.tcp_pools[pool_at]
            .as_ref()
            .map(|(_, pool)| pool)
            .ok_or(Errno::NotImplemented)?
            .state(&self.network, description.channel)
            .map_err(tcp_errno)?;
        let usable = if read {
            matches!(
                state,
                crate::network::tcp::State::Established
                    | crate::network::tcp::State::FinWait1
                    | crate::network::tcp::State::FinWait2
                    | crate::network::tcp::State::CloseWait
                    | crate::network::tcp::State::Closing
                    | crate::network::tcp::State::LastAck
                    | crate::network::tcp::State::TimeWait
                    | crate::network::tcp::State::Closed
            )
        } else {
            matches!(
                state,
                crate::network::tcp::State::Established | crate::network::tcp::State::CloseWait
            )
        };
        if usable {
            if matches!(description.access, TcpAccess::Allowed) {
                return Ok(description);
            }
            if state != crate::network::tcp::State::Closed {
                match self.stream_peer_access(description)? {
                    TcpAccess::Pending => return Err(Errno::Again),
                    TcpAccess::Allowed => {
                        description.access = TcpAccess::Allowed;
                        self.tcp_descriptions[at] = Some(description);
                        return Ok(description);
                    }
                    TcpAccess::Denied => {}
                }
            }
            self.deny_tcp(at)
                .map_or_else(Err, |_| Err(Errno::Permission))
        } else if matches!(
            state,
            crate::network::tcp::State::Listen
                | crate::network::tcp::State::SynSent
                | crate::network::tcp::State::SynReceived
        ) {
            Err(Errno::Again)
        } else {
            Err(Errno::Io)
        }
    }
    /// The caller chooses the original interface worker and Budget explicitly.
    fn session<'b, B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>(
        &'b mut self,
        runtime: &'b mut Runtime<B, F, V, M, C>,
        owner: IoOwner,
        interface: InterfaceId,
    ) -> Result<Session<'b, B, F, V, M, C>, OpenError> {
        Session::open(runtime, &mut self.network, owner, interface)
    }
    pub(crate) fn rx_attribution<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &self,
        runtime: &Runtime<B, F, V, M, C>,
        interface: InterfaceId,
        bytes: &[u8],
        control: IoOwner,
    ) -> RxAttribution {
        if let Ok(Some(ingress)) = self.network.preview_tcp4_ingress(interface, bytes) {
            return self.tcp_rx_attribution(runtime, ingress, control);
        }
        if let Ok(Some(ingress)) = self.network.preview_tcp6_ingress(interface, bytes) {
            return self.tcp6_rx_attribution(runtime, ingress, control);
        }
        if let Ok(Some(candidate)) = self.network.preview_udp6_ingress(interface, bytes) {
            return self.udp6_rx_attribution(runtime, candidate, control);
        }
        match self.network.preview_echo6_ingress(interface, bytes) {
            Ok(crate::network::ingress::Echo6Preview::Candidate(ingress)) => {
                return self.echo6_rx_attribution(runtime, ingress, control);
            }
            Ok(crate::network::ingress::Echo6Preview::Worker(
                crate::network::ingress::Echo6Skip::NotEcho,
            )) => {}
            Ok(crate::network::ingress::Echo6Preview::Worker(reason)) => {
                return RxAttribution::Echo6Control {
                    owner: control,
                    reason: Echo6RxControl::Transport(reason),
                };
            }
            Err(error) => {
                return RxAttribution::Echo6Control {
                    owner: control,
                    reason: Echo6RxControl::PreviewError(error),
                }
            }
        }
        match self.network.preview_echo4_ingress(interface, bytes) {
            Ok(crate::network::ingress::Echo4Preview::Candidate(ingress)) => {
                return self.echo_rx_attribution(runtime, ingress, control);
            }
            Ok(crate::network::ingress::Echo4Preview::Worker(
                crate::network::ingress::Echo4Skip::NotEcho,
            )) => {}
            Ok(crate::network::ingress::Echo4Preview::Worker(reason)) => {
                return RxAttribution::EchoControl {
                    owner: control,
                    reason: EchoRxControl::Transport(reason),
                };
            }
            Err(error) => {
                return RxAttribution::EchoControl {
                    owner: control,
                    reason: EchoRxControl::PreviewError(error),
                };
            }
        }
        let Ok(Some((socket, local, peer))) = self.network.preview_udp_ingress(interface, bytes)
        else {
            return RxAttribution::Control {
                owner: control,
                candidate: None,
            };
        };
        let mut description = None;
        for candidate in self.descriptions.iter().flatten() {
            let Peer::V4(expected_peer) = candidate.peer else {
                continue;
            };
            if candidate.socket != socket
                || candidate.references == 0
                || !candidate.read
                || expected_peer != peer
                || self.network.udp_endpoint(candidate.socket).ok() != Some(local)
            {
                continue;
            }
            if description.is_some() {
                return RxAttribution::Control {
                    owner: control,
                    candidate: Some((socket, local, peer)),
                };
            }
            description = Some((candidate.id, candidate.creator));
        }
        let Some((object, wire::Creator::Process(creator))) = description else {
            return RxAttribution::Control {
                owner: control,
                candidate: Some((socket, local, peer)),
            };
        };
        let owner =
            runtime.socket_read_io_owner(&self.key, object, SocketIoKind::Datagram, creator);
        match owner {
            Ok(SocketIoOwner::Creator(owner)) => RxAttribution::Creator {
                object,
                socket,
                local,
                peer,
                owner,
            },
            Ok(SocketIoOwner::Inherited(owner)) => RxAttribution::Inherited {
                object,
                socket,
                local,
                peer,
                owner,
            },
            Ok(SocketIoOwner::Unreferenced) | Err(_) => RxAttribution::Control {
                owner: control,
                candidate: Some((socket, local, peer)),
            },
        }
    }
    pub fn ingest<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>(
        &mut self,
        runtime: &mut Runtime<B, F, V, M, C>,
        owner: IoOwner,
        interface: InterfaceId,
        bytes: &[u8],
        budget: &mut Budget,
    ) -> Result<Ingest, OpenError> {
        self.ingest_observed(runtime, owner, interface, bytes, budget, |_, _| {})
    }
    /// Witness the same full IoOwner passed to the original Runtime admission.
    pub fn ingest_observed<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &mut self,
        runtime: &mut Runtime<B, F, V, M, C>,
        owner: IoOwner,
        interface: InterfaceId,
        bytes: &[u8],
        budget: &mut Budget,
        on_charge: impl FnOnce(IoOwner, u64),
    ) -> Result<Ingest, OpenError> {
        self.egress_gate(interface).map_err(OpenError::DnsBinding)?;
        let now = self.now_ms;
        runtime.validate_io_owner(owner).map_err(OpenError::Owner)?;
        self.network.config(interface).map_err(OpenError::Network)?;
        let charged_owner = self
            .rx_attribution(runtime, interface, bytes, owner)
            .owner();
        let result = Session::open(runtime, &mut self.network, charged_owner, interface)?
            .ingest_attributed_observed(charged_owner, bytes, budget, now, on_charge)
            .map_err(OpenError::Network);
        self.refresh_dns_publications();
        result
    }
    pub fn transmit<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
        E,
    >(
        &mut self,
        runtime: &mut Runtime<B, F, V, M, C>,
        owner: IoOwner,
        interface: InterfaceId,
        budget: &mut Budget,
        submit: impl FnOnce(&[u8]) -> TransmitStatus<E>,
    ) -> Result<Transmit<E>, OpenError> {
        self.egress_gate(interface).map_err(OpenError::DnsBinding)?;
        let now = self.now_ms;
        self.session(runtime, owner, interface)?
            .transmit(budget, now, submit)
            .map_err(OpenError::Network)
    }
    fn index(&self, object: u64) -> Result<usize, Errno> {
        self.descriptions
            .iter()
            .position(|s| s.is_some_and(|s| s.id == object))
            .ok_or(Errno::BadHandle)
    }
    pub fn retire(&mut self, object: u64) -> Result<Retirement, Errno> {
        if let Some(at) = self
            .listeners
            .iter()
            .position(|l| l.is_some_and(|l| l.id == object))
        {
            return self.retire_listener(at);
        }
        if let Some(at) = self
            .tcp_descriptions
            .iter()
            .position(|s| s.is_some_and(|s| s.id == object))
        {
            let mut d = self.tcp_descriptions[at].expect("description");
            if d.references > 1 {
                d.references -= 1;
                self.tcp_descriptions[at] = Some(d);
                return Ok(Retirement::Retained {
                    references: d.references,
                });
            }
            let pool_at = self.tcp_pool_index(d.interface)?;
            let pool = self.tcp_pools[pool_at]
                .as_mut()
                .map(|(_, pool)| pool)
                .ok_or(Errno::NotImplemented)?;
            let result = if matches!(d.access, TcpAccess::Denied) {
                Retirement::AlreadyRemoved
            } else {
                match pool.release(&mut self.network, d.channel, TcpRemove::AbortUnconfirmed) {
                    Ok(
                        TcpRelease::Reusable | TcpRelease::IdentityExhausted | TcpRelease::Revoked,
                    ) => Retirement::Closed,
                    Err(error) => return Err(tcp_errno(error)),
                }
            };
            self.tcp_descriptions[at] = None;
            return Ok(result);
        }
        if let Some(at) = self.echo6_index(object) {
            return self.retire_echo6(at);
        }
        if let Some(at) = self.echo_index(object) {
            return self.retire_echo(at);
        }
        let at = self.index(object)?;
        let mut d = self.descriptions[at].expect("description");
        if d.references > 1 {
            d.references -= 1;
            self.descriptions[at] = Some(d);
            return Ok(Retirement::Retained {
                references: d.references,
            });
        }
        let result = match self.network.close_udp(d.socket) {
            Ok(()) => Retirement::Closed,
            Err(Error::StaleSocket) => Retirement::AlreadyRemoved,
            Err(error) => return Err(errno(error)),
        };
        self.descriptions[at] = None;
        Ok(result)
    }
}
impl SocketServices for Service<'_> {
    fn key(&self) -> &ServiceKey {
        &self.key
    }
    fn query_dns(
        &mut self,
        caller: Pid,
        query: crate::user_runtime::sockets::DnsQuery,
        output: &mut [u8; crate::user_runtime::sockets::DNS_CONFIG_BYTES],
    ) -> Result<(), Errno> {
        self.dns_query_snapshot(caller, query, output)
    }
    fn open_udp_dns(
        &mut self,
        caller: Pid,
        request: crate::user_runtime::sockets::DnsBoundOpen,
    ) -> Result<u64, crate::user_runtime::sockets::DnsBindingOpenError> {
        Service::open_udp_dns(self, caller, request)
    }
    fn dns_binding_status(
        &mut self,
        caller: Pid,
        object: u64,
    ) -> Result<crate::user_runtime::sockets::DnsBindingStatus, Errno> {
        Service::dns_binding_status(self, caller, object)
    }
    fn query_network(
        &mut self,
        caller: Pid,
        output: &mut [u8; crate::user_runtime::sockets::QUERY_BYTES],
    ) -> Result<(), Errno> {
        self.query_snapshot(caller, output)
    }
    fn diagnostic_sockets(
        &mut self,
        caller: Pid,
        output: &mut [u8; crate::user_runtime::sockets::DIAGNOSTIC_BYTES],
    ) -> Result<(), Errno> {
        self.diagnostic_snapshot(caller, output)
    }
    fn control_dhcp(
        &mut self,
        caller: Pid,
        action: crate::user_runtime::sockets::DhcpAction,
        output: &mut [u8; crate::user_runtime::sockets::DHCP_CONTROL_BYTES],
    ) -> Result<(), Errno> {
        self.dhcp_control(caller, action, output)
    }
    fn control_dhcp_policy(
        &mut self,
        caller: Pid,
        action: crate::user_runtime::sockets::DhcpPolicyAction,
        output: &mut [u8; crate::user_runtime::sockets::DHCP_CONTROL_BYTES],
    ) -> Result<(), Errno> {
        self.dhcp_policy(caller, action, output)
    }
    fn open_udp(&mut self, caller: Pid, request: UdpOpen) -> Result<u64, Errno> {
        // An explicit time grant owns this class when present. Without one,
        // preserve an existing general UDP grant's original exact bounds.
        // Never combine the two grants' ports, prefixes or directions.
        let policy = if request.peer.port == 2002 {
            match self.policy(caller, Protocol::UdpTime) {
                Ok(time) => time,
                Err(_) => self.policy(caller, Protocol::Udp)?,
            }
        } else {
            self.policy(caller, Protocol::Udp)?
        };
        if !policy.allows(request) {
            return Err(Errno::Permission);
        }
        let at = self
            .descriptions
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::TooManyFiles)?;
        let id = OBJECTS
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| Errno::Again)?;
        let socket = self
            .network
            .bind_udp(policy.interface, request.local_port)
            .map_err(errno)?;
        self.descriptions[at] = Some(Description {
            id,
            creator: wire::Creator::Process(caller),
            socket,
            interface: policy.interface,
            peer: Peer::V4(Endpoint {
                address: Ipv4(request.peer.ipv4),
                port: request.peer.port,
            }),
            references: 1,
            read: request.read,
            write: request.write,
            dns_binding: DnsBinding::Plain,
        });
        Ok(id)
    }
    fn open_echo6(
        &mut self,
        caller: Pid,
        request: crate::user_runtime::Echo6Open,
    ) -> Result<u64, Errno> {
        self.open_echo6_description(caller, request)
    }
    fn open_echo(&mut self, caller: Pid, request: EchoOpen) -> Result<u64, Errno> {
        self.open_echo_description(caller, request)
    }
    fn open_udp6(&mut self, caller: Pid, request: Udp6Open) -> Result<u64, Errno> {
        self.open6(caller, request)
    }
    fn open_tcp(&mut self, caller: Pid, request: TcpOpen) -> Result<u64, Errno> {
        let policy = self.tcp_policy(caller, request.peer.map(|peer| peer.port))?;
        if !policy.allows_tcp(request) {
            return Err(Errno::Permission);
        }
        let at = self
            .tcp_descriptions
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::TooManyFiles)?;
        let id = OBJECTS
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| Errno::Again)?;
        let pool_at = self.tcp_pool_index(policy.interface)?;
        let pool = self.tcp_pools[pool_at]
            .as_mut()
            .map(|(_, pool)| pool)
            .ok_or(Errno::NotImplemented)?;
        let channel = match request.peer {
            Some(peer) => pool.connect(
                &self.network,
                request.local_port,
                Endpoint {
                    address: Ipv4(peer.ipv4),
                    port: peer.port,
                },
            ),
            None => pool.listen(&self.network, request.local_port),
        }
        .map_err(tcp_errno)?;
        self.tcp_descriptions[at] = Some(TcpDescription {
            id,
            creator: wire::Creator::Process(caller),
            channel,
            interface: policy.interface,
            references: 1,
            read: request.read,
            write: request.write,
            policy,
            access: request
                .peer
                .map_or(TcpAccess::Pending, |_| TcpAccess::Allowed),
            backend: retirement::Backend::Live,
        });
        Ok(id)
    }
    fn open_tcp6(&mut self, caller: Pid, request: Tcp6Open) -> Result<u64, Errno> {
        self.open_stream6(caller, request)
    }
    fn preflight_tcp_bounded(
        &mut self,
        caller: Pid,
        request: TcpBoundedOpen,
    ) -> Result<(), TcpBoundedError> {
        self.prepare_bounded_tcp(caller, request).map(|_| ())
    }
    fn open_tcp_bounded(
        &mut self,
        caller: Pid,
        request: TcpBoundedOpen,
    ) -> Result<u64, TcpBoundedError> {
        self.open_bounded_tcp(caller, request)
    }
    fn open_listener(&mut self, caller: Pid, request: TcpListen) -> Result<u64, Errno> {
        self.listen_tcp(caller, request)
    }
    fn open_listener6(&mut self, caller: Pid, request: TcpListen) -> Result<u64, Errno> {
        self.listen_tcp_for(caller, request, Protocol::Tcp6)
    }
    fn accept(&mut self, listener: u64, read: bool, write: bool) -> Result<TcpAccepted, Errno> {
        self.accept_listener(listener, read, write)
    }
    fn accept6(&mut self, listener: u64, read: bool, write: bool) -> Result<TcpAccepted6, Errno> {
        let (object, peer) = self.accept_listener_for(listener, read, write, Protocol::Tcp6)?;
        let Peer::V6(peer) = peer else {
            unreachable!("IPv6 listener returns an IPv6 peer")
        };
        Ok(TcpAccepted6 {
            object,
            peer: crate::user_runtime::SocketAddress6 {
                ipv6: peer.address.0,
                port: peer.port,
            },
        })
    }
    fn accept_for(
        &mut self,
        caller: Pid,
        listener: u64,
        read: bool,
        write: bool,
    ) -> Result<TcpAccepted, Errno> {
        let accepted = self.accept(listener, read, write)?;
        let at = self.tcp_index(accepted.object)?;
        self.tcp_descriptions[at]
            .as_mut()
            .expect("accepted stream")
            .creator = wire::Creator::Process(caller);
        Ok(accepted)
    }
    fn accept6_for(
        &mut self,
        caller: Pid,
        listener: u64,
        read: bool,
        write: bool,
    ) -> Result<TcpAccepted6, Errno> {
        let accepted = self.accept6(listener, read, write)?;
        let at = self.tcp_index(accepted.object)?;
        self.tcp_descriptions[at]
            .as_mut()
            .expect("accepted stream")
            .creator = wire::Creator::Process(caller);
        Ok(accepted)
    }
    fn retain(&mut self, object: u64) -> Result<(), Errno> {
        if let Some(d) = self.echoes6.iter_mut().flatten().find(|d| d.id == object) {
            d.references = d
                .references
                .checked_add(1)
                .filter(|n| *n <= 128)
                .ok_or(Errno::TooManyFiles)?;
            return Ok(());
        }
        if let Some(d) = self.echoes.iter_mut().flatten().find(|d| d.id == object) {
            d.references = d
                .references
                .checked_add(1)
                .filter(|n| *n <= 128)
                .ok_or(Errno::TooManyFiles)?;
            return Ok(());
        }
        if let Some(description) = self.listeners.iter_mut().flatten().find(|d| d.id == object) {
            description.references = description
                .references
                .checked_add(1)
                .filter(|n| *n <= 128)
                .ok_or(Errno::TooManyFiles)?;
            return Ok(());
        }
        if let Some(d) = self
            .tcp_descriptions
            .iter_mut()
            .flatten()
            .find(|s| s.id == object)
        {
            d.references = d
                .references
                .checked_add(1)
                .filter(|n| *n <= 128)
                .ok_or(Errno::TooManyFiles)?;
            return Ok(());
        }
        let at = self.index(object)?;
        let d = self.descriptions[at].as_mut().expect("description");
        d.references = d
            .references
            .checked_add(1)
            .filter(|n| *n <= 128)
            .ok_or(Errno::TooManyFiles)?;
        Ok(())
    }
    fn close(&mut self, object: u64) {
        self.retire(object).expect("owned socket reference");
    }
    fn send(&mut self, object: u64, bytes: &[u8]) -> Result<usize, Errno> {
        if let Some(at) = self.echo6_index(object) {
            return self.send_echo6_description(at, bytes);
        }
        if let Some(at) = self.echo_index(object) {
            return self.send_echo_description(at, bytes);
        }
        if let Ok(at) = self.tcp_index(object) {
            let description = self.tcp_ready(at, false)?;
            if !description.write {
                return Err(Errno::Permission);
            }
            let pool_at = self.tcp_pool_index(description.interface)?;
            return self.tcp_pools[pool_at]
                .as_mut()
                .map(|(_, pool)| pool)
                .ok_or(Errno::NotImplemented)?
                .send(&self.network, description.channel, bytes)
                .map_err(tcp_errno);
        }
        let at = self.index(object)?;
        self.revalidate(at)?;
        let d = self.descriptions[at].expect("description");
        if !d.write {
            return Err(Errno::Permission);
        }
        let queued = match d.peer {
            Peer::V4(peer) => matches!(
                self.network
                    .send_udp(d.socket, peer, bytes, self.now_ms)
                    .map_err(errno)?,
                SendOutcome::Queued { .. }
            ),
            Peer::V6(peer) => matches!(
                self.network
                    .send_udp6(d.socket, peer, bytes, self.now_ms)
                    .map_err(errno)?,
                SendOutcome::Queued { .. }
            ),
        };
        if queued {
            Ok(bytes.len())
        } else {
            Err(Errno::Again)
        }
    }
    fn receive(&mut self, object: u64, bytes: &mut [u8]) -> Result<usize, Errno> {
        if let Some(at) = self.echo6_index(object) {
            return self.receive_echo6_description(at, bytes);
        }
        if let Some(at) = self.echo_index(object) {
            return self.receive_echo_description(at, bytes);
        }
        if let Ok(at) = self.tcp_index(object) {
            let description = self.tcp_ready(at, true)?;
            if !description.read {
                return Err(Errno::Permission);
            }
            let pool_at = self.tcp_pool_index(description.interface)?;
            return match self.tcp_pools[pool_at]
                .as_mut()
                .map(|(_, pool)| pool)
                .ok_or(Errno::NotImplemented)?
                .receive(&self.network, description.channel, bytes)
                .map_err(tcp_errno)?
            {
                TcpRead::Bytes(count) => Ok(count),
                TcpRead::WouldBlock => Err(Errno::Again),
                TcpRead::EndOfStream => Ok(0),
            };
        }
        let at = self.index(object)?;
        self.revalidate(at)?;
        let d = self.descriptions[at].expect("description");
        if !d.read {
            return Err(Errno::Permission);
        }
        let Peer::V4(peer) = d.peer else {
            return self.receive_connected6(d, bytes);
        };
        for _ in 0..QUEUE_DEPTH {
            let data = self.network.peek_udp(d.socket).map_err(errno)?;
            if data.source == peer {
                return self
                    .network
                    .receive_udp(d.socket, bytes)
                    .map(|d| d.bytes)
                    .map_err(errno);
            }
            let mut discard = [0; UDP_BYTES];
            self.network
                .receive_udp(d.socket, &mut discard)
                .map_err(errno)?;
            self.filtered = self.filtered.saturating_add(1);
        }
        Err(Errno::Again)
    }
    fn close_write(&mut self, object: u64) -> Result<(), Errno> {
        let at = self.tcp_index(object)?;
        let description = self.tcp_ready(at, false)?;
        if !description.write {
            return Err(Errno::Permission);
        }
        let pool_at = self.tcp_pool_index(description.interface)?;
        self.tcp_pools[pool_at]
            .as_mut()
            .map(|(_, pool)| pool)
            .ok_or(Errno::NotImplemented)?
            .close_write(&self.network, description.channel)
            .map_err(tcp_errno)
    }
    fn quiescence(&mut self, object: u64) -> Result<TcpQuiescence, Errno> {
        let at = self.tcp_index(object)?;
        let description = self.tcp_ready(at, true)?;
        if !description.write {
            return Err(Errno::Permission);
        }
        let pool_at = self.tcp_pool_index(description.interface)?;
        let state = self.tcp_pools[pool_at]
            .as_mut()
            .map(|(_, pool)| pool)
            .ok_or(Errno::NotImplemented)?
            .quiescence(&self.network, description.channel)
            .map_err(tcp_errno)?;
        Ok(match state {
            crate::network::tcp::Quiescence::Pending => TcpQuiescence::Pending,
            crate::network::tcp::Quiescence::FinAcknowledged => TcpQuiescence::FinAcknowledged,
            crate::network::tcp::Quiescence::ClosedUnconfirmed => TcpQuiescence::ClosedUnconfirmed,
        })
    }
    fn inherit(&mut self, parent: Pid, child: Pid) -> Result<(), Errno> {
        if self.domains.iter().flatten().any(|d| d.pid == child) {
            return Err(Errno::Busy);
        }
        if let Some(parent) = self
            .domains
            .iter()
            .flatten()
            .find(|d| d.pid == parent)
            .copied()
        {
            let at = self
                .domains
                .iter()
                .position(Option::is_none)
                .ok_or(Errno::Again)?;
            self.domains[at] = Some(Domain {
                pid: child,
                policies: parent.policies,
                query: parent.query,
                diagnostic: parent.diagnostic,
                dhcp: parent.dhcp,
            });
        }
        Ok(())
    }
    fn forget(&mut self, pid: Pid) {
        for controller in self.dhcp_controls.iter_mut().flatten() {
            controller.forget_policy_owner(pid);
        }
        for slot in &mut self.domains {
            if slot.is_some_and(|d| d.pid == pid) {
                *slot = None;
            }
        }
    }
}
fn errno(error: Error) -> Errno {
    match error {
        Error::AddressTentative
        | Error::WouldBlock
        | Error::TransmitFull
        | Error::NeighborFull
        | Error::SentHistoryFull => Errno::Again,
        Error::BufferTooSmall { .. } | Error::MessageTooLarge => Errno::TooBig,
        Error::AddressInUse => Errno::Exists,
        Error::SocketFull => Errno::TooManyFiles,
        Error::Filtered => Errno::Permission,
        Error::StaleSocket => Errno::BadHandle,
        Error::DuplicateAddress
        | Error::StaleInterface
        | Error::LinkDown
        | Error::NoRoute
        | Error::NeighborTimeout => Errno::Io,
        _ => Errno::Invalid,
    }
}
fn tcp_errno(error: TcpFailure) -> Errno {
    match error {
        TcpFailure::WouldBlock => Errno::Again,
        TcpFailure::ConnectionClosed | TcpFailure::EndOfStream => Errno::BrokenPipe,
        TcpFailure::InvalidConfig | TcpFailure::InvalidState | TcpFailure::PortUsed => {
            Errno::Invalid
        }
        TcpFailure::Capacity => Errno::TooManyFiles,
        TcpFailure::StaleSocket | TcpFailure::Closed => Errno::BadHandle,
        TcpFailure::ClockReversed | TcpFailure::TimeOverflow => Errno::Invalid,
        TcpFailure::Core(error) => errno(error),
    }
}
