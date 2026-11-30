//! Connected UDP descriptions and explicit per-process network domains.
//! The original Network is moved in, never replaced or exposed to user numbers.
use super::{Ingest, OpenError, Session, Transmit};
use crate::{
    memory::Backend,
    network::{
        Budget, Endpoint, Error, InterfaceId, Ipv4, Network, SendOutcome, SocketId, TransmitStatus,
        QUEUE_DEPTH, SOCKETS, UDP_BYTES,
    },
    user_runtime::{Errno, IoOwner, Pid, Runtime, ServiceKey, SocketServices, UdpOpen},
};
use core::sync::atomic::{AtomicU64, Ordering};
static OBJECTS: AtomicU64 = AtomicU64::new(1);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    interface: InterfaceId,
    local: [u16; 2],
    network: Ipv4,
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
            interface,
            local,
            network,
            prefix,
            remote,
            read: rights[0],
            write: rights[1],
        })
    }
    fn allows(self, request: UdpOpen) -> bool {
        (self.local[0]..=self.local[1]).contains(&request.local_port)
            && (self.remote[0]..=self.remote[1]).contains(&request.peer.port)
            && self.network.contains(Ipv4(request.peer.ipv4), self.prefix)
            && Ipv4(request.peer.ipv4).unicast()
            && (request.read || request.write)
            && (!request.read || self.read)
            && (!request.write || self.write)
    }
}
#[derive(Clone, Copy)]
struct Domain {
    pid: Pid,
    policy: Policy,
}
#[derive(Clone, Copy)]
struct Description {
    id: u64,
    socket: SocketId,
    peer: Endpoint,
    references: usize,
    read: bool,
    write: bool,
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
pub struct Service {
    key: ServiceKey,
    network: Network,
    domains: [Option<Domain>; 16],
    descriptions: [Option<Description>; SOCKETS],
    now_ms: u64,
    filtered: u64,
}
impl Service {
    pub fn new(network: Network) -> Result<Self, Errno> {
        Ok(Self {
            key: ServiceKey::new()?,
            network,
            domains: [None; 16],
            descriptions: [None; SOCKETS],
            now_ms: 0,
            filtered: 0,
        })
    }
    /// Privileged policy assignment to a live process in the supplied Runtime.
    /// No default allow-domain, implicit public DNS or host network is created.
    pub fn authorize<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>(
        &mut self,
        runtime: &mut Runtime<B, F, V, M, C>,
        pid: Pid,
        policy: Policy,
    ) -> Result<(), Errno> {
        runtime.io_owner(pid).map_err(|_| Errno::Permission)?;
        self.network.config(policy.interface).map_err(errno)?;
        if self.domains.iter().flatten().any(|d| d.pid == pid) {
            return Err(Errno::Busy);
        }
        let at = self
            .domains
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Again)?;
        runtime.bind_socket_service(pid, &self.key)?;
        self.domains[at] = Some(Domain { pid, policy });
        Ok(())
    }
    pub fn advance(&mut self, now_ms: u64) -> Result<(), Error> {
        if now_ms < self.now_ms {
            return Err(Error::ClockReversed);
        }
        self.network.expire_fragments(now_ms)?;
        self.now_ms = now_ms;
        Ok(())
    }
    pub fn stats(&self) -> Stats {
        Stats {
            actors: self.domains.iter().flatten().count(),
            sockets: self.descriptions.iter().flatten().count(),
            references: self
                .descriptions
                .iter()
                .flatten()
                .map(|s| s.references)
                .sum(),
            filtered_datagrams: self.filtered,
        }
    }
    /// The caller chooses the original interface worker and Budget explicitly.
    fn session<'a, B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>(
        &'a mut self,
        runtime: &'a mut Runtime<B, F, V, M, C>,
        owner: IoOwner,
        interface: InterfaceId,
    ) -> Result<Session<'a, B, F, V, M, C>, OpenError> {
        Session::open(runtime, &mut self.network, owner, interface)
    }
    pub fn ingest<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>(
        &mut self,
        runtime: &mut Runtime<B, F, V, M, C>,
        owner: IoOwner,
        interface: InterfaceId,
        bytes: &[u8],
        budget: &mut Budget,
    ) -> Result<Ingest, OpenError> {
        let now = self.now_ms;
        self.session(runtime, owner, interface)?
            .ingest(bytes, budget, now)
            .map_err(OpenError::Network)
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
impl SocketServices for Service {
    fn key(&self) -> &ServiceKey {
        &self.key
    }
    fn open_udp(&mut self, caller: Pid, request: UdpOpen) -> Result<u64, Errno> {
        let policy = self
            .domains
            .iter()
            .flatten()
            .find(|d| d.pid == caller)
            .ok_or(Errno::Permission)?
            .policy;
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
            socket,
            peer: Endpoint {
                address: Ipv4(request.peer.ipv4),
                port: request.peer.port,
            },
            references: 1,
            read: request.read,
            write: request.write,
        });
        Ok(id)
    }
    fn retain(&mut self, object: u64) -> Result<(), Errno> {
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
        let d = self.descriptions[self.index(object)?].expect("description");
        if !d.write {
            return Err(Errno::Permission);
        }
        match self
            .network
            .send_udp(d.socket, d.peer, bytes, self.now_ms)
            .map_err(errno)?
        {
            SendOutcome::Queued { .. } => Ok(bytes.len()),
            SendOutcome::Resolving { .. } => Err(Errno::Again),
        }
    }
    fn receive(&mut self, object: u64, bytes: &mut [u8]) -> Result<usize, Errno> {
        let d = self.descriptions[self.index(object)?].expect("description");
        if !d.read {
            return Err(Errno::Permission);
        }
        for _ in 0..QUEUE_DEPTH {
            let data = self.network.peek_udp(d.socket).map_err(errno)?;
            if data.source == d.peer {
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
                policy: parent.policy,
            });
        }
        Ok(())
    }
    fn forget(&mut self, pid: Pid) {
        for slot in &mut self.domains {
            if slot.is_some_and(|d| d.pid == pid) {
                *slot = None;
            }
        }
    }
}
fn errno(error: Error) -> Errno {
    match error {
        Error::WouldBlock | Error::TransmitFull | Error::NeighborFull | Error::SentHistoryFull => {
            Errno::Again
        }
        Error::BufferTooSmall { .. } | Error::MessageTooLarge => Errno::TooBig,
        Error::AddressInUse => Errno::Exists,
        Error::SocketFull => Errno::TooManyFiles,
        Error::Filtered => Errno::Permission,
        Error::StaleSocket => Errno::BadHandle,
        Error::StaleInterface | Error::LinkDown | Error::NoRoute | Error::NeighborTimeout => {
            Errno::Io
        }
        _ => Errno::Invalid,
    }
}
