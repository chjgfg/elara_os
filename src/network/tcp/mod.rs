//! Reliable IPv4 and exact-epoch IPv6 streams through the existing core gates.
//! No host backend, allocation, hidden clock, worker or Runtime is created.
pub mod channels;
mod diagnostic;
pub use diagnostic::{Diagnostic4, DiagnosticExcluded4};
mod quiescence;
pub use quiescence::Quiescence;
mod device;
pub(crate) mod flow;
pub(crate) mod ipv4;
mod ipv6;
pub use ipv4::Binding4;
mod lifecycle;
#[cfg(test)]
use super::wire;
use super::{
    queue::Queue, AddressFamily, Endpoint, Error, Frame, InterfaceId, Ipv4, Network, SendOutcome,
    QUEUE_DEPTH,
};
use core::matches;
use flow::Peer;
pub use ipv6::Accept6;
pub use smoltcp::{iface::SocketStorage, socket::tcp::State};
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    socket::tcp as protocol,
    time::{Duration, Instant},
    wire::{HardwareAddress, IpAddress, IpCidr},
};
pub const CONNECTIONS: usize = 4;
pub const MAX_BUFFER_BYTES: usize = 65_535;
/// One IPv4 CIDR and the original static/autonomous IPv6 address pair.
pub const IP_ADDRESS_SLOTS: usize = 1 + super::ipv6::addressing::IPV6_ADDRESSES;
const _: () = assert!(smoltcp::config::IFACE_MAX_ADDR_COUNT == IP_ADDRESS_SLOTS);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Lease {
    pub interface: InterfaceId,
    pub epoch: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Id {
    lease: Lease,
    slot: usize,
    generation: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    ConnectionClosed,
    Core(Error),
    InvalidConfig,
    InvalidState,
    Capacity,
    PortUsed,
    StaleSocket,
    Closed,
    WouldBlock,
    EndOfStream,
    ClockReversed,
    TimeOverflow,
}
impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Core(error)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Read {
    Bytes(usize),
    WouldBlock,
    EndOfStream,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accept {
    Pending,
    Connected(Endpoint),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Remove {
    OnlyClosed,
    AbortUnconfirmed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retirement {
    Closed,
    AlreadyRemoved,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Egress {
    Idle,
    Drained,
    Resolving {
        next_hop: Ipv4,
        retry_at: u64,
    },
    Resolving6 {
        next_hop: super::Ipv6,
        retry_at: u64,
    },
    Backpressured,
    Rejected(Error),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PollReport {
    pub closed_connections: usize,
    pub received: usize,
    pub generated: usize,
    pub queued: usize,
    pub staged: usize,
    pub egress: Egress,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wake {
    Idle,
    At(u64),
}
#[derive(Clone, Copy)]
struct Entry {
    ipv4_binding: Option<Binding4>,
    ipv6_address: Option<super::ipv6::addressing::AddressId6>,
    owned: Owned,
    generation: u64,
    port: u16,
    passive: bool,
    shared: bool,
    peer: Option<Peer>,
    family: AddressFamily,
    completed: Option<u64>,
    close_proof: quiescence::CloseProof,
}
#[derive(Clone, Copy)]
enum Owned {
    Active(SocketHandle),
    Closed,
}
impl Entry {
    fn handle(self) -> Result<SocketHandle, Failure> {
        match self.owned {
            Owned::Active(handle) => Ok(handle),
            Owned::Closed => Err(Failure::ConnectionClosed),
        }
    }
}
fn address(ip: Ipv4) -> IpAddress {
    IpAddress::v4(ip.0[0], ip.0[1], ip.0[2], ip.0[3])
}
fn socket_peer(socket: &protocol::Socket<'_>) -> Option<Peer> {
    socket.remote_endpoint().map(Peer::from)
}
fn instant(now: u64) -> Result<Instant, Failure> {
    // Leave signed timer arithmetic a large explicit horizon; never cast a
    // wrapping u64 clock into an earlier smoltcp instant.
    if now > i64::MAX as u64 / 2 {
        return Err(Failure::TimeOverflow);
    }
    Ok(Instant::from_millis(now as i64))
}
pub struct Service<'a> {
    lease: Lease,
    interface: Interface,
    sockets: SocketSet<'a>,
    retired: [Option<smoltcp::socket::Socket<'a>>; CONNECTIONS],
    entries: [Option<Entry>; CONNECTIONS],
    generations: [u64; CONNECTIONS],
    ports: [u64; 1024],
    capacity: usize,
    outgoing: Queue<Frame, QUEUE_DEPTH>,
    now: u64,
    timeout_ms: u64,
    completions: u64,
    closed: bool,
    suspended: bool,
    bound_ipv4: (Ipv4, u8),
}
impl<'a> Service<'a> {
    /// seed must come from trusted entropy for a real network. Fixed seeds in
    /// fixtures do not establish secure ISN generation for an OS deployment.
    pub fn open(
        network: &mut Network,
        id: InterfaceId,
        storage: &'a mut [SocketStorage<'a>],
        now: u64,
        seed: u64,
        timeout_ms: u64,
    ) -> Result<Self, Failure> {
        let time = instant(now)?;
        if seed == 0
            || !(1..=600_000).contains(&timeout_ms)
            || storage.is_empty()
            || storage.len() > CONNECTIONS
        {
            return Err(Failure::InvalidConfig);
        }
        let capacity = storage.len();
        let sockets = SocketSet::new(storage);
        if sockets.iter().next().is_some() {
            return Err(Failure::InvalidConfig);
        }
        let config = network.config(id)?;
        let mut outgoing = Queue::new();
        let mut device = device::Device::empty(&mut outgoing, config.mtu());
        let mut settings = Config::new(HardwareAddress::Ip);
        settings.random_seed = seed;
        let mut interface = Interface::new(settings, &mut device, time);
        interface.update_ip_addrs(|addrs| {
            assert!(addrs
                .push(IpCidr::new(address(config.address), config.prefix))
                .is_ok())
        });
        // Medium::Ip never resolves this route: it only allows protocol output.
        // The authoritative connected/static/gateway decision is Network's.
        interface
            .routes_mut()
            .add_default_ipv4_route(config.address.0.into())
            .map_err(|_| Failure::InvalidConfig)?;
        let lease = network.tcp_open(id, now)?;
        Ok(Self {
            lease,
            interface,
            sockets,
            retired: core::array::from_fn(|_| None),
            entries: [None; CONNECTIONS],
            generations: [0; CONNECTIONS],
            ports: [0; 1024],
            capacity,
            outgoing,
            now,
            timeout_ms,
            completions: 0,
            closed: false,
            suspended: false,
            bound_ipv4: (config.address, config.prefix),
        })
    }
    fn validate(&self, network: &Network) -> Result<(), Failure> {
        if self.closed {
            return Err(Failure::Closed);
        }
        if self.suspended {
            network.tcp_attachment_identity(self.lease, false)?;
            return Err(Failure::InvalidState);
        }
        network.tcp_config(self.lease)?;
        Ok(())
    }
    fn entry(&self, network: &Network, id: Id) -> Result<Entry, Failure> {
        let entry = self.identity_entry(network, id)?;
        if let Some(binding) = entry.ipv4_binding {
            network
                .tcp_binding4(self.lease, binding)
                .map_err(|_| Failure::StaleSocket)?;
        }
        if let Some(address) = entry.ipv6_address {
            network
                .tcp_binding6(self.lease, address, false)
                .map_err(|_| Failure::StaleSocket)?;
        }
        Ok(entry)
    }
    // Retirement may reclaim the exact old descriptor after its address epoch
    // is revoked. Normal capability operations always use entry() above.
    fn identity_entry(&self, network: &Network, id: Id) -> Result<Entry, Failure> {
        self.validate(network)?;
        if id.lease != self.lease {
            return Err(Failure::StaleSocket);
        }
        self.entries
            .get(id.slot)
            .and_then(|v| *v)
            .filter(|e| e.generation == id.generation)
            .ok_or(Failure::StaleSocket)
    }
    fn free(&self, port: u16) -> Result<(usize, u64), Failure> {
        self.unused_port(port)?;
        self.free_slot()
    }
    fn unused_port(&self, port: u16) -> Result<(), Failure> {
        if port == 0 {
            return Err(Failure::InvalidConfig);
        }
        if self.ports[port as usize / 64] & (1u64 << (port % 64)) != 0 {
            return Err(Failure::PortUsed);
        }
        Ok(())
    }
    fn free_slot(&self) -> Result<(usize, u64), Failure> {
        let slot = self.entries[..self.capacity]
            .iter()
            .position(Option::is_none)
            .ok_or(Failure::Capacity)?;
        Ok((
            slot,
            self.generations[slot]
                .checked_add(1)
                .ok_or(Failure::Capacity)?,
        ))
    }
    fn socket(&self, rx: &'a mut [u8], tx: &'a mut [u8]) -> Result<protocol::Socket<'a>, Failure> {
        if rx.is_empty()
            || tx.is_empty()
            || rx.len() > MAX_BUFFER_BYTES
            || tx.len() > MAX_BUFFER_BYTES
        {
            return Err(Failure::InvalidConfig);
        }
        let mut socket = protocol::Socket::new(
            protocol::SocketBuffer::new(rx),
            protocol::SocketBuffer::new(tx),
        );
        socket.set_congestion_control(protocol::CongestionControl::Reno);
        socket.set_timeout(Some(Duration::from_millis(self.timeout_ms)));
        Ok(socket)
    }
    fn insert(
        &mut self,
        socket: protocol::Socket<'a>,
        port: u16,
        slot: usize,
        generation: u64,
        passive: bool,
        family: AddressFamily,
    ) -> Id {
        let handle = self.sockets.add(socket);
        self.entries[slot] = Some(Entry {
            ipv4_binding: None,
            ipv6_address: None,
            owned: Owned::Active(handle),
            generation,
            port,
            passive,
            shared: false,
            peer: socket_peer(self.sockets.get::<protocol::Socket>(handle)),
            family,
            completed: None,
            close_proof: quiescence::CloseProof::Unconfirmed,
        });
        self.generations[slot] = generation;
        self.ports[port as usize / 64] |= 1u64 << (port % 64);
        Id {
            lease: self.lease,
            slot,
            generation,
        }
    }
    pub fn listen(
        &mut self,
        network: &Network,
        port: u16,
        rx: &'a mut [u8],
        tx: &'a mut [u8],
    ) -> Result<Id, Failure> {
        self.validate(network)?;
        let binding = network.tcp_address4(self.lease)?;
        let (slot, generation) = self.free(port)?;
        let mut socket = self.socket(rx, tx)?;
        self.sync4(network)?;
        socket
            .listen((address(binding.address), port))
            .map_err(|_| Failure::InvalidConfig)?;
        let id = self.insert(socket, port, slot, generation, true, AddressFamily::Ipv4);
        Ok(self.ipv4_entry(id, binding))
    }
    pub fn connect(
        &mut self,
        network: &Network,
        local_port: u16,
        remote: Endpoint,
        rx: &'a mut [u8],
        tx: &'a mut [u8],
    ) -> Result<Id, Failure> {
        self.validate(network)?;
        let binding = network.tcp_address4(self.lease)?;
        network.tcp_route(self.lease, remote.address)?;
        if remote.port == 0 {
            return Err(Failure::InvalidConfig);
        }
        let (slot, generation) = self.free(local_port)?;
        let mut socket = self.socket(rx, tx)?;
        self.sync4(network)?;
        socket
            .connect(
                self.interface.context(),
                (address(remote.address), remote.port),
                (address(binding.address), local_port),
            )
            .map_err(|_| Failure::InvalidConfig)?;
        let id = self.insert(
            socket,
            local_port,
            slot,
            generation,
            false,
            AddressFamily::Ipv4,
        );
        Ok(self.ipv4_entry(id, binding))
    }
    pub fn interface_id(&self, network: &Network) -> Result<InterfaceId, Failure> {
        self.validate(network)?;
        Ok(self.lease.interface)
    }
    /// Bind buffers once, without a tuple or any transmitted packet.
    pub fn reserve(
        &mut self,
        network: &Network,
        rx: &'a mut [u8],
        tx: &'a mut [u8],
    ) -> Result<Id, Failure> {
        self.validate(network)?;
        self.reserve_buffers(rx, tx)
    }
    fn reserve_buffers(&mut self, rx: &'a mut [u8], tx: &'a mut [u8]) -> Result<Id, Failure> {
        let (slot, generation) = self.free_slot()?;
        let socket = self.socket(rx, tx)?;
        let handle = self.sockets.add(socket);
        self.retired[slot] = Some(self.sockets.remove(handle));
        self.entries[slot] = Some(Entry {
            ipv4_binding: None,
            ipv6_address: None,
            owned: Owned::Closed,
            generation,
            port: 0,
            passive: false,
            shared: false,
            peer: None,
            family: AddressFamily::Ipv4,
            completed: None,
            close_proof: quiescence::CloseProof::Unconfirmed,
        });
        self.generations[slot] = generation;
        Ok(Id {
            lease: self.lease,
            slot,
            generation,
        })
    }
    fn reusable(&self, network: &Network, id: Id) -> Result<(Entry, u64), Failure> {
        let entry = self.identity_entry(network, id)?;
        if !matches!(entry.owned, Owned::Closed) {
            return Err(Failure::InvalidState);
        }
        let generation = self.generations[id.slot]
            .checked_add(1)
            .ok_or(Failure::Capacity)?;
        Ok((entry, generation))
    }
    fn publish_reused(
        &mut self,
        id: Id,
        handle: SocketHandle,
        generation: u64,
        port: u16,
        passive: bool,
        family: AddressFamily,
    ) -> Id {
        self.entries[id.slot] = Some(Entry {
            ipv4_binding: None,
            ipv6_address: None,
            owned: Owned::Active(handle),
            generation,
            port,
            passive,
            shared: false,
            peer: socket_peer(self.sockets.get::<protocol::Socket>(handle)),
            family,
            completed: None,
            close_proof: quiescence::CloseProof::Unconfirmed,
        });
        self.generations[id.slot] = generation;
        self.ports[port as usize / 64] |= 1u64 << (port % 64);
        Id {
            lease: self.lease,
            slot: id.slot,
            generation,
        }
    }
    /// Reuse the original buffers with a fresh, never-used outbound local port.
    pub fn reconnect(
        &mut self,
        network: &Network,
        id: Id,
        port: u16,
        remote: Endpoint,
    ) -> Result<Id, Failure> {
        let (_, generation) = self.reusable(network, id)?;
        self.unused_port(port)?;
        network.tcp_route(self.lease, remote.address)?;
        if remote.port == 0 {
            return Err(Failure::InvalidConfig);
        }
        let binding = network.tcp_address4(self.lease)?;
        self.sync4(network)?;
        let local = address(binding.address);
        let socket = self.retired[id.slot].take().ok_or(Failure::Capacity)?;
        let handle = self.sockets.add(socket);
        self.sockets
            .get_mut::<protocol::Socket>(handle)
            .set_congestion_control(protocol::CongestionControl::Reno);
        let result = self.sockets.get_mut::<protocol::Socket>(handle).connect(
            self.interface.context(),
            (address(remote.address), remote.port),
            (local, port),
        );
        if result.is_err() {
            self.retired[id.slot] = Some(self.sockets.remove(handle));
            return Err(Failure::InvalidConfig);
        }
        let fresh = self.publish_reused(id, handle, generation, port, false, AddressFamily::Ipv4);
        Ok(self.ipv4_entry(fresh, binding))
    }
    /// Bind already registered buffers to a passive endpoint. Failure retains
    /// the reserved slot and its original buffers. Only this same passive slot
    /// may reuse its port; every different port still passes the original
    /// never-reused-port guard. This does not allocate a listener backlog.
    pub fn listen_reserved(&mut self, network: &Network, id: Id, port: u16) -> Result<Id, Failure> {
        let (entry, generation) = self.reusable(network, id)?;
        if !entry.passive
            || entry.port != port
            || entry.shared
            || entry.family != AddressFamily::Ipv4
        {
            self.unused_port(port)?;
        }
        let binding = network.tcp_address4(self.lease)?;
        self.sync4(network)?;
        let local = address(binding.address);
        let socket = self.retired[id.slot].take().ok_or(Failure::Capacity)?;
        let handle = self.sockets.add(socket);
        self.sockets
            .get_mut::<protocol::Socket>(handle)
            .set_congestion_control(protocol::CongestionControl::Reno);
        if self
            .sockets
            .get_mut::<protocol::Socket>(handle)
            .listen((local, port))
            .is_err()
        {
            self.retired[id.slot] = Some(self.sockets.remove(handle));
            return Err(Failure::InvalidConfig);
        }
        let fresh = self.publish_reused(id, handle, generation, port, true, AddressFamily::Ipv4);
        Ok(self.ipv4_entry(fresh, binding))
    }
    /// Only Pool's validated listener owner may share an already claimed port.
    fn listen_shared_reserved(
        &mut self,
        network: &Network,
        id: Id,
        port: u16,
        family: AddressFamily,
        ipv6_address: Option<super::ipv6::addressing::AddressId6>,
    ) -> Result<Id, Failure> {
        let (_, generation) = self.reusable(network, id)?;
        if port == 0 {
            return Err(Failure::InvalidConfig);
        }
        let ipv4_binding = if family == AddressFamily::Ipv4 {
            Some(network.tcp_address4(self.lease)?)
        } else {
            None
        };
        let local = match family {
            AddressFamily::Ipv4 => {
                self.sync4(network)?;
                address(ipv4_binding.ok_or(Failure::InvalidConfig)?.address)
            }
            AddressFamily::Ipv6 => {
                self.local6(network, ipv6_address.ok_or(Failure::InvalidConfig)?, false)?
            }
        };
        let socket = self.retired[id.slot].take().ok_or(Failure::Capacity)?;
        let handle = self.sockets.add(socket);
        let socket = self.sockets.get_mut::<protocol::Socket>(handle);
        socket.set_congestion_control(protocol::CongestionControl::Reno);
        if socket.listen((local, port)).is_err() {
            self.retired[id.slot] = Some(self.sockets.remove(handle));
            return Err(Failure::InvalidConfig);
        }
        let fresh = self.publish_reused(id, handle, generation, port, true, family);
        self.entries[id.slot]
            .as_mut()
            .expect("published slot")
            .ipv6_address = ipv6_address;
        self.entries[id.slot]
            .as_mut()
            .expect("published slot")
            .ipv4_binding = ipv4_binding;
        self.entries[id.slot]
            .as_mut()
            .expect("published slot")
            .shared = true;
        Ok(fresh)
    }
    /// Rearm a retired passive endpoint. This remains one connection per slot,
    /// not a POSIX accept backlog. A new generation and fresh ISN are mandatory.
    pub fn relisten(&mut self, network: &Network, id: Id) -> Result<Id, Failure> {
        let (entry, _) = self.reusable(network, id)?;
        if !entry.passive {
            return Err(Failure::InvalidState);
        }
        match entry.family {
            AddressFamily::Ipv4 => self.listen_reserved(network, id, entry.port),
            AddressFamily::Ipv6 => self.listen6_address_reserved(
                network,
                id,
                entry.port,
                entry.ipv6_address.ok_or(Failure::InvalidConfig)?,
            ),
        }
    }
    pub fn state(&self, network: &Network, id: Id) -> Result<State, Failure> {
        Ok(match self.entry(network, id)?.owned {
            Owned::Active(handle) => self.sockets.get::<protocol::Socket>(handle).state(),
            Owned::Closed => State::Closed,
        })
    }
    pub fn accept(&self, network: &Network, id: Id) -> Result<Accept, Failure> {
        if self.entry(network, id)?.family != AddressFamily::Ipv4 {
            return Err(Failure::Core(Error::AddressFamilyMismatch));
        }
        let socket = self
            .sockets
            .get::<protocol::Socket>(self.entry(network, id)?.handle()?);
        if matches!(socket.state(), State::Listen | State::SynReceived) {
            return Ok(Accept::Pending);
        }
        if !matches!(socket.state(), State::Established | State::CloseWait) {
            return Err(Failure::InvalidState);
        }
        let endpoint = socket.remote_endpoint().ok_or(Failure::InvalidState)?;
        Ok(Accept::Connected(
            Peer::from(endpoint)
                .v4()
                .ok_or(Failure::Core(Error::AddressFamilyMismatch))?,
        ))
    }
    pub fn send(&mut self, network: &Network, id: Id, bytes: &[u8]) -> Result<usize, Failure> {
        let entry = self.entry(network, id)?;
        let count = self
            .sockets
            .get_mut::<protocol::Socket>(entry.handle()?)
            .send_slice(bytes)
            .map_err(|_| Failure::InvalidState)?;
        if count == 0 && !bytes.is_empty() {
            return Err(Failure::WouldBlock);
        }
        Ok(count)
    }
    pub fn receive(
        &mut self,
        network: &Network,
        id: Id,
        bytes: &mut [u8],
    ) -> Result<Read, Failure> {
        let entry = self.entry(network, id)?;
        let result = match entry.owned {
            Owned::Active(handle) => self
                .sockets
                .get_mut::<protocol::Socket>(handle)
                .recv_slice(bytes),
            Owned::Closed => match self.retired[id.slot].as_mut() {
                Some(smoltcp::socket::Socket::Tcp(socket)) => socket.recv_slice(bytes),
                _ => return Err(Failure::ConnectionClosed),
            },
        };
        match result {
            Ok(0) if !bytes.is_empty() => Ok(Read::WouldBlock),
            Ok(count) => Ok(Read::Bytes(count)),
            Err(protocol::RecvError::Finished) => Ok(Read::EndOfStream),
            Err(protocol::RecvError::InvalidState) => Err(Failure::InvalidState),
        }
    }
    /// FIN closes only the transmit half. Receive remains usable until peer EOF.
    pub fn close_write(&mut self, network: &Network, id: Id) -> Result<(), Failure> {
        let entry = self.entry(network, id)?;
        self.sockets
            .get_mut::<protocol::Socket>(entry.handle()?)
            .close();
        Ok(())
    }
    pub fn remove(&mut self, network: &mut Network, id: Id, mode: Remove) -> Result<(), Failure> {
        self.retire(network, id, mode)?;
        self.retired[id.slot] = None;
        self.entries[id.slot] = None;
        Ok(())
    }
    /// Application-channel teardown also works after interface/service revocation.
    /// Verify identity before treating absence as a retired resource; never purge
    /// another service's queue or shut down its unrelated connections.
    pub(crate) fn remove_channel(
        &mut self,
        network: &mut Network,
        id: Id,
    ) -> Result<Retirement, Failure> {
        if id.lease != self.lease
            || self.lease.interface.instance != network.instance_id()
            || self.generations.get(id.slot) != Some(&id.generation)
        {
            return Err(Failure::StaleSocket);
        }
        let Some(entry) = self.entries[id.slot] else {
            return Ok(Retirement::AlreadyRemoved);
        };
        match network.tcp_config(self.lease) {
            Ok(_) => {
                self.remove(network, id, Remove::AbortUnconfirmed)?;
                return Ok(Retirement::Closed);
            }
            Err(Error::StaleInterface | Error::StaleTransport) => {}
            Err(error) => return Err(error.into()),
        }
        // Core revocation already removed owned TX/RX; only local copies remain.
        self.purge_staged(entry);
        if let Owned::Active(handle) = entry.owned {
            self.sockets.remove(handle);
        }
        self.retired[id.slot] = None;
        self.entries[id.slot] = None;
        Ok(Retirement::AlreadyRemoved)
    }
    /// Clear owned copies while retaining the original buffers for explicit reuse.
    pub fn retire(&mut self, network: &mut Network, id: Id, mode: Remove) -> Result<(), Failure> {
        let entry = self.identity_entry(network, id)?;
        let closed = match entry.owned {
            Owned::Closed => true,
            Owned::Active(handle) => {
                self.sockets.get::<protocol::Socket>(handle).state() == State::Closed
            }
        };
        if mode == Remove::OnlyClosed && !closed {
            return Err(Failure::InvalidState);
        }
        self.purge_owned(network, entry)?;
        if let Owned::Active(handle) = entry.owned {
            self.sockets.get_mut::<protocol::Socket>(handle).abort();
            self.retired[id.slot] = Some(self.sockets.remove(handle));
        }
        self.entries[id.slot]
            .as_mut()
            .expect("validated entry")
            .owned = Owned::Closed;
        Ok(())
    }
    fn purge_owned(&mut self, network: &mut Network, entry: Entry) -> Result<(), Failure> {
        if entry.shared {
            if let Some(peer) = entry.peer {
                network.tcp_purge_flow(self.lease, entry.port, peer)?;
            }
        } else {
            network.tcp_purge(self.lease, Some(entry.port))?;
        }
        self.purge_staged(entry);
        Ok(())
    }
    fn purge_staged(&mut self, entry: Entry) {
        for _ in 0..self.outgoing.len() {
            let frame = self.outgoing.pop().expect("bounded queue");
            let remove = flow::packet(super::Link::Loopback, frame.as_bytes()).is_some_and(
                |(source, destination)| {
                    source.port == entry.port && (!entry.shared || entry.peer == Some(destination))
                },
            );
            if !remove {
                assert!(self.outgoing.push(frame).is_ok());
            }
        }
    }
    fn reap_closed(&mut self, network: &mut Network) -> Result<usize, Failure> {
        let mut closed = 0;
        for at in 0..self.capacity {
            let Some(entry) = self.entries[at] else {
                continue;
            };
            let Owned::Active(handle) = entry.owned else {
                continue;
            };
            if self.sockets.get::<protocol::Socket>(handle).state() != State::Closed {
                continue;
            }
            self.purge_owned(network, entry)?;
            self.retired[at] = Some(self.sockets.remove(handle));
            self.entries[at].as_mut().expect("live entry").owned = Owned::Closed;
            closed += 1;
        }
        Ok(closed)
    }
    fn maintain(&mut self, time: Instant, mtu: usize) {
        // smoltcp stops an egress scan at the first exhausted TX token. Visit
        // sockets individually so that an earlier retransmitter cannot starve
        // another socket's expiry while the real output queues are blocked.
        // Moving only descriptors preserves the original borrowed byte buffers.
        // SocketSet metadata is neighbor deferral only; Medium::Ip delegates all
        // neighbor/route authority to Network, so recreating it adds no route.
        let mut held: [Option<smoltcp::socket::Socket<'a>>; CONNECTIONS] =
            core::array::from_fn(|_| None);
        for (at, entry) in self.entries.iter().enumerate() {
            if let Some(Entry {
                owned: Owned::Active(handle),
                ..
            }) = entry
            {
                held[at] = Some(self.sockets.remove(*handle));
            }
        }
        for slot in &mut held {
            let Some(socket) = slot.take() else {
                continue;
            };
            let handle = self.sockets.add(socket);
            let mut maintenance = device::Device::empty(&mut self.outgoing, mtu);
            self.interface
                .poll_egress(time, &mut maintenance, &mut self.sockets);
            *slot = Some(self.sockets.remove(handle));
        }
        for (at, socket) in held.into_iter().enumerate() {
            if let Some(socket) = socket {
                self.entries[at].as_mut().expect("active entry").owned =
                    Owned::Active(self.sockets.add(socket));
            }
        }
    }
    fn order_ingress(&mut self) {
        // smoltcp scans SocketSet in storage order. A bare retransmitted SYN
        // also matches Listen, so exact tuples must precede wildcard listeners.
        // Move descriptors only, retaining every original caller byte buffer.
        let mut held: [Option<smoltcp::socket::Socket<'a>>; CONNECTIONS] =
            core::array::from_fn(|_| None);
        for (at, entry) in self.entries.iter().enumerate() {
            if let Some(Entry {
                owned: Owned::Active(handle),
                ..
            }) = entry
            {
                held[at] = Some(self.sockets.remove(*handle));
            }
        }
        for listening in [false, true] {
            for (at, socket) in held.iter_mut().enumerate() {
                let Some(smoltcp::socket::Socket::Tcp(tcp)) = socket.as_ref() else {
                    continue;
                };
                if (tcp.state() == State::Listen) == listening {
                    let handle = self.sockets.add(socket.take().expect("selected socket"));
                    self.entries[at].as_mut().expect("active entry").owned = Owned::Active(handle);
                }
            }
        }
    }
    fn capture_peers(&mut self, network: &mut Network) -> Result<(), Failure> {
        let mut resets = [None; CONNECTIONS];
        for (at, slot) in self.entries.iter_mut().enumerate() {
            let Some(entry) = slot else { continue };
            if let Owned::Active(handle) = entry.owned {
                let socket = self.sockets.get::<protocol::Socket>(handle);
                let peer = socket_peer(socket);
                // smoltcp returns a reset half-open passive socket to Listen,
                // clearing its tuple. Revoke old replies before another SYN
                // can give this reservation a different peer in the same poll.
                if entry.shared && socket.state() == State::Listen {
                    if let Some(old) = entry.peer.take() {
                        resets[at] = Some(Entry {
                            peer: Some(old),
                            ..*entry
                        });
                    }
                    entry.completed = None;
                }
                if let Some(peer) = peer {
                    entry.peer = Some(peer);
                }
                if entry.completed.is_none()
                    && matches!(socket.state(), State::Established | State::CloseWait)
                {
                    self.completions = self.completions.checked_add(1).ok_or(Failure::Capacity)?;
                    entry.completed = Some(self.completions);
                }
            }
        }
        // A rejected ACK can generate a direct reply during ingress, before
        // a later RST returns the reservation to Listen in this same poll.
        // Revoke both local staging and core ownership before the next packet.
        for reset in resets.into_iter().flatten() {
            self.purge_owned(network, reset)?;
        }
        Ok(())
    }
    fn flush(
        &mut self,
        network: &mut Network,
        now: u64,
        left: &mut usize,
        queued: &mut usize,
    ) -> Egress {
        let mut status = Egress::Idle;
        while *left != 0 {
            let Some(frame) = self.outgoing.front() else {
                return status;
            };
            *left -= 1;
            if frame.as_bytes().first().is_some_and(|byte| byte >> 4 == 6) {
                match network.tcp_send6(self.lease, frame.clone(), now) {
                    Ok(SendOutcome::Queued { .. }) => {
                        self.outgoing.pop();
                        *queued += 1;
                        status = Egress::Drained;
                        continue;
                    }
                    Ok(SendOutcome::Resolving {
                        next_hop, retry_at, ..
                    }) => return Egress::Resolving6 { next_hop, retry_at },
                    Err(Error::TransmitFull) => return Egress::Backpressured,
                    Err(error) => {
                        self.outgoing.pop();
                        return Egress::Rejected(error);
                    }
                }
            }
            match network.tcp_send(self.lease, frame.clone(), now) {
                Ok(SendOutcome::Queued { .. }) => {
                    self.outgoing.pop();
                    *queued += 1;
                    status = Egress::Drained;
                }
                Ok(SendOutcome::Resolving {
                    next_hop, retry_at, ..
                }) => return Egress::Resolving { next_hop, retry_at },
                Err(Error::TransmitFull) => return Egress::Backpressured,
                Err(error) => {
                    self.outgoing.pop();
                    return Egress::Rejected(error);
                }
            }
        }
        status
    }
    /// At most min(work_limit, QUEUE_DEPTH) ingress, staged output and core
    /// submissions each. Reno and all retransmission state remain in smoltcp.
    pub fn poll(
        &mut self,
        network: &mut Network,
        now: u64,
        work_limit: usize,
    ) -> Result<PollReport, Failure> {
        self.validate(network)?;
        let time = instant(now)?;
        if now < self.now {
            return Err(Failure::ClockReversed);
        }
        network.tcp_poll_start(self.lease, now)?;
        self.now = now;
        // Retire invalid epochs before smoltcp sees any timer, staged packet or
        // ingress; preserve each unrelated descriptor and its original buffers.
        let address_closed =
            self.retire_invalid_ipv4(network)? + self.retire_invalid_ipv6(network)?;
        self.sync4(network)?;
        if network.ipv6_address_table(self.lease.interface)?[0].is_some() {
            self.sync6(network)?;
        }
        let limit = work_limit.min(QUEUE_DEPTH);
        let mut left = limit;
        let mut queued = 0;
        self.capture_peers(network)?;
        self.interface.poll_maintenance(time);
        self.maintain(time, network.tcp_config(self.lease)?.mtu());
        let mut closed_connections = address_closed + self.reap_closed(network)?;
        let mut egress = self.flush(network, now, &mut left, &mut queued);
        let mut received = 0;
        let mut generated = 0;
        if !matches!(
            egress,
            Egress::Resolving { .. }
                | Egress::Resolving6 { .. }
                | Egress::Backpressured
                | Egress::Rejected(_)
        ) {
            for _ in 0..limit {
                self.order_ingress();
                let closing = self.closing_descriptors();
                let (result, rx, tx, ack) = {
                    let mut device = device::Device::new(
                        network,
                        self.lease,
                        &mut self.outgoing,
                        limit - generated,
                    );
                    let result =
                        self.interface
                            .poll_ingress_single(time, &mut device, &mut self.sockets);
                    (result, device.received, device.generated, device.close_ack)
                };
                self.confirm_closed(closing, ack);
                received += rx;
                generated += tx;
                // Cache every transition before the next ingress can clear its
                // remote tuple, and sequence completed handshakes in wire order.
                self.capture_peers(network)?;
                if result == smoltcp::iface::PollIngressSingleResult::None {
                    break;
                }
            }
            let mut device =
                device::Device::new(network, self.lease, &mut self.outgoing, limit - generated);
            for _ in 0..limit {
                if self
                    .interface
                    .poll_egress(time, &mut device, &mut self.sockets)
                    == smoltcp::iface::PollResult::None
                {
                    break;
                }
            }
            generated += device.generated;
            self.capture_peers(network)?;
            closed_connections += self.reap_closed(network)?;
            let after = self.flush(network, now, &mut left, &mut queued);
            if after != Egress::Idle {
                egress = after;
            }
        }
        Ok(PollReport {
            closed_connections,
            received,
            generated,
            queued,
            staged: self.outgoing.len(),
            egress,
        })
    }
    pub fn next_wake(&mut self, network: &Network) -> Result<Wake, Failure> {
        self.validate(network)?;
        Ok(
            match self.interface.poll_at(instant(self.now)?, &self.sockets) {
                Some(at) => Wake::At(at.total_millis().max(0) as u64),
                None => Wake::Idle,
            },
        )
    }
    pub fn shutdown(&mut self, network: &mut Network) -> Result<Retirement, Failure> {
        if self.closed {
            return Err(Failure::Closed);
        }
        if self.lease.interface.instance != network.instance_id() {
            return Err(Error::StaleInterface.into());
        }
        let result = match network.tcp_close(self.lease) {
            Ok(()) => Retirement::Closed,
            Err(Error::StaleInterface | Error::StaleTransport) => Retirement::AlreadyRemoved,
            Err(e) => return Err(e.into()),
        };
        for entry in self.entries.iter_mut().filter_map(Option::take) {
            if let Owned::Active(handle) = entry.owned {
                self.sockets.remove(handle);
            }
        }
        self.outgoing.clear();
        self.retired = core::array::from_fn(|_| None);
        self.closed = true;
        Ok(result)
    }
}
#[cfg(test)]
mod tests;
