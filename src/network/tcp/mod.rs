//! Reliable IPv4 streams using smoltcp 0.14, through the existing core gates.
//! No host backend, allocation, hidden clock, worker or Runtime is created.
mod device;
use super::{
    queue::Queue, wire, Endpoint, Error, Frame, InterfaceId, Ipv4, Network, SendOutcome,
    QUEUE_DEPTH,
};
use core::matches;
pub use smoltcp::{iface::SocketStorage, socket::tcp::State};
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    socket::tcp as protocol,
    time::{Duration, Instant},
    wire::{HardwareAddress, IpAddress, IpCidr},
};
pub const CONNECTIONS: usize = 4;
pub const MAX_BUFFER_BYTES: usize = 65_535;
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
    Resolving { next_hop: Ipv4, retry_at: u64 },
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
    owned: Owned,
    generation: u64,
    port: u16,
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
    entries: [Option<Entry>; CONNECTIONS],
    generations: [u64; CONNECTIONS],
    ports: [u64; 1024],
    capacity: usize,
    outgoing: Queue<Frame, QUEUE_DEPTH>,
    now: u64,
    timeout_ms: u64,
    closed: bool,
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
            entries: [None; CONNECTIONS],
            generations: [0; CONNECTIONS],
            ports: [0; 1024],
            capacity,
            outgoing,
            now,
            timeout_ms,
            closed: false,
        })
    }
    fn validate(&self, network: &Network) -> Result<(), Failure> {
        if self.closed {
            return Err(Failure::Closed);
        }
        network.tcp_config(self.lease)?;
        Ok(())
    }
    fn entry(&self, network: &Network, id: Id) -> Result<Entry, Failure> {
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
        if port == 0 {
            return Err(Failure::InvalidConfig);
        }
        if self.ports[port as usize / 64] & (1u64 << (port % 64)) != 0 {
            return Err(Failure::PortUsed);
        }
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
    ) -> Id {
        let handle = self.sockets.add(socket);
        self.entries[slot] = Some(Entry {
            owned: Owned::Active(handle),
            generation,
            port,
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
        let (slot, generation) = self.free(port)?;
        let mut socket = self.socket(rx, tx)?;
        socket
            .listen((address(network.tcp_config(self.lease)?.address), port))
            .map_err(|_| Failure::InvalidConfig)?;
        Ok(self.insert(socket, port, slot, generation))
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
        network.tcp_route(self.lease, remote.address)?;
        if remote.port == 0 {
            return Err(Failure::InvalidConfig);
        }
        let (slot, generation) = self.free(local_port)?;
        let mut socket = self.socket(rx, tx)?;
        socket
            .connect(
                self.interface.context(),
                (address(remote.address), remote.port),
                (address(network.tcp_config(self.lease)?.address), local_port),
            )
            .map_err(|_| Failure::InvalidConfig)?;
        Ok(self.insert(socket, local_port, slot, generation))
    }
    pub fn state(&self, network: &Network, id: Id) -> Result<State, Failure> {
        Ok(match self.entry(network, id)?.owned {
            Owned::Active(handle) => self.sockets.get::<protocol::Socket>(handle).state(),
            Owned::Closed => State::Closed,
        })
    }
    pub fn accept(&self, network: &Network, id: Id) -> Result<Accept, Failure> {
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
        let IpAddress::Ipv4(ip) = endpoint.addr;
        Ok(Accept::Connected(Endpoint {
            address: Ipv4(ip.octets()),
            port: endpoint.port,
        }))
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
        match self
            .sockets
            .get_mut::<protocol::Socket>(entry.handle()?)
            .recv_slice(bytes)
        {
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
        let entry = self.entry(network, id)?;
        if mode == Remove::OnlyClosed && self.state(network, id)? != State::Closed {
            return Err(Failure::InvalidState);
        }
        network.tcp_purge(self.lease, Some(entry.port))?;
        self.purge_staged(entry.port);
        if let Owned::Active(handle) = entry.owned {
            self.sockets.remove(handle);
        }
        self.entries[id.slot] = None;
        Ok(())
    }
    fn purge_staged(&mut self, local_port: u16) {
        for _ in 0..self.outgoing.len() {
            let frame = self.outgoing.pop().expect("bounded queue");
            if wire::ip(frame.as_bytes())
                .ok()
                .and_then(|p| wire::tcp(&p).ok())
                .is_none_or(|(port, _)| port != local_port)
            {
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
            network.tcp_purge(self.lease, Some(entry.port))?;
            self.purge_staged(entry.port);
            self.sockets.remove(handle);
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
        let limit = work_limit.min(QUEUE_DEPTH);
        let mut left = limit;
        let mut queued = 0;
        self.interface.poll_maintenance(time);
        self.maintain(time, network.tcp_config(self.lease)?.mtu());
        let mut closed_connections = self.reap_closed(network)?;
        let mut egress = self.flush(network, now, &mut left, &mut queued);
        let mut received = 0;
        let mut generated = 0;
        if !matches!(
            egress,
            Egress::Resolving { .. } | Egress::Backpressured | Egress::Rejected(_)
        ) {
            let mut device = device::Device::new(network, self.lease, &mut self.outgoing, limit);
            for _ in 0..limit {
                if self
                    .interface
                    .poll_ingress_single(time, &mut device, &mut self.sockets)
                    == smoltcp::iface::PollIngressSingleResult::None
                {
                    break;
                }
            }
            for _ in 0..limit {
                if self
                    .interface
                    .poll_egress(time, &mut device, &mut self.sockets)
                    == smoltcp::iface::PollResult::None
                {
                    break;
                }
            }
            received = device.received;
            generated = device.generated;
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
        self.closed = true;
        Ok(result)
    }
}
#[cfg(test)]
mod tests;
