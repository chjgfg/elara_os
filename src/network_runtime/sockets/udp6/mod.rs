//! Connected UDP6 on the original Network and shared capability descriptions.
use super::*;
use crate::network::{DadProgress6, UDP6_BYTES};
pub(super) mod rx;

impl Policy {
    pub fn udp6(
        interface: InterfaceId,
        local: [u16; 2],
        network: Ipv6,
        prefix: u8,
        remote: [u16; 2],
        rights: [bool; 2],
    ) -> Result<Self, Errno> {
        if prefix > 128
            || local[0] == 0
            || local[0] > local[1]
            || remote[0] == 0
            || remote[0] > remote[1]
            || rights == [false; 2]
            || network.bits() & !Ipv6::mask(prefix) != 0
        {
            return Err(Errno::Invalid);
        }
        Ok(Self {
            protocol: Protocol::Udp6,
            interface,
            local,
            network: PolicyAddress::V6(network),
            prefix,
            remote,
            read: rights[0],
            write: rights[1],
        })
    }
    fn allows6(self, request: Udp6Open) -> bool {
        let address = Ipv6(request.peer.ipv6);
        self.protocol == Protocol::Udp6
            && (self.local[0]..=self.local[1]).contains(&request.local_port)
            && (self.remote[0]..=self.remote[1]).contains(&request.peer.port)
            && matches!(self.network, PolicyAddress::V6(network) if
                (network.bits() ^ address.bits()) & Ipv6::mask(self.prefix) == 0)
            && (address == Ipv6::LOOPBACK || address.unicast())
            && (request.read || request.write)
            && (!request.read || self.read)
            && (!request.write || self.write)
    }
}
impl Service<'_> {
    /// Privileged worker operation at the Service's existing monotonic time.
    /// Multiple interfaces must be polled at one shared time before advance().
    /// Queueing a probe never starts or completes the DAD wait.
    pub fn poll_ipv6_dad(&mut self, interface: InterfaceId) -> Result<DadProgress6, Error> {
        self.network.poll_ipv6_dad(interface, self.now_ms)
    }
    pub fn ipv6_address(&self, interface: InterfaceId) -> Result<DadProgress6, Error> {
        self.network.ipv6_address(interface)
    }
    pub(super) fn open6(&mut self, caller: Pid, request: Udp6Open) -> Result<u64, Errno> {
        let policy = self.policy(caller, Protocol::Udp6)?;
        if !policy.allows6(request) {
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
        let peer = Ipv6(request.peer.ipv6);
        let socket = self
            .network
            .bind_connected_udp6(policy.interface, peer, request.local_port)
            .map_err(errno)?;
        self.descriptions[at] = Some(Description {
            id,
            creator: super::wire::Creator::Process(caller),
            socket,
            interface: policy.interface,
            peer: Peer::V6(Endpoint6 {
                address: peer,
                port: request.peer.port,
            }),
            references: 1,
            read: request.read,
            write: request.write,
            dns_binding: super::DnsBinding::Plain,
        });
        Ok(id)
    }
    pub(super) fn receive_connected6(
        &mut self,
        description: Description,
        bytes: &mut [u8],
    ) -> Result<usize, Errno> {
        let Peer::V6(peer) = description.peer else {
            return Err(Errno::Invalid);
        };
        for _ in 0..QUEUE_DEPTH {
            let data = self.network.peek_udp6(description.socket).map_err(errno)?;
            if data.source == peer {
                return self
                    .network
                    .receive_udp6(description.socket, bytes)
                    .map(|d| d.bytes)
                    .map_err(errno);
            }
            let mut discard = [0; UDP6_BYTES];
            self.network
                .receive_udp6(description.socket, &mut discard)
                .map_err(errno)?;
            self.filtered = self.filtered.saturating_add(1);
        }
        Err(Errno::Again)
    }
}
