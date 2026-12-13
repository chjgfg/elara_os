//! IPv6 stream capabilities use the original TCP pools and descriptions.
use super::*;
use crate::network::tcp::Accept6;

impl Policy {
    pub fn tcp6(
        interface: InterfaceId,
        local: [u16; 2],
        network: Ipv6,
        prefix: u8,
        remote: [u16; 2],
        rights: [bool; 2],
    ) -> Result<Self, Errno> {
        let mut policy = Self::udp6(interface, local, network, prefix, remote, rights)?;
        policy.protocol = Protocol::Tcp6;
        Ok(policy)
    }
    pub(super) fn allows_tcp6(self, request: Tcp6Open) -> bool {
        self.protocol == Protocol::Tcp6
            && (self.local[0]..=self.local[1]).contains(&request.local_port)
            && (request.read || request.write)
            && (!request.read || self.read)
            && (!request.write || self.write)
            && request.peer.is_none_or(|peer| {
                self.allows_endpoint6(Endpoint6 {
                    address: Ipv6(peer.ipv6),
                    port: peer.port,
                })
            })
    }
    pub(super) fn allows_endpoint6(self, peer: Endpoint6) -> bool {
        let address = peer.address;
        self.protocol == Protocol::Tcp6
            && (self.remote[0]..=self.remote[1]).contains(&peer.port)
            && matches!(self.network, PolicyAddress::V6(network) if
                (network.bits() ^ address.bits()) & Ipv6::mask(self.prefix) == 0)
            && (address == Ipv6::LOOPBACK || address.unicast())
    }
}

impl Service<'_> {
    /// Test the synchronous peer gate before the normal poller authorizes it.
    #[cfg(test)]
    pub(crate) fn poll_tcp_core_for_test(&mut self, limit: usize) -> Result<(), Errno> {
        for (_, pool) in self.tcp_pools.iter_mut().flatten() {
            pool.poll(&mut self.network, self.now_ms, limit)
                .map_err(tcp_errno)?;
        }
        Ok(())
    }

    /// Both background polling and synchronous I/O must pass this same peer
    /// gate. A passive open has no authorized peer until the handshake ends.
    pub(super) fn stream_peer_access(
        &self,
        description: TcpDescription,
    ) -> Result<TcpAccess, Errno> {
        let pool_at = self.tcp_pool_index(description.interface)?;
        let pool = self.tcp_pools[pool_at]
            .as_ref()
            .map(|(_, pool)| pool)
            .ok_or(Errno::NotImplemented)?;
        Ok(match description.policy.protocol {
            Protocol::Tcp | Protocol::Tcp443 => match pool
                .peer(&self.network, description.channel)
                .map_err(tcp_errno)?
            {
                TcpAccept::Pending => TcpAccess::Pending,
                TcpAccept::Connected(peer) if description.policy.allows_endpoint(peer) => {
                    TcpAccess::Allowed
                }
                TcpAccept::Connected(_) => TcpAccess::Denied,
            },
            Protocol::Tcp6 => match pool
                .peer6(&self.network, description.channel)
                .map_err(tcp_errno)?
            {
                Accept6::Pending => TcpAccess::Pending,
                Accept6::Connected(peer) if description.policy.allows_endpoint6(peer) => {
                    TcpAccess::Allowed
                }
                Accept6::Connected(_) => TcpAccess::Denied,
            },
            Protocol::Udp
            | Protocol::UdpTime
            | Protocol::Udp6
            | Protocol::Echo
            | Protocol::Echo6 => return Err(Errno::Invalid),
        })
    }

    pub(super) fn open_stream6(&mut self, caller: Pid, request: Tcp6Open) -> Result<u64, Errno> {
        let policy = self.policy(caller, Protocol::Tcp6)?;
        if !policy.allows_tcp6(request) {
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
            Some(peer) => pool.connect6(
                &self.network,
                request.local_port,
                Endpoint6 {
                    address: Ipv6(peer.ipv6),
                    port: peer.port,
                },
            ),
            None => pool.listen6(&self.network, request.local_port),
        }
        .map_err(tcp_errno)?;
        self.tcp_descriptions[at] = Some(TcpDescription {
            id,
            creator: super::wire::Creator::Process(caller),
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
}
