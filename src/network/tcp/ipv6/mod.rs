//! Static IPv6 on the existing dual-family TCP Service and original buffers.
use super::*;
use crate::network::Endpoint6;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accept6 {
    Pending,
    Connected(Endpoint6),
}
impl<'a> Service<'a> {
    pub(super) fn address6(&mut self, network: &Network) -> Result<IpAddress, Failure> {
        self.validate(network)?;
        let (ip, prefix) = network.tcp_address6(self.lease)?;
        let address = IpAddress::Ipv6(ip.0.into());
        if !self.interface.has_ip_addr(address) {
            // Configuration is immutable for this interface generation. Adding
            // its one explicit address never resets existing TCP connections.
            let mut added = false;
            self.interface.update_ip_addrs(|addresses| {
                added = addresses.push(IpCidr::new(address, prefix)).is_ok();
            });
            if !added {
                return Err(Failure::Capacity);
            }
            if self
                .interface
                .routes_mut()
                .add_default_ipv6_route(ip.0.into())
                .is_err()
            {
                self.interface.update_ip_addrs(|addresses| {
                    addresses.retain(|cidr| cidr.address() != address);
                });
                return Err(Failure::Capacity);
            }
        }
        Ok(address)
    }
    pub fn connect6(
        &mut self,
        network: &Network,
        port: u16,
        remote: Endpoint6,
        rx: &'a mut [u8],
        tx: &'a mut [u8],
    ) -> Result<Id, Failure> {
        self.validate(network)?;
        network.tcp_route6(self.lease, remote.address)?;
        if remote.port == 0 {
            return Err(Failure::InvalidConfig);
        }
        let (slot, generation) = self.free(port)?;
        let local = self.address6(network)?;
        let mut socket = self.socket(rx, tx)?;
        socket
            .connect(
                self.interface.context(),
                (IpAddress::Ipv6(remote.address.0.into()), remote.port),
                (local, port),
            )
            .map_err(|_| Failure::InvalidConfig)?;
        Ok(self.insert(socket, port, slot, generation, false, AddressFamily::Ipv6))
    }
    pub fn listen6(
        &mut self,
        network: &Network,
        port: u16,
        rx: &'a mut [u8],
        tx: &'a mut [u8],
    ) -> Result<Id, Failure> {
        self.validate(network)?;
        let (slot, generation) = self.free(port)?;
        let local = self.address6(network)?;
        let mut socket = self.socket(rx, tx)?;
        socket
            .listen((local, port))
            .map_err(|_| Failure::InvalidConfig)?;
        Ok(self.insert(socket, port, slot, generation, true, AddressFamily::Ipv6))
    }
    pub fn reconnect6(
        &mut self,
        network: &Network,
        id: Id,
        port: u16,
        remote: Endpoint6,
    ) -> Result<Id, Failure> {
        let (_, generation) = self.reusable(network, id)?;
        self.unused_port(port)?;
        network.tcp_route6(self.lease, remote.address)?;
        if remote.port == 0 {
            return Err(Failure::InvalidConfig);
        }
        let local = self.address6(network)?;
        let socket = self.retired[id.slot].take().ok_or(Failure::Capacity)?;
        let handle = self.sockets.add(socket);
        let socket = self.sockets.get_mut::<protocol::Socket>(handle);
        socket.set_congestion_control(protocol::CongestionControl::Reno);
        if socket
            .connect(
                self.interface.context(),
                (IpAddress::Ipv6(remote.address.0.into()), remote.port),
                (local, port),
            )
            .is_err()
        {
            self.retired[id.slot] = Some(self.sockets.remove(handle));
            return Err(Failure::InvalidConfig);
        }
        let fresh = self.publish_reused(id, handle, generation, port, false, AddressFamily::Ipv6);
        Ok(fresh)
    }
    /// A passive IPv6 slot can only rearm its own original family and port.
    pub fn listen6_reserved(
        &mut self,
        network: &Network,
        id: Id,
        port: u16,
    ) -> Result<Id, Failure> {
        let (entry, generation) = self.reusable(network, id)?;
        if !entry.passive
            || entry.port != port
            || entry.shared
            || entry.family != AddressFamily::Ipv6
        {
            self.unused_port(port)?;
        }
        let local = self.address6(network)?;
        let socket = self.retired[id.slot].take().ok_or(Failure::Capacity)?;
        let handle = self.sockets.add(socket);
        let socket = self.sockets.get_mut::<protocol::Socket>(handle);
        socket.set_congestion_control(protocol::CongestionControl::Reno);
        if socket.listen((local, port)).is_err() {
            self.retired[id.slot] = Some(self.sockets.remove(handle));
            return Err(Failure::InvalidConfig);
        }
        let fresh = self.publish_reused(id, handle, generation, port, true, AddressFamily::Ipv6);
        Ok(fresh)
    }
    pub fn accept6(&self, network: &Network, id: Id) -> Result<Accept6, Failure> {
        let entry = self.entry(network, id)?;
        if entry.family != AddressFamily::Ipv6 {
            return Err(Failure::Core(Error::AddressFamilyMismatch));
        }
        let socket = self.sockets.get::<protocol::Socket>(entry.handle()?);
        if matches!(socket.state(), State::Listen | State::SynReceived) {
            return Ok(Accept6::Pending);
        }
        if !matches!(socket.state(), State::Established | State::CloseWait) {
            return Err(Failure::InvalidState);
        }
        let peer = socket_peer(socket)
            .and_then(Peer::v6)
            .ok_or(Failure::Core(Error::AddressFamilyMismatch))?;
        Ok(Accept6::Connected(peer))
    }
}

#[cfg(test)]
mod tests;
