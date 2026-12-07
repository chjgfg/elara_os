//! Two persistent IPv6 address identities on the original dual-family service.
use super::*;
use crate::network::{ipv6::addressing::AddressId6, Endpoint6};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accept6 {
    Pending,
    Connected(Endpoint6),
}
impl<'a> Service<'a> {
    pub(super) fn sync6(&mut self, network: &Network) -> Result<(), Failure> {
        self.validate(network)?;
        let (ip, prefix) = network.tcp_address6(self.lease)?;
        let mut desired = [
            Some(IpCidr::new(IpAddress::Ipv6(ip.0.into()), prefix)),
            None,
        ];
        if let Some(info) = network.ipv6_address_table(self.lease.interface)?[1] {
            if info.active && network.tcp_binding6(self.lease, info.id, false).is_ok() {
                let (ip, prefix) = network.tcp_binding6(self.lease, info.id, false)?;
                desired[1] = Some(IpCidr::new(IpAddress::Ipv6(ip.0.into()), prefix));
            }
        }
        let preserved = self
            .interface
            .ip_addrs()
            .iter()
            .filter(|cidr| matches!(cidr, IpCidr::Ipv4(_)))
            .count();
        if preserved + desired.iter().flatten().count() > smoltcp::config::IFACE_MAX_ADDR_COUNT {
            return Err(Failure::Capacity);
        }
        // The route only permits Medium::Ip protocol output; Network retains
        // every actual route, neighbor, filter and final handoff authority.
        if self.interface.routes().get_default_ipv6_route().is_none() {
            self.interface
                .routes_mut()
                .add_default_ipv6_route(ip.0.into())
                .map_err(|_| Failure::Capacity)?;
        }
        if !self
            .interface
            .ip_addrs()
            .iter()
            .filter(|cidr| matches!(cidr, IpCidr::Ipv6(_)))
            .eq(desired.iter().flatten())
        {
            self.interface.update_ip_addrs(|addresses| {
                addresses.retain(|cidr| matches!(cidr, IpCidr::Ipv4(_)));
                for cidr in desired.into_iter().flatten() {
                    assert!(
                        addresses.push(cidr).is_ok(),
                        "preflighted persistent IPv6 capacity"
                    );
                }
            });
        }
        Ok(())
    }
    pub(super) fn local6(
        &mut self,
        network: &Network,
        id: AddressId6,
        preferred: bool,
    ) -> Result<IpAddress, Failure> {
        self.validate(network)?;
        let (ip, _) = network.tcp_binding6(self.lease, id, preferred)?;
        self.sync6(network)?;
        Ok(IpAddress::Ipv6(ip.0.into()))
    }
    pub(super) fn retire_invalid_ipv6(&mut self, network: &mut Network) -> Result<usize, Failure> {
        let mut retired = 0;
        for at in 0..self.capacity {
            let Some(entry) = self.entries[at] else {
                continue;
            };
            if !matches!(entry.owned, Owned::Active(_)) {
                continue;
            }
            if entry
                .ipv6_address
                .is_some_and(|address| network.tcp_binding6(self.lease, address, false).is_err())
            {
                self.retire(
                    network,
                    Id {
                        lease: self.lease,
                        slot: at,
                        generation: entry.generation,
                    },
                    Remove::AbortUnconfirmed,
                )?;
                retired += 1;
            }
        }
        Ok(retired)
    }
    fn ipv6_entry(&mut self, id: Id, address: AddressId6) -> Id {
        self.entries[id.slot]
            .as_mut()
            .expect("published IPv6 entry")
            .ipv6_address = Some(address);
        id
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
        let address = network.tcp_route6(self.lease, remote.address)?;
        if remote.port == 0 {
            return Err(Failure::InvalidConfig);
        }
        let (slot, generation) = self.free(port)?;
        let local = self.local6(network, address, true)?;
        let mut socket = self.socket(rx, tx)?;
        socket
            .connect(
                self.interface.context(),
                (IpAddress::Ipv6(remote.address.0.into()), remote.port),
                (local, port),
            )
            .map_err(|_| Failure::InvalidConfig)?;
        let id = self.insert(socket, port, slot, generation, false, AddressFamily::Ipv6);
        Ok(self.ipv6_entry(id, address))
    }
    pub fn listen6(
        &mut self,
        network: &Network,
        port: u16,
        rx: &'a mut [u8],
        tx: &'a mut [u8],
    ) -> Result<Id, Failure> {
        // Preserve the legacy closed-service and port preflight order.
        self.validate(network)?;
        self.free(port)?;
        let address = network.tcp_static_address6(self.lease)?;
        self.listen6_address(network, port, address, rx, tx)
    }
    /// Explicitly bind the exact live address epoch; default listen6 remains static.
    pub fn listen6_address(
        &mut self,
        network: &Network,
        port: u16,
        address: AddressId6,
        rx: &'a mut [u8],
        tx: &'a mut [u8],
    ) -> Result<Id, Failure> {
        self.validate(network)?;
        let (slot, generation) = self.free(port)?;
        let local = self.local6(network, address, true)?;
        let mut socket = self.socket(rx, tx)?;
        socket
            .listen((local, port))
            .map_err(|_| Failure::InvalidConfig)?;
        let id = self.insert(socket, port, slot, generation, true, AddressFamily::Ipv6);
        Ok(self.ipv6_entry(id, address))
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
        let address = network.tcp_route6(self.lease, remote.address)?;
        if remote.port == 0 {
            return Err(Failure::InvalidConfig);
        }
        let local = self.local6(network, address, true)?;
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
        Ok(self.ipv6_entry(fresh, address))
    }
    /// A passive IPv6 slot can only rearm its own original family and port.
    pub fn listen6_reserved(
        &mut self,
        network: &Network,
        id: Id,
        port: u16,
    ) -> Result<Id, Failure> {
        self.reusable(network, id)?;
        let address = network.tcp_static_address6(self.lease)?;
        self.listen6_address_reserved(network, id, port, address)
    }
    pub fn listen6_address_reserved(
        &mut self,
        network: &Network,
        id: Id,
        port: u16,
        address: AddressId6,
    ) -> Result<Id, Failure> {
        let (entry, generation) = self.reusable(network, id)?;
        if !entry.passive
            || entry.port != port
            || entry.shared
            || entry.family != AddressFamily::Ipv6
        {
            self.unused_port(port)?;
        }
        let local = self.local6(network, address, true)?;
        let socket = self.retired[id.slot].take().ok_or(Failure::Capacity)?;
        let handle = self.sockets.add(socket);
        let socket = self.sockets.get_mut::<protocol::Socket>(handle);
        socket.set_congestion_control(protocol::CongestionControl::Reno);
        if socket.listen((local, port)).is_err() {
            self.retired[id.slot] = Some(self.sockets.remove(handle));
            return Err(Failure::InvalidConfig);
        }
        let fresh = self.publish_reused(id, handle, generation, port, true, AddressFamily::Ipv6);
        Ok(self.ipv6_entry(fresh, address))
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
mod slaac_tests;
#[cfg(test)]
mod tests;
