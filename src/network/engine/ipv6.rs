//! IPv6 UDP shares the original socket pool, payload queues and TX admission.
use super::*;
use crate::network::{
    ipv6::{
        addressing::{AddressId6, AddressSlot6},
        wire as wire6,
    },
    DatagramInfo6, Endpoint6, Ipv6,
};
#[cfg(test)]
#[path = "ipv6/rx_tests.rs"]
mod rx_tests;
impl Network {
    /// Read-only receive ownership preview. The committed ingest retains all
    /// original budget, clock, filtering and queue admission gates. Only one
    /// validated unfragmented UDP6 socket can provide a candidate.
    pub fn preview_udp6_ingress(
        &self,
        interface: InterfaceId,
        bytes: &[u8],
    ) -> Result<Option<(SocketId, Endpoint6, Endpoint6)>, Error> {
        let at = self.interface_index(interface)?;
        let state = self.interface(at);
        if !state.up || bytes.len() > FRAME_BYTES {
            return Ok(None);
        }
        let (packet, source_mac) = match state.config.link {
            Link::Loopback => match wire::network_payload(Link::Loopback, bytes)? {
                wire::NetworkPayload::Ipv6(packet) => (packet, None),
                _ => return Ok(None),
            },
            Link::Ethernet(mac) => {
                let frame = wire::ethernet(bytes)?;
                if frame.protocol != 0x86dd || frame.destination != mac {
                    return Ok(None);
                }
                (frame.data, Some(frame.source))
            }
        };
        let ip = wire6::packet(packet)?;
        if ip.protocol != 17 {
            return Ok(None);
        }
        if state
            .filter
            .decide(Direction::Ingress, filter::frame(state.config.link, bytes)?)
            .action
            == Action::Drop
        {
            return Ok(None);
        }
        match state.config.link {
            Link::Loopback => {
                if ip.source != Ipv6::LOOPBACK || ip.destination != Ipv6::LOOPBACK {
                    return Ok(None);
                }
            }
            Link::Ethernet(mac) => {
                let Some(address) = state.ipv6 else {
                    return Ok(None);
                };
                let Some(source_mac) = source_mac else {
                    return Ok(None);
                };
                if !source_mac.unicast()
                    || ip.data.len() + 40 > state.config.mtu
                    || !ip.source.unicast()
                    || ((ip.source == address.config.address
                        || state.addressing.owns(ip.source, self.now))
                        && source_mac != mac)
                    || self.data_address6(at, ip.destination).is_err()
                {
                    return Ok(None);
                }
            }
        }
        let udp = wire6::udp(&ip)?;
        let mut candidate = None;
        for (slot, socket) in self.sockets.iter().enumerate() {
            let Some(socket) = socket else {
                continue;
            };
            if socket.interface != interface
                || socket.family != AddressFamily::Ipv6
                || socket.port != udp.destination
                || !socket
                    .ipv6_address
                    .is_some_and(|address| address.address() == ip.destination)
            {
                continue;
            }
            if candidate.is_some() {
                return Ok(None);
            }
            let id = SocketId {
                instance: self.instance,
                slot,
                generation: self.socket_generations[slot],
            };
            // Recheck the exact interface/socket/address generation, not just
            // the visible address bytes of an expired and recreated binding.
            self.socket_index(id)?;
            candidate = Some(id);
        }
        Ok(candidate.map(|socket| {
            (
                socket,
                Endpoint6 {
                    address: ip.destination,
                    port: udp.destination,
                },
                Endpoint6 {
                    address: ip.source,
                    port: udp.source,
                },
            )
        }))
    }
    pub(super) fn udp_family_index(
        &self,
        socket: SocketId,
        family: AddressFamily,
    ) -> Result<usize, Error> {
        let at = self.socket_index(socket)?;
        if self.sockets[at].as_ref().expect("validated socket").family != family {
            return Err(Error::AddressFamilyMismatch);
        }
        Ok(at)
    }
    /// Loopback uses ::1. Ethernet requires an explicitly configured address;
    /// bind is allowed while tentative, but data waits for completed DAD.
    pub fn bind_udp6(&mut self, interface: InterfaceId, port: u16) -> Result<SocketId, Error> {
        let i = self.interface(self.interface_index(interface)?);
        if i.config.link != Link::Loopback && i.ipv6.is_none() {
            return Err(Error::InvalidConfig);
        }
        self.bind_udp_family(interface, port, AddressFamily::Ipv6)
    }
    /// Keep the original early static bind during DAD. Only a global peer
    /// behind a link-local control address requires an active SLAAC epoch.
    pub fn bind_connected_udp6(
        &mut self,
        interface: InterfaceId,
        peer: Ipv6,
        port: u16,
    ) -> Result<SocketId, Error> {
        let i = self.interface(self.interface_index(interface)?);
        if !peer.link_local() && i.ipv6.is_some_and(|a| a.config.address.link_local()) {
            let source = self.select_ipv6_source(interface, peer)?;
            self.bind_udp6_address(interface, source, port)
        } else {
            self.bind_udp6(interface, port)
        }
    }
    /// Explicit binding to one validated address epoch. Deprecated autonomous
    /// addresses remain usable only by their already established bindings.
    pub fn bind_udp6_address(
        &mut self,
        interface: InterfaceId,
        address: AddressId6,
        port: u16,
    ) -> Result<SocketId, Error> {
        self.interface_index(interface)?;
        if address.interface() != interface {
            return Err(Error::NoRoute);
        }
        self.address_binding6(address)?;
        if address.slot() == AddressSlot6::Autonomous {
            let info = self.ipv6_address_table(interface)?[1].ok_or(Error::NoRoute)?;
            if !info.preferred.live(self.now) {
                return Err(Error::NoRoute);
            }
        }
        self.bind_udp_family_address(interface, port, AddressFamily::Ipv6, Some(address))
    }
    pub fn udp_endpoint6(&self, socket: SocketId) -> Result<Endpoint6, Error> {
        let s = self.sockets[self.udp_family_index(socket, AddressFamily::Ipv6)?]
            .as_ref()
            .expect("validated socket");
        Ok(Endpoint6 {
            address: s.ipv6_address.ok_or(Error::InvalidConfig)?.address(),
            port: s.port,
        })
    }
    pub fn send_udp6(
        &mut self,
        socket: SocketId,
        destination: Endpoint6,
        payload: &[u8],
        now: u64,
    ) -> Result<SendOutcome<Ipv6>, Error> {
        let s = self.sockets[self.udp_family_index(socket, AddressFamily::Ipv6)?]
            .as_ref()
            .expect("validated socket");
        let at = self.interface_index(s.interface)?;
        if destination.port == 0 {
            return Err(Error::InvalidEndpoint);
        }
        if !self.interface(at).up {
            return Err(Error::LinkDown);
        }
        self.time(now)?;
        let s = self.sockets[self.udp_family_index(socket, AddressFamily::Ipv6)?]
            .as_ref()
            .expect("validated live address binding");
        let source = s.ipv6_address.ok_or(Error::InvalidConfig)?.address();
        self.data_address6(at, source)?;
        if self.interface(at).config.link == Link::Loopback && destination.address != Ipv6::LOOPBACK
        {
            return Err(Error::NoRoute);
        }
        let frame = wire6::udp_packet(
            Endpoint6 {
                address: source,
                port: s.port,
            },
            destination,
            payload,
        )?;
        if self.interface(at).config.link != Link::Loopback {
            return self.send_ethernet6(at, destination.address, frame, now);
        }
        let len = frame.len;
        let result = self.enqueue(at, frame);
        if result == Err(Error::Filtered) {
            let stats = &mut self.interface_mut(at).filter_stats;
            stats.blocked_sends = stats.blocked_sends.saturating_add(1);
        }
        result?;
        Ok(SendOutcome::Queued { bytes: len })
    }
    pub fn peek_udp6(&self, socket: SocketId) -> Result<DatagramInfo6, Error> {
        let s = self.sockets[self.udp_family_index(socket, AddressFamily::Ipv6)?]
            .as_ref()
            .expect("validated socket");
        let data = s.receive.front().ok_or(Error::WouldBlock)?;
        Ok(DatagramInfo6 {
            source: data.source.v6()?,
            bytes: data.len,
        })
    }
    pub fn receive_udp6(
        &mut self,
        socket: SocketId,
        output: &mut [u8],
    ) -> Result<DatagramInfo6, Error> {
        let at = self.udp_family_index(socket, AddressFamily::Ipv6)?;
        let s = self.sockets[at].as_mut().expect("validated socket");
        let data = s.receive.front().ok_or(Error::WouldBlock)?;
        if output.len() < data.len {
            return Err(Error::BufferTooSmall { needed: data.len });
        }
        let data = s.receive.pop().expect("front was present");
        output[..data.len].copy_from_slice(&data.bytes[..data.len]);
        Ok(DatagramInfo6 {
            source: data.source.v6()?,
            bytes: data.len,
        })
    }
    pub(super) fn receive_ipv6(
        &mut self,
        at: usize,
        id: InterfaceId,
        bytes: &[u8],
        source_mac: Option<Mac>,
        now: u64,
    ) -> Result<Receive, Error> {
        let ip = wire6::packet(bytes)?;
        match self.interface(at).config.link {
            Link::Loopback => {
                if ip.source != Ipv6::LOOPBACK {
                    return Err(PacketError::Source.into());
                }
                if ip.destination != Ipv6::LOOPBACK {
                    return Ok(Receive::Ignored(Ignore::NotForUs));
                }
            }
            Link::Ethernet(mac) => {
                let Some(a) = self.interface(at).ipv6 else {
                    return Ok(Receive::Ignored(Ignore::UnsupportedProtocol));
                };
                let source_mac = source_mac.ok_or(PacketError::Source)?;
                if !source_mac.unicast() {
                    return Err(PacketError::Source.into());
                }
                if ip.data.len() + 40 > self.interface(at).config.mtu {
                    return Err(PacketError::Oversize.into());
                }
                if ip.protocol == 58 && !matches!(ip.data.first(), Some(128 | 129)) {
                    return self.receive_nd(at, &ip, source_mac, now);
                }
                if !ip.source.unicast()
                    || ((ip.source == a.config.address
                        || self.interface(at).addressing.owns(ip.source, now))
                        && source_mac != mac)
                {
                    return Err(PacketError::Source.into());
                }
                if self.data_address6(at, ip.destination).is_err() {
                    return Ok(Receive::Ignored(
                        if ip.destination == a.config.address
                            || self.interface(at).addressing.owns(ip.destination, now)
                        {
                            Ignore::TentativeAddress
                        } else {
                            Ignore::NotForUs
                        },
                    ));
                }
            }
        }
        if ip.protocol == 58 && matches!(ip.data.first(), Some(128 | 129)) {
            return self.receive_echo6_frame(at, id, &ip);
        }
        if ip.protocol == 6 {
            wire6::tcp(&ip)?;
            if !self.interface(at).tcp_active {
                return Ok(Receive::Ignored(Ignore::UnsupportedProtocol));
            }
            self.interface_mut(at)
                .tcp_receive
                .push(Frame::from_bytes(&bytes[..40 + ip.data.len()])?)
                .map_err(|_| Error::ReceiveFull)?;
            return Ok(Receive::Tcp);
        }
        if ip.protocol != 17 {
            return Ok(Receive::Ignored(Ignore::UnsupportedProtocol));
        }
        let udp = wire6::udp(&ip)?;
        let Some(socket) = self.sockets.iter_mut().flatten().find(|s| {
            s.interface == id
                && s.family == AddressFamily::Ipv6
                && s.port == udp.destination
                && s.ipv6_address
                    .is_some_and(|address| address.address() == ip.destination)
        }) else {
            // ICMPv6 port-unreachable generation is a later milestone.
            return Ok(Receive::Ignored(Ignore::UnboundPort));
        };
        socket
            .receive
            .push(Datagram {
                source: DatagramSource::Ipv6(Endpoint6 {
                    address: ip.source,
                    port: udp.source,
                }),
                len: udp.data.len(),
                bytes: copy_payload(udp.data),
            })
            .map_err(|_| Error::ReceiveFull)?;
        Ok(Receive::Udp)
    }
}
