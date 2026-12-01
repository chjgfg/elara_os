//! IPv6 UDP shares the original socket pool, payload queues and TX admission.
use super::*;
use crate::network::{ipv6::wire as wire6, DatagramInfo6, Endpoint6, Ipv6};
impl Network {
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
    /// IPv6 currently exposes only ::1 on the existing loopback interface.
    /// No Ethernet address is implicitly configured and no host API is called.
    pub fn bind_udp6(&mut self, interface: InterfaceId, port: u16) -> Result<SocketId, Error> {
        if self.interface(self.interface_index(interface)?).config.link != Link::Loopback {
            return Err(Error::InvalidConfig);
        }
        self.bind_udp_family(interface, port, AddressFamily::Ipv6)
    }
    pub fn udp_endpoint6(&self, socket: SocketId) -> Result<Endpoint6, Error> {
        let s = self.sockets[self.udp_family_index(socket, AddressFamily::Ipv6)?]
            .as_ref()
            .expect("validated socket");
        self.interface_index(s.interface)?;
        Ok(Endpoint6 {
            address: Ipv6::LOOPBACK,
            port: s.port,
        })
    }
    pub fn send_udp6(
        &mut self,
        socket: SocketId,
        destination: Endpoint6,
        payload: &[u8],
        now: u64,
    ) -> Result<SendOutcome, Error> {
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
        if destination.address != Ipv6::LOOPBACK {
            return Err(Error::NoRoute);
        }
        let frame = wire6::udp_packet(
            Endpoint6 {
                address: Ipv6::LOOPBACK,
                port: s.port,
            },
            destination,
            payload,
        )?;
        self.time(now)?;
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
    ) -> Result<Receive, Error> {
        let ip = wire6::packet(bytes)?;
        if self.interface(at).config.link != Link::Loopback {
            return Ok(Receive::Ignored(Ignore::UnsupportedProtocol));
        }
        if ip.source != Ipv6::LOOPBACK {
            return Err(PacketError::Source.into());
        }
        if ip.destination != Ipv6::LOOPBACK {
            return Ok(Receive::Ignored(Ignore::NotForUs));
        }
        if ip.protocol != 17 {
            return Ok(Receive::Ignored(Ignore::UnsupportedProtocol));
        }
        let udp = wire6::udp(&ip)?;
        let Some(socket) = self.sockets.iter_mut().flatten().find(|s| {
            s.interface == id && s.family == AddressFamily::Ipv6 && s.port == udp.destination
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
