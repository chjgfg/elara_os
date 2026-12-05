//! Observe locally deliverable TCP6 ACK/data and pure FIN+ACK on the original path.
use super::*;
use crate::network::{
    ingress::{Tcp6Ingress, Tcp6IngressKind},
    ipv6::wire as wire6,
    Endpoint6, Ipv6,
};

impl Network {
    /// This never advances DAD, TCP, queues, filters, budgets or the clock.
    /// Other control packets and extension headers retain the worker's ownership.
    pub fn preview_tcp6_ingress(
        &self,
        interface: InterfaceId,
        bytes: &[u8],
    ) -> Result<Option<Tcp6Ingress>, Error> {
        let at = self.interface_index(interface)?;
        let state = self.interface(at);
        if !state.up || !state.tcp_active || bytes.len() > FRAME_BYTES {
            return Ok(None);
        }
        let (bytes6, source_mac) = match state.config.link {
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
        let ip = match wire6::packet(bytes6) {
            Ok(ip) => ip,
            Err(PacketError::ExtensionHeader) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if ip.protocol != 6 {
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
                {
                    return Ok(None);
                }
            }
        }
        if self.data_address6(at, ip.destination).is_err() {
            return Ok(None);
        }
        let Some(address) = self
            .ipv6_address_table(interface)?
            .into_iter()
            .flatten()
            .find(|info| info.active && info.id.address() == ip.destination)
            .map(|info| info.id)
        else {
            return Ok(None);
        };
        let (peer, local) = wire6::tcp(&ip)?;
        let packet = TcpPacket::new_checked(ip.data).map_err(|_| PacketError::Tcp)?;
        let source = IpAddress::Ipv6(ip.source.0.into());
        let destination = IpAddress::Ipv6(ip.destination.0.into());
        // Checksum and all TCP options must pass the real transport parser.
        TcpRepr::parse(
            &packet,
            &source,
            &destination,
            &ChecksumCapabilities::default(),
        )
        .map_err(|_| PacketError::Tcp)?;
        if packet.syn() || packet.rst() || !packet.ack() {
            return Ok(None);
        }
        // Only an empty, exact FIN+ACK may share an established reader's path.
        // Binding still checks the socket state; poll alone validates sequence.
        if packet.fin()
            && (!packet.payload().is_empty() || ip.data[12] & 0x0f != 0 || ip.data[13] != 0x11)
        {
            return Ok(None);
        }
        // Keep the legacy Established preview unchanged. Only exact ACK and
        // ordinary ACK/PSH data can additionally name a half-closed reader.
        let kind = if ip.data[12] & 0x0f == 0 {
            match (ip.data[13], packet.payload().is_empty()) {
                (0x10, true) => Tcp6IngressKind::Ack,
                (0x10 | 0x18, false) => Tcp6IngressKind::Data,
                _ => Tcp6IngressKind::EstablishedOnly,
            }
        } else {
            Tcp6IngressKind::EstablishedOnly
        };
        Ok(Some(Tcp6Ingress {
            interface,
            epoch: state.tcp_epoch,
            kind,
            address,
            local: Endpoint6 {
                address: ip.destination,
                port: local,
            },
            peer: Endpoint6 {
                address: ip.source,
                port: peer,
            },
        }))
    }
}
