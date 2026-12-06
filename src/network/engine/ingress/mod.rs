//! Only validate/observe before the original Runtime admission. Never poll TCP.
use super::*;
use crate::network::ingress::Tcp4Ingress;
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{IpAddress, TcpPacket, TcpRepr},
};
mod echo4;
mod echo6;
mod ipv6;

pub(super) enum LocalIpv4Ingress<'a> {
    Candidate(wire::Ip<'a>),
    Worker(crate::network::ingress::Echo4Skip),
}

impl Network {
    /// TCP4 data and pure ACK/window observations only. SYN/FIN/RST, missing ACK,
    /// fragments, IPv6, filter drops and malformed headers retain worker cost.
    /// The original ingest repeats validation after the caller's admission.
    pub fn preview_tcp4_ingress(
        &self,
        interface: InterfaceId,
        bytes: &[u8],
    ) -> Result<Option<Tcp4Ingress>, Error> {
        let Some(ip) = self.preview_local_ipv4_ingress(interface, bytes)? else {
            return Ok(None);
        };
        if ip.protocol != 6 {
            return Ok(None);
        }
        let at = self.interface_index(interface)?;
        let state = self.interface(at);
        if !state.tcp_active {
            return Ok(None);
        }
        let (peer, local) = wire::tcp(&ip)?;
        let packet = TcpPacket::new_checked(ip.data).map_err(|_| PacketError::Tcp)?;
        let source = IpAddress::Ipv4(ip.source.0.into());
        let destination = IpAddress::Ipv4(ip.destination.0.into());
        TcpRepr::parse(
            &packet,
            &source,
            &destination,
            &ChecksumCapabilities::default(),
        )
        .map_err(|_| PacketError::Tcp)?;
        if packet.syn() || packet.fin() || packet.rst() || !packet.ack() {
            return Ok(None);
        }
        Ok(Some(Tcp4Ingress {
            interface,
            epoch: state.tcp_epoch,
            local: Endpoint {
                address: ip.destination,
                port: local,
            },
            peer: Endpoint {
                address: ip.source,
                port: peer,
            },
        }))
    }
}
