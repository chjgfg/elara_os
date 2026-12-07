//! Internal typed tuples shared by both families and TCP ownership gates.
use crate::network::{ipv6::wire as wire6, wire, Endpoint, Endpoint6, Ipv4, Ipv6, Link};
use smoltcp::wire::{IpAddress, IpEndpoint};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Peer {
    pub address: IpAddress,
    pub port: u16,
}
impl From<Endpoint> for Peer {
    fn from(p: Endpoint) -> Self {
        Self {
            address: IpAddress::Ipv4(p.address.0.into()),
            port: p.port,
        }
    }
}
impl From<Endpoint6> for Peer {
    fn from(p: Endpoint6) -> Self {
        Self {
            address: IpAddress::Ipv6(p.address.0.into()),
            port: p.port,
        }
    }
}
impl From<IpEndpoint> for Peer {
    fn from(p: IpEndpoint) -> Self {
        Self {
            address: p.addr,
            port: p.port,
        }
    }
}
impl Peer {
    pub fn v4(self) -> Option<Endpoint> {
        match self.address {
            IpAddress::Ipv4(a) => Some(Endpoint {
                address: Ipv4(a.octets()),
                port: self.port,
            }),
            IpAddress::Ipv6(_) => None,
        }
    }
    pub fn v6(self) -> Option<Endpoint6> {
        match self.address {
            IpAddress::Ipv6(a) => Some(Endpoint6 {
                address: Ipv6(a.octets()),
                port: self.port,
            }),
            IpAddress::Ipv4(_) => None,
        }
    }
}
pub(crate) fn packet(link: Link, bytes: &[u8]) -> Option<(Peer, Peer)> {
    match wire::network_payload(link, bytes).ok()? {
        wire::NetworkPayload::Ipv4(bytes) => {
            let ip = wire::ip(bytes).ok()?;
            if ip.protocol != 6 {
                return None;
            }
            let (source, destination) = wire::tcp(&ip).ok()?;
            Some((
                Endpoint {
                    address: ip.source,
                    port: source,
                }
                .into(),
                Endpoint {
                    address: ip.destination,
                    port: destination,
                }
                .into(),
            ))
        }
        wire::NetworkPayload::Ipv6(bytes) => {
            let ip = wire6::packet(bytes).ok()?;
            if ip.protocol != 6 {
                return None;
            }
            let (source, destination) = wire6::tcp(&ip).ok()?;
            Some((
                Endpoint6 {
                    address: ip.source,
                    port: source,
                }
                .into(),
                Endpoint6 {
                    address: ip.destination,
                    port: destination,
                }
                .into(),
            ))
        }
        wire::NetworkPayload::Other => None,
    }
}
