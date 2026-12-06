//! Echo6 preview repeats original wire/filter/source/local/static-DAD gates.
use super::*;
use crate::network::{
    ingress::{Echo6Ingress, Echo6Preview, Echo6Skip},
    ipv6::{echo, wire as wire6},
};

impl Network {
    /// Neither admission nor a reader grant. This cannot mutate Network state.
    pub fn preview_echo6_ingress(
        &self,
        interface: InterfaceId,
        bytes: &[u8],
    ) -> Result<Echo6Preview, Error> {
        let at = self.interface_index(interface)?;
        let state = self.interface(at);
        let ip_bytes = match state.config.link {
            Link::Loopback => bytes,
            Link::Ethernet(_) => {
                if bytes.get(12..14) != Some(&[0x86, 0xdd]) {
                    return Ok(Echo6Preview::Worker(Echo6Skip::NotEcho));
                }
                &bytes[14..]
            }
        };
        if ip_bytes.first().is_none_or(|first| first >> 4 != 6) || ip_bytes.get(6) != Some(&58) {
            return Ok(Echo6Preview::Worker(Echo6Skip::NotEcho));
        }
        match ip_bytes.get(40) {
            Some(128) => return Ok(Echo6Preview::Worker(Echo6Skip::NotReply)),
            Some(129) => {}
            None => {
                return Ok(Echo6Preview::Worker(Echo6Skip::Packet(
                    PacketError::Truncated,
                )))
            }
            _ => return Ok(Echo6Preview::Worker(Echo6Skip::NotEcho)),
        }
        if !state.up {
            return Ok(Echo6Preview::Worker(Echo6Skip::InterfaceDown));
        }
        if bytes.len() > FRAME_BYTES {
            return Ok(Echo6Preview::Worker(Echo6Skip::Oversized));
        }
        let source_mac = match state.config.link {
            Link::Loopback => None,
            Link::Ethernet(mac) => {
                let frame = wire::ethernet(bytes)?;
                if frame.destination != mac {
                    return Ok(Echo6Preview::Worker(Echo6Skip::WrongDestination));
                }
                if !frame.source.unicast() {
                    return Ok(Echo6Preview::Worker(Echo6Skip::InvalidSource));
                }
                Some(frame.source)
            }
        };
        let ip = match wire6::packet(ip_bytes) {
            Ok(ip) => ip,
            Err(error) => return Ok(Echo6Preview::Worker(Echo6Skip::Packet(error))),
        };
        if state
            .filter
            .decide(Direction::Ingress, filter::frame(state.config.link, bytes)?)
            .action
            == Action::Drop
        {
            return Ok(Echo6Preview::Worker(Echo6Skip::Filtered));
        }
        match state.config.link {
            Link::Loopback => {
                if ip.source != Ipv6::LOOPBACK || ip.destination != Ipv6::LOOPBACK {
                    return Ok(Echo6Preview::Worker(Echo6Skip::NotLocal));
                }
            }
            Link::Ethernet(mac) => {
                let Some(address) = state.ipv6 else {
                    return Ok(Echo6Preview::Worker(Echo6Skip::NotLocal));
                };
                if ip.data.len() + 40 > state.config.mtu {
                    return Ok(Echo6Preview::Worker(Echo6Skip::Oversized));
                }
                if !ip.source.unicast()
                    || ((ip.source == address.config.address
                        || state.addressing.owns(ip.source, self.now))
                        && source_mac != Some(mac))
                {
                    return Ok(Echo6Preview::Worker(Echo6Skip::InvalidSource));
                }
            }
        }
        let binding = match self.echo6_binding(interface) {
            Ok(binding) => binding,
            Err(error) => return Ok(Echo6Preview::Worker(Echo6Skip::Binding(error))),
        };
        if ip.destination != binding.local() || self.data_address6(at, ip.destination).is_err() {
            return Ok(Echo6Preview::Worker(Echo6Skip::NotLocal));
        }
        let message = match echo::parse(&ip) {
            Ok(message) => message,
            Err(error) => return Ok(Echo6Preview::Worker(Echo6Skip::Packet(error))),
        };
        Ok(Echo6Preview::Candidate(Echo6Ingress {
            binding,
            peer: ip.source,
            identifier: message.identifier,
            sequence: message.sequence,
        }))
    }
}
