//! Provenance is read from the immutable full datagram, never a later fragment.
use super::*;
use crate::network::{
    egress::{ControlOrigin, Egress, Origin, TcpOrigin, Tuple},
    ipv6::wire as wire6,
    Endpoint6, RecordedTransmit,
};

impl Network {
    /// No time, queue cursor, Budget, history, DAD state or counters change.
    /// Admission checks and the next frame length match the original TX gate.
    pub fn peek_egress(&self, id: InterfaceId, budget: &Budget) -> Result<Egress, Error> {
        let frame = self.transmit_head(id, budget)?;
        let i = self.interface(self.interface_index(id)?);
        let original = i.transmit.front().ok_or(Error::WouldBlock)?;
        self.egress_for(id, original, &frame)
    }
    pub(super) fn egress_for(
        &self,
        id: InterfaceId,
        original: &Frame,
        frame: &Frame,
    ) -> Result<Egress, Error> {
        let i = self.interface(self.interface_index(id)?);
        let origin = match wire::network_payload(i.config.link, original.as_bytes())? {
            wire::NetworkPayload::Ipv4(bytes) => {
                let ip = wire::ip(bytes)?;
                match ip.protocol {
                    17 | 6 => {
                        let (local, peer) = if ip.protocol == 17 {
                            let udp = wire::udp(&ip)?;
                            (udp.source, udp.destination)
                        } else {
                            wire::tcp(&ip)?
                        };
                        self.transport_origin(
                            id,
                            AddressFamily::Ipv4,
                            ip.protocol,
                            local,
                            Tuple::V4 {
                                local: Endpoint {
                                    address: ip.source,
                                    port: local,
                                },
                                peer: Endpoint {
                                    address: ip.destination,
                                    port: peer,
                                },
                            },
                        )
                    }
                    1 if ip.data.first() == Some(&8) && ip.data.len() >= 8 => Origin::Echo {
                        source: ip.source,
                        destination: ip.destination,
                        identifier: wire::word(ip.data, 4),
                        sequence: wire::word(ip.data, 6),
                    },
                    1 => Origin::Control(ControlOrigin::Icmp4 {
                        kind: *ip.data.first().ok_or(PacketError::Truncated)?,
                    }),
                    protocol => Origin::Control(ControlOrigin::OtherIp {
                        family: AddressFamily::Ipv4,
                        protocol,
                    }),
                }
            }
            wire::NetworkPayload::Ipv6(bytes) => {
                let ip = wire6::packet(bytes)?;
                match ip.protocol {
                    17 | 6 => {
                        let (local, peer) = if ip.protocol == 17 {
                            let udp = wire6::udp(&ip)?;
                            (udp.source, udp.destination)
                        } else {
                            wire6::tcp(&ip)?
                        };
                        self.transport_origin(
                            id,
                            AddressFamily::Ipv6,
                            ip.protocol,
                            local,
                            Tuple::V6 {
                                local: Endpoint6 {
                                    address: ip.source,
                                    port: local,
                                },
                                peer: Endpoint6 {
                                    address: ip.destination,
                                    port: peer,
                                },
                            },
                        )
                    }
                    58 if ip.data.first() == Some(&128) => {
                        let message = crate::network::ipv6::echo::parse(&ip)?;
                        let binding = self.echo6_binding(id)?;
                        if ip.source != binding.local() {
                            return Err(Error::StaleTransport);
                        }
                        Origin::Echo6 {
                            binding,
                            destination: ip.destination,
                            identifier: message.identifier,
                            sequence: message.sequence,
                        }
                    }
                    58 => Origin::Control(ControlOrigin::Icmp6 {
                        kind: *ip.data.first().ok_or(PacketError::Truncated)?,
                    }),
                    protocol => Origin::Control(ControlOrigin::OtherIp {
                        family: AddressFamily::Ipv6,
                        protocol,
                    }),
                }
            }
            wire::NetworkPayload::Other => {
                let frame = wire::ethernet(original.as_bytes())?;
                Origin::Control(if frame.protocol == 0x0806 {
                    wire::arp(frame.data)?;
                    ControlOrigin::Arp
                } else {
                    ControlOrigin::OtherEtherType {
                        protocol: frame.protocol,
                    }
                })
            }
        };
        Ok(Egress {
            interface: id,
            origin,
            wire_bytes: frame.len,
        })
    }
    fn transport_origin(
        &self,
        id: InterfaceId,
        family: AddressFamily,
        protocol: u8,
        port: u16,
        tuple: Tuple,
    ) -> Origin {
        if protocol == 17 {
            for (slot, socket) in self.sockets.iter().enumerate() {
                if socket.as_ref().is_some_and(|s| {
                    s.interface == id
                        && s.family == family
                        && s.port == port
                        && match tuple {
                            Tuple::V4 { .. } => true,
                            Tuple::V6 { local, .. } => s
                                .ipv6_address
                                .is_some_and(|address| address.address() == local.address),
                        }
                }) {
                    return Origin::Udp {
                        socket: SocketId {
                            instance: self.instance,
                            slot,
                            generation: self.socket_generations[slot],
                        },
                        tuple,
                    };
                }
            }
            Origin::Control(ControlOrigin::UnboundUdp { tuple })
        } else {
            let i = self.interface(self.interface_index(id).expect("validated interface"));
            if i.tcp_active {
                Origin::Tcp(TcpOrigin {
                    interface: id,
                    epoch: i.tcp_epoch,
                    tuple,
                })
            } else {
                Origin::Control(ControlOrigin::InactiveTcp { tuple })
            }
        }
    }
    /// The original recorded TX still owns admission/history/commit. Failures
    /// retain its queue entry and fragment cursor; no implicit worker fallback.
    pub fn transmit_recorded_with_origin<E>(
        &mut self,
        id: InterfaceId,
        budget: &mut Budget,
        now: u64,
        submit: impl FnOnce(Egress, &[u8]) -> TransmitStatus<E>,
    ) -> Result<RecordedTransmit<E>, Error> {
        let egress = self.peek_egress(id, budget)?;
        self.transmit_recorded_with(id, budget, now, |bytes| submit(egress, bytes))
    }
}

#[cfg(test)]
mod tests;
