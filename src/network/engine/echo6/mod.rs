//! Echo6 on the original Network queues, filters, route/ND and caller clock.
use super::*;
use crate::network::{
    echo6::{Echo6Binding, EchoInfo6, Queued},
    ipv6::{echo, wire as wire6},
};

impl Network {
    pub fn echo6_binding(&self, interface: InterfaceId) -> Result<Echo6Binding, Error> {
        let at = self.interface_index(interface)?;
        let i = self.interface(at);
        if !i.up {
            return Err(Error::LinkDown);
        }
        let epoch = i.echo6_epoch.ok_or(Error::IdentityExhausted)?;
        self.ipv6_source(at)?;
        Ok(Echo6Binding {
            address: self.static_address_id6(interface)?,
            epoch,
        })
    }

    /// Only new requests select a preferred address. Existing descriptions
    /// retain their exact binding throughout deprecation, up to valid expiry.
    pub fn echo6_binding_for(
        &self,
        interface: InterfaceId,
        peer: Ipv6,
    ) -> Result<Echo6Binding, Error> {
        let mut binding = self.echo6_binding(interface)?;
        binding.address = self.select_ipv6_source(interface, peer)?;
        Ok(binding)
    }

    /// Resolve the actual wire endpoint, not the source a new open would pick.
    pub(super) fn echo6_wire_binding(
        &self,
        interface: InterfaceId,
        local: Ipv6,
    ) -> Result<Echo6Binding, Error> {
        let mut binding = self.echo6_binding(interface)?;
        if binding.local() != local {
            let info = self.ipv6_address_table(interface)?[1].ok_or(Error::StaleTransport)?;
            if info.id.address() != local || self.address_binding6(info.id).is_err() {
                return Err(Error::StaleTransport);
            }
            binding.address = info.id;
        }
        Ok(binding)
    }

    fn echo6_binding_index(&self, binding: Echo6Binding) -> Result<usize, Error> {
        let at = self.interface_index(binding.interface())?;
        if self.echo6_wire_binding(binding.interface(), binding.local())? != binding {
            return Err(Error::StaleTransport);
        }
        Ok(at)
    }

    pub fn validate_echo6_binding(&self, binding: Echo6Binding) -> Result<(), Error> {
        self.echo6_binding_index(binding).map(|_| ())
    }

    /// Repeated link-down calls also retire; exhaustion never wraps or revives.
    /// The original set_link path synchronously discards all queued TX frames.
    pub(super) fn retire_echo6(&mut self, at: usize) {
        let i = self.interface_mut(at);
        i.echo6_epoch = i.echo6_epoch.and_then(|epoch| epoch.checked_add(1));
        i.echoes6.clear();
    }

    pub fn send_echo6(
        &mut self,
        binding: Echo6Binding,
        destination: Ipv6,
        identifier: u16,
        sequence: u16,
        payload: &[u8],
        now: u64,
    ) -> Result<SendOutcome<Ipv6>, Error> {
        let at = self.echo6_binding_index(binding)?;
        let packet = echo::packet(
            binding.local(),
            destination,
            echo::Kind::Request,
            identifier,
            sequence,
            payload,
        )?;
        if packet.len > self.interface(at).config.mtu {
            return Err(Error::MessageTooLarge);
        }
        if self.interface(at).config.link == Link::Loopback && destination != Ipv6::LOOPBACK {
            return Err(Error::NoRoute);
        }
        self.time(now)?;
        self.echo6_binding_index(binding)?;
        if self.interface(at).config.link != Link::Loopback {
            return self.send_ethernet6(at, destination, packet, now);
        }
        let bytes = packet.len;
        let result = self.enqueue(at, packet);
        if result == Err(Error::Filtered) {
            let stats = &mut self.interface_mut(at).filter_stats;
            stats.blocked_sends = stats.blocked_sends.saturating_add(1);
        }
        result?;
        Ok(SendOutcome::Queued { bytes })
    }

    fn echo6_reply_index(&self, at: usize, binding: Echo6Binding) -> Result<usize, Error> {
        let queue = &self.interface(at).echoes6;
        (0..queue.len())
            .find(|&pos| queue.get(pos).is_some_and(|r| r.binding == binding))
            .ok_or(Error::WouldBlock)
    }

    pub fn peek_echo6(&self, binding: Echo6Binding) -> Result<EchoInfo6, Error> {
        let at = self.echo6_binding_index(binding)?;
        let pos = self.echo6_reply_index(at, binding)?;
        Ok(self
            .interface(at)
            .echoes6
            .get(pos)
            .expect("matched Echo6 reply")
            .info())
    }

    pub fn receive_echo6(
        &mut self,
        binding: Echo6Binding,
        output: &mut [u8],
    ) -> Result<EchoInfo6, Error> {
        let at = self.echo6_binding_index(binding)?;
        let pos = self.echo6_reply_index(at, binding)?;
        let queue = &mut self.interface_mut(at).echoes6;
        let reply = queue.get(pos).expect("matched Echo6 reply");
        if output.len() < reply.len {
            return Err(Error::BufferTooSmall { needed: reply.len });
        }
        let reply = queue.remove(pos).expect("matched Echo6 reply");
        output[..reply.len].copy_from_slice(&reply.bytes[..reply.len]);
        Ok(reply.info())
    }

    /// Remove only this family's request identifier, preserving other TX IDs/FIFO.
    /// Accepted backend frames and IPv6-exempt sent history cannot be recalled.
    pub fn purge_echo6(&mut self, binding: Echo6Binding, identifier: u16) -> Result<(), Error> {
        let at = self.interface_index(binding.interface())?;
        // Retirement is an observation-independent Network operation. An old
        // close may never remove a new epoch's same numeric identifier.
        if self.interface(at).echo6_epoch != Some(binding.epoch) {
            return Ok(());
        }
        if self.address_binding6(binding.address).is_err() {
            return Ok(());
        }
        let mut position = 0;
        let count = self.interface(at).transmit.len();
        for _ in 0..count {
            let i = self.interface(at);
            let packet = i.transmit.get(position).expect("bounded Echo6 TX scan");
            let remove = match wire::network_payload(i.config.link, packet.as_bytes())? {
                wire::NetworkPayload::Ipv6(bytes) => wire6::packet(bytes).is_ok_and(|ip| {
                    ip.protocol == 58
                        && ip.source == binding.local()
                        && ip.data.len() >= 8
                        && ip.data[0] == 128
                        && wire::word(ip.data, 4) == identifier
                }),
                _ => false,
            };
            if remove {
                let i = self.interface_mut(at);
                let packet = i.transmit.remove(position).expect("matching Echo6 request");
                let (frames, _) = packet.cost(i.config.link, i.config.mtu);
                i.stats.tx_discarded = i.stats.tx_discarded.saturating_add(frames as u64);
            } else {
                position += 1;
            }
        }
        let queue = &mut self.interface_mut(at).echoes6;
        let mut position = 0;
        for _ in 0..queue.len() {
            let reply = queue.get(position).expect("bounded Echo6 RX scan");
            if reply.identifier == identifier && reply.binding == binding {
                queue.remove(position);
            } else {
                position += 1;
            }
        }
        Ok(())
    }

    /// Called only for 128/129 after the original family source/local/DAD gates.
    pub(super) fn receive_echo6_frame(
        &mut self,
        at: usize,
        interface: InterfaceId,
        ip: &wire6::Packet<'_>,
    ) -> Result<Receive, Error> {
        let message = echo::parse(ip)?;
        let binding = self.echo6_wire_binding(interface, ip.destination)?;
        match message.kind {
            echo::Kind::Request => {
                // Automatic replies require their own bounded deferred-response
                // lifecycle. Never reflect the ingress MAC around ND admission.
                Ok(Receive::Ignored(Ignore::UnsupportedProtocol))
            }
            echo::Kind::Reply => {
                let mut bytes = [0; echo::PAYLOAD_BYTES];
                bytes[..message.data.len()].copy_from_slice(message.data);
                self.interface_mut(at)
                    .echoes6
                    .push(Queued {
                        source: ip.source,
                        binding,
                        identifier: message.identifier,
                        sequence: message.sequence,
                        len: message.data.len(),
                        bytes,
                    })
                    .map_err(|_| Error::ReceiveFull)?;
                Ok(Receive::EchoReply)
            }
        }
    }
}

#[cfg(test)]
mod tests;
