//! Exact TCP6 address epoch and full-tuple observation, without transport work.
use super::*;
use crate::network::{
    ingress::{Tcp6Ingress, Tcp6IngressKind},
    Endpoint6, Error,
};

/// The actual pre-ingest transport phase; never inferred from wire flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadPhase6 {
    Established,
    FinWait1,
    FinWait2,
}

/// A read-only candidate, not an admission permit or TCP sequence acceptance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadBinding6 {
    Reader { channel: Channel, phase: ReadPhase6 },
    TransportControl,
    Ambiguous,
}

impl Pool<'_> {
    /// Revalidate the actual peer in one exact read phase. This deliberately
    /// does not broaden the historical passive-open `peer6`/`accept6` gate.
    pub fn ingress_read_peer6(
        &self,
        network: &Network,
        channel: Channel,
        phase: ReadPhase6,
    ) -> Result<Endpoint6, Failure> {
        self.active(channel)?;
        let entry = self.transport.entry(network, channel.0)?;
        let socket = self
            .transport
            .sockets
            .get::<protocol::Socket>(entry.handle()?);
        let expected = match phase {
            ReadPhase6::Established => State::Established,
            ReadPhase6::FinWait1 => State::FinWait1,
            ReadPhase6::FinWait2 => State::FinWait2,
        };
        if socket.state() != expected {
            return Err(Failure::InvalidState);
        }
        socket
            .remote_endpoint()
            .map(Peer::from)
            .and_then(Peer::v6)
            .ok_or(Failure::Core(Error::AddressFamilyMismatch))
    }

    pub fn ingress_binding6(
        &self,
        network: &Network,
        ingress: Tcp6Ingress,
    ) -> Result<IngressBinding, Failure> {
        // Preserve the historical Established-only observer and its tests.
        Ok(match self.ingress_read_binding6(network, ingress)? {
            ReadBinding6::Reader {
                channel,
                phase: ReadPhase6::Established,
            } => IngressBinding::Established(channel),
            ReadBinding6::Ambiguous => IngressBinding::Ambiguous,
            ReadBinding6::Reader { .. } | ReadBinding6::TransportControl => {
                IngressBinding::TransportControl
            }
        })
    }

    pub fn ingress_read_binding6(
        &self,
        network: &Network,
        ingress: Tcp6Ingress,
    ) -> Result<ReadBinding6, Failure> {
        self.transport.validate(network)?;
        if ingress.interface != self.transport.lease.interface
            || ingress.epoch != self.transport.lease.epoch
            || ingress.address.interface() != ingress.interface
            || ingress.address.address() != ingress.local.address
        {
            return Err(Failure::StaleSocket);
        }
        network
            .tcp_binding6(self.transport.lease, ingress.address, false)
            .map_err(|_| Failure::StaleSocket)?;
        let (local, peer): (Peer, Peer) = (ingress.local.into(), ingress.peer.into());
        let mut found = None;
        for slot in &self.slots {
            let id = match *slot {
                Slot::Active(id) | Slot::Pending { id, .. } => id,
                _ => continue,
            };
            // An unrelated revoked IPv4/SLAAC binding cannot hide a healthy
            // sibling. Identity still fails closed before examining its socket.
            let entry = self.transport.identity_entry(network, id)?;
            let Ok(handle) = entry.handle() else { continue };
            let socket = self.transport.sockets.get::<protocol::Socket>(handle);
            if socket.local_endpoint().map(Peer::from) != Some(local)
                || socket.remote_endpoint().map(Peer::from) != Some(peer)
            {
                continue;
            }
            self.transport.entry(network, id)?;
            if entry.ipv6_address != Some(ingress.address) {
                return Err(Failure::StaleSocket);
            }
            if found.is_some() {
                return Ok(ReadBinding6::Ambiguous);
            }
            found = Some(match (*slot, socket.state(), ingress.kind()) {
                (Slot::Active(id), State::Established, _) => ReadBinding6::Reader {
                    channel: Channel(id),
                    phase: ReadPhase6::Established,
                },
                (Slot::Active(id), State::FinWait1, Tcp6IngressKind::Ack) => ReadBinding6::Reader {
                    channel: Channel(id),
                    phase: ReadPhase6::FinWait1,
                },
                (Slot::Active(id), State::FinWait2, Tcp6IngressKind::Data) => {
                    ReadBinding6::Reader {
                        channel: Channel(id),
                        phase: ReadPhase6::FinWait2,
                    }
                }
                _ => ReadBinding6::TransportControl,
            });
        }
        Ok(found.unwrap_or(ReadBinding6::TransportControl))
    }
}
