//! Established IPv4 full-tuple observation in the original borrowed TCP pool.
use super::{Channel, Failure, Network, Pool, Slot, State};
use crate::network::{
    ingress::Tcp4Ingress,
    tcp::{flow::Peer, protocol},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngressBinding {
    Established(Channel),
    TransportControl,
    Ambiguous,
}
mod ipv6;
pub use ipv6::{ReadBinding6, ReadPhase6};
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests6;
impl Pool<'_> {
    #[cfg(test)]
    pub(crate) fn ingress_debug_for_test(
        &self,
        network: &Network,
        channel: Channel,
    ) -> Result<(usize, std::string::String), Failure> {
        self.active(channel)?;
        let entry = self.transport.entry(network, channel.0)?;
        let socket = self
            .transport
            .sockets
            .get::<protocol::Socket>(entry.handle()?);
        Ok((socket.send_queue(), std::format!("{socket:?}")))
    }
    pub fn ingress_binding(
        &self,
        network: &Network,
        ingress: Tcp4Ingress,
    ) -> Result<IngressBinding, Failure> {
        self.transport.validate(network)?;
        if ingress.interface != self.transport.lease.interface
            || ingress.epoch != self.transport.lease.epoch
        {
            return Err(Failure::StaleSocket);
        }
        let (local, peer): (Peer, Peer) = (ingress.local.into(), ingress.peer.into());
        let mut found = None;
        for slot in &self.slots {
            let id = match *slot {
                Slot::Active(id) | Slot::Pending { id, .. } => id,
                _ => continue,
            };
            let entry = self.transport.entry(network, id)?;
            let Ok(handle) = entry.handle() else { continue };
            let socket = self.transport.sockets.get::<protocol::Socket>(handle);
            if socket.local_endpoint().map(Peer::from) != Some(local)
                || socket.remote_endpoint().map(Peer::from) != Some(peer)
            {
                continue;
            }
            if found.is_some() {
                return Ok(IngressBinding::Ambiguous);
            }
            found = Some(match *slot {
                Slot::Active(id) if socket.state() == State::Established => {
                    IngressBinding::Established(Channel(id))
                }
                _ => IngressBinding::TransportControl,
            });
        }
        Ok(found.unwrap_or(IngressBinding::TransportControl))
    }
}
