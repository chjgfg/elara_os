//! Exact TCP6 address epoch and full-tuple observation, without transport work.
use super::*;
use crate::network::ingress::Tcp6Ingress;

impl Pool<'_> {
    pub fn ingress_binding6(
        &self,
        network: &Network,
        ingress: Tcp6Ingress,
    ) -> Result<IngressBinding, Failure> {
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
