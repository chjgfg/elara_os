//! Exact TCP packet to original active/pending buffer ownership, in any state.
use super::{Channel, Failure, ListenerId, Network, Pool, Slot};
use crate::network::{
    egress::{TcpOrigin, Tuple},
    tcp::{flow::Peer, protocol},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireBinding {
    Stream(Channel),
    Listener(ListenerId),
    TransportControl,
}
impl Pool<'_> {
    /// SYN, retransmission, ACK and FIN share the same full-tuple check. A port
    /// alone never identifies one of several children on a listening port.
    pub fn wire_binding(
        &self,
        network: &Network,
        origin: TcpOrigin,
    ) -> Result<WireBinding, Failure> {
        self.transport.validate(network)?;
        if origin.interface() != self.transport.lease.interface
            || origin.transport_epoch() != self.transport.lease.epoch
        {
            return Err(Failure::StaleSocket);
        }
        let (local, peer): (Peer, Peer) = match origin.tuple() {
            Tuple::V4 { local, peer } => (local.into(), peer.into()),
            Tuple::V6 { local, peer } => (local.into(), peer.into()),
        };
        let mut revoked_match = false;
        for slot in &self.slots {
            let id = match *slot {
                Slot::Active(id) | Slot::Pending { id, .. } => id,
                _ => continue,
            };
            let entry = self.transport.identity_entry(network, id)?;
            let Ok(handle) = entry.handle() else {
                // The descriptor may already be retired while its accepted
                // channel still owns the original buffers. Keep its revoked
                // tuple explicit until that channel is released.
                if entry.peer == Some(peer)
                    && entry.ipv6_address.is_some_and(|address| {
                        local
                            == Peer::from(crate::network::Endpoint6 {
                                address: address.address(),
                                port: entry.port,
                            })
                            && network
                                .tcp_binding6(self.transport.lease, address, false)
                                .is_err()
                    })
                {
                    revoked_match = true;
                }
                continue;
            };
            let socket = self.transport.sockets.get::<protocol::Socket>(handle);
            if socket.local_endpoint().map(Peer::from) != Some(local)
                || socket.remote_endpoint().map(Peer::from) != Some(peer)
            {
                continue;
            }
            if entry.ipv6_address.is_some_and(|address| {
                network
                    .tcp_binding6(self.transport.lease, address, false)
                    .is_err()
            }) {
                revoked_match = true;
                continue;
            }
            return Ok(match *slot {
                Slot::Active(id) => WireBinding::Stream(Channel(id)),
                Slot::Pending { owner, .. } => WireBinding::Listener(owner),
                _ => unreachable!("only active and pending slots were inspected"),
            });
        }
        // A transport-generated RST or final ACK can outlive its channel.
        if revoked_match {
            Err(Failure::StaleSocket)
        } else {
            Ok(WireBinding::TransportControl)
        }
    }
}
