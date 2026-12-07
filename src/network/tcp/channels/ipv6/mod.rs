//! IPv6 shares the original four reservations, port history and byte buffers.
use super::*;
use crate::network::{tcp::Accept6, Endpoint6};
impl Pool<'_> {
    pub fn connect6(
        &mut self,
        network: &Network,
        port: u16,
        peer: Endpoint6,
    ) -> Result<Channel, Failure> {
        self.transport.validate(network)?;
        let (at, reserved) = self.free()?;
        let id = self.transport.reconnect6(network, reserved, port, peer)?;
        self.slots[at] = Slot::Active(id);
        Ok(Channel(id))
    }
    /// One passive connection per channel; a pending-connection backlog is a
    /// separate service concern. This does not claim POSIX listener semantics.
    pub fn listen6(&mut self, network: &Network, port: u16) -> Result<Channel, Failure> {
        self.transport.validate(network)?;
        self.free()?;
        let address = network.tcp_static_address6(self.transport.lease)?;
        self.listen6_address(network, port, address)
    }
    /// Explicit address binding retains the original reservation and buffers.
    pub fn listen6_address(
        &mut self,
        network: &Network,
        port: u16,
        address: crate::network::ipv6::addressing::AddressId6,
    ) -> Result<Channel, Failure> {
        self.transport.validate(network)?;
        let (mut at, mut reserved) = self.free()?;
        // A passive port may be rearmed only with its original buffers. Prefer
        // that reservation even when an earlier unrelated slot is free.
        for (index, slot) in self.slots.iter().enumerate() {
            if let Slot::Free(id) = *slot {
                if id.generation == u64::MAX {
                    continue;
                }
                let (entry, _) = self.transport.reusable(network, id)?;
                if entry.passive && entry.port == port {
                    (at, reserved) = (index, id);
                    break;
                }
            }
        }
        let id = self
            .transport
            .listen6_address_reserved(network, reserved, port, address)?;
        self.slots[at] = Slot::Active(id);
        Ok(Channel(id))
    }
    pub fn peer6(&self, network: &Network, channel: Channel) -> Result<Accept6, Failure> {
        self.active(channel)?;
        self.transport.accept6(network, channel.0)
    }
}
