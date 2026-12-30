//! Explicit activation and two-slot identities on the original packet queues.
use super::*;
use crate::network::ipv6::{
    addressing::{AddressId6, AddressInfo6, AddressSlot6, SourcePolicy6, IPV6_ADDRESSES},
    nd::{Address6, Ipv6Config},
    ra::Lifetime6,
};

impl Network {
    pub(in crate::network::engine) fn static_address_id6(
        &self,
        id: InterfaceId,
    ) -> Result<AddressId6, Error> {
        let i = self.interface(self.interface_index(id)?);
        Ok(AddressId6 {
            interface: id,
            slot: AddressSlot6::Static,
            generation: 0,
            address: if i.config.link == Link::Loopback {
                Ipv6::LOOPBACK
            } else {
                i.ipv6.ok_or(Error::InvalidConfig)?.config.address()
            },
        })
    }
    pub fn ipv6_address_table(
        &self,
        id: InterfaceId,
    ) -> Result<[Option<AddressInfo6>; IPV6_ADDRESSES], Error> {
        let i = self.interface(self.interface_index(id)?);
        let mut table = [None; IPV6_ADDRESSES];
        if i.ipv6.is_some() || i.config.link == Link::Loopback {
            table[0] = Some(AddressInfo6 {
                id: self.static_address_id6(id)?,
                dad: i
                    .ipv6
                    .map_or(super::super::super::AddressState6::Preferred, |a| a.state),
                preferred: Lifetime6::Infinite,
                valid: Lifetime6::Infinite,
                active: true,
            });
        }
        if let Slot::Live(c) = i.addressing.slot {
            if c.valid.live(self.now) {
                table[1] = Some(AddressInfo6 {
                    id: AddressId6 {
                        interface: id,
                        slot: AddressSlot6::Autonomous,
                        generation: c.generation,
                        address: c.address.config.address(),
                    },
                    dad: c.address.state,
                    preferred: c.preferred,
                    valid: c.valid,
                    active: i.addressing.active == Some(c.generation),
                });
            }
        }
        Ok(table)
    }
    pub fn ipv6_source_policy(&self, id: InterfaceId) -> Result<SourcePolicy6, Error> {
        let i = self.interface(self.interface_index(id)?);
        Ok(if i.addressing.active.is_some() {
            SourcePolicy6::StaticThenAutonomous
        } else {
            SourcePolicy6::StaticOnly
        })
    }
    /// Activation names the exact DAD-validated epoch. A later prefix or IID
    /// never inherits this permission, even when its address bytes are equal.
    pub fn activate_ipv6_slaac(
        &mut self,
        id: InterfaceId,
        candidate: AddressId6,
        now: u64,
    ) -> Result<(), Error> {
        let at = self.interface_index(id)?;
        if candidate.interface != id || candidate.slot != AddressSlot6::Autonomous {
            return Err(Error::NoRoute);
        }
        self.time(now)?;
        let i = self.interface(at);
        if !i.up {
            return Err(Error::LinkDown);
        }
        self.ipv6_source(at)?;
        let Slot::Live(c) = i.addressing.slot else {
            return Err(Error::NoRoute);
        };
        if !i.router_discovery.enabled
            || i.addressing.policy == SlaacPolicy6::Disabled
            || c.generation != candidate.generation
            || c.address.config.address() != candidate.address
            || !c.valid.live(now)
            || !c.preferred.live(now)
        {
            return Err(Error::NoRoute);
        }
        if c.address.state != super::super::super::AddressState6::Preferred {
            return Err(Error::AddressTentative);
        }
        self.interface_mut(at).addressing.active = Some(c.generation);
        Ok(())
    }
    /// Revoking activation retires the whole epoch. Reusing its bytes requires
    /// a fresh advertisement, DAD and explicit activation, never a toggle.
    pub fn deactivate_ipv6_slaac(&mut self, id: InterfaceId, now: u64) -> Result<usize, Error> {
        let at = self.interface_index(id)?;
        self.time(now)?;
        if self.interface(at).addressing.active.is_some() {
            self.interface_mut(at)
                .addressing
                .retire(SlaacRetirement6::PolicyChanged);
        }
        Ok(self.purge_slaac_transmit(at))
    }
    /// Deterministic bounded source policy. It never changes a socket binding.
    pub fn select_ipv6_source(
        &self,
        id: InterfaceId,
        destination: Ipv6,
    ) -> Result<AddressId6, Error> {
        let at = self.interface_index(id)?;
        let i = self.interface(at);
        if !i.up {
            return Err(Error::LinkDown);
        }
        if i.config.link == Link::Loopback {
            return if destination == Ipv6::LOOPBACK {
                self.static_address_id6(id)
            } else {
                Err(Error::NoRoute)
            };
        }
        if !destination.unicast() {
            return Err(Error::InvalidEndpoint);
        }
        let original = self.static_address_id6(id)?;
        let source = self.ipv6_source(at)?;
        if destination.link_local() || !source.link_local() {
            return Ok(original);
        }
        if let Some(info) = self.ipv6_address_table(id)?[1] {
            if info.active
                && info.dad == super::super::super::AddressState6::Preferred
                && info.preferred.live(self.now)
            {
                self.address_binding6(info.id)?;
                return Ok(info.id);
            }
        }
        Err(Error::NoRoute)
    }
    /// Existing bindings may use a deprecated but still valid address.
    pub(in crate::network::engine) fn address_binding6(
        &self,
        id: AddressId6,
    ) -> Result<Ipv6Config, Error> {
        let i = self.interface(self.interface_index(id.interface)?);
        match id.slot {
            AddressSlot6::Static if self.static_address_id6(id.interface)? == id => {
                if i.config.link == Link::Loopback {
                    Ok(Ipv6Config {
                        address: Ipv6::LOOPBACK,
                        prefix: 128,
                        gateway: None,
                    })
                } else {
                    Ok(i.ipv6.ok_or(Error::InvalidConfig)?.config)
                }
            }
            AddressSlot6::Autonomous => {
                if let Slot::Live(c) = i.addressing.slot {
                    if i.up
                        && i.router_discovery.enabled
                        && i.addressing.policy != SlaacPolicy6::Disabled
                        && i.addressing.active == Some(c.generation)
                        && c.generation == id.generation
                        && c.address.config.address() == id.address
                        && c.address.state == super::super::super::AddressState6::Preferred
                        && c.valid.live(self.now)
                        && self.ipv6_source(id.interface.slot).is_ok()
                    {
                        return Ok(c.address.config);
                    }
                }
                Err(Error::NoRoute)
            }
            _ => Err(Error::NoRoute),
        }
    }
    pub(in crate::network::engine) fn data_address6(
        &self,
        at: usize,
        address: Ipv6,
    ) -> Result<Address6, Error> {
        let i = self.interface(at);
        if i.ipv6.is_some_and(|a| a.config.address() == address) {
            self.ipv6_source(at)?;
            return Ok(i.ipv6.expect("validated static address"));
        }
        if i.config.link == Link::Loopback && address == Ipv6::LOOPBACK {
            return Ok(Address6 {
                config: Ipv6Config {
                    address,
                    prefix: 128,
                    gateway: None,
                },
                state: super::super::super::AddressState6::Preferred,
            });
        }
        if let Slot::Live(c) = i.addressing.slot {
            let id = AddressId6 {
                interface: InterfaceId {
                    instance: self.instance,
                    slot: at,
                    generation: self.interface_generations[at],
                },
                slot: AddressSlot6::Autonomous,
                generation: c.generation,
                address,
            };
            self.address_binding6(id)?;
            return Ok(c.address);
        }
        Err(Error::NoRoute)
    }
    pub(in crate::network::engine) fn validate_address_transmit6(
        &self,
        at: usize,
        frame: &Frame,
    ) -> Result<(), Error> {
        if let Ok(wire::NetworkPayload::Ipv6(bytes)) =
            wire::network_payload(self.interface(at).config.link, frame.as_bytes())
        {
            let ip = wire6::packet(bytes)?;
            // RS retains its existing exact-frame/source authority, rather
            // than gaining a second generic gate that hides a broken RS gate.
            let router_solicitation = ip.protocol == 58 && ip.data.first() == Some(&133);
            if ip.source != Ipv6::UNSPECIFIED && !router_solicitation {
                self.data_address6(at, ip.source)?;
            }
        }
        Ok(())
    }
    /// Clock updates may retire capabilities, but must not move queue positions
    /// between an exact candidate lookup and its original commit authority.
    pub(in crate::network::engine) fn purge_address_sockets6(&mut self, at: usize) {
        // An expired reply must not occupy the shared queue after re-DAD.
        // Reverse logical positions preserve every surviving binding's FIFO.
        for pos in (0..self.interface(at).echoes6.len()).rev() {
            let reply = self
                .interface(at)
                .echoes6
                .get(pos)
                .expect("bounded Echo6 queue");
            if self.address_binding6(reply.binding.address_id()).is_err() {
                self.interface_mut(at).echoes6.remove(pos);
            }
        }
        for slot in 0..self.sockets.len() {
            let invalid = self.sockets[slot].as_ref().is_some_and(|s| {
                s.ipv6_address
                    .is_some_and(|id| id.interface.slot == at && self.address_binding6(id).is_err())
            });
            if invalid {
                self.sockets[slot] = None;
            }
        }
    }
    /// Explicit retirement removes only invalid address bindings and packets.
    /// Removing by logical position preserves surviving FIFO and TX identities.
    pub(in crate::network::engine) fn purge_address_bindings6(&mut self, at: usize) -> usize {
        self.purge_address_sockets6(at);
        let mut position = 0;
        let mut purged = 0;
        let count = self.interface(at).transmit.len();
        for _ in 0..count {
            let packet = self
                .interface(at)
                .transmit
                .get(position)
                .expect("bounded queue");
            if self.validate_address_transmit6(at, packet).is_err() {
                let i = self.interface_mut(at);
                let packet = i.transmit.remove(position).expect("invalid address packet");
                super::super::ipv6_nd::discarded(i, packet.as_bytes());
                super::super::ipv6_rs::discarded(i, packet.as_bytes());
                let (frames, _) = packet.cost(i.config.link, i.config.mtu);
                i.stats.tx_discarded = i.stats.tx_discarded.saturating_add(frames as u64);
                purged += 1;
            } else {
                position += 1;
            }
        }
        let mut position = 0;
        let count = self.interface(at).tcp_receive.len();
        for _ in 0..count {
            let packet = self
                .interface(at)
                .tcp_receive
                .get(position)
                .expect("bounded queue");
            let invalid = wire6::packet(packet.as_bytes())
                .is_ok_and(|ip| self.data_address6(at, ip.destination).is_err());
            if invalid {
                self.interface_mut(at).tcp_receive.remove(position);
            } else {
                position += 1;
            }
        }
        purged
    }
}
