//! IPv6 transport uses the same active TCP lease and interface queues.
use super::*;
use crate::network::{
    ipv6::{
        addressing::{AddressId6, AddressSlot6},
        wire as wire6,
    },
    tcp::Lease,
};
impl Network {
    pub(crate) fn tcp_address6(&self, lease: Lease) -> Result<(Ipv6, u8), Error> {
        let i = self.interface(self.tcp_index(lease)?);
        if !i.up {
            return Err(Error::LinkDown);
        }
        if i.config.mtu < 1280 {
            return Err(Error::InvalidConfig);
        }
        if i.config.link == Link::Loopback {
            return Ok((Ipv6::LOOPBACK, 128));
        }
        let a = i.ipv6.ok_or(Error::InvalidConfig)?.config;
        Ok((a.address, a.prefix))
    }
    pub(crate) fn tcp_static_address6(&self, lease: Lease) -> Result<AddressId6, Error> {
        self.tcp_address6(lease)?;
        self.static_address_id6(lease.interface)
    }
    pub(crate) fn tcp_binding6(
        &self,
        lease: Lease,
        address: AddressId6,
        preferred: bool,
    ) -> Result<(Ipv6, u8), Error> {
        self.tcp_address6(lease)?;
        if address.interface() != lease.interface {
            return Err(Error::NoRoute);
        }
        let config = self.address_binding6(address)?;
        if preferred && address.slot() == AddressSlot6::Autonomous {
            let info = self.ipv6_address_table(lease.interface)?[1].ok_or(Error::NoRoute)?;
            if info.id != address || !info.preferred.live(self.now) {
                return Err(Error::NoRoute);
            }
        }
        Ok((config.address(), config.prefix))
    }
    pub(crate) fn tcp_route6(&self, lease: Lease, destination: Ipv6) -> Result<AddressId6, Error> {
        let at = self.tcp_index(lease)?;
        self.tcp_address6(lease)?;
        self.ipv6_source(at)?;
        if self.interface(at).config.link != Link::Loopback && !destination.unicast() {
            return Err(Error::NoRoute);
        }
        let source = self.select_ipv6_source(lease.interface, destination)?;
        self.tcp_binding6(lease, source, true)?;
        self.ipv6_next_hop_from(at, source.address(), destination)?;
        Ok(source)
    }
    pub(crate) fn tcp_send6(
        &mut self,
        lease: Lease,
        frame: Frame,
        now: u64,
    ) -> Result<SendOutcome<Ipv6>, Error> {
        let at = self.tcp_index(lease)?;
        self.tcp_address6(lease)?;
        let ip = wire6::packet(frame.as_bytes())?;
        if ip.protocol != 6 {
            return Err(PacketError::Source.into());
        }
        wire6::tcp(&ip)?;
        if frame.len > self.interface(at).config.mtu {
            return Err(Error::MessageTooLarge);
        }
        self.time(now)?;
        match self.data_address6(at, ip.source) {
            Ok(_) => {}
            Err(Error::NoRoute) => return Err(PacketError::Source.into()),
            Err(error) => return Err(error),
        }
        let destination = ip.destination;
        self.ipv6_next_hop_from(at, ip.source, destination)?;
        if self.interface(at).config.link == Link::Loopback {
            let bytes = frame.len;
            self.enqueue(at, frame)?;
            Ok(SendOutcome::Queued { bytes })
        } else {
            self.send_ethernet6(at, destination, frame, now)
        }
    }
}
