//! IPv6 transport uses the same active TCP lease and interface queues.
use super::*;
use crate::network::{ipv6::wire as wire6, tcp::Lease};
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
    pub(crate) fn tcp_route6(&self, lease: Lease, destination: Ipv6) -> Result<(), Error> {
        let at = self.tcp_index(lease)?;
        self.tcp_address6(lease)?;
        self.ipv6_source(at)?;
        self.ipv6_next_hop(at, destination)?;
        Ok(())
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
        if ip.protocol != 6 || ip.source != self.ipv6_source(at)? {
            return Err(PacketError::Source.into());
        }
        wire6::tcp(&ip)?;
        let destination = ip.destination;
        self.ipv6_next_hop(at, destination)?;
        if frame.len > self.interface(at).config.mtu {
            return Err(Error::MessageTooLarge);
        }
        self.time(now)?;
        if self.interface(at).config.link == Link::Loopback {
            let bytes = frame.len;
            self.enqueue(at, frame)?;
            Ok(SendOutcome::Queued { bytes })
        } else {
            self.send_ethernet6(at, destination, frame, now)
        }
    }
}
