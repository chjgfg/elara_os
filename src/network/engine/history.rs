//! Recorded handoffs and ingress-time ICMP candidate association.
use super::*;
use crate::network::history::{
    AssociationMiss, IcmpAssociation, IcmpNotification, Prepared, RecordedTransmit, SentOrigin,
    SentPacket, SentPacketId, SentStats, TrackingExemption,
};
impl Network {
    pub fn sent_stats(&self) -> SentStats {
        self.sent_history.stats()
    }
    pub fn sent_packet(&mut self, id: SentPacketId, now: u64) -> Result<SentPacket, Error> {
        self.sent_history.get(self.instance, id)?;
        self.time(now)?;
        self.sent_history.expire(now);
        self.sent_history.get(self.instance, id)
    }
    pub fn forget_sent_packet(&mut self, id: SentPacketId) -> Result<(), Error> {
        let packet = self.sent_history.get(self.instance, id)?;
        self.sent_history.forget(self.instance, id)?;
        self.invalidate_notices(
            packet.interface,
            |a| {
                matches!(a,
            IcmpAssociation::Candidate(p) if p.id == id)
            },
            AssociationMiss::ExplicitlyForgotten,
        );
        Ok(())
    }
    pub fn receive_icmp_notification(
        &mut self,
        id: InterfaceId,
    ) -> Result<IcmpNotification, Error> {
        let at = self.interface_index(id)?;
        self.interface_mut(at).errors.pop().ok_or(Error::WouldBlock)
    }
    fn invalidate_notices(
        &mut self,
        id: InterfaceId,
        predicate: impl Fn(IcmpAssociation) -> bool,
        reason: AssociationMiss,
    ) {
        let Ok(at) = self.interface_index(id) else {
            return;
        };
        let queue = &mut self.interface_mut(at).errors;
        for _ in 0..queue.len() {
            let mut notice = queue.pop().expect("bounded notification queue");
            if predicate(notice.association) {
                notice.association = IcmpAssociation::Unmatched(reason);
            }
            assert!(queue.push(notice).is_ok(), "vacated notification slot");
        }
    }
    pub(super) fn invalidate_sent(&mut self, id: InterfaceId) {
        self.sent_history.revoke(id, |_| true, true);
        self.invalidate_notices(
            id,
            |a| !matches!(a, IcmpAssociation::Unmatched(_)),
            AssociationMiss::UntrackedEgress,
        );
    }
    pub(super) fn revoke_sent_origin(
        &mut self,
        id: InterfaceId,
        predicate: impl Fn(SentOrigin) -> bool,
    ) {
        self.revoke_sent_origin_matching(id, predicate, |_| true);
    }
    pub(super) fn revoke_sent_origin_matching(
        &mut self,
        id: InterfaceId,
        predicate: impl Fn(SentOrigin) -> bool,
        ambiguous: impl Fn(&icmp::QuotedPacket) -> bool,
    ) {
        self.sent_history.revoke(id, &predicate, false);
        let Ok(at) = self.interface_index(id) else {
            return;
        };
        let queue = &mut self.interface_mut(at).errors;
        let mut revoked = 0u64;
        for _ in 0..queue.len() {
            let notice = queue.pop().expect("bounded notification queue");
            let discard = match notice.association {
                IcmpAssociation::Candidate(p) => predicate(p.origin),
                IcmpAssociation::Ambiguous { .. } => ambiguous(&notice.error.quote),
                IcmpAssociation::Unmatched(_) => false,
            };
            if discard {
                revoked += 1;
            } else {
                assert!(queue.push(notice).is_ok(), "vacated notification slot");
            }
        }
        self.icmp_stats.notifications_revoked = self
            .icmp_stats
            .notifications_revoked
            .saturating_add(revoked);
    }
    fn prepare_sent(
        &mut self,
        id: InterfaceId,
        frame: &Frame,
        now: u64,
    ) -> Result<Prepared, Error> {
        let at = self.interface_index(id)?;
        let bytes = match wire::network_payload(self.interface(at).config.link, frame.as_bytes())? {
            wire::NetworkPayload::Ipv4(bytes) => bytes,
            wire::NetworkPayload::Ipv6(_) | wire::NetworkPayload::Other => {
                return Ok(Prepared::Exempt(TrackingExemption::NotIpv4));
            }
        };
        let ip = wire::ip_header(bytes)?;
        if ip.offset != 0 {
            return Ok(Prepared::Exempt(TrackingExemption::NonInitialFragment));
        }
        if ip.data.len() < 8 {
            return Ok(Prepared::Exempt(TrackingExemption::UnsupportedOrigin));
        }
        let origin = match ip.protocol {
            17 => {
                let port = wire::word(ip.data, 0);
                let slot = self.sockets.iter().position(|s| {
                    s.as_ref().is_some_and(|s| {
                        s.interface == id && s.family == AddressFamily::Ipv4 && s.port == port
                    })
                });
                let Some(slot) = slot else {
                    return Ok(Prepared::Exempt(TrackingExemption::UnsupportedOrigin));
                };
                SentOrigin::Udp(SocketId {
                    instance: self.instance,
                    slot,
                    generation: self.socket_generations[slot],
                })
            }
            6 if self.interface(at).tcp_active => SentOrigin::Tcp {
                transport_epoch: self.interface(at).tcp_epoch,
                local_port: wire::word(ip.data, 0),
                peer: Endpoint {
                    address: ip.destination,
                    port: wire::word(ip.data, 2),
                },
            },
            1 if icmp::is_error(ip.data[0]) => {
                return Ok(Prepared::Exempt(TrackingExemption::IcmpError))
            }
            1 if matches!(ip.data[0], 0 | 8) => SentOrigin::Echo {
                kind: ip.data[0],
                identifier: wire::word(ip.data, 4),
                sequence: wire::word(ip.data, 6),
            },
            _ => return Ok(Prepared::Exempt(TrackingExemption::UnsupportedOrigin)),
        };
        self.sent_history.prepare(
            self.instance,
            id,
            origin,
            icmp::QuotedPacket::from_bytes(bytes),
            now,
        )
    }
    /// Opt-in bounded recording. A full/live history rejects before invoking
    /// the backend. Accepted is a trusted backend handoff, not physical TX.
    pub fn transmit_recorded_with<E>(
        &mut self,
        interface: InterfaceId,
        budget: &mut Budget,
        now: u64,
        submit: impl FnOnce(&[u8]) -> TransmitStatus<E>,
    ) -> Result<RecordedTransmit<E>, Error> {
        self.transmit_recorded_at_with(interface, 0, budget, now, submit)
    }
    pub(super) fn transmit_recorded_at_with<E>(
        &mut self,
        interface: InterfaceId,
        position: usize,
        budget: &mut Budget,
        now: u64,
        submit: impl FnOnce(&[u8]) -> TransmitStatus<E>,
    ) -> Result<RecordedTransmit<E>, Error> {
        self.interface_index(interface)?;
        self.time(now)?;
        let frame = self.transmit_at(interface, position, budget)?;
        let prepared = self.prepare_sent(interface, &frame, now)?;
        let status = submit(frame.as_bytes());
        match status {
            TransmitStatus::Accepted => {
                self.commit_transmit_at(interface, position, budget)?;
                Ok(RecordedTransmit::Accepted(
                    self.sent_history.commit(prepared),
                ))
            }
            TransmitStatus::Backpressured => Ok(RecordedTransmit::Backpressured),
            TransmitStatus::Rejected(error) => Ok(RecordedTransmit::Rejected(error)),
        }
    }
}
