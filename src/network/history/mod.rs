//! Bounded history of trusted-backend handoffs. A quote match is advisory,
//! never source authentication or permission to modify transport/path state.
use super::{Endpoint, Error, InterfaceId, QuotedPacket, SocketId, UnverifiedIcmpError};

pub const SENT_PACKETS: usize = 32;
pub const SENT_PACKET_MS: u64 = 30_000;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SentPacketId {
    pub(super) instance: u64,
    pub(super) slot: usize,
    pub(super) generation: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SentOrigin {
    Udp(SocketId),
    Tcp {
        transport_epoch: u64,
        local_port: u16,
        peer: Endpoint,
    },
    Echo {
        kind: u8,
        identifier: u16,
        sequence: u16,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SentPacket {
    pub id: SentPacketId,
    pub interface: InterfaceId,
    pub origin: SentOrigin,
    pub quote: QuotedPacket,
    pub accepted_at: u64,
    pub expires_at: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssociationMiss {
    NoRetainedPacket,
    UntrackedEgress,
    ExplicitlyForgotten,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IcmpAssociation {
    Unmatched(AssociationMiss),
    /// Exactly one live retained candidate; not proof of reporter identity or
    /// uniqueness among packets outside this bounded history/time horizon.
    Candidate(SentPacket),
    Ambiguous {
        candidates: usize,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IcmpNotification {
    pub error: UnverifiedIcmpError,
    /// Frozen at ingest, never reconstructed using later transmissions.
    pub association: IcmpAssociation,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackingExemption {
    NotIpv4,
    NonInitialFragment,
    IcmpError,
    UnsupportedOrigin,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransmitTracking {
    Recorded(SentPacket),
    Exempt(TrackingExemption),
}
#[derive(Debug, PartialEq, Eq)]
pub enum RecordedTransmit<E> {
    Accepted(TransmitTracking),
    Backpressured,
    Rejected(E),
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SentStats {
    pub recorded: u64,
    pub expired: u64,
    pub revoked: u64,
    pub forgotten: u64,
    pub untracked_invalidated: u64,
}
pub(super) struct History {
    entries: [Option<SentPacket>; SENT_PACKETS],
    generations: [u64; SENT_PACKETS],
    stats: SentStats,
}
#[derive(Clone, Copy)]
pub(super) enum Prepared {
    Record(SentPacket),
    Exempt(TrackingExemption),
}
impl History {
    pub fn new() -> Self {
        Self {
            entries: [None; SENT_PACKETS],
            generations: [0; SENT_PACKETS],
            stats: SentStats::default(),
        }
    }
    pub fn stats(&self) -> SentStats {
        self.stats
    }
    pub fn expire(&mut self, now: u64) {
        for entry in &mut self.entries {
            if entry.is_some_and(|p| now >= p.expires_at) {
                *entry = None;
                self.stats.expired = self.stats.expired.saturating_add(1);
            }
        }
    }
    pub fn prepare(
        &mut self,
        instance: u64,
        interface: InterfaceId,
        origin: SentOrigin,
        quote: QuotedPacket,
        now: u64,
    ) -> Result<Prepared, Error> {
        self.expire(now);
        let expires_at = now.checked_add(SENT_PACKET_MS).ok_or(Error::TimeOverflow)?;
        let slot = self
            .entries
            .iter()
            .position(Option::is_none)
            .ok_or(Error::SentHistoryFull)?;
        let generation = self.generations[slot]
            .checked_add(1)
            .ok_or(Error::IdentityExhausted)?;
        Ok(Prepared::Record(SentPacket {
            id: SentPacketId {
                instance,
                slot,
                generation,
            },
            interface,
            origin,
            quote,
            accepted_at: now,
            expires_at,
        }))
    }
    pub fn commit(&mut self, prepared: Prepared) -> TransmitTracking {
        match prepared {
            Prepared::Exempt(reason) => TransmitTracking::Exempt(reason),
            Prepared::Record(packet) => {
                let slot = packet.id.slot;
                self.generations[slot] = packet.id.generation;
                self.entries[slot] = Some(packet);
                self.stats.recorded = self.stats.recorded.saturating_add(1);
                TransmitTracking::Recorded(packet)
            }
        }
    }
    pub fn get(&self, instance: u64, id: SentPacketId) -> Result<SentPacket, Error> {
        if id.instance != instance || self.generations.get(id.slot) != Some(&id.generation) {
            return Err(Error::StaleSentPacket);
        }
        self.entries
            .get(id.slot)
            .copied()
            .flatten()
            .ok_or(Error::StaleSentPacket)
    }
    pub fn forget(&mut self, instance: u64, id: SentPacketId) -> Result<(), Error> {
        self.get(instance, id)?;
        self.entries[id.slot] = None;
        self.stats.forgotten = self.stats.forgotten.saturating_add(1);
        Ok(())
    }
    pub fn revoke(
        &mut self,
        interface: InterfaceId,
        origin: impl Fn(SentOrigin) -> bool,
        untracked: bool,
    ) {
        for entry in &mut self.entries {
            if entry.is_some_and(|p| p.interface == interface && origin(p.origin)) {
                *entry = None;
                let count = if untracked {
                    &mut self.stats.untracked_invalidated
                } else {
                    &mut self.stats.revoked
                };
                *count = count.saturating_add(1);
            }
        }
    }
    pub fn associate(
        &mut self,
        interface: InterfaceId,
        quote: QuotedPacket,
        now: u64,
    ) -> IcmpAssociation {
        self.expire(now);
        let mut candidate = IcmpAssociation::Unmatched(AssociationMiss::NoRetainedPacket);
        let mut count = 0;
        for entry in self.entries.iter().flatten() {
            let a = entry.quote.as_bytes();
            let b = quote.as_bytes();
            // TTL and header checksum change at routers. DSCP/ECN may change as
            // well. Require the immutable identifying fields and transport prefix.
            if entry.interface == interface
                && entry.accepted_at <= now
                && a[0] == b[0]
                && a[2..8] == b[2..8]
                && a[9] == b[9]
                && a[12..28] == b[12..28]
            {
                count += 1;
                candidate = IcmpAssociation::Candidate(*entry);
            }
        }
        if count > 1 {
            IcmpAssociation::Ambiguous { candidates: count }
        } else {
            candidate
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{InterfaceConfig, Network};
    use core::matches;

    #[test]
    fn generation_exhaustion_and_forged_slots_never_wrap_or_reserve() {
        let mut n = Network::new().unwrap();
        let interface = n.add_interface(InterfaceConfig::loopback()).unwrap();
        let mut history = History::new();
        let quote = QuotedPacket::from_bytes(&[0; 28]);
        let origin = SentOrigin::Echo {
            kind: 8,
            identifier: 7,
            sequence: 8,
        };
        let prepared = history
            .prepare(interface.instance, interface, origin, quote, 0)
            .unwrap();
        let TransmitTracking::Recorded(packet) = history.commit(prepared) else {
            panic!("recorded packet required");
        };
        let mut other = interface;
        other.generation += 1;
        assert_eq!(
            history.associate(other, quote, 0),
            IcmpAssociation::Unmatched(AssociationMiss::NoRetainedPacket)
        );
        for id in [
            SentPacketId {
                slot: SENT_PACKETS,
                ..packet.id
            },
            SentPacketId {
                slot: usize::MAX,
                ..packet.id
            },
            SentPacketId {
                generation: 0,
                ..packet.id
            },
        ] {
            assert_eq!(
                history.get(interface.instance, id),
                Err(Error::StaleSentPacket)
            );
            assert_eq!(
                history.forget(interface.instance, id),
                Err(Error::StaleSentPacket)
            );
        }
        history.forget(interface.instance, packet.id).unwrap();
        history.generations[0] = u64::MAX;
        assert!(matches!(
            history.prepare(interface.instance, interface, origin, quote, 0),
            Err(Error::IdentityExhausted)
        ));
        assert_eq!(history.generations[0], u64::MAX);
        assert!(history.entries.iter().all(Option::is_none));
        assert_eq!((history.stats.recorded, history.stats.forgotten), (1, 1));
    }
}
