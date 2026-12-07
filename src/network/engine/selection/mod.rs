//! Exact non-head handoff on the original bounded queue. Scheduling policy is
//! outside Network; it cannot bypass per-flow ordering or recorded TX gates.
use super::*;
use crate::network::egress::{EgressCandidate, Origin, SelectionError};

impl EgressCandidate {
    /// Scheduling and the final handoff use exactly the same native flow rule.
    pub fn same_flow(self, other: Self) -> bool {
        self.egress.interface == other.egress.interface
            && same_flow(self.egress.origin, other.egress.origin)
    }
    /// Queue continuity only; this never authorizes a replayed fragment.
    pub fn same_datagram(self, other: Self) -> bool {
        self.egress.interface == other.egress.interface && self.identity.0 == other.identity.0
    }
}

impl Network {
    /// Logical FIFO observations only. No Budget, clock, history, queue cursor,
    /// counter or DAD submission state changes while examining candidates.
    pub fn egress_candidates(
        &self,
        id: InterfaceId,
    ) -> Result<[Option<EgressCandidate>; QUEUE_DEPTH], Error> {
        let i = self.interface(self.interface_index(id)?);
        if !i.up {
            return Err(Error::LinkDown);
        }
        let mut candidates = [None; QUEUE_DEPTH];
        for (position, entry) in candidates.iter_mut().enumerate().take(i.transmit.len()) {
            let original = i.transmit.get(position).expect("logical queued entry");
            let (frame, _) = original.next(i.config.link, i.config.mtu);
            *entry = Some(EgressCandidate {
                egress: self.egress_for(id, original, &frame)?,
                identity: original.identity(),
            });
        }
        Ok(candidates)
    }
    fn candidate_position(&self, candidate: EgressCandidate) -> Result<usize, SelectionError> {
        let current = self.egress_candidates(candidate.egress.interface)?;
        let position = current
            .iter()
            .position(|c| *c == Some(candidate))
            .ok_or(SelectionError::StaleCandidate)?;
        if current[..position]
            .iter()
            .flatten()
            .any(|earlier| same_flow(earlier.egress.origin, candidate.egress.origin))
        {
            return Err(SelectionError::EarlierFlowPacket);
        }
        Ok(position)
    }
    /// One synchronous attempt at the exact observed fragment. Replacement
    /// packets, old fragment cursors and reordered same-flow packets fail before
    /// the backend. All old time/Budget/history/commit gates remain shared.
    pub fn transmit_candidate_recorded_with<E>(
        &mut self,
        candidate: EgressCandidate,
        budget: &mut Budget,
        now: u64,
        submit: impl FnOnce(crate::network::egress::Egress, &[u8]) -> TransmitStatus<E>,
    ) -> Result<crate::network::RecordedTransmit<E>, SelectionError> {
        let position = self.candidate_position(candidate)?;
        self.transmit_recorded_at_with(candidate.egress.interface, position, budget, now, |bytes| {
            submit(candidate.egress, bytes)
        })
        .map_err(SelectionError::Network)
    }
}
fn same_flow(a: Origin, b: Origin) -> bool {
    match (a, b) {
        // A UDP socket may have more than one destination; preserve its order.
        (Origin::Udp { socket: a, .. }, Origin::Udp { socket: b, .. }) => a == b,
        (Origin::Tcp(a), Origin::Tcp(b)) => a == b,
        (Origin::Echo { .. }, Origin::Echo { .. }) => true,
        (Origin::Echo6 { binding: a, .. }, Origin::Echo6 { binding: b, .. }) => a == b,
        // Keep all control frames in one conservative FIFO flow per interface.
        (Origin::Control(_), Origin::Control(_)) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests;
