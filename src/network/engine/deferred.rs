//! Caller-polled ICMP ownership; no additional route, neighbor or TX authority.
use super::*;
use crate::network::icmp::{
    Attempt, DeferredErrorCompletion as Completion, DeferredErrorEntry, DeferredErrorId,
    DeferredErrorStatus, ErrorPollReport, ErrorRevocation, ErrorWait, PendingError, PendingState,
    QuotedPacket, DEFERRED_ERRORS, ERROR_BACKOFF_MS, ERROR_DEADLINE_MS,
};
use core::matches;

fn waiting(attempt: Attempt, now: u64) -> Result<(ErrorWait, u64), Error> {
    let (reason, delay) = match attempt {
        Attempt::Resolving {
            next_hop,
            retry_at,
            probes_sent,
        } => {
            return Ok((
                ErrorWait::Neighbor {
                    next_hop,
                    probes_sent,
                },
                retry_at,
            ));
        }
        Attempt::Failed(Error::TransmitFull) => (ErrorWait::TransmitQueue, ERROR_BACKOFF_MS),
        Attempt::Failed(Error::NeighborFull) => (ErrorWait::NeighborTable, ERROR_BACKOFF_MS),
        Attempt::RateLimited { retry_after_ms } => (ErrorWait::RateLimit, retry_after_ms),
        _ => return Err(Error::InvalidConfig),
    };
    Ok((reason, now.checked_add(delay).ok_or(Error::TimeOverflow)?))
}
impl Network {
    fn deferred_id(&self, slot: usize) -> DeferredErrorId {
        DeferredErrorId {
            instance: self.instance,
            slot,
            generation: self.pending_error_generations[slot],
        }
    }
    fn deferred_index(&self, id: DeferredErrorId) -> Result<usize, Error> {
        if id.instance != self.instance
            || self.pending_error_generations.get(id.slot) != Some(&id.generation)
            || self
                .pending_errors
                .get(id.slot)
                .and_then(Option::as_ref)
                .is_none()
        {
            return Err(Error::StaleDeferredError);
        }
        Ok(id.slot)
    }
    pub fn deferred_errors(&self) -> [DeferredErrorEntry; DEFERRED_ERRORS] {
        core::array::from_fn(|slot| match self.pending_errors[slot] {
            Some(entry) => DeferredErrorEntry::Occupied {
                id: self.deferred_id(slot),
                interface: entry.interface,
                status: entry.status(),
            },
            None => DeferredErrorEntry::Vacant,
        })
    }
    pub fn deferred_error_status(&self, id: DeferredErrorId) -> Result<DeferredErrorStatus, Error> {
        Ok(self.pending_errors[self.deferred_index(id)?]
            .expect("validated ticket")
            .status())
    }
    /// Completed metadata remains bounded and owned until explicitly taken.
    pub fn take_deferred_error(&mut self, id: DeferredErrorId) -> Result<Completion, Error> {
        let slot = self.deferred_index(id)?;
        match self.pending_errors[slot].expect("validated ticket").state {
            PendingState::Owned { .. } => Err(Error::WouldBlock),
            PendingState::Complete(result) => {
                self.pending_errors[slot] = None;
                Ok(result)
            }
        }
    }
    /// Shared ARP probes are not ticket-owned. Already queued frames have
    /// transferred ownership and cannot be cancelled through this ticket.
    pub fn cancel_deferred_error(&mut self, id: DeferredErrorId) -> Result<Completion, Error> {
        let slot = self.deferred_index(id)?;
        match self.pending_errors[slot].expect("validated ticket").state {
            PendingState::Owned { .. } => {
                self.finish_deferred(slot, Completion::Cancelled);
                Ok(Completion::Cancelled)
            }
            PendingState::Complete(result) => Ok(result),
        }
    }
    fn finish_deferred(&mut self, slot: usize, result: Completion) {
        let counter = match result {
            Completion::Queued { .. } => {
                self.icmp_stats.queued = self.icmp_stats.queued.saturating_add(1);
                &mut self.icmp_stats.deferred_queued
            }
            Completion::Expired => &mut self.icmp_stats.deferred_expired,
            Completion::Cancelled => &mut self.icmp_stats.deferred_cancelled,
            Completion::Revoked(_) => &mut self.icmp_stats.deferred_revoked,
            Completion::Failed(_) | Completion::Suppressed(_) => {
                &mut self.icmp_stats.deferred_failed
            }
        };
        *counter = counter.saturating_add(1);
        self.pending_errors[slot]
            .as_mut()
            .expect("owned ticket")
            .state = PendingState::Complete(result);
    }
    pub(super) fn revoke_deferred(&mut self, id: InterfaceId, reason: ErrorRevocation) {
        for slot in 0..DEFERRED_ERRORS {
            if self.pending_errors[slot].is_some_and(|entry| {
                entry.interface == id && matches!(entry.state, PendingState::Owned { .. })
            }) {
                self.finish_deferred(slot, Completion::Revoked(reason));
            }
        }
    }
    pub(super) fn defer_error(
        &mut self,
        at: usize,
        kind: IcmpErrorKind,
        quote: &[u8],
        attempt: Attempt,
    ) -> ErrorReply {
        let result = (|| {
            let (reason, retry_at) = waiting(attempt, self.now)?;
            let expires_at = self
                .now
                .checked_add(ERROR_DEADLINE_MS)
                .ok_or(Error::TimeOverflow)?;
            let slot = self
                .pending_errors
                .iter()
                .position(Option::is_none)
                .ok_or(Error::DeferredErrorFull)?;
            let generation = self.pending_error_generations[slot]
                .checked_add(1)
                .ok_or(Error::IdentityExhausted)?;
            let interface = InterfaceId {
                instance: self.instance,
                slot: at,
                generation: self.interface_generations[at],
            };
            self.pending_errors[slot] = Some(PendingError {
                interface,
                state: PendingState::Owned {
                    kind,
                    quote: QuotedPacket::from_bytes(quote),
                    reason,
                    retry_at,
                    expires_at,
                },
            });
            self.pending_error_generations[slot] = generation;
            Ok(ErrorReply::Deferred {
                id: self.deferred_id(slot),
                retry_at,
                expires_at,
            })
        })();
        result.unwrap_or_else(ErrorReply::Failed)
    }
    /// Fixed maintenance of all deadlines, then at most min(work_limit, 4)
    /// attempts. A fresh authoritative ARP entry wakes a neighbor wait early.
    pub fn poll_icmp_errors(
        &mut self,
        now: u64,
        work_limit: usize,
    ) -> Result<ErrorPollReport, Error> {
        self.time(now)?;
        let mut report = ErrorPollReport::default();
        for slot in 0..DEFERRED_ERRORS {
            if self.pending_errors[slot].is_some_and(|entry| {
                matches!(entry.state,
                PendingState::Owned { expires_at, .. } if now >= expires_at)
            }) {
                self.finish_deferred(slot, Completion::Expired);
                report.expired += 1;
            }
        }
        let start = self.pending_error_cursor;
        for offset in 0..DEFERRED_ERRORS {
            if report.attempted >= work_limit.min(DEFERRED_ERRORS) {
                break;
            }
            let slot = (start + offset) % DEFERRED_ERRORS;
            let Some(entry) = self.pending_errors[slot] else {
                continue;
            };
            let PendingState::Owned {
                kind,
                quote,
                reason,
                retry_at,
                expires_at,
            } = entry.state
            else {
                continue;
            };
            let at = match self.interface_index(entry.interface) {
                Ok(at) => at,
                Err(error) => {
                    self.finish_deferred(slot, Completion::Failed(error));
                    report.completed += 1;
                    continue;
                }
            };
            let ready = match reason {
                ErrorWait::Neighbor { next_hop, .. } => self.interface(at).neighbors.iter().flatten().any(|n|
                    n.address == next_hop && matches!(n.state, NeighborState::Reachable { expires, .. } if now < expires)),
                _ => false,
            };
            if now < retry_at && !ready {
                continue;
            }
            self.pending_error_cursor = (slot + 1) % DEFERRED_ERRORS;
            report.attempted += 1;
            self.icmp_stats.retry_attempts = self.icmp_stats.retry_attempts.saturating_add(1);
            let attempt = self.try_error_reply(at, kind, quote.as_bytes());
            let completion = match attempt {
                Attempt::Queued { bytes } => Some(Completion::Queued { bytes }),
                Attempt::Suppressed(reason) => Some(Completion::Suppressed(reason)),
                Attempt::Failed(error)
                    if !matches!(error, Error::TransmitFull | Error::NeighborFull) =>
                {
                    Some(Completion::Failed(error))
                }
                waiting_attempt => match waiting(waiting_attempt, now) {
                    Ok((reason, retry_at)) => {
                        self.pending_errors[slot] = Some(PendingError {
                            interface: entry.interface,
                            state: PendingState::Owned {
                                kind,
                                quote,
                                reason,
                                retry_at,
                                expires_at,
                            },
                        });
                        None
                    }
                    Err(error) => Some(Completion::Failed(error)),
                },
            };
            if let Some(result) = completion {
                self.finish_deferred(slot, result);
                report.completed += 1;
            }
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ticket_generation_exhaustion_never_wraps_or_reserves_another_slot() {
        let mut n = Network::new().unwrap();
        let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
        n.pending_error_generations[0] = u64::MAX;
        let quote = wire::ipv4(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 99, &[0; 8]);
        assert_eq!(
            n.defer_error(
                i.slot,
                IcmpErrorKind::TimeExceeded { reassembly: true },
                quote.as_bytes(),
                Attempt::Failed(Error::TransmitFull)
            ),
            ErrorReply::Failed(Error::IdentityExhausted)
        );
        assert_eq!(n.pending_error_generations[0], u64::MAX);
        assert_eq!(
            n.deferred_errors(),
            [DeferredErrorEntry::Vacant; DEFERRED_ERRORS]
        );
    }
    #[test]
    fn invalid_ticket_slot_and_generation_fail_closed_without_indexing() {
        let mut n = Network::new().unwrap();
        for slot in [0, usize::MAX] {
            let id = DeferredErrorId {
                instance: n.instance,
                slot,
                generation: 0,
            };
            assert_eq!(n.deferred_error_status(id), Err(Error::StaleDeferredError));
            assert_eq!(n.take_deferred_error(id), Err(Error::StaleDeferredError));
            assert_eq!(n.cancel_deferred_error(id), Err(Error::StaleDeferredError));
        }
    }
}
