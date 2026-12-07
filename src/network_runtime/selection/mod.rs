//! Selected original-queue handoff through the same Runtime I/O owner gates.
use super::*;
use crate::network::egress::{EgressCandidate, SelectionError};

impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    Session<'_, B, F, V, M, C>
{
    /// A failed admission preserves the candidate and does not consume submit.
    /// Network still checks the exact fragment, time, Budget and sent history
    /// before the original Runtime task/global buckets can admit any backend.
    pub fn transmit_candidate<E>(
        &mut self,
        candidate: EgressCandidate,
        budget: &mut Budget,
        now_ms: u64,
        submit: impl FnOnce(&[u8]) -> TransmitStatus<E>,
    ) -> Result<Transmit<E>, SelectionError> {
        if candidate.egress().interface != self.interface {
            return Err(SelectionError::Network(Error::StaleInterface));
        }
        let mut charge = Charge::NotAttempted;
        let runtime = &mut *self.runtime;
        let owner = self.owner;
        let result = self.network.transmit_candidate_recorded_with(
            candidate,
            budget,
            now_ms,
            |_, bytes| match runtime.service_io(owner, bytes.len() as u64, || {
                let result = submit(bytes);
                let completed = if matches!(result, TransmitStatus::Accepted) {
                    bytes.len() as u64
                } else {
                    0
                };
                (result, completed)
            }) {
                ServiceIo::Complete { value, charged, .. } => {
                    charge = Charge::Charged(charged);
                    value
                }
                ServiceIo::Wait { until } => {
                    charge = Charge::Wait(until);
                    TransmitStatus::Backpressured
                }
                ServiceIo::Denied(error) => {
                    charge = Charge::Denied(error);
                    TransmitStatus::Backpressured
                }
            },
        )?;
        Ok(match (result, charge) {
            (RecordedTransmit::Accepted(tracking), Charge::Charged(charged)) => {
                Transmit::Accepted { tracking, charged }
            }
            (RecordedTransmit::Backpressured, Charge::Charged(charged)) => {
                Transmit::Backpressured { charged }
            }
            (RecordedTransmit::Rejected(error), Charge::Charged(charged)) => {
                Transmit::Rejected { error, charged }
            }
            (RecordedTransmit::Backpressured, Charge::Wait(until)) => Transmit::Wait { until },
            (RecordedTransmit::Backpressured, Charge::Denied(error)) => Transmit::Denied(error),
            _ => unreachable!("selected backend and original Runtime admission share one callback"),
        })
    }
}
