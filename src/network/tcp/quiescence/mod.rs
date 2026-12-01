//! Observable local close progress, never a claim of DMA or peer application completion.
use super::{instant, Failure, Id, Network, Owned, Service, State, CONNECTIONS};
use core::matches;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quiescence {
    Pending,
    FinAcknowledged,
    /// Closed also covers reset/timeout. Lost confirmation must remain explicit.
    ClosedUnconfirmed,
}

impl<'a> Service<'a> {
    pub fn quiescence(&mut self, network: &Network, id: Id) -> Result<Quiescence, Failure> {
        let entry = self.entry(network, id)?;
        let peer = entry.peer.ok_or(Failure::InvalidState)?;
        let state = self.state(network, id)?;
        if !matches!(state, State::FinWait2 | State::TimeWait | State::Closed) {
            return if matches!(state, State::FinWait1 | State::LastAck | State::Closing) {
                Ok(Quiescence::Pending)
            } else {
                Err(Failure::InvalidState)
            };
        }
        let staged = self.outgoing.iter().any(|frame| {
            super::flow::packet(crate::network::Link::Loopback, frame.as_bytes()).is_some_and(
                |(source, destination)| source.port == entry.port && destination == peer,
            )
        });
        if staged || network.tcp_flow_pending(self.lease, entry.port, peer)? {
            return Ok(Quiescence::Pending);
        }
        if state != State::Closed && self.protocol_close_pending(id)? {
            return Ok(Quiescence::Pending);
        }
        Ok(if state == State::Closed {
            Quiescence::ClosedUnconfirmed
        } else {
            Quiescence::FinAcknowledged
        })
    }
    fn protocol_close_pending(&mut self, id: Id) -> Result<bool, Failure> {
        let time = instant(self.now)?;
        let handle = self.entries[id.slot].expect("validated entry").handle()?;
        let ack_delay = self
            .sockets
            .get::<super::protocol::Socket>(handle)
            .ack_delay()
            .map_or(0, |delay| delay.total_millis());
        // An armed ACK timer started no later than self.now, so its deadline
        // cannot exceed this configured horizon. A nearby unrelated timer may
        // conservatively keep Pending; no fixed wait or hidden clock is used.
        let horizon = self.now.saturating_add(ack_delay);
        // Isolate the actual protocol descriptor, as in timer maintenance.
        // A sibling's ready work must not block this flow's local close.
        let mut held: [Option<smoltcp::socket::Socket<'a>>; CONNECTIONS] =
            core::array::from_fn(|_| None);
        for (at, entry) in self.entries.iter().enumerate() {
            if at == id.slot {
                continue;
            }
            if let Some(super::Entry {
                owned: Owned::Active(handle),
                ..
            }) = entry
            {
                held[at] = Some(self.sockets.remove(*handle));
            }
        }
        let pending = self
            .interface
            .poll_at(time, &self.sockets)
            .is_some_and(|at| at.total_millis().max(0) as u64 <= horizon);
        for (at, socket) in held.into_iter().enumerate() {
            if let Some(socket) = socket {
                self.entries[at].as_mut().expect("active entry").owned =
                    Owned::Active(self.sockets.add(socket));
            }
        }
        Ok(pending)
    }
}
