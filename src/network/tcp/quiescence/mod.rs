//! Observable local close progress, never a claim of DMA or peer application completion.
use super::flow::Peer;
use super::{instant, Failure, Id, Network, Owned, Service, State, CONNECTIONS};
use core::matches;
use smoltcp::iface::SocketHandle;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CloseProof {
    Unconfirmed,
    FinAcknowledged,
}

#[derive(Clone, Copy)]
pub(super) struct CloseAck {
    source: Peer,
    destination: Peer,
}

#[derive(Clone, Copy)]
pub(super) struct Closing {
    handle: SocketHandle,
    generation: u64,
    local: Peer,
    peer: Peer,
}

pub(super) fn close_ack(bytes: &[u8]) -> Option<CloseAck> {
    use crate::network::{ipv6::wire as wire6, wire, Link};
    let (source, destination) = super::flow::packet(Link::Loopback, bytes)?;
    let flags = match wire::network_payload(Link::Loopback, bytes).ok()? {
        wire::NetworkPayload::Ipv4(bytes) => wire::ip(bytes).ok()?.data[13],
        wire::NetworkPayload::Ipv6(bytes) => wire6::packet(bytes).ok()?.data[13],
        wire::NetworkPayload::Other => return None,
    };
    // The engine below must also accept the sequence/ACK/window. In particular,
    // a checksum-valid RST|ACK can close LAST-ACK without acknowledging our FIN.
    (flags & 0x17 == 0x10).then_some(CloseAck {
        source,
        destination,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quiescence {
    Pending,
    FinAcknowledged,
    /// Closed without an observed FIN acknowledgement includes reset/timeout.
    ClosedUnconfirmed,
}

impl<'a> Service<'a> {
    pub(super) fn closing_descriptors(&self) -> [Option<Closing>; CONNECTIONS] {
        core::array::from_fn(|at| {
            let entry = self.entries[at]?;
            let Owned::Active(handle) = entry.owned else {
                return None;
            };
            let socket = self.sockets.get::<super::protocol::Socket>(handle);
            if socket.state() != State::LastAck {
                return None;
            }
            Some(Closing {
                handle,
                generation: entry.generation,
                local: socket.local_endpoint()?.into(),
                peer: socket.remote_endpoint()?.into(),
            })
        })
    }

    pub(super) fn confirm_closed(
        &mut self,
        before: [Option<Closing>; CONNECTIONS],
        ack: Option<CloseAck>,
    ) {
        let Some(ack) = ack else { return };
        for (at, closing) in before.into_iter().enumerate() {
            let Some(closing) = closing else { continue };
            let Some(entry) = self.entries[at].as_mut() else {
                continue;
            };
            let Owned::Active(handle) = entry.owned else {
                continue;
            };
            // Snapshot immediately around one ingress, never around timer or
            // egress maintenance. smoltcp 0.14 only makes this non-RST
            // LAST-ACK -> CLOSED transition after its exact ack_of_fin gate.
            if entry.generation == closing.generation
                && handle == closing.handle
                && ack.source == closing.peer
                && ack.destination == closing.local
                && self.sockets.get::<super::protocol::Socket>(handle).state() == State::Closed
            {
                entry.close_proof = CloseProof::FinAcknowledged;
            }
        }
    }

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
        Ok(
            if state == State::Closed && entry.close_proof == CloseProof::Unconfirmed {
                Quiescence::ClosedUnconfirmed
            } else {
                Quiescence::FinAcknowledged
            },
        )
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
