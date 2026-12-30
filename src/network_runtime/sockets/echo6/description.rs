//! Echo6 descriptions on the original Service and Runtime lifecycle.
use super::super::*;
use crate::network::{Echo6Binding, EchoInfo6, Ipv6};
use crate::user_runtime::Echo6Open;
use core::{
    matches,
    sync::atomic::{AtomicU64, Ordering},
};

const PAYLOAD_BYTES: usize = crate::network::MTU - 40 - 8;
static IDENTIFIERS6: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
pub(in crate::network_runtime::sockets) enum Revocation {
    Pending,
    Purged,
    Failed(Errno),
}
#[derive(Clone, Copy)]
pub(in crate::network_runtime::sockets) enum State {
    Fresh,
    Waiting { sequence: u16 },
    Received { sequence: u16 },
    Revoked { retirement: Revocation },
}
#[derive(Clone, Copy)]
pub(in crate::network_runtime::sockets) struct Description {
    pub id: u64,
    pub creator: wire::Creator,
    pub binding: Echo6Binding,
    pub peer: Ipv6,
    pub references: usize,
    pub read: bool,
    pub write: bool,
    pub identifier: u16,
    pub state: State,
}
impl Description {
    pub(in crate::network_runtime::sockets) fn owns(&self, info: EchoInfo6) -> bool {
        self.references != 0
            && info.source == self.peer
            && info.destination == self.binding.local()
            && info.identifier == self.identifier
            && matches!(self.state, State::Waiting { sequence } if sequence == info.sequence)
    }
}
impl Service<'_> {
    pub(in crate::network_runtime::sockets) fn echo6_index(&self, object: u64) -> Option<usize> {
        self.echoes6
            .iter()
            .position(|d| d.is_some_and(|d| d.id == object))
    }
    pub(in crate::network_runtime::sockets) fn open_echo6_description(
        &mut self,
        caller: Pid,
        request: Echo6Open,
    ) -> Result<u64, Errno> {
        let policy = self.policy(caller, Protocol::Echo6)?;
        if !policy.allows_echo6(request) {
            return Err(Errno::Permission);
        }
        let binding = self
            .network
            .echo6_binding_for(policy.interface, Ipv6(request.peer))
            .map_err(errno)?;
        // The interface-scoped Echo6 queue is independent from Echo4.
        if self
            .echoes6
            .iter()
            .flatten()
            .any(|d| d.binding.interface() == policy.interface)
        {
            return Err(Errno::Busy);
        }
        let at = self
            .echoes6
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::TooManyFiles)?;
        let identifier = IDENTIFIERS6
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| {
                (id <= u16::MAX as u64).then_some(id + 1)
            })
            .map_err(|_| Errno::Again)? as u16;
        let id = OBJECTS
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| Errno::Again)?;
        self.echoes6[at] = Some(Description {
            id,
            creator: wire::Creator::Process(caller),
            binding,
            peer: Ipv6(request.peer),
            references: 1,
            read: request.read,
            write: request.write,
            identifier,
            state: State::Fresh,
        });
        Ok(id)
    }
    pub(in crate::network_runtime::sockets) fn retire_echo6(
        &mut self,
        at: usize,
    ) -> Result<Retirement, Errno> {
        let d = self.echoes6[at].as_mut().expect("Echo6 description");
        if d.references > 1 {
            d.references -= 1;
            return Ok(Retirement::Retained {
                references: d.references,
            });
        }
        let result = match self.network.purge_echo6(d.binding, d.identifier) {
            Ok(()) => Retirement::Closed,
            Err(Error::StaleInterface) => Retirement::AlreadyRemoved,
            Err(error) => return Err(errno(error)),
        };
        self.echoes6[at] = None;
        Ok(result)
    }
    fn purge_revoked_echo6(&mut self, at: usize) {
        let d = self.echoes6[at].expect("retained Echo6 description");
        if !matches!(d.state, State::Revoked { .. }) {
            return;
        }
        let retirement = match self.network.purge_echo6(d.binding, d.identifier) {
            Ok(()) | Err(Error::StaleInterface) => Revocation::Purged,
            Err(error) => Revocation::Failed(errno(error)),
        };
        self.echoes6[at].as_mut().expect("Echo6 description").state = State::Revoked { retirement };
    }
    pub(in crate::network_runtime::sockets) fn revalidate_echo6(
        &mut self,
        at: usize,
    ) -> Result<(), Errno> {
        let d = self.echoes6[at].expect("live Echo6 description");
        match d.state {
            State::Revoked { .. } => {
                self.purge_revoked_echo6(at);
                Err(Errno::Stale)
            }
            _ if self.network.validate_echo6_binding(d.binding).is_ok() => Ok(()),
            _ => {
                self.echoes6[at].as_mut().expect("Echo6 description").state = State::Revoked {
                    retirement: Revocation::Pending,
                };
                self.purge_revoked_echo6(at);
                Err(Errno::Stale)
            }
        }
    }
    pub(in crate::network_runtime::sockets) fn refresh_echoes6(&mut self) {
        for at in 0..self.echoes6.len() {
            if self.echoes6[at].is_some() {
                let _ = self.revalidate_echo6(at);
            }
        }
    }
    pub(in crate::network_runtime::sockets) fn echo6_egress_gate(
        &mut self,
        interface: InterfaceId,
    ) -> Result<(), Errno> {
        for at in 0..self.echoes6.len() {
            if !self.echoes6[at].is_some_and(|d| d.binding.interface() == interface) {
                continue;
            }
            let _ = self.revalidate_echo6(at);
            if let State::Revoked { retirement } =
                self.echoes6[at].expect("Echo6 description").state
            {
                match retirement {
                    Revocation::Purged => {}
                    Revocation::Failed(error) => return Err(error),
                    Revocation::Pending => return Err(Errno::Stale),
                }
            }
        }
        Ok(())
    }
    pub(in crate::network_runtime::sockets) fn send_echo6_description(
        &mut self,
        at: usize,
        bytes: &[u8],
    ) -> Result<usize, Errno> {
        self.revalidate_echo6(at)?;
        let d = self.echoes6[at].expect("Echo6 description");
        if !d.write {
            return Err(Errno::Permission);
        }
        if bytes.len() < 4 || bytes.len() > PAYLOAD_BYTES + 4 {
            return Err(Errno::TooBig);
        }
        if bytes[..2] != [0, 0] {
            return Err(Errno::Invalid);
        }
        let sequence = u16::from_le_bytes([bytes[2], bytes[3]]);
        match d.state {
            State::Waiting { .. } => return Err(Errno::Busy),
            State::Received { sequence: previous } if sequence <= previous => {
                return Err(Errno::Invalid)
            }
            _ => {}
        }
        match self
            .network
            .send_echo6(
                d.binding,
                d.peer,
                d.identifier,
                sequence,
                &bytes[4..],
                self.now_ms,
            )
            .map_err(errno)?
        {
            SendOutcome::Queued { .. } => {
                self.echoes6[at].as_mut().expect("Echo6 description").state =
                    State::Waiting { sequence };
                Ok(bytes.len())
            }
            SendOutcome::Resolving { .. } => Err(Errno::Again),
        }
    }
    pub(in crate::network_runtime::sockets) fn receive_echo6_description(
        &mut self,
        at: usize,
        bytes: &mut [u8],
    ) -> Result<usize, Errno> {
        self.revalidate_echo6(at)?;
        let d = self.echoes6[at].expect("Echo6 description");
        if !d.read {
            return Err(Errno::Permission);
        }
        if !matches!(d.state, State::Waiting { .. }) {
            return Err(Errno::Again);
        }
        let mut payload = [0; PAYLOAD_BYTES];
        for _ in 0..QUEUE_DEPTH {
            let info = self.network.peek_echo6(d.binding).map_err(errno)?;
            if !d.owns(info) {
                self.network
                    .receive_echo6(d.binding, &mut payload)
                    .map_err(errno)?;
                self.filtered = self.filtered.saturating_add(1);
                continue;
            }
            if bytes.len() < info.bytes + 4 {
                return Err(Errno::TooBig);
            }
            let received = self
                .network
                .receive_echo6(d.binding, &mut payload)
                .map_err(errno)?;
            self.network
                .purge_echo6(d.binding, d.identifier)
                .map_err(errno)?;
            bytes[..2].copy_from_slice(&received.identifier.to_le_bytes());
            bytes[2..4].copy_from_slice(&received.sequence.to_le_bytes());
            bytes[4..4 + received.bytes].copy_from_slice(&payload[..received.bytes]);
            self.echoes6[at].as_mut().expect("Echo6 description").state = State::Received {
                sequence: received.sequence,
            };
            return Ok(received.bytes + 4);
        }
        Err(Errno::Again)
    }
}
