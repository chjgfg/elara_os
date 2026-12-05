//! Separately authorized bounded ICMP Echo descriptions, never raw sockets.
use super::*;
mod lifecycle;
pub(super) mod rx;
use lifecycle::Revocation;

static IDENTIFIERS: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
pub(super) enum State {
    Fresh,
    Waiting { sequence: u16, source: Ipv4 },
    Received { sequence: u16 },
    Revoked { retirement: Revocation },
}
#[derive(Clone, Copy)]
pub(super) struct Description {
    pub id: u64,
    pub creator: wire::Creator,
    pub interface: InterfaceId,
    pub peer: Endpoint,
    pub references: usize,
    pub read: bool,
    pub write: bool,
    pub identifier: u16,
    pub state: State,
    binding: lifecycle::Binding,
}
impl Description {
    pub(super) fn owns(&self, source: Ipv4, sequence: u16) -> bool {
        matches!(self.state, State::Waiting { sequence: expected, source: local }
            if sequence == expected && source == local)
    }
}
impl Service<'_> {
    pub(super) fn echo_index(&self, object: u64) -> Option<usize> {
        self.echoes
            .iter()
            .position(|d| d.is_some_and(|d| d.id == object))
    }
    pub(super) fn open_echo_description(
        &mut self,
        caller: Pid,
        request: EchoOpen,
    ) -> Result<u64, Errno> {
        let policy = self.policy(caller, Protocol::Echo)?;
        if request.peer.port != 0 {
            return Err(Errno::Invalid);
        }
        if !policy.allows_echo(request) {
            return Err(Errno::Permission);
        }
        let binding = self.echo_binding(policy.interface)?;
        // The lower receive queue is interface-scoped. Do not pretend it is
        // multiplexed: one live capability per interface, including dup/fork.
        if self
            .echoes
            .iter()
            .flatten()
            .any(|d| d.interface == policy.interface)
        {
            return Err(Errno::Busy);
        }
        let at = self
            .echoes
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::TooManyFiles)?;
        let identifier = IDENTIFIERS
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| {
                (id <= u16::MAX as u64).then_some(id + 1)
            })
            .map_err(|_| Errno::Again)? as u16;
        let id = OBJECTS
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| Errno::Again)?;
        self.echoes[at] = Some(Description {
            id,
            creator: wire::Creator::Process(caller),
            interface: policy.interface,
            peer: Endpoint {
                address: Ipv4(request.peer.ipv4),
                port: 0,
            },
            references: 1,
            read: request.read,
            write: request.write,
            identifier,
            state: State::Fresh,
            binding,
        });
        Ok(id)
    }
    pub(super) fn retire_echo(&mut self, at: usize) -> Result<Retirement, Errno> {
        let d = self.echoes[at].as_mut().expect("echo description");
        if d.references > 1 {
            d.references -= 1;
            return Ok(Retirement::Retained {
                references: d.references,
            });
        }
        let result = match self.network.purge_echo(d.interface, d.identifier) {
            Ok(()) => Retirement::Closed,
            Err(Error::StaleInterface) => Retirement::AlreadyRemoved,
            Err(error) => return Err(errno(error)),
        };
        self.echoes[at] = None;
        Ok(result)
    }
    pub(super) fn send_echo_description(
        &mut self,
        at: usize,
        bytes: &[u8],
    ) -> Result<usize, Errno> {
        self.revalidate_echo(at)?;
        let d = self.echoes[at].expect("echo description");
        if !d.write {
            return Err(Errno::Permission);
        }
        if bytes.len() < 4 || bytes.len() > crate::user_runtime::sockets::DATAGRAM_BYTES {
            return Err(Errno::TooBig);
        }
        // Identifier belongs to the kernel. Sequence cannot be reused in the
        // description, including after a reply, so late replies cannot match.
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
        let source = self.network.config(d.interface).map_err(errno)?.address;
        match self
            .network
            .send_echo(
                d.interface,
                d.peer.address,
                d.identifier,
                sequence,
                &bytes[4..],
                self.now_ms,
            )
            .map_err(errno)?
        {
            SendOutcome::Queued { .. } => {
                self.echoes[at].as_mut().expect("echo description").state =
                    State::Waiting { sequence, source };
                Ok(bytes.len())
            }
            SendOutcome::Resolving { .. } => Err(Errno::Again),
        }
    }
    pub(super) fn receive_echo_description(
        &mut self,
        at: usize,
        bytes: &mut [u8],
    ) -> Result<usize, Errno> {
        self.revalidate_echo(at)?;
        let d = self.echoes[at].expect("echo description");
        if !d.read {
            return Err(Errno::Permission);
        }
        let State::Waiting { sequence, source } = d.state else {
            return Err(Errno::Again);
        };
        if self.network.config(d.interface).map_err(errno)?.address != source {
            self.network
                .purge_echo(d.interface, d.identifier)
                .map_err(errno)?;
            return Err(Errno::Permission);
        }
        let mut payload = [0; UDP_BYTES];
        for _ in 0..QUEUE_DEPTH {
            let info = self.network.peek_echo(d.interface).map_err(errno)?;
            if info.source != d.peer.address
                || info.identifier != d.identifier
                || info.sequence != sequence
            {
                self.network
                    .receive_echo(d.interface, &mut payload)
                    .map_err(errno)?;
                self.filtered = self.filtered.saturating_add(1);
                continue;
            }
            if bytes.len() < info.bytes + 4 {
                return Err(Errno::TooBig);
            }
            let info = self
                .network
                .receive_echo(d.interface, &mut payload)
                .map_err(errno)?;
            // Also retire a queued request if an unsolicited/spoofed reply
            // arrived before handoff. Echo matching is not authentication.
            self.network
                .purge_echo(d.interface, d.identifier)
                .map_err(errno)?;
            bytes[..2].copy_from_slice(&info.identifier.to_le_bytes());
            bytes[2..4].copy_from_slice(&info.sequence.to_le_bytes());
            bytes[4..4 + info.bytes].copy_from_slice(&payload[..info.bytes]);
            self.echoes[at].as_mut().expect("echo description").state =
                State::Received { sequence };
            return Ok(info.bytes + 4);
        }
        Err(Errno::Again)
    }
}
