//! Bounded shared-port listeners. Each unaccepted connection owns one original
//! caller buffer pair. Accepted streams keep their own identity after listener
//! close; no allocation, hidden clock or replacement transport is involved.
use super::{Channel, Failure, Network, Pool, Release, Remove, Slot, State};
use crate::network::{
    queue::Queue,
    tcp::{Accept, Lease, CONNECTIONS},
    Endpoint,
};
use core::matches;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListenerId {
    lease: Lease,
    slot: usize,
    generation: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accepted {
    pub channel: Channel,
    pub peer: Endpoint,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListenerStats {
    pub backlog: usize,
    pub pending: usize,
    pub ready: usize,
    pub buffer_wait: usize,
    pub identity_exhausted: usize,
}
pub(super) struct Listener {
    id: ListenerId,
    port: u16,
    limit: usize,
    ready: Queue<Accepted, CONNECTIONS>,
}

impl Pool<'_> {
    fn listener_index(&self, id: ListenerId) -> Result<usize, Failure> {
        self.listeners
            .get(id.slot)
            .and_then(Option::as_ref)
            .filter(|l| l.id == id)
            .map(|_| id.slot)
            .ok_or(Failure::StaleSocket)
    }
    fn pending_count(&self, owner: ListenerId) -> usize {
        self.slots
            .iter()
            .filter(|slot| matches!(slot, Slot::Pending { owner: old, .. } if *old == owner))
            .count()
    }
    /// Reserve backlog buffer pairs up front. Both half-open and completed but
    /// unaccepted connections consume this same bound (1..=4). No implicit
    /// SO_REUSEPORT is granted: one listener owns the port for this service epoch.
    pub fn bind_listener(
        &mut self,
        network: &mut Network,
        port: u16,
        backlog: usize,
    ) -> Result<ListenerId, Failure> {
        self.transport.validate(network)?;
        if !(1..=CONNECTIONS).contains(&backlog) {
            return Err(Failure::InvalidConfig);
        }
        self.transport.unused_port(port)?;
        let at = self
            .listeners
            .iter()
            .enumerate()
            .position(|(at, slot)| slot.is_none() && self.listener_generations[at] != u64::MAX)
            .ok_or(Failure::Capacity)?;
        let generation = self.listener_generations[at]
            .checked_add(1)
            .ok_or(Failure::Capacity)?;
        let free = self
            .slots
            .iter()
            .filter(|s| matches!(s, Slot::Free(id) if id.generation != u64::MAX))
            .count();
        if free < backlog {
            return Err(Failure::Capacity);
        }
        // Preflight every chosen original reservation before claiming the port.
        for id in self
            .slots
            .iter()
            .filter_map(|s| match s {
                Slot::Free(id) if id.generation != u64::MAX => Some(*id),
                _ => None,
            })
            .take(backlog)
        {
            self.transport.reusable(network, id)?;
        }
        let id = ListenerId {
            lease: self.transport.lease,
            slot: at,
            generation,
        };
        self.listeners[at] = Some(Listener {
            id,
            port,
            limit: backlog,
            ready: Queue::new(),
        });
        self.listener_generations[at] = generation;
        if let Err(error) = self.fill_listener(network, at) {
            self.close_listener(network, id)?;
            return Err(error);
        }
        Ok(id)
    }
    fn fill_listener(&mut self, network: &Network, at: usize) -> Result<(), Failure> {
        let listener = self.listeners[at].as_ref().ok_or(Failure::StaleSocket)?;
        let (owner, port, limit) = (listener.id, listener.port, listener.limit);
        for _ in self.pending_count(owner)..limit {
            let Some((slot, old)) =
                self.slots
                    .iter()
                    .enumerate()
                    .find_map(|(at, slot)| match slot {
                        Slot::Free(id) if id.generation != u64::MAX => Some((at, *id)),
                        _ => None,
                    })
            else {
                // Accepted streams keep their buffers. Capacity exhaustion is
                // explicit in ListenerStats rather than allocating elsewhere.
                break;
            };
            let id = self.transport.listen_shared_reserved(network, old, port)?;
            self.slots[slot] = Slot::Pending {
                id,
                owner,
                queued: false,
            };
        }
        Ok(())
    }
    pub(super) fn poll_listeners(&mut self, network: &mut Network) -> Result<(), Failure> {
        for at in 0..self.slots.len() {
            let Slot::Pending { id, owner, .. } = self.slots[at] else {
                continue;
            };
            let listener_at = self.listener_index(owner)?;
            if self.transport.state(network, id)? == State::Closed {
                self.release_slot(network, at, id, Remove::OnlyClosed)?;
                let ready = &mut self.listeners[listener_at]
                    .as_mut()
                    .expect("validated listener")
                    .ready;
                for _ in 0..ready.len() {
                    let item = ready.pop().expect("bounded accept queue");
                    if item.channel.0 != id {
                        assert!(ready.push(item).is_ok(), "vacated accept queue slot");
                    }
                }
            }
        }
        // Several handshakes may complete during one bounded transport poll.
        // Slot order is not arrival order; the transport records each ingress.
        loop {
            let next = self
                .slots
                .iter()
                .filter_map(|slot| {
                    let Slot::Pending {
                        id,
                        owner,
                        queued: false,
                    } = *slot
                    else {
                        return None;
                    };
                    let entry = self.transport.entries[id.slot]?;
                    Some((entry.completed?, id, owner))
                })
                .min_by_key(|(sequence, _, _)| *sequence);
            let Some((_, id, owner)) = next else {
                break;
            };
            let Accept::Connected(peer) = self.transport.accept(network, id)? else {
                return Err(Failure::InvalidState);
            };
            let listener_at = self.listener_index(owner)?;
            self.listeners[listener_at]
                .as_mut()
                .expect("validated listener")
                .ready
                .push(Accepted {
                    channel: Channel(id),
                    peer,
                })
                .map_err(|_| Failure::Capacity)?;
            self.slots[id.slot] = Slot::Pending {
                id,
                owner,
                queued: true,
            };
        }
        for at in 0..self.listeners.len() {
            if self.listeners[at].is_some() {
                self.fill_listener(network, at)?;
            }
        }
        Ok(())
    }
    /// FIFO by first observed completion. No peer bytes are read and the stream
    /// is not exposed until the exact listener token has been validated.
    pub fn accept(&mut self, network: &Network, listener: ListenerId) -> Result<Accepted, Failure> {
        let at = self.listener_index(listener)?;
        self.transport.validate(network)?;
        let ready = *self.listeners[at]
            .as_ref()
            .expect("validated listener")
            .ready
            .front()
            .ok_or(Failure::WouldBlock)?;
        match self.slots[ready.channel.0.slot] {
            Slot::Pending {
                id,
                owner,
                queued: true,
            } if id == ready.channel.0 && owner == listener => {
                self.slots[id.slot] = Slot::Active(id);
            }
            _ => return Err(Failure::StaleSocket),
        }
        self.listeners[at]
            .as_mut()
            .expect("validated listener")
            .ready
            .pop();
        Ok(ready)
    }
    pub fn listener_stats(
        &self,
        network: &Network,
        id: ListenerId,
    ) -> Result<ListenerStats, Failure> {
        let at = self.listener_index(id)?;
        self.transport.validate(network)?;
        let listener = self.listeners[at].as_ref().expect("validated listener");
        let pending = self.pending_count(id);
        Ok(ListenerStats {
            backlog: listener.limit,
            pending,
            ready: listener.ready.len(),
            buffer_wait: listener.limit - pending,
            identity_exhausted: self.stats().identity_exhausted,
        })
    }
    /// Discard only unaccepted sockets. Already accepted stream capabilities
    /// remain independent. Interface revocation still retires local ownership.
    pub fn close_listener(
        &mut self,
        network: &mut Network,
        id: ListenerId,
    ) -> Result<Release, Failure> {
        let at = self.listener_index(id)?;
        if id.lease.interface.instance != network.instance_id() {
            return Err(Failure::StaleSocket);
        }
        let mut result = Release::Reusable;
        for slot in 0..self.slots.len() {
            if let Slot::Pending {
                id: pending, owner, ..
            } = self.slots[slot]
            {
                if owner == id {
                    match self.release_slot(network, slot, pending, Remove::AbortUnconfirmed)? {
                        Release::Reusable => {}
                        Release::IdentityExhausted if result != Release::Revoked => {
                            result = Release::IdentityExhausted
                        }
                        Release::IdentityExhausted => {}
                        Release::Revoked => result = Release::Revoked,
                    }
                }
            }
        }
        self.listeners[at] = None;
        Ok(result)
    }
}
