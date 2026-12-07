//! Bounded shared-port listeners. Each unaccepted connection owns one original
//! caller buffer pair. Accepted streams keep their own identity after listener
//! close; no allocation, hidden clock or replacement transport is involved.
use super::{BindingState, Channel, Failure, Network, Pool, Release, Remove, Slot, State};
use crate::network::{
    ipv6::addressing::AddressId6,
    queue::Queue,
    tcp::{Accept, Accept6, Lease, CONNECTIONS},
    AddressFamily, Endpoint, Endpoint6, Error,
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
pub struct Accepted6 {
    pub channel: Channel,
    pub peer: Endpoint6,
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
    ipv4_binding: Option<super::super::Binding4>,
    id: ListenerId,
    port: u16,
    pub(super) family: AddressFamily,
    ipv6_address: Option<AddressId6>,
    limit: usize,
    ready: Queue<Channel, CONNECTIONS>,
}

impl Pool<'_> {
    pub fn listener_binding_state(
        &self,
        network: &Network,
        id: ListenerId,
    ) -> Result<BindingState, Failure> {
        self.transport.validate(network)?;
        let at = self.listener_index(id)?;
        let listener = self.listeners[at].as_ref().ok_or(Failure::StaleSocket)?;
        if let Some(binding) = listener.ipv4_binding {
            return self.ipv4_binding_state(network, binding);
        }
        self.address_binding_state(network, listener.ipv6_address)
    }
    fn listener_binding(&self, network: &Network, at: usize) -> Result<(), Failure> {
        self.transport.validate(network)?;
        let listener = self.listeners[at].as_ref().ok_or(Failure::StaleSocket)?;
        if let Some(binding) = listener.ipv4_binding {
            network
                .tcp_binding4(self.transport.lease, binding)
                .map_err(|_| Failure::StaleSocket)?;
        }
        if let Some(address) = listener.ipv6_address {
            network
                .tcp_binding6(self.transport.lease, address, false)
                .map_err(|_| Failure::StaleSocket)?;
        }
        Ok(())
    }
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
        self.bind_listener_family(network, port, backlog, AddressFamily::Ipv4, None)
    }
    /// IPv6 uses the same reservations, port history and completion FIFO.
    /// There is no implicit dual-stack or address-family fallback.
    pub fn bind_listener6(
        &mut self,
        network: &mut Network,
        port: u16,
        backlog: usize,
    ) -> Result<ListenerId, Failure> {
        self.transport.validate(network)?;
        let address = network.tcp_static_address6(self.transport.lease)?;
        self.bind_listener6_address(network, port, backlog, address)
    }
    /// The caller explicitly selects one address epoch for the entire backlog.
    pub fn bind_listener6_address(
        &mut self,
        network: &mut Network,
        port: u16,
        backlog: usize,
        address: AddressId6,
    ) -> Result<ListenerId, Failure> {
        self.bind_listener_family(network, port, backlog, AddressFamily::Ipv6, Some(address))
    }
    fn bind_listener_family(
        &mut self,
        network: &mut Network,
        port: u16,
        backlog: usize,
        family: AddressFamily,
        ipv6_address: Option<AddressId6>,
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
        if let Some(address) = ipv6_address {
            self.transport.local6(network, address, true)?;
        }
        let ipv4_binding = if family == AddressFamily::Ipv4 {
            let binding = network.tcp_address4(self.transport.lease)?;
            self.transport.sync4(network)?;
            Some(binding)
        } else {
            None
        };
        let id = ListenerId {
            lease: self.transport.lease,
            slot: at,
            generation,
        };
        self.listeners[at] = Some(Listener {
            ipv4_binding,
            id,
            port,
            family,
            ipv6_address,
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
        self.listener_binding(network, at)?;
        let listener = self.listeners[at].as_ref().ok_or(Failure::StaleSocket)?;
        let (owner, port, limit, family, ipv6_address) = (
            listener.id,
            listener.port,
            listener.limit,
            listener.family,
            listener.ipv6_address,
        );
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
            let id =
                self.transport
                    .listen_shared_reserved(network, old, port, family, ipv6_address)?;
            self.slots[slot] = Slot::Pending {
                id,
                owner,
                queued: false,
            };
        }
        Ok(())
    }
    pub(super) fn poll_listeners(&mut self, network: &mut Network) -> Result<(), Failure> {
        // Revocation closes only this listener's unaccepted children. Accepted
        // channels retain independent identities and require explicit release.
        for at in 0..self.listeners.len() {
            if let Some(listener) = &self.listeners[at] {
                if !matches!(
                    self.listener_binding_state(network, listener.id)?,
                    BindingState::Usable
                ) {
                    let id = listener.id;
                    self.close_listener(network, id)?;
                }
            }
        }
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
                    if item.0 != id {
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
            let listener_at = self.listener_index(owner)?;
            let family = self.listeners[listener_at]
                .as_ref()
                .expect("validated listener")
                .family;
            let connected = match family {
                AddressFamily::Ipv4 => {
                    matches!(self.transport.accept(network, id)?, Accept::Connected(_))
                }
                AddressFamily::Ipv6 => {
                    matches!(self.transport.accept6(network, id)?, Accept6::Connected(_))
                }
            };
            if !connected {
                return Err(Failure::InvalidState);
            }
            self.listeners[listener_at]
                .as_mut()
                .expect("validated listener")
                .ready
                .push(Channel(id))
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
        let (at, channel) = self.ready_channel(network, listener, AddressFamily::Ipv4)?;
        let Accept::Connected(peer) = self.transport.accept(network, channel.0)? else {
            return Err(Failure::InvalidState);
        };
        self.activate_ready(at, channel);
        Ok(Accepted { channel, peer })
    }
    /// A wrong-family accept never removes a peer or changes its ownership.
    pub fn accept6(
        &mut self,
        network: &Network,
        listener: ListenerId,
    ) -> Result<Accepted6, Failure> {
        let (at, channel) = self.ready_channel(network, listener, AddressFamily::Ipv6)?;
        let Accept6::Connected(peer) = self.transport.accept6(network, channel.0)? else {
            return Err(Failure::InvalidState);
        };
        self.activate_ready(at, channel);
        Ok(Accepted6 { channel, peer })
    }
    fn ready_channel(
        &self,
        network: &Network,
        listener: ListenerId,
        family: AddressFamily,
    ) -> Result<(usize, Channel), Failure> {
        let at = self.listener_index(listener)?;
        self.listener_binding(network, at)?;
        let description = self.listeners[at].as_ref().expect("validated listener");
        if description.family != family {
            return Err(Failure::Core(Error::AddressFamilyMismatch));
        }
        let ready = *description.ready.front().ok_or(Failure::WouldBlock)?;
        match self.slots[ready.0.slot] {
            Slot::Pending {
                id,
                owner,
                queued: true,
            } if id == ready.0 && owner == listener => {}
            _ => return Err(Failure::StaleSocket),
        }
        Ok((at, ready))
    }
    fn activate_ready(&mut self, at: usize, channel: Channel) {
        self.slots[channel.0.slot] = Slot::Active(channel.0);
        self.listeners[at]
            .as_mut()
            .expect("validated listener")
            .ready
            .pop();
    }
    pub fn listener_stats(
        &self,
        network: &Network,
        id: ListenerId,
    ) -> Result<ListenerStats, Failure> {
        let at = self.listener_index(id)?;
        self.listener_binding(network, at)?;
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

#[cfg(test)]
mod ipv6_tests;
