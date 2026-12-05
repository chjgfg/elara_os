//! Reusable, caller-owned TCP buffers. No allocator, Runtime or clock is created.
//! This is transport ownership; user capabilities and admission belong above it.
mod listeners;
mod ipv6;
mod wire;
mod ingress;
pub use ingress::{IngressBinding, ReadBinding6, ReadPhase6};
mod lifecycle;
mod ports;
use super::{
    Accept, Endpoint, Failure, Id, InterfaceId, Network, PollReport, Read, Remove, Retirement,
    Service, SocketStorage, State, MAX_BUFFER_BYTES,
};
pub use lifecycle::{Attachment, Lifecycle, LifecycleBusy, LifecycleError};
use listeners::Listener;
pub use listeners::{Accepted, Accepted6, ListenerId, ListenerStats};
pub use ports::PortSelectionError;
pub use wire::WireBinding;

pub struct Buffers<'a> {
    rx: &'a mut [u8],
    tx: &'a mut [u8],
}
impl<'a> Buffers<'a> {
    pub fn new(rx: &'a mut [u8], tx: &'a mut [u8]) -> Result<Self, Failure> {
        if rx.is_empty()
            || tx.is_empty()
            || rx.len() > MAX_BUFFER_BYTES
            || tx.len() > MAX_BUFFER_BYTES
        {
            return Err(Failure::InvalidConfig);
        }
        Ok(Self { rx, tx })
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Channel(Id);
/// A revoked address is distinct from an invalid pool/channel identity.
/// This observation does not release any caller-owned buffers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindingState {
    Usable,
    AddressRevoked(crate::network::ipv6::addressing::AddressId6),
    Ipv4Revoked(super::Binding4),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    Unused,
    Free(Id),
    Active(Id),
    Pending {
        id: Id,
        owner: ListenerId,
        queued: bool,
    },
    Revoked,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Release {
    Reusable,
    IdentityExhausted,
    Revoked,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stats {
    pub free: usize,
    pub active: usize,
    pub revoked: usize,
    pub identity_exhausted: usize,
    pub buffer_bytes: usize,
}
pub struct Pool<'a> {
    transport: Service<'a>,
    slots: [Slot; super::CONNECTIONS],
    listeners: [Option<Listener>; super::CONNECTIONS],
    listener_generations: [u64; super::CONNECTIONS],
    bytes: usize,
}
impl<'a> Pool<'a> {
    pub fn interface_id(&self, network: &Network) -> Result<InterfaceId, Failure> {
        self.transport.interface_id(network)
    }
    /// Validate every input before taking any buffer or opening the transport.
    /// Success consumes all options. Failure leaves them all with the caller.
    pub fn open(
        network: &mut Network,
        interface: InterfaceId,
        storage: &'a mut [SocketStorage<'a>],
        buffers: &mut [Option<Buffers<'a>>],
        now: u64,
        seed: u64,
        timeout_ms: u64,
    ) -> Result<Self, Failure> {
        if buffers.len() != storage.len() || buffers.iter().any(Option::is_none) {
            return Err(Failure::InvalidConfig);
        }
        let mut transport = Service::open(network, interface, storage, now, seed, timeout_ms)?;
        let mut slots = [Slot::Unused; super::CONNECTIONS];
        let mut bytes = 0;
        for (slot, buffer) in slots.iter_mut().zip(buffers) {
            let buffer = buffer.take().expect("validated buffer presence");
            bytes += buffer.rx.len() + buffer.tx.len();
            let id = transport
                .reserve(network, buffer.rx, buffer.tx)
                .expect("validated storage count and bounded buffers");
            *slot = Slot::Free(id);
        }
        Ok(Self {
            transport,
            slots,
            listeners: core::array::from_fn(|_| None),
            listener_generations: [0; super::CONNECTIONS],
            bytes,
        })
    }
    fn free(&self) -> Result<(usize, Id), Failure> {
        self.slots
            .iter()
            .enumerate()
            .find_map(|(at, slot)| match slot {
                Slot::Free(id) if id.generation != u64::MAX => Some((at, *id)),
                _ => None,
            })
            .ok_or(Failure::Capacity)
    }
    fn active(&self, channel: Channel) -> Result<usize, Failure> {
        self.slots
            .iter()
            .position(|slot| *slot == Slot::Active(channel.0))
            .ok_or(Failure::StaleSocket)
    }
    pub fn stats(&self) -> Stats {
        Stats {
            free: self
                .slots
                .iter()
                .filter(|s| core::matches!(s, Slot::Free(id) if id.generation != u64::MAX))
                .count(),
            active: self
                .slots
                .iter()
                .filter(|s| core::matches!(s, Slot::Active(_) | Slot::Pending { .. }))
                .count(),
            revoked: self.slots.iter().filter(|s| **s == Slot::Revoked).count(),
            identity_exhausted: self
                .slots
                .iter()
                .filter(|s| core::matches!(s, Slot::Free(id) if id.generation == u64::MAX))
                .count(),
            buffer_bytes: self.bytes,
        }
    }
    pub fn connect(
        &mut self,
        network: &Network,
        port: u16,
        peer: Endpoint,
    ) -> Result<Channel, Failure> {
        self.transport.validate(network)?;
        let (at, reserved) = self.free()?;
        let id = self.transport.reconnect(network, reserved, port, peer)?;
        self.slots[at] = Slot::Active(id);
        Ok(Channel(id))
    }
    /// One passive connection per channel; a pending-connection backlog is a
    /// separate service concern. This does not claim POSIX listener semantics.
    pub fn listen(&mut self, network: &Network, port: u16) -> Result<Channel, Failure> {
        self.transport.validate(network)?;
        let (mut at, mut reserved) = self.free()?;
        // A passive port may be rearmed only with its original buffers. Prefer
        // that reservation even when an earlier unrelated slot is free.
        for (index, slot) in self.slots.iter().enumerate() {
            if let Slot::Free(id) = *slot {
                if id.generation == u64::MAX {
                    continue;
                }
                let (entry, _) = self.transport.reusable(network, id)?;
                if entry.passive && entry.port == port {
                    (at, reserved) = (index, id);
                    break;
                }
            }
        }
        let id = self.transport.listen_reserved(network, reserved, port)?;
        self.slots[at] = Slot::Active(id);
        Ok(Channel(id))
    }
    /// Read-only observation of this exact active channel; no polling or reaping.
    pub fn diagnostic4(
        &self,
        network: &Network,
        channel: Channel,
    ) -> Result<super::Diagnostic4, Failure> {
        self.active(channel)?;
        self.transport.diagnostic4(network, channel.0)
    }
    pub fn state(&self, network: &Network, channel: Channel) -> Result<State, Failure> {
        self.active(channel)?;
        self.transport.state(network, channel.0)
    }
    pub fn channel_binding_state(
        &self,
        network: &Network,
        channel: Channel,
    ) -> Result<BindingState, Failure> {
        self.active(channel)?;
        let entry = self.transport.identity_entry(network, channel.0)?;
        if let Some(binding) = entry.ipv4_binding {
            return self.ipv4_binding_state(network, binding);
        }
        self.address_binding_state(network, entry.ipv6_address)
    }
    fn ipv4_binding_state(
        &self,
        network: &Network,
        binding: super::Binding4,
    ) -> Result<BindingState, Failure> {
        match network.tcp_binding4(self.transport.lease, binding) {
            Ok(()) => Ok(BindingState::Usable),
            Err(super::Error::NoRoute) => Ok(BindingState::Ipv4Revoked(binding)),
            Err(error) => Err(Failure::Core(error)),
        }
    }
    fn address_binding_state(
        &self,
        network: &Network,
        address: Option<crate::network::ipv6::addressing::AddressId6>,
    ) -> Result<BindingState, Failure> {
        let Some(address) = address else {
            return Ok(BindingState::Usable);
        };
        match network.tcp_binding6(self.transport.lease, address, false) {
            Ok(_) => Ok(BindingState::Usable),
            Err(super::Error::NoRoute) => Ok(BindingState::AddressRevoked(address)),
            Err(error) => Err(Failure::Core(error)),
        }
    }
    pub fn peer(&self, network: &Network, channel: Channel) -> Result<Accept, Failure> {
        self.active(channel)?;
        self.transport.accept(network, channel.0)
    }
    pub fn send(
        &mut self,
        network: &Network,
        channel: Channel,
        bytes: &[u8],
    ) -> Result<usize, Failure> {
        self.active(channel)?;
        self.transport.send(network, channel.0, bytes)
    }
    pub fn receive(
        &mut self,
        network: &Network,
        channel: Channel,
        out: &mut [u8],
    ) -> Result<Read, Failure> {
        self.active(channel)?;
        self.transport.receive(network, channel.0, out)
    }
    pub fn close_write(&mut self, network: &Network, channel: Channel) -> Result<(), Failure> {
        self.active(channel)?;
        self.transport.close_write(network, channel.0)
    }
    pub fn quiescence(
        &mut self,
        network: &Network,
        channel: Channel,
    ) -> Result<super::Quiescence, Failure> {
        self.active(channel)?;
        self.transport.quiescence(network, channel.0)
    }
    /// Abort retires the local transport copy; it does not prove DMA completion
    /// or peer confirmation. The original NIC still owns any published frame.
    pub fn release(
        &mut self,
        network: &mut Network,
        channel: Channel,
        mode: Remove,
    ) -> Result<Release, Failure> {
        let at = self.active(channel)?;
        self.release_slot(network, at, channel.0, mode)
    }
    fn release_slot(
        &mut self,
        network: &mut Network,
        at: usize,
        id: Id,
        mode: Remove,
    ) -> Result<Release, Failure> {
        match self.transport.retire(network, id, mode) {
            Ok(()) => {
                self.slots[at] = Slot::Free(id);
                Ok(if id.generation == u64::MAX {
                    Release::IdentityExhausted
                } else {
                    Release::Reusable
                })
            }
            Err(Failure::Core(super::Error::StaleInterface | super::Error::StaleTransport)) => {
                self.transport.remove_channel(network, id)?;
                self.slots[at] = Slot::Revoked;
                Ok(Release::Revoked)
            }
            Err(error) => Err(error),
        }
    }
    pub fn poll(
        &mut self,
        network: &mut Network,
        now: u64,
        limit: usize,
    ) -> Result<PollReport, Failure> {
        let report = self.transport.poll(network, now, limit)?;
        self.poll_listeners(network)?;
        if network.tcp_ipv4_loss(self.transport.lease)? {
            if self
                .listeners
                .iter()
                .flatten()
                .any(|listener| listener.family == crate::network::AddressFamily::Ipv4)
            {
                return Err(Failure::InvalidState);
            }
            network.acknowledge_tcp4_retirement(self.transport.retired4(network)?)?;
        }
        Ok(report)
    }
    pub fn shutdown(&mut self, network: &mut Network) -> Result<Retirement, Failure> {
        let retired = self.transport.shutdown(network)?;
        self.listeners = core::array::from_fn(|_| None);
        for slot in &mut self.slots {
            if *slot != Slot::Unused {
                *slot = Slot::Revoked;
            }
        }
        Ok(retired)
    }
}
#[cfg(test)]
mod tests;
