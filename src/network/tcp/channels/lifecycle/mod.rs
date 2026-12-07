//! Explicit idle-only reuse of the original caller-owned TCP pool.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attachment {
    Attached { epoch: u64 },
    Suspended { epoch: u64 },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleBusy {
    Channels,
    Listeners,
    StagedTransmit,
    CoreTransmit,
    CoreReceive,
    Reassembly,
    SocketStorage,
    UserStreams,
    UserListeners,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifecycle {
    Attached { epoch: u64 },
    Suspended { epoch: u64 },
    Busy(LifecycleBusy),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleError {
    Transport(Failure),
    /// Forced DHCP loss needs family-aware retirement, outside idle rebinding.
    ConfigurationLost,
    ConfigurationChanged,
}
impl From<Failure> for LifecycleError {
    fn from(error: Failure) -> Self {
        Self::Transport(error)
    }
}
impl From<super::super::Error> for LifecycleError {
    fn from(error: super::super::Error) -> Self {
        Self::Transport(error.into())
    }
}
impl<'a> Pool<'a> {
    /// Hold the original resources without acquiring an active TCP transport.
    /// A failed resume leaves this same pool suspended and can be retried.
    pub fn deferred(
        network: &Network,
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
        let mut transport = Service::deferred(network, interface, storage, now, seed, timeout_ms)?;
        let mut slots = [Slot::Unused; super::super::CONNECTIONS];
        let mut bytes = 0;
        for (slot, buffer) in slots.iter_mut().zip(buffers) {
            let buffer = buffer.take().expect("validated buffer presence");
            bytes += buffer.rx.len() + buffer.tx.len();
            let id = transport
                .reserve_buffers(buffer.rx, buffer.tx)
                .expect("validated original storage and bounded buffers");
            *slot = Slot::Free(id);
        }
        Ok(Self {
            transport,
            slots,
            listeners: core::array::from_fn(|_| None),
            listener_generations: [0; super::super::CONNECTIONS],
            bytes,
        })
    }
    pub fn attachment(&self, network: &Network) -> Result<Attachment, Failure> {
        self.transport.attachment(network)
    }
    /// Management identity explicitly includes suspension; ordinary I/O still fails.
    pub fn interface_identity(
        &self,
        network: &Network,
    ) -> Result<(InterfaceId, Attachment), Failure> {
        Ok((self.transport.lease.interface, self.attachment(network)?))
    }
    fn pool_idle(&self, network: &Network) -> Result<Option<LifecycleBusy>, LifecycleError> {
        self.attachment(network)?;
        if self.listeners.iter().any(Option::is_some) {
            return Ok(Some(LifecycleBusy::Listeners));
        }
        if self
            .slots
            .iter()
            .any(|slot| core::matches!(slot, Slot::Active(_) | Slot::Pending { .. }))
        {
            return Ok(Some(LifecycleBusy::Channels));
        }
        self.transport.lifecycle_idle(network)
    }
    pub fn suspend(&mut self, network: &mut Network) -> Result<Lifecycle, LifecycleError> {
        if let Some(reason) = self.pool_idle(network)? {
            return Ok(Lifecycle::Busy(reason));
        }
        self.transport.suspend(network)
    }
    pub fn resume(&mut self, network: &mut Network, now: u64) -> Result<Lifecycle, LifecycleError> {
        if let Some(reason) = self.pool_idle(network)? {
            return Ok(Lifecycle::Busy(reason));
        }
        let result = self.transport.resume(network, now)?;
        if core::matches!(result, Lifecycle::Attached { .. }) {
            for slot in &mut self.slots {
                if let Slot::Free(id) = slot {
                    id.lease = self.transport.lease;
                }
            }
        }
        Ok(result)
    }
}
#[cfg(test)]
mod tests;
