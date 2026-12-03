//! Address revocation is reconciled without losing owned user references.
use super::*;
use crate::network::{ipv6::addressing::AddressId6, tcp::channels::BindingState};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Backend {
    Live,
    Retired {
        address: AddressId6,
    },
    Ipv4Retired {
        binding: crate::network::tcp::Binding4,
    },
}
impl Backend {
    pub(super) fn retired(self) -> bool {
        matches!(self, Self::Retired { .. } | Self::Ipv4Retired { .. })
    }
    fn from_binding(state: BindingState) -> Self {
        match state {
            BindingState::Usable => Self::Live,
            BindingState::AddressRevoked(address) => Self::Retired { address },
            BindingState::Ipv4Revoked(binding) => Self::Ipv4Retired { binding },
        }
    }
}
impl Service<'_> {
    /// Observe full backend identities before Pool polling may remove listeners.
    /// Only a typed address revocation is normal; foreign/stale identities and
    /// all other backend failures remain errors. References are never consumed.
    pub(super) fn reconcile_tcp_retirement(&mut self) -> Result<(), Errno> {
        for at in 0..self.listeners.len() {
            let Some(description) = self.listeners[at] else {
                continue;
            };
            if description.backend.retired() {
                continue;
            }
            let pool_at = self.tcp_pool_index(description.interface)?;
            let pool = &mut self.tcp_pools[pool_at]
                .as_mut()
                .ok_or(Errno::NotImplemented)?
                .1;
            let state = pool
                .listener_binding_state(&self.network, description.listener)
                .map_err(tcp_errno)?;
            let backend = Backend::from_binding(state);
            if backend.retired() {
                // Stop and release only this listener's unaccepted children;
                // accepted streams keep their independent original buffers.
                pool.close_listener(&mut self.network, description.listener)
                    .map_err(tcp_errno)?;
                self.listeners[at].as_mut().expect("exact listener").backend = backend;
            }
        }
        for at in 0..self.tcp_descriptions.len() {
            let Some(description) = self.tcp_descriptions[at] else {
                continue;
            };
            if description.backend.retired() || matches!(description.access, TcpAccess::Denied) {
                continue;
            }
            let pool_at = self.tcp_pool_index(description.interface)?;
            let pool = &self.tcp_pools[pool_at]
                .as_ref()
                .ok_or(Errno::NotImplemented)?
                .1;
            let state = pool
                .channel_binding_state(&self.network, description.channel)
                .map_err(tcp_errno)?;
            let backend = Backend::from_binding(state);
            if backend.retired() {
                // Pool.poll retires the transport descriptor, retaining its
                // channel and buffers until the last user reference releases it.
                self.tcp_descriptions[at]
                    .as_mut()
                    .expect("exact stream")
                    .backend = backend;
            }
        }
        Ok(())
    }
}
