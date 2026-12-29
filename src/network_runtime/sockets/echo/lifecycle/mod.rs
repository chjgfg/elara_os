//! Original applied address/lease binding; DNS availability is independent.
use super::*;
use crate::network::{
    dhcp::{Lease, Status},
    InterfaceConfig,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LeaseBinding {
    Static,
    Applied(Lease),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Binding {
    config: InterfaceConfig,
    lease: LeaseBinding,
    configuration_generation: u64,
}
#[derive(Clone, Copy)]
pub(in crate::network_runtime::sockets) enum Revocation {
    Pending,
    Purged,
    Failed(Errno),
}
impl Service<'_> {
    pub(super) fn echo_binding(&self, interface: InterfaceId) -> Result<Binding, Errno> {
        let current = self.network.interface_snapshot(interface).map_err(errno)?;
        if !current.up || !current.config.address().unicast() {
            return Err(Errno::Again);
        }
        let lease = match self.network.dhcp_status(interface).map_err(errno)? {
            Status::Disabled => LeaseBinding::Static,
            Status::Active(state) => {
                let lease = state.lease.ok_or(Errno::Again)?;
                if self.now_ms < lease.obtained_at
                    || self.now_ms >= lease.expires_at
                    || current.config.address() != lease.address
                    || current.config.prefix != lease.prefix
                {
                    return Err(Errno::Again);
                }
                LeaseBinding::Applied(lease)
            }
        };
        Ok(Binding {
            config: current.config,
            lease,
            configuration_generation: self
                .network
                .ipv4_configuration_generation(interface)
                .map_err(errno)?,
        })
    }
    pub(super) fn revalidate_echo(&mut self, at: usize) -> Result<(), Errno> {
        let d = self.echoes[at].expect("live Echo description");
        match d.state {
            State::Revoked { .. } => {
                self.purge_revoked_echo(at);
                Err(Errno::Stale)
            }
            _ if self.echo_binding(d.interface) == Ok(d.binding) => Ok(()),
            _ => {
                self.echoes[at].as_mut().expect("Echo description").state = State::Revoked {
                    retirement: Revocation::Pending,
                };
                self.purge_revoked_echo(at);
                Err(Errno::Stale)
            }
        }
    }
    fn purge_revoked_echo(&mut self, at: usize) {
        let d = self.echoes[at].expect("retained Echo description");
        if !matches!(d.state, State::Revoked { .. }) {
            return;
        }
        let retirement = match self.network.purge_echo(d.interface, d.identifier) {
            Ok(()) | Err(Error::StaleInterface) => Revocation::Purged,
            Err(error) => Revocation::Failed(errno(error)),
        };
        self.echoes[at].as_mut().expect("Echo description").state = State::Revoked { retirement };
    }
    pub(in crate::network_runtime::sockets) fn refresh_echoes(&mut self) {
        for at in 0..self.echoes.len() {
            if self.echoes[at].is_some() {
                let _ = self.revalidate_echo(at);
            }
        }
    }
    pub(in crate::network_runtime::sockets) fn echo_egress_gate(
        &mut self,
        interface: InterfaceId,
    ) -> Result<(), Errno> {
        for at in 0..self.echoes.len() {
            if self.echoes[at].is_some_and(|d| d.interface == interface) {
                let _ = self.revalidate_echo(at);
                if let Some(Description {
                    state: State::Revoked { retirement },
                    ..
                }) = self.echoes[at]
                {
                    match retirement {
                        Revocation::Purged => {}
                        Revocation::Failed(error) => return Err(error),
                        Revocation::Pending => return Err(Errno::Stale),
                    }
                }
            }
        }
        Ok(())
    }
}
