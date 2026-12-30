//! Privileged idle-only lifecycle, retaining every user capability and Runtime.
use super::*;
use crate::network::tcp::channels::{Attachment, Lifecycle, LifecycleBusy, LifecycleError};
use core::matches;

/// Provenance for the original deferred pool's first attach. Waiting includes
/// pending manual retirement and unbound DHCP; Manual does not require DNS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpInitialConfiguration {
    Waiting,
    Dhcp,
    Manual,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpLifecycleError {
    Service(Errno),
    Pool(LifecycleError),
}
impl From<Errno> for TcpLifecycleError {
    fn from(error: Errno) -> Self {
        Self::Service(error)
    }
}
impl From<LifecycleError> for TcpLifecycleError {
    fn from(error: LifecycleError) -> Self {
        Self::Pool(error)
    }
}
impl Service<'_> {
    /// Trusted observation only: no clock advance, authority or pool transition.
    /// The caller still requires Suspended { epoch: 0 } and the original resume.
    pub fn initial_tcp_configuration(
        &self,
        interface: InterfaceId,
    ) -> Result<TcpInitialConfiguration, Error> {
        if matches!(
            self.network.manual_config_state(interface)?,
            crate::network::ManualConfigState::Applied(_)
        ) {
            return Ok(TcpInitialConfiguration::Manual);
        }
        Ok(match self.network.dhcp_status(interface)? {
            crate::network::dhcp::Status::Active(state) if state.lease.is_some() => {
                TcpInitialConfiguration::Dhcp
            }
            _ => TcpInitialConfiguration::Waiting,
        })
    }
    pub fn tcp_pool_attachment(
        &self,
        interface: InterfaceId,
    ) -> Result<Attachment, TcpLifecycleError> {
        self.network.interface_snapshot(interface).map_err(errno)?;
        let at = self.tcp_pool_index(interface)?;
        self.tcp_pools[at]
            .as_ref()
            .expect("exact pool slot")
            .1
            .attachment(&self.network)
            .map_err(|error| TcpLifecycleError::Pool(error.into()))
    }
    fn tcp_lifecycle_references(&self, interface: InterfaceId) -> Option<LifecycleBusy> {
        if self
            .tcp_descriptions
            .iter()
            .flatten()
            .any(|description| description.interface == interface)
        {
            return Some(LifecycleBusy::UserStreams);
        }
        if self
            .listeners
            .iter()
            .flatten()
            .any(|description| description.interface == interface)
        {
            return Some(LifecycleBusy::UserListeners);
        }
        None
    }
    pub fn suspend_tcp_pool(
        &mut self,
        interface: InterfaceId,
    ) -> Result<Lifecycle, TcpLifecycleError> {
        self.tcp_pool_attachment(interface)?;
        if let Some(reason) = self.tcp_lifecycle_references(interface) {
            return Ok(Lifecycle::Busy(reason));
        }
        let at = self.tcp_pool_index(interface)?;
        Ok(self.tcp_pools[at]
            .as_mut()
            .expect("exact pool slot")
            .1
            .suspend(&mut self.network)?)
    }
    pub fn resume_tcp_pool(
        &mut self,
        interface: InterfaceId,
    ) -> Result<Lifecycle, TcpLifecycleError> {
        self.tcp_pool_attachment(interface)?;
        if let Some(reason) = self.tcp_lifecycle_references(interface) {
            return Ok(Lifecycle::Busy(reason));
        }
        let at = self.tcp_pool_index(interface)?;
        Ok(self.tcp_pools[at]
            .as_mut()
            .expect("exact pool slot")
            .1
            .resume(&mut self.network, self.now_ms)?)
    }
}

#[cfg(test)]
mod initial_config_tests;
