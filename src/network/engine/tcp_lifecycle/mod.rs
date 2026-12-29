//! Read-only lifecycle guards precede every transport ownership transition.
use super::*;
use crate::network::tcp::{channels::LifecycleBusy, channels::LifecycleError, Lease};

impl Network {
    pub(crate) fn lifecycle_now(&self) -> u64 {
        self.now
    }
    pub(crate) fn tcp_attachment_identity(
        &self,
        lease: Lease,
        attached: bool,
    ) -> Result<(), Error> {
        let i = self.interface(self.interface_index(lease.interface)?);
        if i.tcp_epoch != lease.epoch || i.tcp_active != attached {
            return Err(Error::StaleTransport);
        }
        Ok(())
    }
    pub(crate) fn tcp_deferred_lease(&self, id: InterfaceId, now: u64) -> Result<Lease, Error> {
        let i = self.interface(self.interface_index(id)?);
        if i.tcp_active {
            return Err(Error::TransportInUse);
        }
        if now < self.now {
            return Err(Error::ClockReversed);
        }
        Ok(Lease {
            interface: id,
            epoch: i.tcp_epoch,
        })
    }
    pub(crate) fn tcp_idle(
        &self,
        lease: Lease,
        attached: bool,
    ) -> Result<Option<LifecycleBusy>, Error> {
        self.tcp_attachment_identity(lease, attached)?;
        let i = self.interface(self.interface_index(lease.interface)?);
        if i.tcp_receive.len() != 0 {
            return Ok(Some(LifecycleBusy::CoreReceive));
        }
        if i.transmit
            .iter()
            .any(|frame| super::super::tcp::flow::packet(i.config.link, frame.as_bytes()).is_some())
        {
            return Ok(Some(LifecycleBusy::CoreTransmit));
        }
        if self.reassembly.pending(lease.interface, 6) {
            return Ok(Some(LifecycleBusy::Reassembly));
        }
        Ok(None)
    }
    pub(crate) fn tcp_rebind_config(
        &self,
        lease: Lease,
        attached: bool,
        now: u64,
    ) -> Result<InterfaceConfig, LifecycleError> {
        self.tcp_attachment_identity(lease, attached)?;
        if now < self.now {
            return Err(Error::ClockReversed.into());
        }
        let i = self.interface(self.interface_index(lease.interface)?);
        // Identity above has priority: loss belongs to this exact TCP epoch.
        if i.tcp_ipv4_lost {
            return Err(LifecycleError::ConfigurationLost);
        }
        if !i.up {
            return Err(Error::LinkDown.into());
        }
        if let Some(client) = i.dhcp() {
            let applied = client.state.lease.ok_or(Error::NoRoute)?;
            if now >= applied.expires_at {
                return Err(LifecycleError::ConfigurationLost);
            }
            if applied.address != i.config.address || applied.prefix != i.config.prefix {
                return Err(LifecycleError::ConfigurationChanged);
            }
        }
        if !i.config.address.unicast() {
            return Err(Error::NoRoute.into());
        }
        if !attached {
            i.tcp_epoch.checked_add(1).ok_or(Error::IdentityExhausted)?;
        }
        Ok(i.config)
    }
    pub(crate) fn tcp_resume(&mut self, lease: Lease, now: u64) -> Result<Lease, LifecycleError> {
        self.tcp_rebind_config(lease, false, now)?;
        // No state changes precede the complete read-only preflight.
        let epoch = lease.epoch.checked_add(1).ok_or(Error::IdentityExhausted)?;
        self.time(now)?;
        let i = self.interface_mut(lease.interface.slot);
        i.tcp_epoch = epoch;
        i.tcp_active = true;
        Ok(Lease {
            interface: lease.interface,
            epoch,
        })
    }
}
#[cfg(test)]
mod tests;
