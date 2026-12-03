//! IPv4 binding identity is independent of the shared dual-family TCP lease.
use super::*;
use crate::network::tcp::{ipv4::Retired4, Binding4, Lease};
#[cfg(test)]
mod tests;

impl Network {
    pub(crate) fn tcp_address4(&self, lease: Lease) -> Result<Binding4, Error> {
        let i = self.interface(self.tcp_index(lease)?);
        if !i.up {
            return Err(Error::LinkDown);
        }
        if i.tcp_ipv4_lost || !i.config.address.unicast() {
            return Err(Error::NoRoute);
        }
        Ok(Binding4 {
            interface: lease.interface,
            generation: i.tcp_ipv4_generation.ok_or(Error::IdentityExhausted)?,
            address: i.config.address,
            prefix: i.config.prefix,
        })
    }
    pub(crate) fn tcp_binding4(&self, lease: Lease, binding: Binding4) -> Result<(), Error> {
        let i = self.interface(self.tcp_index(lease)?);
        if !i.up {
            return Err(Error::LinkDown);
        }
        if binding.interface != lease.interface
            || i.tcp_ipv4_generation != Some(binding.generation)
            || i.tcp_ipv4_lost
            || (binding.address, binding.prefix) != (i.config.address, i.config.prefix)
        {
            return Err(Error::NoRoute);
        }
        Ok(())
    }
    pub(crate) fn tcp_ipv4_loss(&self, lease: Lease) -> Result<bool, Error> {
        Ok(self.interface(self.tcp_index(lease)?).tcp_ipv4_lost)
    }
    pub(crate) fn tcp_ipv4_generation(&self, lease: Lease) -> Result<Option<u64>, Error> {
        Ok(self.interface(self.tcp_index(lease)?).tcp_ipv4_generation)
    }
    pub(crate) fn acknowledge_tcp4_retirement(&mut self, proof: Retired4) -> Result<(), Error> {
        let at = self.tcp_index(proof.lease())?;
        let i = self.interface(at);
        if !i.tcp_ipv4_lost || proof.generation() != i.tcp_ipv4_generation {
            return Err(Error::StaleTransport);
        }
        self.interface_mut(at).tcp_ipv4_retired = true;
        Ok(())
    }
}
