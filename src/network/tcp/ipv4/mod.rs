//! IPv4 family retirement preserves the shared IPv6 transport and buffers.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding4 {
    pub(in crate::network) interface: InterfaceId,
    pub(in crate::network) generation: u64,
    pub(in crate::network) address: Ipv4,
    pub(in crate::network) prefix: u8,
}
impl Binding4 {
    pub fn address(self) -> Ipv4 {
        self.address
    }
}
/// Only the original transport can prove its retired IPv4 descriptor set.
pub(crate) struct Retired4 {
    lease: Lease,
    generation: Option<u64>,
}
impl Retired4 {
    pub(crate) fn lease(&self) -> Lease {
        self.lease
    }
    pub(crate) fn generation(&self) -> Option<u64> {
        self.generation
    }
}
impl Service<'_> {
    pub(super) fn sync4(&mut self, network: &Network) -> Result<(), Failure> {
        self.validate(network)?;
        let config = network.tcp_config(self.lease)?;
        let desired = if network.tcp_ipv4_loss(self.lease)? || !config.address.unicast() {
            None
        } else {
            Some(IpCidr::new(address(config.address), config.prefix))
        };
        let count6 = self
            .interface
            .ip_addrs()
            .iter()
            .filter(|cidr| matches!(cidr, IpCidr::Ipv6(_)))
            .count();
        if count6 + usize::from(desired.is_some()) > IP_ADDRESS_SLOTS {
            return Err(Failure::Capacity);
        }
        // The original open/deferred constructor reserves this route slot.
        // Check before updating either half of the protocol configuration.
        if self.interface.routes().get_default_ipv4_route().is_none() {
            return Err(Failure::InvalidConfig);
        }
        if self.bound_ipv4 != (config.address, config.prefix) {
            self.interface
                .routes_mut()
                .add_default_ipv4_route(config.address.0.into())
                .map_err(|_| Failure::Capacity)?;
        }
        if !self
            .interface
            .ip_addrs()
            .iter()
            .filter(|cidr| matches!(cidr, IpCidr::Ipv4(_)))
            .eq(desired.iter())
        {
            self.interface.update_ip_addrs(|addresses| {
                addresses.retain(|cidr| matches!(cidr, IpCidr::Ipv6(_)));
                if let Some(cidr) = desired {
                    assert!(
                        addresses.push(cidr).is_ok(),
                        "preflighted IPv4 family capacity"
                    );
                }
            });
        }
        self.bound_ipv4 = (config.address, config.prefix);
        Ok(())
    }
    pub(super) fn ipv4_entry(&mut self, id: Id, binding: Binding4) -> Id {
        self.entries[id.slot]
            .as_mut()
            .expect("published IPv4 entry")
            .ipv4_binding = Some(binding);
        id
    }
    pub(super) fn retire_invalid_ipv4(&mut self, network: &mut Network) -> Result<usize, Failure> {
        let mut retired = 0;
        for slot in 0..self.capacity {
            let Some(entry) = self.entries[slot] else {
                continue;
            };
            let Some(binding) = entry.ipv4_binding else {
                continue;
            };
            if !matches!(entry.owned, Owned::Active(_)) {
                continue;
            }
            match network.tcp_binding4(self.lease, binding) {
                Ok(()) => continue,
                Err(Error::NoRoute) => {}
                Err(error) => return Err(error.into()),
            }
            self.retire(
                network,
                Id {
                    lease: self.lease,
                    slot,
                    generation: entry.generation,
                },
                Remove::AbortUnconfirmed,
            )?;
            retired += 1;
        }
        if network.tcp_ipv4_loss(self.lease)? {
            for _ in 0..self.outgoing.len() {
                let frame = self.outgoing.pop().expect("bounded output");
                if frame.as_bytes().first().is_some_and(|byte| byte >> 4 == 6) {
                    assert!(self.outgoing.push(frame).is_ok());
                }
            }
        }
        Ok(retired)
    }
    /// Pool must close its revoked listener metadata before requesting proof.
    pub(super) fn retired4(&self, network: &Network) -> Result<Retired4, Failure> {
        self.validate(network)?;
        if !network.tcp_ipv4_loss(self.lease)?
            || self.entries.iter().flatten().any(|entry| {
                entry.family == AddressFamily::Ipv4 && matches!(entry.owned, Owned::Active(_))
            })
            || self
                .outgoing
                .iter()
                .any(|frame| frame.as_bytes().first().is_none_or(|byte| byte >> 4 != 6))
        {
            return Err(Failure::InvalidState);
        }
        Ok(Retired4 {
            lease: self.lease,
            generation: network.tcp_ipv4_generation(self.lease)?,
        })
    }
}
