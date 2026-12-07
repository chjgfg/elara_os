//! Suspend and resume preserve the original SocketSet, protocol state and buffers.
use super::*;
use channels::{Attachment, Lifecycle, LifecycleBusy, LifecycleError};

impl<'a> Service<'a> {
    pub(super) fn deferred(
        network: &Network,
        id: InterfaceId,
        storage: &'a mut [SocketStorage<'a>],
        now: u64,
        seed: u64,
        timeout_ms: u64,
    ) -> Result<Self, Failure> {
        let time = instant(now)?;
        let lease = network.tcp_deferred_lease(id, now)?;
        if seed == 0
            || !(1..=600_000).contains(&timeout_ms)
            || storage.is_empty()
            || storage.len() > CONNECTIONS
        {
            return Err(Failure::InvalidConfig);
        }
        let capacity = storage.len();
        let sockets = SocketSet::new(storage);
        if sockets.iter().next().is_some() {
            return Err(Failure::InvalidConfig);
        }
        let config = network.config(id)?;
        let mut outgoing = Queue::new();
        let mut device = device::Device::empty(&mut outgoing, config.mtu());
        let mut settings = Config::new(HardwareAddress::Ip);
        settings.random_seed = seed;
        let mut interface = Interface::new(settings, &mut device, time);
        // Keep a permanent route slot reserved, even before DHCP has an address.
        interface
            .routes_mut()
            .add_default_ipv4_route(config.address.0.into())
            .map_err(|_| Failure::Capacity)?;
        Ok(Self {
            lease,
            interface,
            sockets,
            retired: core::array::from_fn(|_| None),
            entries: [None; CONNECTIONS],
            generations: [0; CONNECTIONS],
            ports: [0; 1024],
            capacity,
            outgoing,
            now,
            timeout_ms,
            completions: 0,
            closed: false,
            suspended: true,
            bound_ipv4: (config.address, config.prefix),
        })
    }
    pub(super) fn attachment(&self, network: &Network) -> Result<Attachment, Failure> {
        if self.closed {
            return Err(Failure::Closed);
        }
        network.tcp_attachment_identity(self.lease, !self.suspended)?;
        Ok(if self.suspended {
            Attachment::Suspended {
                epoch: self.lease.epoch,
            }
        } else {
            Attachment::Attached {
                epoch: self.lease.epoch,
            }
        })
    }
    pub(super) fn lifecycle_idle(
        &self,
        network: &Network,
    ) -> Result<Option<LifecycleBusy>, LifecycleError> {
        self.attachment(network)?;
        if self.outgoing.len() != 0 {
            return Ok(Some(LifecycleBusy::StagedTransmit));
        }
        if self.sockets.iter().next().is_some() {
            return Ok(Some(LifecycleBusy::SocketStorage));
        }
        for (at, entry) in self.entries.iter().enumerate() {
            if let Some(entry) = entry {
                if !matches!(entry.owned, Owned::Closed) || self.retired[at].is_none() {
                    return Ok(Some(LifecycleBusy::SocketStorage));
                }
            }
        }
        Ok(network.tcp_idle(self.lease, !self.suspended)?)
    }
    pub(super) fn suspend(&mut self, network: &mut Network) -> Result<Lifecycle, LifecycleError> {
        self.attachment(network)?;
        if self.suspended {
            return Ok(Lifecycle::Suspended {
                epoch: self.lease.epoch,
            });
        }
        if let Some(reason) = self.lifecycle_idle(network)? {
            return Ok(Lifecycle::Busy(reason));
        }
        let config =
            network.tcp_rebind_config(self.lease, true, self.now.max(network.lifecycle_now()))?;
        if (config.address, config.prefix) != self.bound_ipv4 {
            return Err(LifecycleError::ConfigurationChanged);
        }
        network.tcp_close(self.lease)?;
        self.suspended = true;
        Ok(Lifecycle::Suspended {
            epoch: self.lease.epoch,
        })
    }
    pub(super) fn resume(
        &mut self,
        network: &mut Network,
        now: u64,
    ) -> Result<Lifecycle, LifecycleError> {
        self.attachment(network)?;
        if now < self.now {
            return Err(Failure::ClockReversed.into());
        }
        instant(now)?;
        if let Some(reason) = self.lifecycle_idle(network)? {
            return Ok(Lifecycle::Busy(reason));
        }
        let config = network.tcp_rebind_config(self.lease, !self.suspended, now)?;
        if !self.suspended {
            if (config.address, config.prefix) != self.bound_ipv4 {
                return Err(LifecycleError::ConfigurationChanged);
            }
            return Ok(Lifecycle::Attached {
                epoch: self.lease.epoch,
            });
        }
        let retained = self
            .interface
            .ip_addrs()
            .iter()
            .filter(|cidr| matches!(cidr, IpCidr::Ipv6(_)))
            .count();
        if retained + 1 > smoltcp::config::IFACE_MAX_ADDR_COUNT {
            return Err(Failure::Capacity.into());
        }
        // The original route slot exists from open/deferred and is replaced in place.
        if self.interface.routes().get_default_ipv4_route().is_none() {
            return Err(Failure::InvalidState.into());
        }
        let lease = network.tcp_resume(self.lease, now)?;
        self.interface.update_ip_addrs(|addresses| {
            addresses.retain(|cidr| matches!(cidr, IpCidr::Ipv6(_)));
            assert!(
                addresses
                    .push(IpCidr::new(address(config.address), config.prefix))
                    .is_ok(),
                "preflighted IPv4 address capacity"
            );
        });
        self.interface
            .routes_mut()
            .add_default_ipv4_route(config.address.0.into())
            .expect("original IPv4 route slot");
        self.lease = lease;
        self.bound_ipv4 = (config.address, config.prefix);
        self.now = now;
        self.suspended = false;
        Ok(Lifecycle::Attached { epoch: lease.epoch })
    }
}
