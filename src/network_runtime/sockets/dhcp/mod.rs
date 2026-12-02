//! Trusted management only. DHCP shares the Service's original Network and its
//! existing Session receive/transmit admission; no second Runtime is created.
use super::*;
use crate::network::dhcp::{Config, Progress, Status};

impl Service<'_> {
    pub fn start_dhcp(
        &mut self,
        interface: InterfaceId,
        config: Config,
        now: u64,
    ) -> Result<(), Error> {
        self.advance(now)?;
        let result = self.network.start_dhcp(interface, config, now);
        self.refresh_dns_publications();
        result
    }
    pub fn poll_dhcp(&mut self, interface: InterfaceId, now: u64) -> Result<Progress, Error> {
        self.advance(now)?;
        let result = self.network.poll_dhcp(interface, now);
        self.refresh_dns_publications();
        result
    }
    pub fn stop_dhcp(&mut self, interface: InterfaceId, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        let result = self.network.stop_dhcp(interface, now);
        self.refresh_dns_publications();
        result
    }
    pub fn dhcp_status(&self, interface: InterfaceId) -> Result<Status, Error> {
        self.network.dhcp_status(interface)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{
        dhcp::{Phase, State},
        InterfaceConfig, Mac, MTU,
    };
    #[test]
    fn dhcp_management_uses_original_network_and_time_gate() {
        let mut network = Network::new().unwrap();
        let id = network
            .add_interface(
                InterfaceConfig::ethernet_unconfigured(Mac([2, 0, 0, 0, 0, 42]), MTU).unwrap(),
            )
            .unwrap();
        let mut service = Service::new(network).unwrap();
        service.start_dhcp(id, Config::bounded(42), 0).unwrap();
        assert_eq!(
            service.poll_dhcp(id, 0),
            Ok(Progress::Queued {
                phase: Phase::Selecting
            })
        );
        assert!(matches!(
            service.dhcp_status(id),
            Ok(Status::Active(State {
                phase: Phase::Selecting,
                ..
            }))
        ));
        service.stop_dhcp(id, 1).unwrap();
        assert_eq!(service.dhcp_status(id), Ok(Status::Disabled));
        assert_eq!(service.poll_dhcp(id, 0), Err(Error::ClockReversed));
    }
}
