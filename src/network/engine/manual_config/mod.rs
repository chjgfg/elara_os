//! Atomic, fixed-capacity manual IPv4 configuration on the original Network.
use super::*;
use crate::network::{ManualConfigProgress, ManualNetworkConfig, ManualRoute};

/// DHCP and manual configuration are mutually exclusive, so their state uses
/// the same storage instead of growing every interface's inline allocation.
pub(super) enum Configuration {
    Unmanaged,
    Dhcp(crate::network::dhcp::Client),
    Manual {
        dns: [Option<Ipv4>; 2],
        route_positions: [Option<u8>; ROUTES],
    },
    PendingManual {
        requested: Option<ManualNetworkConfig>,
    },
}
const _: () = core::assert!(
    core::mem::size_of::<Configuration>()
        <= core::mem::size_of::<Option<crate::network::dhcp::Client>>()
);

impl Interface {
    pub(super) fn dhcp(&self) -> Option<crate::network::dhcp::Client> {
        match self.ipv4_configuration {
            Configuration::Dhcp(client) => Some(client),
            _ => None,
        }
    }

    pub(super) fn dhcp_mut(&mut self) -> Option<&mut crate::network::dhcp::Client> {
        match &mut self.ipv4_configuration {
            Configuration::Dhcp(client) => Some(client),
            _ => None,
        }
    }

    pub(super) fn manual_dns(&self) -> Option<[Option<Ipv4>; 2]> {
        match self.ipv4_configuration {
            Configuration::Manual { dns, .. } => Some(dns),
            _ => None,
        }
    }

    pub(super) fn manual_route_positions(&self) -> [Option<u8>; ROUTES] {
        match self.ipv4_configuration {
            Configuration::Manual {
                route_positions, ..
            } => route_positions,
            _ => [None; ROUTES],
        }
    }
}

impl Network {
    pub fn manual_config_state(
        &self,
        id: InterfaceId,
    ) -> Result<crate::network::ManualConfigState, Error> {
        use crate::network::ManualConfigState;
        let interface = self.interface(self.interface_index(id)?);
        if let Configuration::PendingManual { requested } = interface.ipv4_configuration {
            return Ok(ManualConfigState::Retiring { requested });
        }
        Ok(self
            .manual_configuration(id)?
            .map_or(ManualConfigState::Inactive, ManualConfigState::Applied))
    }

    /// Shared lifecycle identity; observing it never advances the network clock.
    pub fn ipv4_configuration_generation(&self, id: InterfaceId) -> Result<u64, Error> {
        self.interface(self.interface_index(id)?)
            .tcp_ipv4_generation
            .ok_or(Error::IdentityExhausted)
    }

    /// Publishes the manual IPv4 configuration and its owned routes together.
    /// A manual configuration has priority over DHCP until explicitly cleared.
    /// Active TCP first causes an explicit, complete IPv4 withdrawal. Poll the
    /// original pool and retry the same request to publish its replacement.
    pub fn apply_manual_config(
        &mut self,
        id: InterfaceId,
        config: ManualNetworkConfig,
        now: u64,
    ) -> Result<ManualConfigProgress, Error> {
        self.replace_manual_config(id, Some(config), now)
    }

    /// Removes only the manual configuration and routes it owns.
    pub fn clear_manual_config(
        &mut self,
        id: InterfaceId,
        now: u64,
    ) -> Result<ManualConfigProgress, Error> {
        self.replace_manual_config(id, None, now)
    }

    /// Returns the committed manual configuration, never a DHCP lease.
    pub fn manual_configuration(
        &self,
        id: InterfaceId,
    ) -> Result<Option<ManualNetworkConfig>, Error> {
        let interface = self.interface(self.interface_index(id)?);
        let Some(dns) = interface.manual_dns() else {
            return Ok(None);
        };
        let mut routes = [None; ROUTES];
        for (slot, route) in self.routes.iter().enumerate() {
            if let Some(route) = route.filter(|route| route.interface == id) {
                if let Some(position) = interface.manual_route_positions()[slot] {
                    routes[usize::from(position)] = Some(ManualRoute {
                        network: route.network,
                        prefix: route.prefix,
                        gateway: route.gateway,
                        metric: route.metric,
                    });
                }
            }
        }
        Ok(Some(ManualNetworkConfig {
            address: interface.config.address,
            prefix: interface.config.prefix,
            dns,
            routes,
        }))
    }

    fn replace_manual_config(
        &mut self,
        id: InterfaceId,
        requested: Option<ManualNetworkConfig>,
        now: u64,
    ) -> Result<ManualConfigProgress, Error> {
        let at = self.interface_index(id)?;
        if now < self.now {
            return Err(Error::ClockReversed);
        }
        let current = self.interface(at);
        let pending = match current.ipv4_configuration {
            Configuration::PendingManual {
                requested: original,
            } => {
                if original != requested {
                    return Err(Error::InvalidConfig);
                }
                if current.tcp_active && !current.tcp_ipv4_retired {
                    return Ok(ManualConfigProgress::RetiringTcp);
                }
                true
            }
            _ => false,
        };
        if !pending && self.manual_configuration(id)? == requested {
            return Ok(ManualConfigProgress::Applied);
        }
        let generation = current
            .tcp_ipv4_generation
            .ok_or(Error::IdentityExhausted)?;
        let next_tcp_generation = if pending {
            generation
        } else {
            generation.checked_add(1).ok_or(Error::IdentityExhausted)?
        };

        let (next_interface_config, requested_routes) = match requested {
            Some(config) => {
                let Link::Ethernet(mac) = current.config.link else {
                    return Err(Error::InvalidConfig);
                };
                let interface_config = InterfaceConfig::ethernet(
                    mac,
                    config.address,
                    config.prefix,
                    current.config.mtu,
                )?;
                if self.interfaces.iter().enumerate().any(|(slot, other)| {
                    slot != at
                        && other
                            .as_ref()
                            .is_some_and(|other| other.config.address == config.address)
                }) {
                    return Err(Error::AddressInUse);
                }
                if config.dns[0].is_some() && config.dns[0] == config.dns[1] {
                    return Err(Error::InvalidConfig);
                }
                if config
                    .dns
                    .iter()
                    .flatten()
                    .any(|dns| !interface_config.host(*dns) || dns.0[0] == 127)
                {
                    return Err(Error::InvalidConfig);
                }
                let mut routes = [None; ROUTES];
                for (slot, manual) in config.routes.into_iter().enumerate() {
                    let Some(manual) = manual else { continue };
                    let route = Self::manual_route(id, interface_config, manual)?;
                    if routes.contains(&Some(route)) {
                        return Err(Error::AddressInUse);
                    }
                    routes[slot] = Some(route);
                }
                (interface_config, routes)
            }
            None => {
                if !pending && current.manual_dns().is_none() {
                    return Ok(ManualConfigProgress::Applied);
                }
                let Link::Ethernet(mac) = current.config.link else {
                    return Err(Error::InvalidConfig);
                };
                (
                    InterfaceConfig::ethernet_unconfigured(mac, current.config.mtu)?,
                    [None; ROUTES],
                )
            }
        };

        let mut removed = [false; ROUTES];
        for (slot, route) in self.routes.iter().enumerate() {
            removed[slot] = current.manual_route_positions()[slot].is_some()
                && route.is_some_and(|route| route.interface == id);
        }
        if let Some(client) = current.dhcp() {
            if let Some(slot) = client.route {
                if self.routes.get(slot).is_none_or(Option::is_none) {
                    return Err(Error::NoRoute);
                }
                removed[slot] = true;
            }
        }

        let mut next_routes = self.routes;
        for (slot, remove) in removed.into_iter().enumerate() {
            if remove {
                next_routes[slot] = None;
            }
        }
        for route in next_routes
            .iter()
            .flatten()
            .filter(|route| route.interface == id)
        {
            if requested.is_none() {
                return Err(Error::InvalidRoute);
            }
            Self::validate_route(next_interface_config, *route)?;
        }
        let mut insertions = [None; ROUTES];
        for (position, route) in requested_routes.into_iter().enumerate() {
            let Some(route) = route else { continue };
            if next_routes.contains(&Some(route)) {
                return Err(Error::AddressInUse);
            }
            let slot = next_routes
                .iter()
                .position(Option::is_none)
                .ok_or(Error::RouteFull)?;
            next_routes[slot] = Some(route);
            insertions[slot] = Some((
                route,
                u8::try_from(position).expect("manual route position fits in u8"),
            ));
        }

        // No operation below this point can fail: retire DHCP/IPv4 state first,
        // then publish the prepared interface and route table as one serialized commit.
        // Advance only after preflight. Expiry can remove other interfaces'
        // routes; commit touched slots instead of restoring a pre-expiry copy.
        self.time(now)?;
        self.clear_ipv4(at, id, true);
        let retire = self.interface(at).tcp_active
            && !(self.interface(at).tcp_ipv4_lost && self.interface(at).tcp_ipv4_retired);
        let mut route_positions = [None; ROUTES];
        for (slot, remove) in removed.into_iter().enumerate() {
            if remove {
                self.routes[slot] = None;
            }
            if let Some((route, position)) = insertions[slot].filter(|_| !retire) {
                self.routes[slot] = Some(route);
                route_positions[slot] = Some(position);
            }
        }
        let interface = self.interface_mut(at);
        interface.tcp_ipv4_generation = Some(next_tcp_generation);
        if retire {
            interface.config.address = Ipv4([0; 4]);
            interface.config.prefix = 0;
            interface.ipv4_configuration = Configuration::PendingManual { requested };
            interface.tcp_ipv4_lost = true;
            interface.tcp_ipv4_retired = false;
            return Ok(ManualConfigProgress::RetiringTcp);
        }
        interface.config = next_interface_config;
        interface.ipv4_configuration =
            requested.map_or(Configuration::Unmanaged, |config| Configuration::Manual {
                dns: config.dns,
                route_positions,
            });
        if interface.tcp_active && requested.is_some() {
            interface.tcp_ipv4_lost = false;
            interface.tcp_ipv4_retired = false;
        } else if !interface.tcp_active && interface.tcp_epoch != 0 {
            // A previously suspended pool must not silently resume through a
            // forced configuration change, even when the address is identical.
            interface.tcp_ipv4_lost = true;
        }
        // Clear publishes no IPv4 address. An active pool must retain its
        // completed family-retirement proof until fresh DHCP installs one;
        // consuming it here would make apply_dhcp reject TransportInUse forever.
        Ok(ManualConfigProgress::Applied)
    }

    fn manual_route(
        interface: InterfaceId,
        config: InterfaceConfig,
        manual: ManualRoute,
    ) -> Result<Route, Error> {
        let route = Route {
            interface,
            network: manual.network,
            prefix: manual.prefix,
            gateway: manual.gateway,
            metric: manual.metric,
        };
        Self::validate_route(config, route)?;
        Ok(route)
    }

    fn validate_route(config: InterfaceConfig, route: Route) -> Result<(), Error> {
        if route.prefix > 32
            || route.network.bits() & !Ipv4::mask(route.prefix) != 0
            || config.link == Link::Loopback
            || route.gateway.is_some_and(|gateway| {
                !config.host(gateway)
                    || gateway == config.address
                    || gateway.0[0] == 127
                    || !config.address.contains(gateway, config.prefix)
            })
        {
            return Err(Error::InvalidRoute);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
