//! Non-inherited exact-process authority; no numeric interface selection.
use super::*;
use crate::network::{ManualConfigState, ManualRoute, ROUTES};
use crate::user_runtime::sockets::{
    ManualConfigAction, ManualIpv4Config, ManualIpv4Route, MANUAL_CONTROL_BYTES, MANUAL_ROUTES,
};
const _: () = core::assert!(MANUAL_ROUTES == ROUTES);
impl Service<'_> {
    pub fn authorize_manual_config<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &mut self,
        runtime: &mut Runtime<B, F, V, M, C>,
        pid: Pid,
        interface: InterfaceId,
    ) -> Result<(), Errno> {
        runtime.io_owner(pid).map_err(|_| Errno::Permission)?;
        if !matches!(
            self.network.config(interface).map_err(errno)?.link(),
            crate::network::Link::Ethernet(_)
        ) {
            return Err(Errno::Invalid);
        }
        let existing = self
            .domains
            .iter()
            .position(|d| d.is_some_and(|d| d.pid == pid));
        if existing.is_some_and(|at| self.domains[at].is_some_and(|d| d.manual.is_some())) {
            return Err(Errno::Busy);
        }
        let at = existing
            .or_else(|| self.domains.iter().position(Option::is_none))
            .ok_or(Errno::Again)?;
        runtime.bind_socket_service(pid, &self.key)?;
        let old = self.domains[at];
        self.domains[at] = Some(Domain {
            pid,
            policies: old.and_then(|d| d.policies),
            query: old.and_then(|d| d.query),
            diagnostic: old.and_then(|d| d.diagnostic),
            dhcp: old.and_then(|d| d.dhcp),
            manual: Some(interface),
        });
        Ok(())
    }
    pub(in crate::network_runtime::sockets) fn manual_control(
        &mut self,
        caller: Pid,
        action: ManualConfigAction,
        output: &mut [u8; MANUAL_CONTROL_BYTES],
    ) -> Result<(), Errno> {
        let interface = self
            .domains
            .iter()
            .flatten()
            .find(|d| d.pid == caller)
            .and_then(|d| d.manual)
            .ok_or(Errno::Permission)?;
        // Validate the full instance/slot/generation before action or output.
        self.network.config(interface).map_err(errno)?;
        let progress = match action {
            ManualConfigAction::Read => 0,
            ManualConfigAction::Apply(config) => match self
                .apply_manual_config(interface, to_core(config), self.now_ms)
                .map_err(errno)?
            {
                ManualConfigProgress::Applied => 1,
                ManualConfigProgress::RetiringTcp => 2,
            },
            ManualConfigAction::Clear => match self
                .clear_manual_config(interface, self.now_ms)
                .map_err(errno)?
            {
                ManualConfigProgress::Applied => 1,
                ManualConfigProgress::RetiringTcp => 2,
            },
        };
        let (state, config) = match self.network.manual_config_state(interface).map_err(errno)? {
            ManualConfigState::Inactive => (0, None),
            ManualConfigState::Applied(config) => (1, Some(config)),
            ManualConfigState::Retiring {
                requested: Some(config),
            } => (2, Some(config)),
            ManualConfigState::Retiring { requested: None } => (3, None),
        };
        let generation = self
            .network
            .ipv4_configuration_generation(interface)
            .map_err(errno)?;
        let mut bytes = [0; MANUAL_CONTROL_BYTES];
        for (at, value) in [
            (0, 1),
            (8, MANUAL_CONTROL_BYTES as u64),
            (16, (interface.slot + 1) as u64),
            (24, self.now_ms),
            (32, state),
            (40, progress),
            (48, generation),
        ] {
            bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        if let Some(config) = config {
            bytes[96..].copy_from_slice(&from_core(config).encode());
        }
        output.copy_from_slice(&bytes);
        Ok(())
    }
}
fn to_core(config: ManualIpv4Config) -> ManualNetworkConfig {
    ManualNetworkConfig {
        address: Ipv4(config.address),
        prefix: config.prefix,
        dns: config.dns.map(|dns| dns.map(Ipv4)),
        routes: config.routes.map(|route| {
            route.map(|route| ManualRoute {
                network: Ipv4(route.network),
                prefix: route.prefix,
                gateway: route.gateway.map(Ipv4),
                metric: route.metric,
            })
        }),
    }
}
fn from_core(config: ManualNetworkConfig) -> ManualIpv4Config {
    ManualIpv4Config {
        address: config.address.0,
        prefix: config.prefix,
        dns: config.dns.map(|dns| dns.map(|dns| dns.0)),
        routes: config.routes.map(|route| {
            route.map(|route| ManualIpv4Route {
                network: route.network.0,
                prefix: route.prefix,
                gateway: route.gateway.map(|ip| ip.0),
                metric: route.metric,
            })
        }),
    }
}
