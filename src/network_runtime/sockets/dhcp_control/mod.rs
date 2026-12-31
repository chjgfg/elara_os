//! One independent control grant per domain, with shared bounded identities.
use super::*;
use crate::network::dhcp::{Config, Failure, Lease, Loss, Phase, Progress, Status};
use crate::network::Link;
use crate::user_runtime::sockets::{DhcpAction, DHCP_CONTROL_BYTES};
pub(super) mod managed_ipv6;
mod policy;
#[cfg(test)]
mod tests;

#[derive(Clone, Copy)]
enum Identity {
    Next(u32),
    Exhausted,
}
#[derive(Clone, Copy)]
pub(super) struct Controller {
    interface: InterfaceId,
    config: Config,
    grant_config: Config,
    identity: Identity,
    policy_owner: Option<Pid>,
    managed_ipv6: Option<managed_ipv6::Grant>,
}
impl Controller {
    pub(super) fn forget_policy_owner(&mut self, pid: Pid) {
        if self.policy_owner == Some(pid) {
            self.policy_owner = None;
        }
    }
    fn observe(&mut self, status: Status) {
        if let Status::Active(state) = status {
            if let Identity::Next(next) = self.identity {
                if state.transaction_id >= next {
                    self.identity = state
                        .transaction_id
                        .checked_add(1)
                        .map_or(Identity::Exhausted, Identity::Next);
                }
            }
        }
    }
}
impl Service<'_> {
    /// Fork inherits lease driving only. Policy changes require a separate
    /// exact-process grant. Exit removes
    /// authority without stopping another process's shared interface lease.
    pub fn authorize_dhcp<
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
        config: Config,
    ) -> Result<(), Errno> {
        runtime.io_owner(pid).map_err(|_| Errno::Permission)?;
        let config = config.validate().map_err(errno)?;
        let actual = self.network.config(interface).map_err(errno)?;
        if !matches!(actual.link(), Link::Ethernet(_)) || actual.mtu() < 576 {
            return Err(Errno::Invalid);
        }
        let existing = self
            .domains
            .iter()
            .position(|d| d.is_some_and(|d| d.pid == pid));
        if existing.is_some_and(|at| self.domains[at].is_some_and(|d| d.dhcp.is_some())) {
            return Err(Errno::Busy);
        }
        let domain = existing
            .or_else(|| self.domains.iter().position(Option::is_none))
            .ok_or(Errno::Again)?;
        let control = if let Some(at) = self
            .dhcp_controls
            .iter()
            .position(|c| c.is_some_and(|c| c.interface == interface))
        {
            if self.dhcp_controls[at].is_some_and(|c| c.grant_config != config) {
                return Err(Errno::Busy);
            }
            at
        } else {
            self.dhcp_controls
                .iter()
                .position(|c| c.is_none_or(|c| self.network.config(c.interface).is_err()))
                .ok_or(Errno::Again)?
        };
        // Every validation precedes the first mutation, including the exact
        // Runtime/provider lifetime binding. No separate actor array is added.
        runtime.bind_socket_service(pid, &self.key)?;
        let old = self.domains[domain];
        self.domains[domain] = Some(Domain {
            pid,
            policies: old.and_then(|d| d.policies),
            query: old.and_then(|d| d.query),
            diagnostic: old.and_then(|d| d.diagnostic),
            dhcp: Some(interface),
            manual: old.and_then(|d| d.manual),
        });
        if self.dhcp_controls[control].is_none_or(|c| c.interface != interface) {
            let mut controller = Controller {
                interface,
                config,
                grant_config: config,
                identity: Identity::Next(config.transaction_id),
                policy_owner: None,
                managed_ipv6: None,
            };
            controller.observe(
                self.network
                    .dhcp_status(interface)
                    .expect("validated interface"),
            );
            self.dhcp_controls[control] = Some(controller);
        }
        Ok(())
    }
    pub(super) fn dhcp_control(
        &mut self,
        caller: Pid,
        action: DhcpAction,
        output: &mut [u8; DHCP_CONTROL_BYTES],
    ) -> Result<(), Errno> {
        let interface = self
            .domains
            .iter()
            .flatten()
            .find(|d| d.pid == caller)
            .and_then(|d| d.dhcp)
            .ok_or(Errno::Permission)?;
        // Full original instance/slot/generation gate precedes any operation.
        let before = self.network.dhcp_status(interface).map_err(errno)?;
        let at = self
            .dhcp_controls
            .iter()
            .position(|c| c.is_some_and(|c| c.interface == interface))
            .ok_or(Errno::Permission)?;
        let mut control = self.dhcp_controls[at].expect("authorized control");
        let mut progress = 0;
        match action {
            DhcpAction::Status => {}
            DhcpAction::Start | DhcpAction::StartPreferred(_) => {
                if before != Status::Disabled {
                    return Err(Errno::Busy);
                }
                let Identity::Next(transaction_id) = control.identity else {
                    return Err(Errno::NoMemory);
                };
                let mut config = control.config;
                config.transaction_id = transaction_id;
                match action {
                    DhcpAction::StartPreferred(address) => self.network.start_dhcp_preferred(
                        interface,
                        config,
                        Ipv4(address),
                        self.now_ms,
                    ),
                    _ => self.network.start_dhcp(interface, config, self.now_ms),
                }
                .map_err(errno)?;
                self.refresh_dns_publications();
                control.observe(
                    self.network
                        .dhcp_status(interface)
                        .expect("started interface"),
                );
                self.dhcp_controls[at] = Some(control);
            }
            DhcpAction::Stop => {
                control.observe(before);
                self.stop_dhcp(interface, self.now_ms).map_err(errno)?;
                self.dhcp_controls[at] = Some(control);
            }
            DhcpAction::Poll => {
                progress = match self.poll_dhcp(interface, self.now_ms) {
                    Ok(Progress::Queued { .. }) => 1,
                    Ok(Progress::AwaitingBackend { .. }) => 2,
                    Ok(Progress::Waiting { .. }) => 3,
                    Ok(Progress::Resolving { .. }) => 4,
                    Ok(Progress::Bound(_)) => 5,
                    Ok(Progress::ApplyBlocked(_)) => 6,
                    Ok(Progress::Failed(_)) => 7,
                    Err(crate::network::Error::LinkDown) => 8,
                    Err(error) => return Err(errno(error)),
                };
                control.observe(
                    self.network
                        .dhcp_status(interface)
                        .expect("polled interface"),
                );
                self.dhcp_controls[at] = Some(control);
            }
        }
        let status = self
            .network
            .dhcp_status(interface)
            .expect("validated control interface");
        let mut bytes = [0; DHCP_CONTROL_BYTES];
        put(&mut bytes, 0, 1);
        put(&mut bytes, 8, DHCP_CONTROL_BYTES as u64);
        put(&mut bytes, 16, (interface.slot + 1) as u64);
        put(&mut bytes, 24, self.now_ms);
        if let Status::Active(state) = status {
            put(&mut bytes, 32, 1);
            put(
                &mut bytes,
                40,
                match state.phase {
                    Phase::Selecting => 1,
                    Phase::Requesting => 2,
                    Phase::Probing => 3,
                    Phase::Bound => 4,
                    Phase::Renewing => 5,
                    Phase::Rebinding => 6,
                    Phase::Declining => 7,
                    Phase::Backoff => 8,
                    Phase::ApplyBlocked => 9,
                    Phase::Failed => 10,
                },
            );
            put(&mut bytes, 48, state.transaction_id as u64);
            put(&mut bytes, 56, state.transmissions as u64);
            put(&mut bytes, 64, state.next_at);
            put(
                &mut bytes,
                72,
                match state.last_loss {
                    None => 0,
                    Some(Loss::Expired) => 1,
                    Some(Loss::NegativeAcknowledgement) => 2,
                    Some(Loss::AddressConflict) => 3,
                    Some(Loss::Stopped) => 4,
                    Some(Loss::LinkDown) => 5,
                },
            );
            put(
                &mut bytes,
                80,
                match state.failure {
                    None => 0,
                    Some(Failure::AttemptsExhausted) => 1,
                    Some(Failure::IdentityExhausted) => 2,
                    Some(Failure::ClockExhausted) => 3,
                },
            );
            put(&mut bytes, 88, progress);
            lease(&mut bytes[96..176], state.lease);
            lease(&mut bytes[176..256], state.candidate);
        }
        output.copy_from_slice(&bytes);
        Ok(())
    }
}
fn put(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}
fn lease(bytes: &mut [u8], lease: Option<Lease>) {
    let Some(lease) = lease else { return };
    put(bytes, 0, 1);
    bytes[8..12].copy_from_slice(&lease.address.0);
    bytes[12] = lease.prefix;
    for (bit, ip, offset) in [
        (0, lease.router, 16),
        (1, lease.dns[0], 20),
        (2, lease.dns[1], 24),
    ] {
        if let Some(ip) = ip {
            bytes[13] |= 1 << bit;
            bytes[offset..offset + 4].copy_from_slice(&ip.0);
        }
    }
    bytes[28..32].copy_from_slice(&lease.server.0);
    for (offset, time) in [
        (32, lease.obtained_at),
        (40, lease.renew_at),
        (48, lease.rebind_at),
        (56, lease.expires_at),
    ] {
        put(bytes, offset, time);
    }
}
