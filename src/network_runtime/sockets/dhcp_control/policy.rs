//! Policy assignment is independent of inherited DHCP lease driving rights.
use super::*;
use crate::user_runtime::sockets::{DhcpPolicy, DhcpPolicyAction};
impl Service<'_> {
    pub fn authorize_dhcp_policy<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &mut self,
        runtime: &mut Runtime<B, F, V, M, C>,
        pid: Pid,
    ) -> Result<(), Errno> {
        runtime.io_owner(pid).map_err(|_| Errno::Permission)?;
        let at = self.policy_controller(pid)?;
        let control = self.dhcp_controls[at]
            .as_mut()
            .expect("validated controller");
        // The domain teardown owns revocation. A zombie may still have a TaskKey.
        if control.policy_owner.is_some() {
            return Err(Errno::Busy);
        }
        control.policy_owner = Some(pid);
        Ok(())
    }
    pub(super) fn policy_controller(&self, caller: Pid) -> Result<usize, Errno> {
        let interface = self
            .domains
            .iter()
            .flatten()
            .find(|d| d.pid == caller)
            .and_then(|d| d.dhcp)
            .ok_or(Errno::Permission)?;
        self.network.config(interface).map_err(errno)?;
        self.dhcp_controls
            .iter()
            .position(|c| c.is_some_and(|c| c.interface == interface))
            .ok_or(Errno::Permission)
    }
    pub(in crate::network_runtime::sockets) fn dhcp_policy(
        &mut self,
        caller: Pid,
        action: DhcpPolicyAction,
        output: &mut [u8; DHCP_CONTROL_BYTES],
    ) -> Result<(), Errno> {
        let at = self.policy_controller(caller)?;
        let mut control = self.dhcp_controls[at].expect("validated controller");
        if control.policy_owner != Some(caller) {
            return Err(Errno::Permission);
        }
        let current = DhcpPolicy {
            initial_delay_ms: control.config.initial_delay_ms as u16,
            retry_ms: control.config.retry_ms as u32,
            max_attempts: control.config.max_attempts,
            probe_wait_ms: control.config.probe_wait_ms as u32,
            decline_wait_ms: control.config.decline_wait_ms as u32,
            route_metric: control.config.route_metric,
        };
        // Reject out-of-representable-range trusted configurations instead of truncating.
        if u64::from(current.initial_delay_ms) != control.config.initial_delay_ms
            || u64::from(current.retry_ms) != control.config.retry_ms
            || u64::from(current.probe_wait_ms) != control.config.probe_wait_ms
            || u64::from(current.decline_wait_ms) != control.config.decline_wait_ms
        {
            return Err(Errno::Invalid);
        }
        current.validate()?;
        let policy = match action {
            DhcpPolicyAction::Read => current,
            DhcpPolicyAction::Apply(value) => {
                let value = value.validate()?;
                if value != current
                    && self.network.dhcp_status(control.interface).map_err(errno)?
                        != Status::Disabled
                {
                    return Err(Errno::Busy);
                }
                value
            }
        };
        let mut bytes = [0; DHCP_CONTROL_BYTES];
        for (offset, value) in [
            (0, 1),
            (8, DHCP_CONTROL_BYTES as u64),
            (16, (control.interface.slot + 1) as u64),
            (24, self.now_ms),
            (32, u64::from(policy.initial_delay_ms)),
            (40, u64::from(policy.retry_ms)),
            (48, u64::from(policy.max_attempts)),
            (56, u64::from(policy.probe_wait_ms)),
            (64, u64::from(policy.decline_wait_ms)),
            (72, u64::from(policy.route_metric)),
        ] {
            put(&mut bytes, offset, value);
        }
        control.config = Config {
            transaction_id: control.config.transaction_id,
            initial_delay_ms: u64::from(policy.initial_delay_ms),
            retry_ms: u64::from(policy.retry_ms),
            max_attempts: policy.max_attempts,
            probe_wait_ms: u64::from(policy.probe_wait_ms),
            decline_wait_ms: u64::from(policy.decline_wait_ms),
            route_metric: policy.route_metric,
        };
        self.dhcp_controls[at] = Some(control);
        output.copy_from_slice(&bytes);
        Ok(())
    }
}
