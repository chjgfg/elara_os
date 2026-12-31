//! Exact netd root authority on its existing configuration controller.
//! Start expresses intent; only the original NIC worker may advance protocols.
use super::*;
use crate::network::{
    ipv6::{addressing::SlaacState6, ra::RouterDiscovery6},
    AddressState6,
};
use crate::task_runtime::policy::TaskKey;
use crate::user_runtime::sockets::ManagedIpv6Action;
mod worker;
pub use worker::ManagedIpv6Step;

#[derive(Clone, Copy)]
pub(super) struct Grant {
    owner: Pid,
    worker: TaskKey,
    identifier: [u8; 8],
    requested: bool,
}

/// Live state, not the last successful operation. In particular Start is
/// neither successful DAD nor evidence of a usable global source address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum ManagedIpv6Phase {
    Stopped = 0,
    LinkDown = 1,
    ControlDad = 2,
    AwaitPolicy = 3,
    Discovering = 4,
    CandidateDad = 5,
    Preferred = 6,
    Deprecated = 7,
    Duplicate = 8,
    ClockExhausted = 9,
    AwaitActivation = 10,
}

impl Service<'_> {
    pub fn authorize_supervised_ipv6<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &mut self,
        runtime: &Runtime<B, F, V, M, C>,
        manager: &crate::service_manager::Manager,
        interface: InterfaceId,
        identifier: [u8; 8],
    ) -> Result<(), Errno> {
        let pid = Self::supervised_netd(runtime, manager)?;
        self.grant_managed_ipv6(pid, manager.owner.task, interface, identifier)
    }

    #[cfg(test)]
    pub(crate) fn grant_ipv6_for_test(
        &mut self,
        pid: Pid,
        worker: IoOwner,
        interface: InterfaceId,
        identifier: [u8; 8],
    ) -> Result<(), Errno> {
        self.grant_managed_ipv6(pid, worker.task(), interface, identifier)
    }

    fn grant_managed_ipv6(
        &mut self,
        pid: Pid,
        worker: TaskKey,
        interface: InterfaceId,
        identifier: [u8; 8],
    ) -> Result<(), Errno> {
        let at = self.policy_controller(pid)?;
        let controller = self.dhcp_controls[at].expect("validated controller");
        if controller.interface != interface || controller.policy_owner != Some(pid) {
            return Err(Errno::Permission);
        }
        if controller.managed_ipv6.is_some() {
            return Err(Errno::Busy);
        }
        let (control, _) = self
            .network
            .interface_snapshot(interface)
            .map_err(errno)?
            .ipv6
            .ok_or(Errno::Invalid)?;
        if identifier == [0; 8] || !control.address().link_local() || control.gateway().is_some() {
            return Err(Errno::Invalid);
        }
        self.require_unmanaged_ipv6(interface)?;
        let controller = self.dhcp_controls[at]
            .as_mut()
            .expect("validated controller");
        controller.managed_ipv6 = Some(Grant {
            owner: pid,
            worker,
            identifier,
            requested: false,
        });
        Ok(())
    }

    fn require_unmanaged_ipv6(&self, interface: InterfaceId) -> Result<(), Errno> {
        if self.ipv6_router_discovery(interface).map_err(errno)? != RouterDiscovery6::Disabled
            || self.network.ipv6_slaac(interface).map_err(errno)?.state != SlaacState6::Disabled
        {
            return Err(Errno::Busy);
        }
        Ok(())
    }

    fn managed_phase(&self, interface: InterfaceId) -> Result<ManagedIpv6Phase, Error> {
        use ManagedIpv6Phase as Phase;
        if !self.network.interface_snapshot(interface)?.up {
            return Ok(Phase::LinkDown);
        }
        match self.ipv6_address(interface)?.state {
            AddressState6::Preferred => {}
            AddressState6::Duplicate => return Ok(Phase::Duplicate),
            AddressState6::ClockExhausted => return Ok(Phase::ClockExhausted),
            _ => return Ok(Phase::ControlDad),
        }
        let active = self.network.ipv6_address_table(interface)?[1].is_some_and(|row| row.active);
        Ok(match self.network.ipv6_slaac(interface)?.state {
            SlaacState6::Disabled | SlaacState6::AwaitingRouterDiscovery => Phase::AwaitPolicy,
            SlaacState6::AwaitingControlAddress => Phase::ControlDad,
            SlaacState6::AwaitingPrefix | SlaacState6::Retired { .. } => Phase::Discovering,
            SlaacState6::Tentative { .. } => Phase::CandidateDad,
            SlaacState6::CandidatePreferred(_) if active => Phase::Preferred,
            SlaacState6::CandidateDeprecated(_) if active => Phase::Deprecated,
            SlaacState6::CandidatePreferred(_) | SlaacState6::CandidateDeprecated(_) => {
                Phase::AwaitActivation
            }
            SlaacState6::Duplicate(_) => Phase::Duplicate,
            SlaacState6::ClockExhausted(_) => Phase::ClockExhausted,
        })
    }

    pub(in crate::network_runtime::sockets) fn managed_ipv6_control(
        &mut self,
        caller: Pid,
        action: ManagedIpv6Action,
        output: &mut [u8; DHCP_CONTROL_BYTES],
    ) -> Result<(), Errno> {
        let at = self.policy_controller(caller)?;
        let controller = self.dhcp_controls[at].expect("validated controller");
        let mut grant = controller
            .managed_ipv6
            .filter(|g| g.owner == caller)
            .ok_or(Errno::Permission)?;
        let interface = controller.interface;
        match action {
            ManagedIpv6Action::Start if !grant.requested => {
                self.require_unmanaged_ipv6(interface)?;
                grant.requested = true;
            }
            ManagedIpv6Action::Stop if grant.requested => {
                self.network
                    .withdraw_ipv6_autoconfiguration(interface)
                    .map_err(errno)?;
                grant.requested = false;
            }
            _ => {}
        }
        let phase = if grant.requested {
            self.managed_phase(interface).map_err(errno)?
        } else {
            ManagedIpv6Phase::Stopped
        };
        self.dhcp_controls[at]
            .as_mut()
            .expect("validated controller")
            .managed_ipv6 = Some(grant);
        output.fill(0);
        for (word, value) in output.chunks_exact_mut(8).zip([
            1,
            DHCP_CONTROL_BYTES as u64,
            (interface.slot + 1) as u64,
            self.now_ms,
            phase as u64,
        ]) {
            word.copy_from_slice(&value.to_le_bytes());
        }
        Ok(())
    }

    pub(in crate::network_runtime::sockets) fn forget_managed_ipv6(&mut self, pid: Pid) {
        for controller in self.dhcp_controls.iter_mut().flatten() {
            if let Some(grant) = controller.managed_ipv6.filter(|g| g.owner == pid) {
                controller.managed_ipv6 = None;
                if grant.requested {
                    match self
                        .network
                        .withdraw_ipv6_autoconfiguration(controller.interface)
                    {
                        Ok(()) | Err(Error::StaleInterface) => {}
                        Err(error) => panic!("managed control address changed: {error:?}"),
                    }
                }
            }
        }
    }
}
