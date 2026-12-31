//! One bounded step on the existing worker. No alternate clock, source or
//! principal. A failed draw cannot leave router discovery half-enabled.
use super::*;
use crate::network::ipv6::nud::{Mode, Parameters, SamplingStatus};
use crate::network_runtime::sockets::{
    nud_entropy::{Outcome, Report, Request, SeedReader},
    slaac::{Failure, Intent, Progress},
};
use crate::user_runtime::{IoResult, ProcessState, ServiceIoError};
use core::matches;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagedIpv6Step {
    Idle,
    LinkDown,
    NeighborTimers(Report),
    ControlDad(AddressState6),
    Policy(Report),
    Maintaining {
        progress: Progress,
        discovery: Report,
    },
}

impl Service<'_> {
    fn managed_grant(&self, interface: InterfaceId) -> Option<Grant> {
        self.dhcp_controls
            .iter()
            .flatten()
            .find(|c| c.interface == interface)
            .and_then(|c| c.managed_ipv6)
            .filter(|g| g.requested)
    }

    pub(in crate::network_runtime::sockets) fn reset_managed_link(
        &mut self,
        interface: InterfaceId,
    ) -> Result<(), Error> {
        if self.managed_grant(interface).is_some() {
            self.network.withdraw_ipv6_autoconfiguration(interface)?;
        }
        Ok(())
    }

    /// Must precede NIC maintenance and drain, even during entropy backoff.
    /// The manager's original TaskKey proves the Runtime before a missing
    /// owner can be treated as exit. Executing is not an exit proof.
    pub fn prepare_managed_ipv6<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &mut self,
        runtime: &Runtime<B, F, V, M, C>,
        worker: IoOwner,
        interface: InterfaceId,
    ) -> Result<(), Failure> {
        let Some(grant) = self.managed_grant(interface) else {
            return Ok(());
        };
        runtime.validate_io_owner(worker).map_err(Failure::Owner)?;
        if worker.task() != grant.worker {
            return Err(Failure::Owner(ServiceIoError::StaleOwner));
        }
        if runtime.io_owner(grant.owner).is_err() {
            if !matches!(
                runtime.state(grant.owner),
                Ok(ProcessState::Zombie { .. }) | Err(crate::user_runtime::Error::Stale)
            ) {
                return Err(Failure::Owner(ServiceIoError::StaleOwner));
            }
            self.forget_managed_ipv6(grant.owner);
        }
        Ok(())
    }

    pub fn poll_managed_ipv6<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
        R,
    >(
        &mut self,
        runtime: &mut Runtime<B, F, V, M, C>,
        worker: IoOwner,
        interface: InterfaceId,
        source: SeedReader<R>,
    ) -> Result<ManagedIpv6Step, Failure>
    where
        R: FnMut(u64, &mut [u8]) -> IoResult,
    {
        use ManagedIpv6Step as Step;
        let up = self.network.interface_snapshot(interface)?.up;
        self.prepare_managed_ipv6(runtime, worker, interface)?;
        let Some(grant) = self.managed_grant(interface) else {
            return Ok(Step::Idle);
        };
        if !up {
            return Ok(Step::LinkDown);
        }
        match self.ipv6_neighbor_timers(interface)? {
            Mode::ResolutionOnly => {
                let enable = Request::Enable(Parameters::new(30_000, 1000)?);
                return Ok(Step::NeighborTimers(self.sample_ipv6_neighbor_timers(
                    runtime, worker, interface, enable, source,
                )));
            }
            Mode::Detect(timers) => match timers.sampling_status(self.now_ms)? {
                SamplingStatus::Required { .. } => {
                    return Ok(Step::NeighborTimers(self.sample_ipv6_neighbor_timers(
                        runtime,
                        worker,
                        interface,
                        Request::Refresh,
                        source,
                    )));
                }
                SamplingStatus::CallerProvided => return Err(Error::InvalidConfig.into()),
                SamplingStatus::Sampled { .. } => {}
            },
        }
        let dad = self.poll_ipv6_dad(interface)?.state;
        if dad != AddressState6::Preferred {
            return Ok(Step::ControlDad(dad));
        }
        if self.network.ipv6_slaac(interface)?.state == SlaacState6::Disabled {
            if self.ipv6_router_discovery(interface)? != RouterDiscovery6::Disabled {
                return Err(Error::TransportInUse.into());
            }
            // Draw before changing either policy. No packet processing can
            // interleave with the two commits under exclusive Service access.
            let report = Self::draw(runtime, worker, source, |word| {
                if let Err(error) = self.set_ipv6_router_discovery(interface, true) {
                    return Some(Outcome::Network(error));
                }
                let outcome = self.install_slaac_sample(interface, grant.identifier, word);
                if !matches!(outcome, Outcome::SlaacStarted { .. }) {
                    self.network
                        .withdraw_ipv6_autoconfiguration(interface)
                        .expect("live interface");
                }
                Some(outcome)
            });
            return Ok(Step::Policy(report));
        }
        let progress =
            self.poll_ipv6_slaac(runtime, worker, interface, Intent::ActivatePreferred)?;
        let discovery = self.poll_ipv6_router_discovery(runtime, worker, interface, source);
        Ok(Step::Maintaining {
            progress,
            discovery,
        })
    }
}
