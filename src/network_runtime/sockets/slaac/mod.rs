//! Privileged autonomous address maintenance on the Service's original clock.
//! Discovery, installing a candidate and activating its data epoch are separate.
use super::{
    nud_entropy::{Outcome, Report, SeedReader},
    Backend, Error, InterfaceId, IoOwner, Runtime, Service,
};
use crate::{
    network::{
        ipv6::{
            addressing::{SlaacPolicy6, SlaacProgress6, SlaacState6},
            ra::RouterDiscovery6,
            rs,
        },
        DAD_WAIT_MS,
    },
    user_runtime::{IoResult, ServiceIoError},
};
use core::matches;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Intent {
    CandidateOnly,
    ActivatePreferred,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataUse {
    Inactive,
    Activated,
    Retained,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    pub candidate: SlaacProgress6,
    pub data: DataUse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Owner(ServiceIoError),
    Network(Error),
}
impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Network(error)
    }
}

impl Service<'_> {
    /// One approved jitter draw per policy installation. The kernel supplies
    /// the IID; neither the seed word nor a hardware address is used as IID.
    pub fn start_ipv6_slaac<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
        R,
    >(
        &mut self,
        runtime: &mut Runtime<B, F, V, M, C>,
        owner: IoOwner,
        interface: InterfaceId,
        identifier: [u8; 8],
        source: SeedReader<R>,
    ) -> Report
    where
        R: FnMut(u64, &mut [u8]) -> IoResult,
    {
        if let Err(error) = runtime.validate_io_owner(owner) {
            return Report::new(Outcome::Denied(error));
        }
        let ready = || -> Result<(), Error> {
            let control = self.network.ipv6_address(interface)?;
            if identifier == [0; 8]
                || !control.address.link_local()
                || matches!(
                    self.network.ipv6_router_discovery(interface)?,
                    RouterDiscovery6::Disabled
                )
            {
                return Err(Error::InvalidConfig);
            }
            if self.network.ipv6_slaac(interface)?.state != SlaacState6::Disabled {
                return Err(Error::TransportInUse);
            }
            self.network
                .select_ipv6_source(interface, control.address)?;
            Ok(())
        };
        if let Err(error) = ready() {
            return Report::new(Outcome::Network(error));
        }
        Self::draw(runtime, owner, source, |word| {
            Some(self.install_slaac_sample(interface, identifier, word))
        })
    }

    pub(super) fn install_slaac_sample(
        &mut self,
        interface: InterfaceId,
        identifier: [u8; 8],
        word: u64,
    ) -> Outcome {
        let initial_delay_ms = rs::scale(word, DAD_WAIT_MS);
        let policy = SlaacPolicy6::CandidateOnly {
            identifier,
            initial_delay_ms,
        };
        match self.network.set_ipv6_slaac(interface, policy, self.now_ms) {
            Ok(_) => Outcome::SlaacStarted { initial_delay_ms },
            Err(error) => Outcome::Network(error),
        }
    }

    /// Never make activation follow a replacement without explicit intent.
    /// Already active deprecated addresses remain bound, not newly selected.
    pub fn poll_ipv6_slaac<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &mut self,
        runtime: &Runtime<B, F, V, M, C>,
        owner: IoOwner,
        interface: InterfaceId,
        intent: Intent,
    ) -> Result<Progress, Failure> {
        runtime.validate_io_owner(owner).map_err(Failure::Owner)?;
        let candidate = self.network.poll_ipv6_slaac(interface, self.now_ms)?;
        let active = self.network.ipv6_address_table(interface)?[1].is_some_and(|row| row.active);
        let data = match (active, intent, candidate.state) {
            (true, _, _) => DataUse::Retained,
            (false, Intent::ActivatePreferred, SlaacState6::CandidatePreferred(c)) => {
                self.network
                    .activate_ipv6_slaac(interface, c.id, self.now_ms)?;
                DataUse::Activated
            }
            _ => DataUse::Inactive,
        };
        Ok(Progress { candidate, data })
    }

    pub fn stop_ipv6_slaac(&mut self, interface: InterfaceId) -> Result<SlaacProgress6, Error> {
        self.network
            .set_ipv6_slaac(interface, SlaacPolicy6::Disabled, self.now_ms)
    }
}
