//! Explicit NUD acceptance profile on the original worker and Platform instance.
use super::{machine, Processes};
use crate::{
    network::{
        ipv6::nud::{Mode, Parameters},
        InterfaceId, NeighborSnapshot6,
    },
    network_runtime::sockets::{
        nud_entropy::{Outcome, Request, SeedReader},
        Service,
    },
    user_runtime::IoOwner,
};
use core::{assert, format_args, matches};

pub(super) struct Probe {
    enabled: bool,
    retry_at: u64,
    failures: u64,
    previous: Option<NeighborSnapshot6>,
}
impl Probe {
    pub(super) fn new() -> Self {
        Self {
            enabled: false,
            retry_at: 0,
            failures: 0,
            previous: None,
        }
    }
    pub(super) fn poll(
        &mut self,
        service: &mut Service<'_>,
        runtime: &mut Processes,
        owner: IoOwner,
        interface: InterfaceId,
        entropy: &mut super::super::platform_entropy::Platform,
    ) -> bool {
        let now = runtime.now();
        #[cfg(feature = "network-ipv6-nd-learning-probe")]
        let subject = crate::network::Ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 99]);
        #[cfg(not(feature = "network-ipv6-nd-learning-probe"))]
        let subject = super::ping6::address(2);
        let snapshot = service
            .ipv6_neighbor(interface, subject)
            .expect("NUD original neighbor observation");
        if self.previous != Some(snapshot) {
            self.previous = Some(snapshot);
            machine::print(format_args!(
                "NUD_NEIGHBOR now_ms={} snapshot={:?}\n",
                now.checked_mul(10).unwrap(),
                snapshot
            ));
        }
        if now < self.retry_at {
            return self.enabled;
        }
        let request = if self.enabled {
            Request::Refresh
        } else {
            Request::Enable(Parameters::new(30_000, 1000).unwrap())
        };
        let report = service.sample_ipv6_neighbor_timers(
            runtime,
            owner,
            interface,
            request,
            SeedReader {
                identity: entropy.identity(),
                descriptor: entropy.descriptor(),
                read: |object, output: &mut [u8]| entropy.read(object, output),
            },
        );
        match report.outcome {
            Outcome::Installed {
                timers,
                identity,
                virtualized,
            } => {
                assert!(
                    matches!(service.ipv6_neighbor_timers(interface),Ok(Mode::Detect(actual)) if actual==timers),
                    "NUD_SAMPLED_TIMER_INSTALLED"
                );
                self.enabled = true;
                machine::print(format_args!("NUD_TIMERS installed=true reachable_ms={} retransmit_ms=1000 now_ms={} instance={} generation={} object={} virtualized={} charged={} completed={} reads={} original_worker=true\n",
                    timers.reachable_ms(),now.checked_mul(10).unwrap(),identity.instance,identity.generation,identity.object,virtualized,report.charged,report.completed,report.reads));
            }
            Outcome::Current => {}
            outcome => {
                self.failures = self.failures.saturating_add(1);
                if self.failures <= 2 {
                    machine::print(format_args!("NUD_TIMERS installed=false outcome={:?} charged={} completed={} reads={} no_fallback=true\n",outcome,report.charged,report.completed,report.reads));
                }
                // Bounded retry cadence on the original worker; no busy source
                // loop, hidden timer, alternate source or mode downgrade.
                self.retry_at = now.checked_add(100).expect("NUD retry clock");
            }
        }
        self.enabled
    }
}
