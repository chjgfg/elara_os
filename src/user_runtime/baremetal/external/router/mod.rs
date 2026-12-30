//! Private discovery profile: use the same worker, seed source, clock and NIC.
use super::{machine, Processes};
use crate::{
    network::{egress::ControlOrigin, ipv6::rs::RouterSolicitation6, InterfaceId},
    network_runtime::{
        sockets::{
            nud_entropy::{Outcome, SeedReader},
            OwnedTransmit, Service, WireCharge, WireControl,
        },
        Transmit,
    },
    user_runtime::IoOwner,
};
use core::{assert_eq, format_args};

pub(super) struct Probe {
    previous: Option<RouterSolicitation6>,
    retry_at: u64,
    failures: u64,
}
impl Probe {
    pub(super) fn new() -> Self {
        Self {
            previous: None,
            retry_at: 0,
            failures: 0,
        }
    }
    pub(super) fn poll(
        &mut self,
        service: &mut Service<'_>,
        runtime: &mut Processes,
        owner: IoOwner,
        interface: InterfaceId,
        entropy: &mut super::super::platform_entropy::Platform,
    ) {
        let now = runtime.now();
        if now < self.retry_at {
            return;
        }
        let identity = entropy.identity();
        let report = service.poll_ipv6_router_discovery(
            runtime,
            owner,
            interface,
            SeedReader {
                identity,
                descriptor: entropy.descriptor(),
                read: |object, output: &mut [u8]| entropy.read(object, output),
            },
        );
        match report.outcome {
            Outcome::Solicitation(state) => {
                if self.previous != Some(state) || report.reads != 0 {
                    self.previous = Some(state);
                    machine::print(format_args!("RS_STATE now_ms={} state={:?} charged={} completed={} reads={} instance={} generation={} object={}\n", now.checked_mul(10).unwrap(),state,report.charged,report.completed,report.reads,identity.instance,identity.generation,identity.object));
                }
            }
            other => {
                // Do not block the TX drain, RX of unsolicited RAs, or DAD.
                self.retry_at = now.checked_add(100).expect("RS retry clock");
                self.failures = self.failures.saturating_add(1);
                if self.failures <= 2 {
                    machine::print(format_args!(
                        "RS_DEFERRED outcome={:?} charged={} completed={} reads={}\n",
                        other, report.charged, report.completed, report.reads
                    ));
                }
            }
        }
    }
}

pub(super) fn check_transmit<E>(sent: &OwnedTransmit<E>, owner: IoOwner, now: u64) {
    assert_eq!(
        sent.attribution,
        WireCharge::Control {
            reason: WireControl::Protocol(ControlOrigin::Icmp6 { kind: 133 }),
            owner
        },
        "RS_ORIGINAL_CONTROL"
    );
    assert_eq!(sent.egress.wire_bytes, 70);
    if let Transmit::Accepted { charged, .. } = &sent.outcome {
        assert_eq!(*charged, 70);
        machine::print(format_args!(
            "RS_ACCEPTED now_ms={} charged={} worker={:?}\n",
            now.checked_mul(10).unwrap(),
            charged,
            owner
        ));
    }
}
