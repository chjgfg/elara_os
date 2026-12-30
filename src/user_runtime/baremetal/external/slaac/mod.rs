//! Private prefix-lifetime probe, sharing the existing NIC, worker and ERS1.
use super::{machine, Processes};
use crate::{
    network::{
        egress::{ControlOrigin, Origin},
        AddressState6, Error, InterfaceId,
    },
    network_runtime::{
        sockets::{
            nud_entropy::{Outcome, SeedReader},
            slaac::{Failure, Intent, Progress},
            OwnedTransmit, Service, WireCharge, WireControl,
        },
        Transmit,
    },
    user_runtime::IoOwner,
};
use core::{assert_eq, format_args, matches, panic};

#[derive(Default)]
pub(super) struct Probe {
    enabled: bool,
    retry_at: u64,
    previous: Option<Progress>,
}
impl Probe {
    pub(super) fn new() -> Self {
        Self::default()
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
        let ms = now.checked_mul(10).unwrap();
        if !self.enabled {
            // Install before the first RS so its PIO is eligible.
            if service.ipv6_address(interface).unwrap().state != AddressState6::Preferred {
                return true;
            }
            if now < self.retry_at {
                return false;
            }
            let identity = entropy.identity();
            let report = service.start_ipv6_slaac(
                runtime,
                owner,
                interface,
                17u64.to_be_bytes(),
                SeedReader {
                    identity,
                    descriptor: entropy.descriptor(),
                    read: |object, output: &mut [u8]| entropy.read(object, output),
                },
            );
            match report.outcome {
                Outcome::SlaacStarted { initial_delay_ms } => {
                    self.enabled = true;
                    machine::print(format_args!("SLAAC_START now_ms={} delay_ms={} charged={} completed={} reads={} instance={} generation={} object={}\n",ms,initial_delay_ms,report.charged,report.completed,report.reads,identity.instance,identity.generation,identity.object));
                }
                other => {
                    self.retry_at = now.checked_add(100).expect("SLAAC retry clock");
                    machine::print(format_args!(
                        "SLAAC_DEFERRED outcome={:?} charged={} completed={} reads={}\n",
                        other, report.charged, report.completed, report.reads
                    ));
                    return false;
                }
            }
        }
        match service.poll_ipv6_slaac(runtime, owner, interface, Intent::ActivatePreferred) {
            Ok(progress) => {
                if self.previous != Some(progress) {
                    self.previous = Some(progress);
                    machine::print(format_args!(
                        "SLAAC_STATE now_ms={} data={:?} state={:?}\n",
                        ms, progress.data, progress.candidate.state
                    ));
                }
            }
            // Retry without starting a wait or blocking the original drain.
            Err(Failure::Network(Error::TransmitFull | Error::Filtered)) => {}
            Err(other) => panic!("SLAAC_POLL {other:?}"),
        }
        true
    }
}

pub(super) fn check_transmit<E>(
    sent: &OwnedTransmit<E>,
    worker: IoOwner,
    now: u64,
    service: &Service<'_>,
    interface: InterfaceId,
) {
    let Transmit::Accepted { charged, .. } = &sent.outcome else {
        return;
    };
    let ms = now.checked_mul(10).unwrap();
    if matches!(
        sent.egress.origin,
        Origin::Control(ControlOrigin::Icmp6 { kind: 133 })
    ) {
        machine::print(format_args!(
            "SLAAC_RS_ROUTES now_ms={} snapshot={:?}\n",
            ms,
            service.ipv6_router_discovery(interface).unwrap()
        ));
    }
    if matches!(
        sent.egress.origin,
        Origin::Control(ControlOrigin::Icmp6 { kind: 135 })
    ) && sent.egress.wire_bytes == 78
    {
        assert_eq!(
            sent.attribution,
            WireCharge::Control {
                reason: WireControl::Protocol(ControlOrigin::Icmp6 { kind: 135 }),
                owner: worker
            }
        );
        assert_eq!(*charged, 78);
        machine::print(format_args!(
            "SLAAC_DAD_ACCEPTED now_ms={} charged={} worker={:?}\n",
            ms, charged, worker
        ));
    }
    if let Origin::Echo6 { binding, .. } = sent.egress.origin {
        machine::print(format_args!(
            "SLAAC_ECHO now_ms={} source={:?} generation={}\n",
            ms,
            binding.local(),
            binding.address_id().generation()
        ));
    }
}
