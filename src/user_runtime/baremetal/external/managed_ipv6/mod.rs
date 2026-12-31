//! Private netd profile. Only the user Start request enables the worker.
use super::{machine, Processes};
use crate::{
    network::{
        egress::{ControlOrigin, Origin},
        ipv6::ra::RouterDiscovery6,
        InterfaceId, Ipv6, Ipv6Config, Network,
    },
    network_runtime::{
        sockets::{
            nud_entropy::{Outcome, SeedReader},
            slaac::Failure,
            ManagedIpv6Step as Step, OwnedTransmit, Service, WireCharge, WireControl,
        },
        Transmit,
    },
    user_runtime::{
        sockets::{ManagedIpv6Action, SocketServices},
        Errno, IoOwner, Pid,
    },
};
use core::{assert_eq, format_args, matches};

pub(super) fn configure(network: &mut Network, interface: InterfaceId) {
    let link = Ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    network
        .configure_ipv6(interface, Ipv6Config::new(link, 64, None).unwrap(), 0, 0)
        .unwrap();
}

#[derive(Default)]
pub(super) struct Driver {
    previous: Option<Result<Step, Failure>>,
    retry_at: u64,
    owner: Option<Pid>,
}
impl Driver {
    pub(super) fn bound(
        &mut self,
        service: &mut Service<'_>,
        interface: InterfaceId,
        pid: Pid,
        generation: u64,
    ) {
        self.finished(service, interface);
        let enabled = !cfg!(feature = "network-netd-ipv6-denied-control");
        let mut status = [0xa5; 256];
        let result = service.control_managed_ipv6(pid, ManagedIpv6Action::Status, &mut status);
        if enabled {
            assert_eq!(result, Ok(()));
            assert_eq!(&status[32..], &[0; 224]);
        } else {
            assert_eq!(result, Err(Errno::Permission));
            assert_eq!(status, [0xa5; 256]);
        }
        assert_eq!(
            service.query_ipv6(pid, 1, &mut [0; 1024]),
            Err(Errno::Permission)
        );
        self.owner = Some(pid);
        self.previous = None;
        self.retry_at = 0;
        machine::print(format_args!(
            "NETD_IPV6_GRANT pid={} generation={} enabled={} query=false\n",
            pid.raw(),
            generation,
            enabled
        ));
    }
    pub(super) fn finished(&self, service: &mut Service<'_>, interface: InterfaceId) {
        assert_eq!(
            service.ipv6_router_discovery(interface),
            Ok(RouterDiscovery6::Disabled)
        );
        if let Some(old) = self.owner {
            assert_eq!(
                service.control_managed_ipv6(old, ManagedIpv6Action::Status, &mut [0; 256]),
                Err(Errno::Permission)
            );
            machine::print(format_args!(
                "NETD_IPV6_REVOKED pid={} router=disabled\n",
                old.raw()
            ));
        }
    }
    pub(super) fn poll(
        &mut self,
        service: &mut Service<'_>,
        runtime: &mut Processes,
        worker: IoOwner,
        interface: InterfaceId,
        entropy: &mut super::super::platform_entropy::Platform,
    ) {
        let now = runtime.now();
        if now < self.retry_at {
            return;
        }
        let result = service.poll_managed_ipv6(
            runtime,
            worker,
            interface,
            SeedReader {
                identity: entropy.identity(),
                descriptor: entropy.descriptor(),
                read: |obj, bytes: &mut [u8]| entropy.read(obj, bytes),
            },
        );
        if self.previous != Some(result) {
            self.previous = Some(result);
            machine::print(format_args!(
                "NETD_IPV6_STEP tick={} result={:?}\n",
                now, result
            ));
        }
        // Do not spin on unapproved entropy, and never block DHCP or TX drain.
        if match result {
            Ok(Step::NeighborTimers(r)) => !matches!(r.outcome, Outcome::Installed { .. }),
            Ok(Step::Policy(r)) => !matches!(r.outcome, Outcome::SlaacStarted { .. }),
            Ok(Step::Maintaining { discovery: r, .. }) => {
                !matches!(r.outcome, Outcome::Solicitation(_))
            }
            Err(_) => true,
            _ => false,
        } {
            self.retry_at = now.saturating_add(100);
        }
    }
}

pub(super) fn check_tx<E>(sent: &OwnedTransmit<E>, owner: IoOwner, tick: u64) {
    if let Origin::Control(reason @ ControlOrigin::Icmp6 { kind }) = sent.egress.origin {
        assert_eq!(
            sent.attribution,
            WireCharge::Control {
                reason: WireControl::Protocol(reason),
                owner
            }
        );
        if let Transmit::Accepted { charged, .. } = &sent.outcome {
            assert_eq!(*charged, sent.egress.wire_bytes as u64);
            machine::print(format_args!(
                "NETD_IPV6_TX kind={} tick={} charged={} worker={:?}\n",
                kind, tick, charged, owner
            ));
        }
    }
}
