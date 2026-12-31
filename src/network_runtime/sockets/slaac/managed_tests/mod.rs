use super::*;
use crate::network::{dhcp::Config, ipv6::ra::RouterDiscovery6};
use crate::network_runtime::sockets::{ManagedIpv6Phase as Phase, ManagedIpv6Step as Step};
use crate::user_runtime::sockets::ManagedIpv6Action as Action;
use core::{assert, assert_eq, matches};

impl Host {
    fn managed() -> Self {
        let mut h = Host::new();
        h.service
            .authorize_dhcp(&mut h.r, h.caller, h.i, Config::bounded(1))
            .unwrap();
        h.service.authorize_dhcp_policy(&mut h.r, h.caller).unwrap();
        let iid = 17u64.to_be_bytes();
        assert_eq!(
            h.service.grant_ipv6_for_test(h.caller, h.owner, h.i, iid),
            Err(Errno::Busy)
        );
        h.service.set_ipv6_router_discovery(h.i, false).unwrap();
        h.service
            .grant_ipv6_for_test(h.caller, h.owner, h.i, iid)
            .unwrap();
        let observer = spawn(&mut h.r, 100_000).pid;
        h.service
            .authorize_query(&mut h.r, observer, [h.i])
            .unwrap();
        h.service
            .authorize_ipv6_query(&mut h.r, observer, h.i)
            .unwrap();
        h.observer = observer;
        h
    }
    fn snapshot(&mut self) -> [u8; 1024] {
        let mut b = [0; 1024];
        self.service.query_ipv6(self.observer, 1, &mut b).unwrap();
        b
    }
    fn drive(&mut self, src: &mut seed::Service<Words>) -> Result<Step, Failure> {
        self.service.poll_managed_ipv6(
            &mut self.r,
            self.owner,
            self.i,
            SeedReader {
                identity: src.identity(),
                descriptor: src.descriptor(),
                read: |obj, output: &mut [u8]| entropy::read(src, obj, output),
            },
        )
    }
    fn action(&mut self, action: Action, expected: Phase) {
        let mut b = [0xa5; 256];
        self.service
            .control_managed_ipv6(self.caller, action, &mut b)
            .unwrap();
        assert_eq!(
            u64::from_le_bytes(b[32..40].try_into().unwrap()),
            expected as u64,
            "IPV6_MANAGER_PHASE {action:?} {expected:?}"
        );
    }
    fn assert_withdrawn(&mut self) {
        assert_eq!(
            self.service.ipv6_router_discovery(self.i),
            Ok(RouterDiscovery6::Disabled),
            "IPV6_MANAGER_ROUTER_REVOKE"
        );
        let b = self.snapshot();
        assert_eq!(b[35], 0, "IPV6_MANAGER_POLICY_REVOKE");
        assert_eq!(&b[160..224], &[0; 64]);
    }
    fn no_egress(&mut self) {
        let result = self.service.transmit_owned(
            &mut self.r,
            self.owner,
            self.i,
            &mut credit(),
            |_| -> TransmitStatus<()> { panic!("IPV6_MANAGER_REVOKED_FRAME") },
        );
        assert_eq!(result.unwrap_err(), WireError::Network(Error::WouldBlock));
    }
}

#[test]
fn managed_exit_before_flush_retires_queued_probe_before_drain() {
    let mut h = Host::managed();
    let mut src = source(ready(30_001), true);
    h.action(Action::Start, Phase::ControlDad);
    h.drive(&mut src).unwrap();
    assert_eq!(
        h.drive(&mut src),
        Ok(Step::ControlDad(AddressState6::ProbeQueued))
    );
    h.r.exit(h.caller, crate::user_runtime::Exit::Code(79))
        .unwrap();
    let before = h.r.io_totals();
    let result = h.drive(&mut src);
    h.no_egress();
    assert_eq!(result, Ok(Step::Idle), "IPV6_MANAGER_DEFERRED_EXIT");
    assert_eq!(h.r.io_totals(), before);
    h.assert_withdrawn();
    assert_eq!(
        h.service
            .control_managed_ipv6(h.caller, Action::Start, &mut [0; 256]),
        Err(Errno::Permission)
    );
    h.service.forget(h.caller);
    h.assert_withdrawn();
}

#[test]
fn managed_worker_requires_intent_owner_and_paid_samples_before_discovery() {
    let mut h = Host::managed();
    let mut src = source(ready(30_001), true);
    h.action(Action::Status, Phase::Stopped);
    assert_eq!(h.drive(&mut src), Ok(Step::Idle));
    h.action(Action::Start, Phase::ControlDad);
    let (_, mut other, foreign, _) = fixture(10_000);
    core::mem::swap(&mut h.r, &mut other);
    let original = h.owner;
    h.owner = foreign;
    assert_eq!(
        h.drive(&mut src),
        Err(Failure::Owner(ServiceIoError::StaleOwner)),
        "IPV6_MANAGER_FOREIGN_RUNTIME"
    );
    core::mem::swap(&mut h.r, &mut other);
    assert_eq!(
        h.drive(&mut src),
        Err(Failure::Owner(ServiceIoError::StaleOwner))
    );
    h.owner = h.r.io_owner(h.observer).unwrap();
    assert_eq!(
        h.drive(&mut src),
        Err(Failure::Owner(ServiceIoError::StaleOwner)),
        "IPV6_MANAGER_WORKER_TASK"
    );
    h.owner = original;
    assert_eq!(src.stats().words, 0);
    let before = h.r.io_totals();
    assert!(matches!(
        h.drive(&mut src),
        Ok(Step::NeighborTimers(Report {
            outcome: Outcome::Installed { .. },
            charged: 176,
            completed: 56,
            reads: 1
        }))
    ));
    assert_eq!(h.r.io_totals(), (before.0 + 176, before.1 + 56));
    assert_eq!(
        h.drive(&mut src),
        Ok(Step::ControlDad(AddressState6::ProbeQueued))
    );
    h.action(Action::Stop, Phase::Stopped);
    h.no_egress();
    h.action(Action::Start, Phase::ControlDad);
    assert_eq!(
        h.drive(&mut src),
        Ok(Step::ControlDad(AddressState6::ProbeQueued))
    );
    h.accept(LINK);
    assert_eq!(
        h.drive(&mut src),
        Ok(Step::ControlDad(AddressState6::Waiting { until: 1000 }))
    );
    h.service.advance(1000).unwrap();
    let mut unapproved = source(ready(30_001), false);
    let before = h.r.io_totals();
    assert!(
        matches!(
            h.drive(&mut unapproved),
            Ok(Step::Policy(Report {
                outcome: Outcome::Failed { .. },
                charged: 176,
                completed: 0,
                reads: 1
            }))
        ),
        "IPV6_MANAGER_ENTROPY"
    );
    assert_eq!(h.r.io_totals(), (before.0 + 176, before.1));
    h.action(Action::Status, Phase::AwaitPolicy);
    h.assert_withdrawn();
    h.no_egress();
    assert!(matches!(
        h.drive(&mut src),
        Ok(Step::Policy(Report {
            outcome: Outcome::SlaacStarted {
                initial_delay_ms: 0
            },
            charged: 176,
            completed: 56,
            reads: 1
        }))
    ));
    h.action(Action::Start, Phase::Discovering);
    assert!(matches!(
        h.drive(&mut src),
        Ok(Step::Maintaining {
            discovery: Report {
                outcome: Outcome::Solicitation(_),
                reads: 1,
                ..
            },
            ..
        })
    ));
    h.service.advance(2100).unwrap();
    h.drive(&mut src).unwrap();
    h.action(Action::Stop, Phase::Stopped);
    h.no_egress();
    h.assert_withdrawn();
    assert_eq!(h.drive(&mut src), Ok(Step::Idle));
}

#[test]
fn managed_activation_link_reset_and_exit_revoke_the_actual_data_epoch() {
    let mut h = Host::managed();
    let mut src = source(ready(30_001), true);
    h.action(Action::Start, Phase::ControlDad);
    h.drive(&mut src).unwrap();
    for cycle in 0..2 {
        let now = cycle * 11_000;
        h.service.advance(now).unwrap();
        assert_eq!(
            h.drive(&mut src),
            Ok(Step::ControlDad(AddressState6::ProbeQueued))
        );
        h.accept(LINK);
        h.drive(&mut src).unwrap();
        h.service.advance(now + 1000).unwrap();
        assert!(matches!(h.drive(&mut src), Ok(Step::Policy(_))));
        h.advertise();
        h.action(Action::Status, Phase::CandidateDad);
        h.drive(&mut src).unwrap();
        h.accept(GLOBAL);
        h.drive(&mut src).unwrap();
        h.service.advance(now + 2000).unwrap();
        assert!(
            matches!(
                h.drive(&mut src),
                Ok(Step::Maintaining {
                    progress: Progress {
                        data: DataUse::Activated,
                        ..
                    },
                    ..
                })
            ),
            "IPV6_MANAGER_ACTIVATED"
        );
        h.action(Action::Start, Phase::Preferred);
        let b = h.snapshot();
        assert_eq!(
            u64::from_le_bytes(b[176..184].try_into().unwrap()),
            cycle + 1
        );
        let socket = h.service.open_udp6(h.caller, udp(4000)).unwrap();
        h.service.advance(now + 9000).unwrap();
        h.action(Action::Status, Phase::Deprecated);
        assert_eq!(h.service.open_udp6(h.caller, udp(4001)), Err(Errno::Io));
        if cycle == 0 {
            h.service.set_link(h.i, false).unwrap();
            h.action(Action::Status, Phase::LinkDown);
            assert_eq!(h.drive(&mut src), Ok(Step::LinkDown));
            h.assert_withdrawn();
            h.service.set_link(h.i, true).unwrap();
            h.action(Action::Status, Phase::ControlDad);
        } else {
            h.service.forget(h.caller);
            h.assert_withdrawn();
            assert_eq!(
                h.drive(&mut src),
                Ok(Step::Idle),
                "IPV6_MANAGER_WORKER_REVOKED"
            );
        }
        assert_eq!(h.service.send(socket, b"expired"), Err(Errno::BadHandle));
        h.service.close(socket);
    }
}
