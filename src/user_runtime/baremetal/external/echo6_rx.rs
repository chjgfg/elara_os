//! Acceptance assertions around the original observed-ingress admission.
use super::{machine, Processes};
use crate::{
    network::{ingress::Echo6Skip, Budget, InterfaceId, PacketError},
    network_runtime::{
        sockets::{Echo6RxControl, RxAttribution, Service, WireCharge},
        Ingest, OpenError,
    },
    user_runtime::{Exit, IoOwner, Pid, ServiceIo},
};
use core::{assert, assert_eq, assert_ne, format_args, matches, panic};

pub(super) struct Probe {
    object: u64,
    seen: u32,
    injected: bool,
    waited: bool,
    retried: bool,
    waiting: Option<(usize, u64)>,
    orphan: Option<Pid>,
    reaped: bool,
}
fn hash(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ *b as u64).wrapping_mul(0x100_0000_01b3)
    })
}
impl Probe {
    pub(super) fn new() -> Self {
        Self {
            object: 0,
            seen: 0,
            injected: false,
            waited: false,
            retried: false,
            waiting: None,
            orphan: None,
            reaped: false,
        }
    }
    pub(super) fn transmitted(&mut self, charge: WireCharge) {
        if let WireCharge::Creator { object, .. } | WireCharge::Inherited { object, .. } = charge {
            self.object = object;
        }
    }
    pub(super) fn reap(&mut self, runtime: &mut Processes) {
        if let Some(pid) = self.orphan {
            if let Ok(exit) = runtime.reap_root(pid) {
                assert_eq!(exit, Exit::Code(83), "ECHO6_RX_ORPHAN_EXIT");
                self.orphan = None;
                self.reaped = true;
                machine::print(format_args!(
                    "ECHO6_RX_REAP exit=83 original_runtime=true\n"
                ));
            }
        }
    }
    pub(super) fn ingest(
        &mut self,
        service: &mut Service<'_>,
        runtime: &mut Processes,
        worker: IoOwner,
        interface: InterfaceId,
        bytes: &[u8],
        budget: &mut Budget,
    ) -> Result<Ingest, OpenError> {
        let case = if matches!(bytes.len(), 94 | 102)
            && bytes[12..14] == [0x86, 0xdd]
            && bytes[14] >> 4 == 6
        {
            let label = u32::from_be_bytes(bytes[14..18].try_into().unwrap()) & 0x000f_ffff;
            if label & !0xff == 0x000e_6000 {
                label as u8
            } else {
                0
            }
        } else {
            0
        };
        let attr = service.rx_attribution(runtime, interface, bytes, worker);
        let expected = if case != 0 {
            assert_eq!(
                bytes.len(),
                if case == 17 { 102 } else { 94 },
                "ECHO6_RX_FRAME_BYTES"
            );
            assert_eq!(
                bytes[20],
                if case == 17 { 60 } else { 58 },
                "ECHO6_RX_NEXT_HEADER"
            );
            let payload = if case == 17 { 70 } else { 62 };
            assert!(bytes[payload..payload + 4] == *b"E6X1", "ECHO6_RX_PAYLOAD");
            let actor = u64::from_le_bytes(bytes[payload + 8..payload + 16].try_into().unwrap());
            let creator = u64::from_le_bytes(bytes[payload + 16..payload + 24].try_into().unwrap());
            if matches!(case, 1..=4 | 6) {
                let pid = runtime.lookup(actor).unwrap();
                let owner = runtime.io_owner(pid).unwrap();
                assert_ne!(owner, worker, "ECHO6_RX_ACTUAL_READER_DISTINCT_WORKER");
                if case == 4 {
                    assert!(
                        runtime.lookup(creator).is_err(),
                        "ECHO6_RX_CREATOR_REALLY_EXITED"
                    );
                    self.orphan = Some(pid);
                }
                match attr {
                    RxAttribution::Echo6 {
                        object,
                        owner: predicted,
                        inherited,
                        ..
                    } => {
                        assert_eq!(object, self.object, "ECHO6_RX_ORIGINAL_OBJECT");
                        assert_eq!(predicted, owner, "ECHO6_RX_PREVIEW_READER");
                        assert_eq!(inherited, matches!(case, 3 | 4), "ECHO6_RX_INHERITANCE");
                    }
                    other => panic!("ECHO6_RX_EXPECTED_SOCKET {case} {other:?}"),
                }
                owner
            } else if case == 17 {
                // NotEcho intentionally retains the original other-transport dispatch.
                // No extension parser or fabricated Echo6 reason is introduced here.
                assert!(
                    matches!(attr, RxAttribution::Control { owner, candidate: None } if owner == worker),
                    "ECHO6_RX_EXTENSION_ORIGINAL_WORKER"
                );
                worker
            } else {
                match attr {
                    RxAttribution::Echo6Control { owner, reason } => {
                        assert_eq!(owner, worker, "ECHO6_RX_CONTROL_WORKER");
                        match case {
                            5 => assert_eq!(reason, Echo6RxControl::NoReadRight),
                            11..=13 | 20 => assert_eq!(reason, Echo6RxControl::ReplyMismatch),
                            21 => assert_eq!(reason, Echo6RxControl::NotWaiting),
                            22 => assert_eq!(reason, Echo6RxControl::MissingDescription),
                            14 => {
                                assert_eq!(reason, Echo6RxControl::Transport(Echo6Skip::NotReply))
                            }
                            15 => assert_eq!(
                                reason,
                                Echo6RxControl::Transport(Echo6Skip::Packet(PacketError::Icmp))
                            ),
                            16 => assert_eq!(
                                reason,
                                Echo6RxControl::Transport(Echo6Skip::Packet(PacketError::Checksum))
                            ),
                            18 => {
                                assert_eq!(reason, Echo6RxControl::Transport(Echo6Skip::NotLocal))
                            }
                            19 => {
                                assert_eq!(reason, Echo6RxControl::Transport(Echo6Skip::Filtered))
                            }
                            _ => panic!("ECHO6_RX_UNKNOWN_CASE {case}"),
                        }
                    }
                    other => panic!("ECHO6_RX_EXPECTED_CONTROL {case} {other:?}"),
                }
                worker
            }
        } else {
            worker
        };
        if case == 1 && !self.injected {
            self.injected = true;
            let mut reservation =
                (crate::user_runtime::EXEC_SET_BYTES as u64).next_power_of_two() / 2;
            while reservation != 0 {
                match runtime.service_io(expected, reservation, || ((), 0)) {
                    ServiceIo::Complete { .. } | ServiceIo::Wait { .. } => {}
                    other => panic!("ECHO6_RX_DRAIN {other:?}"),
                }
                reservation /= 2;
            }
            self.waiting = Some((bytes.len(), hash(bytes)));
        }
        if let Some(frame) = self.waiting {
            assert_eq!(
                (bytes.len(), hash(bytes)),
                frame,
                "ECHO6_RX_WAIT_FRAME_PRESERVED"
            );
        }
        let before = (budget.remaining(), runtime.io_totals());
        let state = if case == 1 {
            Some(service.echo6_rx_state_for_probe(self.object).unwrap())
        } else {
            None
        };
        let mut charged = None;
        let result = service.ingest_observed(
            runtime,
            worker,
            interface,
            bytes,
            budget,
            |owner, count| {
                assert!(
                    charged.replace((owner, count)).is_none(),
                    "ECHO6_RX_CALLBACK_ONCE"
                );
            },
        )?;
        match &result {
            Ingest::Wait { .. } => {
                assert!(charged.is_none(), "ECHO6_RX_WAIT_NO_CHARGE");
                assert_eq!(
                    before,
                    (budget.remaining(), runtime.io_totals()),
                    "ECHO6_RX_WAIT_BUDGET_RUNTIME"
                );
                if case == 1 {
                    assert_eq!(
                        state,
                        Some(service.echo6_rx_state_for_probe(self.object).unwrap()),
                        "ECHO6_RX_WAIT_STATE"
                    );
                    if !self.waited {
                        machine::print(format_args!("ECHO6_RX_WAIT case=1 bytes={} hash={:016x} frame=true state=true budget=true totals=true callback=0 consume=0\n", bytes.len(), hash(bytes)));
                    }
                    self.waited = true;
                }
            }
            Ingest::Processed { .. } => {
                if case != 0 {
                    assert_eq!(
                        charged,
                        Some((expected, bytes.len() as u64)),
                        "ECHO6_RX_ACTUAL_CALLBACK_OWNER_AND_FULL_WIRE"
                    );
                    assert_eq!(self.seen & (1u32 << case), 0, "ECHO6_RX_ONE_CONSUME");
                    self.seen |= 1u32 << case;
                    if case == 1 {
                        assert!(
                            self.waited && self.waiting.take().is_some(),
                            "ECHO6_RX_REAL_WAIT_BEFORE_RETRY"
                        );
                        self.retried = true;
                    }
                    machine::print(format_args!("ECHO6_RX_CHARGE case={} bytes={} hash={:016x} expected={:?} actual={:?} worker={:?} attr={:?} result={:?}\n",case,bytes.len(),hash(bytes),expected,charged.unwrap().0,worker,attr,result));
                }
            }
            other => panic!("ECHO6_RX_INGEST {other:?}"),
        }
        Ok(result)
    }
    pub(super) fn done(&self) {
        let expected = (1u32..=6)
            .chain(11..=22)
            .fold(0u32, |mask, n| mask | (1u32 << n));
        assert_eq!(self.seen, expected, "ECHO6_RX_ALL_REAL_FRAMES");
        assert!(
            self.injected && self.waited && self.retried && self.waiting.is_none(),
            "ECHO6_RX_REAL_WAIT_RETRY"
        );
        assert!(
            self.reaped && self.orphan.is_none(),
            "ECHO6_RX_ORPHAN_REAPED"
        );
        machine::print(format_args!(
            "ECHO6_RX_RESULT frames=18 full_wire_min=94 full_wire_max=102 wait_retry=1 inherited=2 orphan_reaped=1\n"
        ));
    }
}

// The test uses the original static-address lifecycle on this original NIC.
pub(super) fn address(last: u8) -> crate::network::Ipv6 {
    crate::network::Ipv6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
pub(super) fn configure(network: &mut crate::network::Network, interface: InterfaceId) {
    use crate::network::{Action, Direction, Ipv6Config, Matcher, Policy, Prefix6, Rule};
    // Deterministic DAD delay belongs solely to this closed acceptance profile.
    network
        .configure_ipv6(
            interface,
            Ipv6Config::new(address(1), 64, None).unwrap(),
            0,
            0,
        )
        .unwrap();
    let mut filter = Policy::new(Action::Allow, Action::Allow);
    filter
        .push(Rule {
            direction: Direction::Ingress,
            matcher: Matcher::Ipv6 {
                source: Some(Prefix6::new(address(4), 128).unwrap()),
                destination: None,
                protocol: Some(58),
                source_port: None,
                destination_port: None,
            },
            action: Action::Drop,
        })
        .unwrap();
    network.set_filter(interface, filter).unwrap();
}
pub(super) fn poll_dad(service: &mut Service<'_>, interface: InterfaceId, now_ms: u64) {
    use crate::network::AddressState6;
    let previous = service.ipv6_address(interface).unwrap().state;
    let progress = service.poll_ipv6_dad(interface).unwrap();
    assert!(
        !matches!(
            progress.state,
            AddressState6::Duplicate | AddressState6::ClockExhausted
        ),
        "ECHO6_RX_DAD_FAILED"
    );
    if previous != progress.state {
        machine::print(format_args!(
            "ECHO6_RX_DAD state={:?} now_ms={}\n",
            progress.state, now_ms
        ));
    }
}
pub(super) fn dad_done(service: &Service<'_>, interface: InterfaceId) {
    assert_eq!(
        service.ipv6_address(interface).unwrap().state,
        crate::network::AddressState6::Preferred,
        "ECHO6_RX_DAD_COMPLETE"
    );
}
