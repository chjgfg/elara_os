//! Acceptance assertions around the original observed-ingress admission.
use super::{machine, Processes};
use crate::{
    network::{Budget, InterfaceId},
    network_runtime::{
        sockets::{EchoRxControl, RxAttribution, Service, WireCharge},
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
                assert_eq!(exit, Exit::Code(83), "ECHO_RX_ORPHAN_EXIT");
                self.orphan = None;
                self.reaped = true;
                machine::print(format_args!("ECHO_RX_REAP exit=83 original_runtime=true\n"));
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
        let case = if bytes.len() == 74
            && bytes[12..14] == [8, 0]
            && bytes[14] == 0x45
            && bytes[23] == 1
            && bytes[18] == 0xe0
        {
            bytes[19]
        } else {
            0
        };
        let attr = service.rx_attribution(runtime, interface, bytes, worker);
        let expected = if case != 0 {
            assert!(bytes[42..46] == *b"ERX1", "ECHO_RX_PAYLOAD");
            let actor = u64::from_le_bytes(bytes[50..58].try_into().unwrap());
            let creator = u64::from_le_bytes(bytes[58..66].try_into().unwrap());
            if matches!(case, 1..=4 | 6) {
                let pid = runtime.lookup(actor).unwrap();
                let owner = runtime.io_owner(pid).unwrap();
                assert_ne!(owner, worker, "ECHO_RX_ACTUAL_READER_DISTINCT_WORKER");
                if case == 4 {
                    assert!(
                        runtime.lookup(creator).is_err(),
                        "ECHO_RX_CREATOR_REALLY_EXITED"
                    );
                    self.orphan = Some(pid);
                }
                match attr {
                    RxAttribution::Echo {
                        object,
                        owner: predicted,
                        inherited,
                        ..
                    } => {
                        assert_eq!(object, self.object, "ECHO_RX_ORIGINAL_OBJECT");
                        assert_eq!(predicted, owner, "ECHO_RX_PREVIEW_READER");
                        assert_eq!(inherited, matches!(case, 3 | 4), "ECHO_RX_INHERITANCE");
                    }
                    other => panic!("ECHO_RX_EXPECTED_SOCKET {case} {other:?}"),
                }
                owner
            } else {
                match attr {
                    RxAttribution::EchoControl { owner, reason } => {
                        assert_eq!(owner, worker, "ECHO_RX_CONTROL_WORKER");
                        match case {
                            5 => assert_eq!(reason, EchoRxControl::NoReadRight),
                            11..=13 | 20 => assert_eq!(reason, EchoRxControl::ReplyMismatch),
                            21 => assert_eq!(reason, EchoRxControl::NotWaiting),
                            22 => assert_eq!(reason, EchoRxControl::MissingDescription),
                            14..=19 => assert!(matches!(
                                reason,
                                EchoRxControl::Transport(_) | EchoRxControl::PreviewError(_)
                            )),
                            _ => panic!("ECHO_RX_UNKNOWN_CASE {case}"),
                        }
                    }
                    other => panic!("ECHO_RX_EXPECTED_CONTROL {case} {other:?}"),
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
                    other => panic!("ECHO_RX_DRAIN {other:?}"),
                }
                reservation /= 2;
            }
            self.waiting = Some((bytes.len(), hash(bytes)));
        }
        if let Some(frame) = self.waiting {
            assert_eq!(
                (bytes.len(), hash(bytes)),
                frame,
                "ECHO_RX_WAIT_FRAME_PRESERVED"
            );
        }
        let before = (budget.remaining(), runtime.io_totals());
        let state = if case == 1 {
            Some(service.echo_rx_state_for_probe(self.object).unwrap())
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
                    "ECHO_RX_CALLBACK_ONCE"
                );
            },
        )?;
        match &result {
            Ingest::Wait { .. } => {
                assert!(charged.is_none(), "ECHO_RX_WAIT_NO_CHARGE");
                assert_eq!(
                    before,
                    (budget.remaining(), runtime.io_totals()),
                    "ECHO_RX_WAIT_BUDGET_RUNTIME"
                );
                if case == 1 {
                    assert_eq!(
                        state,
                        Some(service.echo_rx_state_for_probe(self.object).unwrap()),
                        "ECHO_RX_WAIT_STATE"
                    );
                    if !self.waited {
                        machine::print(format_args!("ECHO_RX_WAIT case=1 bytes={} hash={:016x} frame=true state=true budget=true totals=true callback=0 consume=0\n", bytes.len(), hash(bytes)));
                    }
                    self.waited = true;
                }
            }
            Ingest::Processed { .. } => {
                if case != 0 {
                    assert_eq!(
                        charged,
                        Some((expected, bytes.len() as u64)),
                        "ECHO_RX_ACTUAL_CALLBACK_OWNER_AND_FULL_WIRE"
                    );
                    assert_eq!(self.seen & (1u32 << case), 0, "ECHO_RX_ONE_CONSUME");
                    self.seen |= 1u32 << case;
                    if case == 1 {
                        assert!(
                            self.waited && self.waiting.take().is_some(),
                            "ECHO_RX_REAL_WAIT_BEFORE_RETRY"
                        );
                        self.retried = true;
                    }
                    machine::print(format_args!("ECHO_RX_CHARGE case={} bytes={} hash={:016x} expected={:?} actual={:?} worker={:?} attr={:?} result={:?}\n",case,bytes.len(),hash(bytes),expected,charged.unwrap().0,worker,attr,result));
                }
            }
            other => panic!("ECHO_RX_INGEST {other:?}"),
        }
        Ok(result)
    }
    pub(super) fn done(&self) {
        let expected = (1u32..=6)
            .chain(11..=22)
            .fold(0u32, |mask, n| mask | (1u32 << n));
        assert_eq!(self.seen, expected, "ECHO_RX_ALL_REAL_FRAMES");
        assert!(
            self.injected && self.waited && self.retried && self.waiting.is_none(),
            "ECHO_RX_REAL_WAIT_RETRY"
        );
        assert!(
            self.reaped && self.orphan.is_none(),
            "ECHO_RX_ORPHAN_REAPED"
        );
        machine::print(format_args!(
            "ECHO_RX_RESULT frames=18 full_wire=74 wait_retry=1 inherited=2 orphan_reaped=1\n"
        ));
    }
}
