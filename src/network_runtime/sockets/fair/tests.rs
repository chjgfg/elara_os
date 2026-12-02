use super::*;
use crate::network::{Ipv6, FRAME_BYTES};
use crate::network_runtime::sockets::{
    FairAttempt, FairBlock, FairError, FairIdle, FairStateUpdate, FairTransmit, OwnedTransmit,
    PolicySet, WireCharge, WireError, WireStats,
};
use crate::user_runtime::{sockets::SocketIoKind, Pid, ServiceKey, Udp6Open, STACK_BASE};
use core::matches;

// The proxy observes objects returned by the real provider; it neither guesses
// handle values nor manufactures Runtime-owned network references.
struct Actual {
    service: Box<Service<'static>>,
    fixture: Vec<u8>,
    opened: Vec<u64>,
}
impl DeviceIo for Actual {
    fn sockets(&mut self) -> Option<&mut dyn SocketServices> {
        Some(self)
    }
    fn read(&mut self, object: u64, bytes: &mut [u8]) -> IoResult {
        assert_eq!(object, u64::MAX);
        assert_eq!(bytes.len(), self.fixture.len());
        bytes.copy_from_slice(&self.fixture);
        IoResult::Complete(bytes.len())
    }
    fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
        panic!("fixture input only")
    }
}
impl SocketServices for Actual {
    fn key(&self) -> &ServiceKey {
        self.service.key()
    }
    fn open_udp(&mut self, caller: Pid, request: UdpOpen) -> Result<u64, Errno> {
        let object = self.service.open_udp(caller, request)?;
        self.opened.push(object);
        Ok(object)
    }
    fn open_udp6(&mut self, caller: Pid, request: Udp6Open) -> Result<u64, Errno> {
        let object = self.service.open_udp6(caller, request)?;
        self.opened.push(object);
        Ok(object)
    }
    fn retain(&mut self, object: u64) -> Result<(), Errno> {
        self.service.retain(object)
    }
    fn close(&mut self, object: u64) {
        self.service.close(object);
    }
    fn send(&mut self, object: u64, bytes: &[u8]) -> Result<usize, Errno> {
        self.service.send(object, bytes)
    }
    fn receive(&mut self, object: u64, bytes: &mut [u8]) -> Result<usize, Errno> {
        self.service.receive(object, bytes)
    }
    fn inherit(&mut self, parent: Pid, child: Pid) -> Result<(), Errno> {
        self.service.inherit(parent, child)
    }
    fn forget(&mut self, pid: Pid) {
        self.service.forget(pid);
    }
}
fn select(r: &mut TestRuntime, pid: Pid) {
    for _ in 0..32 {
        if r.dispatch().unwrap().is_some_and(|boot| boot.pid == pid) {
            return;
        }
    }
    panic!("expected runnable process");
}
fn setup(
    burst: u64,
    six: bool,
) -> (
    Actual,
    TestRuntime,
    InterfaceId,
    [Pid; 2],
    IoOwner,
    [u64; 2],
) {
    let mut r = runtime(10_000_000);
    let pids = [spawn(&mut r, burst).pid, spawn(&mut r, burst).pid];
    let worker = spawn(&mut r, 1_000_000).pid;
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    #[inline(never)]
    fn service(n: Network) -> Box<Service<'static>> {
        Box::new(Service::new(n).unwrap())
    }
    let mut io = Actual {
        service: service(n),
        fixture: Vec::new(),
        opened: Vec::new(),
    };
    let mut handles = [0; 2];
    for (index, pid) in pids.into_iter().enumerate() {
        io.service
            .authorize_policies(
                &mut r,
                pid,
                PolicySet::pair(
                    policy(i, [1000, 1003], [true; 2]),
                    Policy::udp6(i, [1000, 1001], Ipv6::LOOPBACK, 128, [2000; 2], [true; 2])
                        .unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
        select(&mut r, pid);
        let fixture = r.grant(pid, u64::MAX, true, false).unwrap();
        let port = 1000 + index as u64;
        let words = if six {
            [5, port, 0, 1, 3, 0, 2000, 0]
        } else {
            [
                1,
                port,
                u32::from_be_bytes(Ipv4::LOOPBACK.0) as u64,
                2000,
                3,
                0,
                0,
                0,
            ]
        };
        io.fixture = words.into_iter().flat_map(u64::to_le_bytes).collect();
        assert_eq!(
            r.syscall(
                Call {
                    number: 0,
                    args: [fixture, STACK_BASE, 64]
                },
                &mut io
            ),
            SysResult::Return(64)
        );
        let result = r.syscall(
            Call {
                number: 49,
                args: [0, STACK_BASE, 64],
            },
            &mut io,
        );
        assert!(result.abi() > 0, "{result:?}");
        handles[index] = result.abi() as u64;
    }
    let owner = r.io_owner(worker).unwrap();
    (io, r, i, pids, owner, handles)
}
fn enqueue(io: &mut Actual, index: usize, size: usize, sequence: u32) {
    let mut bytes = vec![index as u8; size];
    bytes[..4].copy_from_slice(&sequence.to_le_bytes());
    assert_eq!(io.service.send(io.opened[index], &bytes), Ok(size));
}
fn sent<E: core::fmt::Debug>(result: Result<FairTransmit<E>, FairError>) -> OwnedTransmit<E> {
    let Ok(FairTransmit {
        result:
            Ok(FairAttempt {
                packet,
                state: FairStateUpdate::Reconciled,
            }),
        ..
    }) = result
    else {
        panic!("expected one paid attempt: {result:?}");
    };
    packet
}
fn accept(
    io: &mut Actual,
    r: &mut TestRuntime,
    worker: IoOwner,
    i: InterfaceId,
) -> OwnedTransmit<()> {
    sent(
        io.service
            .transmit_fair(r, worker, i, &mut budget(), |_| TransmitStatus::Accepted),
    )
}
fn drain_credit(r: &mut TestRuntime, owner: IoOwner) {
    while matches!(
        r.service_io(owner, 1, || ((), 0)),
        crate::user_runtime::ServiceIo::Complete { .. }
    ) {}
}

#[test]
fn single_packet_refill_cannot_starve_a_continuously_backlogged_socket() {
    let (mut io, mut r, i, pids, worker, _) = setup(1_000_000, true);
    enqueue(&mut io, 0, 20, 0);
    enqueue(&mut io, 1, 1200, 0);
    enqueue(&mut io, 1, 1200, 1);
    let owners = pids.map(|pid| r.io_owner(pid).unwrap());
    let before = r.io_totals();
    let mut next = [0u32; 2];
    let mut totals = [0usize; 2];
    let mut previous = None;
    for _ in 0..400 {
        let mut bytes = Vec::new();
        let packet = sent(
            io.service
                .transmit_fair(&mut r, worker, i, &mut budget(), |data| {
                    bytes.extend_from_slice(data);
                    TransmitStatus::<()>::Accepted
                }),
        );
        let index = owners
            .iter()
            .position(|owner| *owner == packet.attribution.owner())
            .unwrap();
        assert!(
            previous != Some(0) || index != 0,
            "single-packet refill must not monopolize the cursor ahead of backlog"
        );
        assert_eq!(
            u32::from_le_bytes(bytes[48..52].try_into().unwrap()),
            next[index],
            "single-packet refill retains exact per-socket FIFO"
        );
        assert!(matches!(
            packet.outcome,
            Transmit::Accepted { charged, .. } if charged == bytes.len() as u64
        ));
        next[index] += 1;
        totals[index] += bytes.len();
        enqueue(
            &mut io,
            index,
            [20, 1200][index],
            next[index] + index as u32,
        );
        previous = Some(index);
    }
    assert!(next[0] >= 100 && next[1] >= 100);
    assert_eq!(r.io_totals().0 - before.0, (totals[0] + totals[1]) as u64);
    assert_eq!(
        io.service.wire_stats().socket_charged,
        (totals[0] + totals[1]) as u64
    );
}

#[test]
fn continuous_small_and_large_flows_are_fair_by_real_wire_bytes_and_keep_fifo() {
    for six in [false, true] {
        let (mut io, mut r, i, pids, worker, _) = setup(1_000_000, six);
        for index in 0..2 {
            for seq in 0..2 {
                enqueue(&mut io, index, [20, 1200][index], seq);
            }
        }
        let before = r.io_totals();
        let owners = pids.map(|pid| r.io_owner(pid).unwrap());
        let mut totals = [0usize; 2];
        let mut next = [0u32; 2];
        for step in 0..800 {
            // Expire IPv4 sent-history records without refilling Runtime ticks.
            io.service.advance(step * 100_000).unwrap();
            let mut payload = Vec::new();
            let packet =
                sent(
                    io.service
                        .transmit_fair(&mut r, worker, i, &mut budget(), |bytes| {
                            payload.extend_from_slice(bytes);
                            TransmitStatus::<()>::Accepted
                        }),
                );
            let index = owners
                .iter()
                .position(|owner| *owner == packet.attribution.owner())
                .unwrap();
            assert!(
                matches!(packet.attribution,WireCharge::Creator{object,kind:SocketIoKind::Datagram,..} if object==io.opened[index])
            );
            assert_eq!(packet.egress.wire_bytes, payload.len());
            assert!(
                matches!(packet.outcome,Transmit::Accepted{charged,..} if charged==payload.len() as u64)
            );
            let offset = if six { 48 } else { 28 };
            assert_eq!(
                u32::from_le_bytes(payload[offset..offset + 4].try_into().unwrap()),
                next[index],
                "same socket must retain exact FIFO through continuous contention"
            );
            next[index] += 1;
            totals[index] += payload.len();
            assert!(
                totals[0].abs_diff(totals[1]) <= 2 * FRAME_BYTES,
                "continuous byte fairness must bound every service prefix: {totals:?}"
            );
            enqueue(&mut io, index, [20, 1200][index], next[index] + 1);
        }
        assert!(totals.iter().all(|bytes| *bytes > 20_000));
        assert!(
            next[0] > 10 * next[1],
            "packet round robin cannot implement byte fairness"
        );
        assert_eq!(r.io_totals().0 - before.0, (totals[0] + totals[1]) as u64);
        assert_eq!(
            io.service.wire_stats().socket_charged,
            (totals[0] + totals[1]) as u64
        );
        assert_eq!(io.service.wire_stats().control_charged, 0);
        assert!(matches!(
            r.service_io(worker, 1_000_000, || ((), 0)),
            crate::user_runtime::ServiceIo::Complete { .. }
        ));
    }
}

#[test]
fn exhausted_head_is_skipped_without_borrowing_worker_or_overtaking_same_socket() {
    let (mut io, mut r, i, pids, worker, _) = setup(1000, false);
    enqueue(&mut io, 0, 20, 0);
    enqueue(&mut io, 0, 20, 1);
    enqueue(&mut io, 1, 20, 0);
    let first = r.io_owner(pids[0]).unwrap();
    let second = r.io_owner(pids[1]).unwrap();
    drain_credit(&mut r, first);
    let before = r.io_totals();
    let mut calls = 0;
    let result = io
        .service
        .transmit_fair(&mut r, worker, i, &mut budget(), |_| {
            calls += 1;
            TransmitStatus::<()>::Accepted
        })
        .unwrap();
    let FairTransmit {
        result:
            Ok(FairAttempt {
                packet,
                state: FairStateUpdate::Reconciled,
            }),
        blocked: skipped,
    } = result
    else {
        panic!("{result:?}")
    };
    assert_eq!(calls, 1);
    assert_eq!(
        packet.attribution.owner(),
        second,
        "only an independently admitted owner may pass the waiting head"
    );
    assert!(
        matches!(skipped[0],Some(flow) if flow.attribution.owner()==first && flow.reason==FairBlock::Wait{until:1}),
        "waiting original owner must be explicitly retained"
    );
    assert_eq!(skipped[1].unwrap().reason, FairBlock::EarlierFlowPacket);
    assert_eq!(r.io_totals().0 - before.0, 48);
    let after = r.io_totals();
    let mut b = budget();
    let credit = b.remaining();
    let blocked = io
        .service
        .transmit_fair(&mut r, worker, i, &mut b, |_| -> TransmitStatus<()> {
            panic!("all blocked")
        })
        .unwrap();
    assert!(
        matches!(blocked,FairTransmit{result:Err(FairIdle::Blocked),blocked:flows} if flows[0].unwrap().reason==FairBlock::Wait{until:1} && flows[1].unwrap().reason==FairBlock::EarlierFlowPacket)
    );
    assert_eq!(r.io_totals(), after);
    assert_eq!(b.remaining(), credit);
    r.tick().unwrap();
    for sequence in [0u32, 1] {
        let mut bytes = Vec::new();
        let packet = sent(
            io.service
                .transmit_fair(&mut r, worker, i, &mut budget(), |data| {
                    bytes.extend_from_slice(data);
                    TransmitStatus::<()>::Accepted
                }),
        );
        assert_eq!(packet.attribution.owner(), first);
        assert_eq!(
            u32::from_le_bytes(bytes[28..32].try_into().unwrap()),
            sequence
        );
    }
}

#[test]
fn rejection_and_backpressure_debit_deficit_once_and_preserve_original_packet() {
    for reject in [false, true] {
        let (mut io, mut r, i, _, worker, _) = setup(100_000, false);
        enqueue(&mut io, 0, 1200, 0);
        enqueue(&mut io, 0, 1200, 1);
        enqueue(&mut io, 1, 20, 0);
        enqueue(&mut io, 1, 20, 1);
        let before = r.io_totals();
        let mut calls = 0;
        let first = sent(
            io.service
                .transmit_fair(&mut r, worker, i, &mut budget(), |_| {
                    calls += 1;
                    if reject {
                        TransmitStatus::Rejected(7u8)
                    } else {
                        TransmitStatus::Backpressured
                    }
                }),
        );
        assert_eq!(calls, 1, "one real attempt per fair service call");
        assert!(matches!(
            first.outcome,
            Transmit::Rejected {
                charged: 1228,
                error: 7
            } | Transmit::Backpressured { charged: 1228 }
        ));
        assert_eq!(r.io_totals().0 - before.0, 1228);
        let second = accept(&mut io, &mut r, worker, i);
        assert_ne!(
            first.attribution, second.attribution,
            "failed attempt must consume original flow deficit"
        );
        assert_eq!(io.service.wire_stats().socket_completed, 48);
        // Drain the small flow; the rejected original head must still be exact.
        let _ = accept(&mut io, &mut r, worker, i);
        let retry = accept(&mut io, &mut r, worker, i);
        assert_eq!(retry.egress, first.egress);
        assert_eq!(retry.attribution, first.attribution);
        assert_eq!(io.service.wire_stats().socket_charged, 2 * 1228 + 2 * 48);
    }
}

#[test]
fn all_owner_waits_retain_individual_reasons_and_no_backend_cost() {
    let (mut io, mut r, i, pids, worker, _) = setup(1000, false);
    for (index, pid) in pids.into_iter().enumerate() {
        enqueue(&mut io, index, 20, 0);
        let owner = r.io_owner(pid).unwrap();
        drain_credit(&mut r, owner);
    }
    let before = r.io_totals();
    let mut b = budget();
    let credit = b.remaining();
    let result = io
        .service
        .transmit_fair(&mut r, worker, i, &mut b, |_| -> TransmitStatus<()> {
            panic!("waiting flows")
        })
        .unwrap();
    let FairTransmit {
        result: Err(FairIdle::Blocked),
        blocked: flows,
    } = result
    else {
        panic!("{result:?}")
    };
    for (index, flow) in flows[..2].iter().enumerate() {
        let flow = flow.unwrap();
        assert_eq!(flow.reason, FairBlock::Wait { until: 1 });
        assert_eq!(flow.attribution.owner(), r.io_owner(pids[index]).unwrap());
    }
    assert_eq!(r.io_totals(), before);
    assert_eq!(b.remaining(), credit);
    assert_eq!(io.service.wire_stats(), WireStats::default());
    r.tick().unwrap();
    let a = accept(&mut io, &mut r, worker, i);
    let b = accept(&mut io, &mut r, worker, i);
    assert_ne!(a.attribution.owner(), b.attribution.owner());
}

#[test]
fn original_wire_budget_blocks_every_candidate_without_runtime_admission() {
    let (mut io, mut r, i, _, worker, _) = setup(100_000, true);
    for index in 0..2 {
        enqueue(&mut io, index, 20, 0);
    }
    let before = r.io_totals();
    let result = io
        .service
        .transmit_fair(
            &mut r,
            worker,
            i,
            &mut Budget::new(0, 0, 0),
            |_| -> TransmitStatus<()> { panic!("original Budget") },
        )
        .unwrap();
    let FairTransmit {
        result: Err(FairIdle::Blocked),
        blocked: flows,
    } = result
    else {
        panic!("{result:?}")
    };
    assert!(flows[..2]
        .iter()
        .all(|flow| flow.unwrap().reason == FairBlock::Network(Error::BudgetExhausted)));
    assert_eq!(r.io_totals(), before);
    assert_eq!(io.service.wire_stats(), WireStats::default());
    for _ in 0..2 {
        assert!(matches!(
            accept(&mut io, &mut r, worker, i).outcome,
            Transmit::Accepted { .. }
        ));
    }
}

#[test]
fn foreign_runtime_cannot_admit_fair_candidates_or_charge_any_bucket() {
    let (mut io, mut r, i, _, worker, _) = setup(100_000, false);
    enqueue(&mut io, 0, 20, 0);
    let mut other = runtime(100_000);
    let p = spawn(&mut other, 100_000).pid;
    let owner = other.io_owner(p).unwrap();
    let before = other.io_totals();
    assert!(matches!(
        io.service.transmit_fair(
            &mut other,
            owner,
            i,
            &mut budget(),
            |_| -> TransmitStatus<()> { panic!("foreign Runtime") }
        ),
        Err(FairError::Wire(WireError::Provider(_)))
    ));
    assert_eq!(other.io_totals(), before);
    assert_eq!(io.service.wire_stats(), WireStats::default());
    assert!(matches!(
        accept(&mut io, &mut r, worker, i).outcome,
        Transmit::Accepted { .. }
    ));
}

#[test]
fn creator_close_reassigns_queued_wire_to_actual_heir_and_final_close_purges_it() {
    let (mut io, mut r, i, pids, worker, handles) = setup(100_000, false);
    enqueue(&mut io, 0, 20, 0);
    enqueue(&mut io, 0, 20, 1);
    let _ = accept(&mut io, &mut r, worker, i);
    select(&mut r, pids[0]);
    let heir = r.fork(pids[0], &mut io).unwrap();
    assert_eq!(
        r.syscall(
            Call {
                number: 8,
                args: [handles[0], 0, 0]
            },
            &mut io
        ),
        SysResult::Return(0)
    );
    let packet = accept(&mut io, &mut r, worker, i);
    assert!(
        matches!(packet.attribution,WireCharge::Inherited{owner,..} if owner==r.io_owner(heir.pid).unwrap())
    );
    enqueue(&mut io, 0, 20, 2);
    select(&mut r, heir.pid);
    assert_eq!(
        r.syscall(
            Call {
                number: 8,
                args: [handles[0], 0, 0]
            },
            &mut io
        ),
        SysResult::Return(0)
    );
    assert!(matches!(
        io.service.transmit_fair(
            &mut r,
            worker,
            i,
            &mut budget(),
            |_| -> TransmitStatus<()> { panic!("closed socket") }
        ),
        Ok(FairTransmit {
            result: Err(FairIdle::Empty),
            ..
        })
    ));
}

#[test]
fn denied_control_owner_is_reported_without_blocking_an_independent_owned_socket() {
    let (mut io, mut r, i, pids, _, _) = setup(100_000, false);
    let object = io.service.open_udp(pids[0], req(1002, 2000)).unwrap();
    // Direct provider open owns no Runtime handle: this is explicit control.
    assert_eq!(io.service.send(object, &[1; 20]), Ok(20));
    enqueue(&mut io, 0, 20, 0);
    let mut other = runtime(100_000);
    let pid = spawn(&mut other, 100_000).pid;
    let foreign = other.io_owner(pid).unwrap();
    let before = r.io_totals();
    let result = io
        .service
        .transmit_fair(&mut r, foreign, i, &mut budget(), |_| {
            TransmitStatus::<()>::Accepted
        })
        .unwrap();
    let FairTransmit {
        result:
            Ok(FairAttempt {
                packet,
                state: FairStateUpdate::Reconciled,
            }),
        blocked: skipped,
    } = result
    else {
        panic!("{result:?}")
    };
    assert_eq!(packet.attribution.owner(), r.io_owner(pids[0]).unwrap());
    assert!(
        matches!(skipped[0].unwrap().reason, FairBlock::Denied(_)),
        "denied control must retain its exact reason"
    );
    assert_eq!(r.io_totals().0 - before.0, 48);
    assert_eq!(other.io_totals(), (0, 0));
    assert_eq!(io.service.wire_stats().control_charged, 0);
    assert!(
        matches!(io.service.transmit_fair(&mut r, foreign, i, &mut budget(), |_| -> TransmitStatus<()> {panic!("denied control")}), Ok(FairTransmit{result:Err(FairIdle::Blocked),blocked:flows}) if matches!(flows[0].unwrap().reason,FairBlock::Denied(_)))
    );
}
