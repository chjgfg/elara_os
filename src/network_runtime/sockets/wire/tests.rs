use super::*;
use crate::network::{egress::Origin, Ipv6};
use crate::network_runtime::sockets::{
    OwnedTransmit, PolicySet, WireCharge, WireControl, WireError, WireStats,
};
use crate::user_runtime::{sockets::SocketIoKind, Pid, STACK_BASE};
use core::matches;

struct Actual<'s, 'p> {
    service: &'s mut Service<'p>,
    fixture: Vec<u8>,
}
impl DeviceIo for Actual<'_, '_> {
    fn sockets(&mut self) -> Option<&mut dyn SocketServices> {
        Some(self.service)
    }
    fn read(&mut self, object: u64, bytes: &mut [u8]) -> IoResult {
        assert_eq!(object, u64::MAX);
        assert_eq!(bytes.len(), self.fixture.len());
        bytes.copy_from_slice(&self.fixture);
        IoResult::Complete(bytes.len())
    }
    fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
        panic!("fixture is input only")
    }
}
fn select(r: &mut TestRuntime, p: Pid) {
    for _ in 0..32 {
        if r.dispatch().unwrap().is_some_and(|b| b.pid == p) {
            return;
        }
    }
    panic!("expected runnable process");
}
fn abi(
    r: &mut TestRuntime,
    io: &mut Actual<'_, '_>,
    fixture: u64,
    op: u64,
    words: [u64; 8],
) -> SysResult {
    io.fixture = words.into_iter().flat_map(u64::to_le_bytes).collect();
    assert_eq!(
        r.syscall(
            Call {
                number: 0,
                args: [fixture, STACK_BASE, 64]
            },
            io
        ),
        SysResult::Return(64)
    );
    r.syscall(
        Call {
            number: 49,
            args: [op, STACK_BASE, 64],
        },
        io,
    )
}
fn token(result: SysResult) -> u64 {
    assert!(result.abi() > 0, "{result:?}");
    result.abi() as u64
}
fn open_udp(r: &mut TestRuntime, io: &mut Actual<'_, '_>, fixture: u64, six: bool) -> u64 {
    let words = if six {
        [5, 1000, 0, 1, 3, 0, 2000, 0]
    } else {
        [
            1,
            1000,
            u32::from_be_bytes(Ipv4::LOOPBACK.0) as u64,
            2000,
            3,
            0,
            0,
            0,
        ]
    };
    token(abi(r, io, fixture, 0, words))
}
fn queue(r: &mut TestRuntime, io: &mut Actual<'_, '_>, fixture: u64, handle: u64) {
    // The payload is an already copied 3-byte prefix of this request header.
    assert_eq!(
        abi(r, io, fixture, 1, [handle, STACK_BASE, 3, 0, 0, 0, 0, 0]),
        SysResult::Return(3)
    );
}
fn tx(
    s: &mut Service<'_>,
    r: &mut TestRuntime,
    owner: IoOwner,
    i: InterfaceId,
) -> OwnedTransmit<()> {
    s.transmit_owned(r, owner, i, &mut budget(), |_| TransmitStatus::Accepted)
        .unwrap()
}
fn udp(
    run: impl FnOnce(&mut Actual<'_, '_>, &mut TestRuntime, InterfaceId, Pid, IoOwner, u64, u64),
) {
    let mut runtime = runtime(1_000_000);
    let p = spawn(&mut runtime, 1000).pid;
    let w = spawn(&mut runtime, 100000).pid;
    let mut network = Network::new().unwrap();
    let i = network.add_interface(InterfaceConfig::loopback()).unwrap();
    #[inline(never)]
    fn service(network: Network) -> Box<Service<'static>> {
        Box::new(Service::new(network).unwrap())
    }
    let mut service = service(network);
    let s = &mut *service;
    let r = &mut runtime;
    s.authorize_policies(
        r,
        p,
        PolicySet::pair(
            policy(i, [1000, 1001], [true; 2]),
            Policy::udp6(i, [1000; 2], Ipv6::LOOPBACK, 128, [2000; 2], [true; 2]).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    select(r, p);
    let fixture = r.grant(p, u64::MAX, true, false).unwrap();
    let worker = r.io_owner(w).unwrap();
    let mut io = Actual {
        service: s,
        fixture: Vec::new(),
    };
    let handle = open_udp(r, &mut io, fixture, false);
    run(&mut io, r, i, p, worker, fixture, handle);
}
#[test]
fn udp4_actual_abi_wait_preserves_queue_and_charges_socket_not_worker() {
    udp(|io, r, i, p, worker, fixture, handle| {
        queue(r, io, fixture, handle);
        let owner = r.io_owner(p).unwrap();
        while matches!(
            r.service_io(owner, 1, || ((), 0)),
            crate::user_runtime::ServiceIo::Complete { .. }
        ) {}
        let before = r.io_totals();
        let wait = io
            .service
            .transmit_owned(r, worker, i, &mut budget(), |_| {
                TransmitStatus::<()>::Accepted
            })
            .unwrap();
        assert!(
            matches!(wait.outcome, Transmit::<()>::Wait { .. }),
            "wire socket budget cannot borrow the control worker"
        );
        assert_eq!(wait.attribution.owner(), owner);
        assert_eq!(r.io_totals(), before);
        assert_eq!(io.service.wire_stats(), WireStats::default());
        r.tick().unwrap();
        let sent = tx(io.service, r, worker, i);
        assert!(
            matches!(sent.attribution,WireCharge::Creator{kind:SocketIoKind::Datagram,owner:o,..} if o==owner)
        );
        assert!(
            matches!(sent.outcome,Transmit::Accepted{charged,..} if charged==sent.egress.wire_bytes as u64)
        );
        assert_eq!(r.io_totals().0 - before.0, sent.egress.wire_bytes as u64);
        assert_eq!(io.service.wire_stats().control_charged, 0);
        let cost = sent.egress.wire_bytes as u64;
        assert!(matches!(
            r.service_io(owner, 1000 - cost, || ((), 0)),
            crate::user_runtime::ServiceIo::Complete { .. }
        ));
        assert!(matches!(
            r.service_io(owner, 1, || ((), 0)),
            crate::user_runtime::ServiceIo::Wait { .. }
        ));
        assert!(matches!(
            r.service_io(worker, 100000, || ((), 0)),
            crate::user_runtime::ServiceIo::Complete { .. }
        ));
    });
}
#[test]
fn udp6_same_local_port_keeps_family_and_actual_socket_identity() {
    udp(|io, r, i, p, worker, fixture, handle| {
        let six = open_udp(r, io, fixture, true);
        queue(r, io, fixture, handle);
        queue(r, io, fixture, six);
        let a = tx(io.service, r, worker, i);
        let b = tx(io.service, r, worker, i);
        let (Origin::Udp { socket: a, .. }, Origin::Udp { socket: b, .. }) =
            (a.egress.origin, b.egress.origin)
        else {
            panic!("UDP provenance")
        };
        assert_ne!(a, b);
        assert_eq!(io.service.wire_stats().control_charged, 0);
        assert!(io.service.wire_stats().socket_completed > 0);
        assert_ne!(r.io_owner(p).unwrap(), worker);
    });
}
#[test]
fn rejection_and_backpressure_charge_full_frame_without_dequeue() {
    udp(|io, r, i, _, worker, fixture, handle| {
        queue(r, io, fixture, handle);
        let a = io
            .service
            .transmit_owned(r, worker, i, &mut budget(), |_| {
                TransmitStatus::<u8>::Rejected(7)
            })
            .unwrap();
        let b = io
            .service
            .transmit_owned(r, worker, i, &mut budget(), |_| {
                TransmitStatus::<u8>::Backpressured
            })
            .unwrap();
        assert_eq!(a.egress, b.egress);
        assert_eq!(a.attribution, b.attribution);
        let cost = a.egress.wire_bytes as u64;
        assert_eq!(
            a.outcome,
            Transmit::Rejected {
                error: 7,
                charged: cost
            }
        );
        assert_eq!(b.outcome, Transmit::Backpressured { charged: cost });
        assert_eq!(io.service.wire_stats().socket_charged, 2 * cost);
        assert_eq!(io.service.wire_stats().socket_completed, 0);
        let c = tx(io.service, r, worker, i);
        assert_eq!(c.egress, a.egress);
        assert_eq!(io.service.wire_stats().socket_completed, cost);
    });
}
#[test]
fn same_peer_datagrams_from_distinct_local_ports_keep_separate_objects() {
    udp(|io, r, i, _, worker, fixture, first| {
        let second = token(abi(
            r,
            io,
            fixture,
            0,
            [
                1,
                1001,
                u32::from_be_bytes(Ipv4::LOOPBACK.0) as u64,
                2000,
                3,
                0,
                0,
                0,
            ],
        ));
        queue(r, io, fixture, first);
        queue(r, io, fixture, second);
        let a = tx(io.service, r, worker, i);
        let b = tx(io.service, r, worker, i);
        let (WireCharge::Creator { object: a, .. }, WireCharge::Creator { object: b, .. }) =
            (a.attribution, b.attribution)
        else {
            panic!("two owned sockets")
        };
        assert_ne!(a, b, "same peer must not merge different original sockets");
    });
}
#[test]
fn forked_holder_inherits_actual_wire_after_last_creator_reference_closes() {
    udp(|io, r, i, p, worker, fixture, handle| {
        queue(r, io, fixture, handle);
        let child = r.fork(p, io).unwrap();
        assert_eq!(
            r.syscall(
                Call {
                    number: 8,
                    args: [handle, 0, 0]
                },
                io
            ),
            SysResult::Return(0)
        );
        let sent = tx(io.service, r, worker, i);
        assert!(
            matches!(sent.attribution,WireCharge::Inherited{owner,..} if owner==r.io_owner(child.pid).unwrap()),
            "wire inherited reference must charge the actual heir task"
        );
        assert_ne!(sent.attribution.owner(), r.io_owner(p).unwrap());
        assert_eq!(io.service.wire_stats().control_charged, 0);
        let heir = r.io_owner(child.pid).unwrap();
        let cost = sent.egress.wire_bytes as u64;
        assert!(matches!(
            r.service_io(heir, 1000 - cost, || ((), 0)),
            crate::user_runtime::ServiceIo::Complete { .. }
        ));
        assert!(matches!(
            r.service_io(heir, 1, || ((), 0)),
            crate::user_runtime::ServiceIo::Wait { .. }
        ));
    });
}
#[test]
fn foreign_runtime_is_denied_before_wire_or_budget_changes() {
    udp(|io, r, i, _, worker, fixture, handle| {
        queue(r, io, fixture, handle);
        let mut other = runtime(100000);
        let other_pid = spawn(&mut other, 100000).pid;
        let foreign = other.io_owner(other_pid).unwrap();
        let before = other.io_totals();
        assert!(matches!(
            io.service.transmit_owned(
                &mut other,
                foreign,
                i,
                &mut budget(),
                |_| -> TransmitStatus<()> { panic!("foreign Runtime") }
            ),
            Err(WireError::Provider(_))
        ));
        assert_eq!(other.io_totals(), before);
        assert_eq!(io.service.wire_stats(), WireStats::default());
        assert!(matches!(
            tx(io.service, r, worker, i).outcome,
            Transmit::Accepted { .. }
        ));
    });
}
#[test]
fn missing_wire_credit_prevents_admission_and_callback() {
    udp(|io, r, i, _, worker, fixture, handle| {
        queue(r, io, fixture, handle);
        let before = r.io_totals();
        assert_eq!(
            io.service.transmit_owned(
                r,
                worker,
                i,
                &mut Budget::new(0, 0, 0),
                |_| -> TransmitStatus<()> { panic!("no budget") }
            ),
            Err(WireError::Network(Error::BudgetExhausted))
        );
        assert_eq!(r.io_totals(), before);
        assert_eq!(io.service.wire_stats(), WireStats::default());
        assert!(matches!(
            tx(io.service, r, worker, i).outcome,
            Transmit::Accepted { .. }
        ));
    });
}
#[test]
fn unreferenced_description_is_explicit_separately_accounted_control() {
    udp(|io, r, i, p, worker, _, _| {
        let object = io.service.open_udp(p, req(1002, 2000));
        assert_eq!(object, Err(Errno::Permission));
        let object = io
            .service
            .open_udp6(
                p,
                crate::user_runtime::Udp6Open {
                    local_port: 1000,
                    peer: crate::user_runtime::SocketAddress6 {
                        ipv6: Ipv6::LOOPBACK.0,
                        port: 2000,
                    },
                    read: true,
                    write: true,
                },
            )
            .unwrap();
        io.service.send(object, b"control").unwrap();
        let sent = tx(io.service, r, worker, i);
        assert_eq!(
            sent.attribution,
            WireCharge::Control {
                reason: WireControl::Unreferenced {
                    object,
                    kind: SocketIoKind::Datagram
                },
                owner: worker
            }
        );
        assert_eq!(io.service.wire_stats().socket_charged, 0);
        assert_eq!(
            io.service.wire_stats().control_completed,
            sent.egress.wire_bytes as u64
        );
    });
}
fn relay(
    io: &mut Actual<'_, '_>,
    r: &mut TestRuntime,
    worker: IoOwner,
    i: InterfaceId,
    now: u64,
) -> Vec<WireCharge> {
    io.service.advance(now).unwrap();
    io.service.poll_tcp(4).unwrap();
    let mut seen = Vec::new();
    let mut b = budget();
    for _ in 0..4 {
        let mut bytes = Vec::new();
        match io.service.transmit_owned(r, worker, i, &mut b, |frame| {
            bytes.extend_from_slice(frame);
            TransmitStatus::<()>::Accepted
        }) {
            Ok(sent) => {
                assert!(matches!(sent.outcome, Transmit::Accepted { .. }));
                seen.push(sent.attribution);
            }
            Err(WireError::Network(Error::WouldBlock)) => break,
            other => panic!("TCP wire {other:?}"),
        }
        assert!(matches!(
            io.service.ingest(r, worker, i, &bytes, &mut b),
            Ok(Ingest::Processed { result: Ok(_), .. })
        ));
    }
    seen
}
fn accepted_child(six: bool) {
    listener_tests::with_service(|s, r, i, p, w| {
        let grant = if six {
            Policy::tcp6(i, [80, 53000], Ipv6::LOOPBACK, 128, [80, 53000], [true; 2])
        } else {
            Policy::tcp(i, [80, 53000], Ipv4::LOOPBACK, 32, [80, 53000], [true; 2])
        }
        .unwrap();
        s.authorize(r, p, grant).unwrap();
        select(r, p);
        let fixture = r.grant(p, u64::MAX, true, false).unwrap();
        let worker = r.io_owner(w).unwrap();
        let parent = r.io_owner(p).unwrap();
        let mut io = Actual {
            service: s,
            fixture: Vec::new(),
        };
        let listener = token(abi(
            r,
            &mut io,
            fixture,
            0,
            [if six { 8 } else { 4 }, 80, 0, 0, 3, 0, 1, 0],
        ));
        let child = r.fork(p, &mut io).unwrap();
        let words = if six {
            [6, 53000, 0, 1, 3, 0, 80, 0]
        } else {
            [
                2,
                53000,
                u32::from_be_bytes(Ipv4::LOOPBACK.0) as u64,
                80,
                3,
                0,
                0,
                0,
            ]
        };
        let _client = token(abi(r, &mut io, fixture, 0, words));
        let mut seen = Vec::new();
        for now in (0..100).step_by(10) {
            seen.extend(relay(&mut io, r, worker, i, now));
        }
        assert!(seen.iter().any(|c|matches!(c,WireCharge::Creator{kind:SocketIoKind::Listener,owner,..} if *owner==parent)));
        assert!(seen.iter().any(|c|matches!(c,WireCharge::Creator{kind:SocketIoKind::Stream,owner,..} if *owner==parent)));
        select(r, child.pid);
        let accepted = token(abi(
            r,
            &mut io,
            fixture,
            if six { 6 } else { 4 },
            [listener, 0, 3, 0, 0, 0, 0, 0],
        ));
        queue(r, &mut io, fixture, accepted);
        let mut sent = Vec::new();
        for now in (100..200).step_by(10) {
            sent.extend(relay(&mut io, r, worker, i, now));
        }
        assert!(sent.iter().any(|c|matches!(c,WireCharge::Creator{kind:SocketIoKind::Stream,owner,..} if *owner==r.io_owner(child.pid).unwrap())),
            "actual accepting child must create the independent stream");
        assert_eq!(
            io.service.wire_stats().socket_charged,
            io.service.wire_stats().socket_completed
        );
    });
}
#[test]
fn tcp4_pending_listener_and_actual_accepting_child_are_charged() {
    accepted_child(false);
}
#[test]
fn tcp6_pending_listener_and_actual_accepting_child_are_charged() {
    accepted_child(true);
}
