use super::*;
use crate::network::Ipv6;
use crate::network_runtime::sockets::RxAttribution;
use crate::user_runtime::{Exit, ServiceIo, Tcp6Open};
use core::matches;
use std::{assert, assert_eq};

#[path = "fin6_tests.rs"]
mod fin;
#[path = "finwait6_tests.rs"]
mod finwait;
#[path = "state_observation_tests.rs"]
mod state_observation;

struct Actual<'s, 'p> {
    service: &'s mut Service<'p>,
    fixture: Vec<u8>,
    opened: Vec<(Pid, u64)>,
}
impl DeviceIo for Actual<'_, '_> {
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
        panic!("read-only fixture")
    }
}
impl SocketServices for Actual<'_, '_> {
    fn key(&self) -> &crate::user_runtime::ServiceKey {
        self.service.key()
    }
    fn open_udp(&mut self, pid: Pid, request: UdpOpen) -> Result<u64, Errno> {
        self.service.open_udp(pid, request)
    }
    fn open_tcp6(&mut self, pid: Pid, request: Tcp6Open) -> Result<u64, Errno> {
        let object = self.service.open_tcp6(pid, request)?;
        self.opened.push((pid, object));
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
fn select(r: &mut TestRuntime, p: Pid) {
    for _ in 0..32 {
        if r.dispatch().unwrap().is_some_and(|next| next.pid == p) {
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
fn drain(r: &mut TestRuntime, owner: IoOwner) {
    let mut count = 65536;
    while count != 0 {
        match r.service_io(owner, count, || ((), 0)) {
            ServiceIo::Complete { .. } | ServiceIo::Wait { .. } => {}
            other => panic!("drain: {other:?}"),
        }
        count /= 2;
    }
    assert!(matches!(
        r.service_io(owner, 1, || ((), 0)),
        ServiceIo::Wait { .. }
    ));
}
fn frames(
    s: &mut Service<'_>,
    r: &mut TestRuntime,
    worker: IoOwner,
    i: InterfaceId,
) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    for _ in 0..4 {
        let mut frame = Vec::new();
        match s.transmit(r, worker, i, &mut budget(), |bytes| {
            frame.extend_from_slice(bytes);
            TransmitStatus::<()>::Accepted
        }) {
            Ok(Transmit::Accepted { .. }) => all.push(frame),
            Err(OpenError::Network(Error::WouldBlock)) => break,
            other => panic!("transmit: {other:?}"),
        }
    }
    all
}
#[inline(never)]
fn boxed_service<'a>(network: Network) -> Box<Service<'a>> {
    Box::new(Service::new(network).unwrap())
}
fn with_service(run: impl FnOnce(&mut Service<'_>, &mut TestRuntime, InterfaceId, Pid, Pid)) {
    let mut r = runtime(500_000);
    let server = spawn(&mut r, 100_000).pid;
    let client = spawn(&mut r, 100_000).pid;
    let mut storage = [SocketStorage::EMPTY; 4];
    let (mut rx, mut tx) = ([[0; 128]; 4], [[0; 128]; 4]);
    let mut buffers = core::array::from_fn::<_, 4, _>(|_| None);
    for (slot, (rx, tx)) in buffers.iter_mut().zip(rx.iter_mut().zip(tx.iter_mut())) {
        *slot = Some(Buffers::new(rx, tx).unwrap());
    }
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let pool = Pool::open(&mut n, i, &mut storage, &mut buffers, 0, 17, 5000).unwrap();
    let mut s = boxed_service(n);
    s.attach_tcp_pool(i, pool).unwrap();
    run(&mut s, &mut r, i, server, client);
}
fn connected(
    run: impl FnOnce(
        &mut Actual<'_, '_>,
        &mut TestRuntime,
        InterfaceId,
        IoOwner,
        [Pid; 2],
        [u64; 2],
        [u64; 2],
        [u64; 2],
    ),
) {
    connected_rights([3; 2], run);
}
fn connected_rights(
    rights: [u64; 2],
    run: impl FnOnce(
        &mut Actual<'_, '_>,
        &mut TestRuntime,
        InterfaceId,
        IoOwner,
        [Pid; 2],
        [u64; 2],
        [u64; 2],
        [u64; 2],
    ),
) {
    with_service(|s, r, i, server, client| {
        let worker_pid = spawn(r, 100_000).pid;
        let worker = r.io_owner(worker_pid).unwrap();
        let mut handles = [0; 2];
        let mut fixtures = [0; 2];
        let mut objects = [0; 2];
        for (pid, local, remote) in [(server, 80, 53000), (client, 53000, 80)] {
            s.authorize(
                r,
                pid,
                Policy::tcp6(i, [local; 2], Ipv6::LOOPBACK, 128, [remote; 2], [true; 2]).unwrap(),
            )
            .unwrap();
        }
        let mut io = Actual {
            service: s,
            fixture: Vec::new(),
            opened: Vec::new(),
        };
        for (index, pid) in [server, client].into_iter().enumerate() {
            select(r, pid);
            fixtures[index] = r.grant(pid, u64::MAX, true, false).unwrap();
            let mut words = if index == 0 {
                [7, 80, 0, 0, 3, 0, 0, 0]
            } else {
                [6, 53000, 0, 1, 3, 0, 80, 0]
            };
            words[4] = rights[index];
            let result = abi(r, &mut io, fixtures[index], 0, words);
            assert!(result.abi() > 0, "{result:?}");
            handles[index] = result.abi() as u64;
            let &(caller, object) = io.opened.last().unwrap();
            assert_eq!(caller, pid);
            objects[index] = object;
            assert_eq!(
                r.socket_read_io_owner(io.service.key(), object, SocketIoKind::Stream, pid),
                Ok(if rights[index] & 1 != 0 {
                    SocketIoOwner::Creator(r.io_owner(pid).unwrap())
                } else {
                    SocketIoOwner::Unreferenced
                })
            );
        }
        for now in (0..100).step_by(10) {
            io.service.advance(now).unwrap();
            io.service.poll_tcp(4).unwrap();
            for frame in frames(io.service, r, worker, i) {
                assert!(matches!(
                    io.service.ingest(r, worker, i, &frame, &mut budget()),
                    Ok(Ingest::Processed {
                        result: Ok(crate::network::Receive::Tcp),
                        ..
                    })
                ));
            }
        }
        for index in 0..2 {
            assert_eq!(
                io.service.receive(objects[index], &mut [0; 1]),
                Err(if rights[index] & 1 != 0 {
                    Errno::Again
                } else {
                    Errno::Permission
                })
            );
        }
        run(
            &mut io,
            r,
            i,
            worker,
            [server, client],
            handles,
            fixtures,
            objects,
        );
    });
}
fn fix(frame: &mut [u8]) {
    fn checksum(bytes: &[u8]) -> u16 {
        let mut sum = 0u32;
        for c in bytes.chunks(2) {
            sum += (u16::from(c[0]) << 8 | u16::from(*c.get(1).unwrap_or(&0))) as u32;
        }
        while sum > 65535 {
            sum = (sum & 65535) + (sum >> 16);
        }
        !(sum as u16)
    }
    frame[56..58].fill(0);
    let mut pseudo = frame[8..40].to_vec();
    pseudo.extend_from_slice(&((frame.len() - 40) as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 6]);
    pseudo.extend_from_slice(&frame[40..]);
    frame[56..58].copy_from_slice(&checksum(&pseudo).to_be_bytes());
}
#[test]
fn established_tcp6_pure_ack_wait_preserves_full_protocol_state_and_retransmit_cost() {
    connected(|io, r, i, worker, pids, handles, fixtures, objects| {
        let data = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        assert!(matches!(
            io.service.ingest(r, worker, i, &data, &mut budget()),
            Ok(Ingest::Processed { .. })
        ));
        io.service.poll_tcp(4).unwrap();
        io.service.advance(200).unwrap();
        io.service.poll_tcp(4).unwrap();
        let mut packets = frames(io.service, r, worker, i);
        assert_eq!(packets.len(), 1);
        let mut ack = packets.pop().unwrap();
        assert_eq!(ack.len(), 60);
        assert_eq!(ack[53] & 0x3f, 0x10);
        ack[54..56].fill(0); // A valid zero-window update must not apply before admission.
        fix(&mut ack);
        let owner = r.io_owner(pids[1]).unwrap();
        assert!(
            matches!(io.service.rx_attribution(r,i,&ack,worker),RxAttribution::Stream6{owner:o,..} if o==owner)
        );
        assert_eq!(io.service.tcp_rx_debug_for_test(objects[1]).0, 3);
        drain(r, owner);
        let snapshot = io.service.tcp_rx_debug_for_test(objects[1]);
        let before = r.io_totals();
        let mut b = budget();
        let credit = b.remaining();
        assert!(matches!(
            io.service.ingest(r, worker, i, &ack, &mut b),
            Ok(Ingest::Wait { .. })
        ));
        assert_eq!(r.io_totals(), before);
        assert_eq!(b.remaining(), credit);
        assert_eq!(
            io.service.tcp_rx_debug_for_test(objects[1]),
            snapshot,
            "Wait cannot advance snd_una, window or any TCP state"
        );
        let mut waited_report = None;
        io.service
            .poll_tcp_observed(4, |interface, report| {
                assert_eq!(interface, i, "observer identifies the original TCP pool");
                assert!(waited_report.replace(report).is_none());
            })
            .unwrap();
        assert_eq!(
            waited_report.unwrap().received,
            0,
            "Wait leaves no ingress for the original TCP poll"
        );
        assert_eq!(
            io.service.tcp_rx_debug_for_test(objects[1]).0,
            3,
            "Wait cannot feed ACK to TCP"
        );
        r.tick().unwrap();
        let snapshot = io.service.tcp_rx_debug_for_test(objects[1]);
        assert!(
            matches!(io.service.ingest(r,worker,i,&ack,&mut b),Ok(Ingest::Processed{result:Ok(crate::network::Receive::Tcp),charged}) if charged==60)
        );
        assert_eq!(
            io.service.tcp_rx_debug_for_test(objects[1]),
            snapshot,
            "ingest only queues after admission; original poll applies ACK"
        );
        let mut admitted_report = None;
        io.service
            .poll_tcp_observed(4, |interface, report| {
                assert_eq!(interface, i, "observer identifies the original TCP pool");
                assert!(admitted_report.replace(report).is_none());
            })
            .unwrap();
        assert_eq!(
            admitted_report.unwrap().received,
            1,
            "only the admitted ACK reaches the original TCP poll"
        );
        let applied = io.service.tcp_rx_debug_for_test(objects[1]);
        assert_eq!(applied.0, 0);
        assert!(applied.1.contains("remote_win_len: 0"));
        assert_eq!(
            r.io_totals().0 - before.0,
            60,
            "Wait retry charges one actual ACK"
        );
        assert!(matches!(
            io.service.ingest(r, worker, i, &ack, &mut b),
            Ok(Ingest::Processed { charged: 60, .. })
        ));
        io.service.poll_tcp(4).unwrap();
        assert_eq!(io.service.tcp_rx_debug_for_test(objects[1]).0, 0);
        assert_eq!(
            r.io_totals().0 - before.0,
            120,
            "two actual wire ACK arrivals charge twice; admission retry is free"
        );
    });
}
#[test]
fn established_tcp6_duplicate_payload_is_wire_charged_but_never_redelivered() {
    connected(|io, r, i, worker, pids, handles, fixtures, objects| {
        let frame = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        let before = r.io_totals();
        for _ in 0..2 {
            assert!(
                matches!(io.service.ingest(r,worker,i,&frame,&mut budget()),Ok(Ingest::Processed{charged,..}) if charged==frame.len() as u64)
            );
            io.service.poll_tcp(4).unwrap();
        }
        assert_eq!(r.io_totals().0 - before.0, 2 * frame.len() as u64);
        assert_eq!(io.service.receive(objects[0], &mut [0; 3]), Ok(3));
        assert_eq!(
            io.service.receive(objects[0], &mut [0; 3]),
            Err(Errno::Again)
        );
    });
}
#[test]
fn established_tcp6_preview_rejects_wrong_tuple_checksum_and_malformed_header() {
    connected(|io, r, i, worker, pids, handles, fixtures, _| {
        let frame = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        assert_ne!(
            io.service.rx_attribution(r, i, &frame, worker).owner(),
            worker
        );
        for mutation in 0..8 {
            let mut bad = frame.clone();
            match mutation {
                0 => bad[41] ^= 1,
                1 => bad[43] ^= 1,
                2 => bad[23] ^= 1,
                3 => bad[39] ^= 1,
                4 => bad[52] = 0x40,
                5 => bad[52] = 0xf0,
                6 => bad[53] = 0x13,
                7 => bad[53] = 0x12,
                _ => unreachable!(),
            }
            fix(&mut bad);
            assert_eq!(
                io.service.rx_attribution(r, i, &bad, worker).owner(),
                worker,
                "wrong tuple/header cannot choose a socket: {mutation}"
            );
        }
        let mut bad = frame.clone();
        bad[56] ^= 1;
        assert_eq!(
            io.service.rx_attribution(r, i, &bad, worker).owner(),
            worker
        );
        let mut bad = frame.clone();
        bad[4] ^= 1;
        assert_eq!(
            io.service.rx_attribution(r, i, &bad, worker).owner(),
            worker
        );
    });
}
#[test]
fn established_tcp6_syn_fin_rst_and_missing_ack_remain_worker_owned() {
    connected(|io, r, i, worker, pids, handles, fixtures, _| {
        let frame = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        for flags in [0x02, 0x12, 0x11, 0x14, 0x04, 0] {
            let mut control = frame.clone();
            control[53] = flags;
            fix(&mut control);
            assert!(
                matches!(io.service.rx_attribution(r,i,&control,worker),RxAttribution::Control{owner,..} if owner==worker),
                "SYN/FIN/RST/nonACK retain explicit worker path: {flags}"
            );
        }
        assert!(matches!(
            io.service.rx_attribution(r, i, &frame, worker),
            RxAttribution::Stream6 { .. }
        ));
    });
}
#[test]
fn established_tcp6_write_only_description_never_selects_a_task_reader() {
    connected_rights([2, 3], |io, r, i, worker, pids, handles, fixtures, _| {
        let frame = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        assert!(
            matches!(io.service.rx_attribution(r,i,&frame,worker),RxAttribution::StreamControl6{owner,..} if owner==worker)
        );
        drain(r, r.io_owner(pids[0]).unwrap());
        assert!(
            matches!(
                io.service.ingest(r, worker, i, &frame, &mut budget()),
                Ok(Ingest::Processed { .. })
            ),
            "write-only target cannot charge its task"
        );
    });
}
#[test]
fn tcp6_fin_wait_stage_remains_worker_owned_even_for_an_exact_readable_tuple() {
    connected(|io, r, i, worker, pids, handles, fixtures, objects| {
        let frame = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        assert!(matches!(
            io.service.rx_attribution(r, i, &frame, worker),
            RxAttribution::Stream6 { .. }
        ));
        io.service.close_write(objects[0]).unwrap();
        assert!(
            matches!(io.service.rx_attribution(r,i,&frame,worker),RxAttribution::StreamControl6{owner,..} if owner==worker)
        );
    });
}
#[test]
fn established_tcp6_missing_frame_budget_never_charges_or_advances_protocol() {
    connected(|io, r, i, worker, pids, handles, fixtures, objects| {
        let frame = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        let snapshot = io.service.tcp_rx_debug_for_test(objects[0]);
        let before = r.io_totals();
        assert_eq!(
            io.service
                .ingest(r, worker, i, &frame, &mut Budget::new(0, 0, 0)),
            Err(OpenError::Network(Error::BudgetExhausted))
        );
        assert_eq!(r.io_totals(), before);
        assert_eq!(io.service.tcp_rx_debug_for_test(objects[0]), snapshot);
        io.service.poll_tcp(4).unwrap();
        assert_eq!(
            io.service.receive(objects[0], &mut [0; 3]),
            Err(Errno::Again)
        );
    });
}
#[test]
fn established_tcp6_dup_fork_and_creator_exit_reselect_live_readable_holder() {
    connected(|io, r, i, worker, pids, handles, fixtures, objects| {
        let frame = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        select(r, pids[0]);
        let copy = r
            .syscall(
                Call {
                    number: 16,
                    args: [handles[0], 0, 0],
                },
                io,
            )
            .abi();
        assert!(copy > 0);
        let child = r.fork(pids[0], io).unwrap();
        assert_eq!(
            r.syscall(
                Call {
                    number: 8,
                    args: [handles[0], 0, 0]
                },
                io
            ),
            SysResult::Return(0)
        );
        assert!(
            matches!(io.service.rx_attribution(r,i,&frame,worker),RxAttribution::Stream6{inherited:false,owner,..} if owner==r.io_owner(pids[0]).unwrap())
        );
        assert_eq!(
            r.syscall(
                Call {
                    number: 8,
                    args: [copy as u64, 0, 0]
                },
                io
            ),
            SysResult::Return(0)
        );
        let heir = r.io_owner(child.pid).unwrap();
        assert!(
            matches!(io.service.rx_attribution(r,i,&frame,worker),RxAttribution::Stream6{inherited:true,owner,..} if owner==heir)
        );
        r.exit(pids[0], Exit::Code(0)).unwrap();
        drain(r, heir);
        assert!(matches!(
            io.service.ingest(r, worker, i, &frame, &mut budget()),
            Ok(Ingest::Wait { .. })
        ));
        r.tick().unwrap();
        assert!(matches!(
            io.service.ingest(r, worker, i, &frame, &mut budget()),
            Ok(Ingest::Processed { .. })
        ));
        io.service.poll_tcp(4).unwrap();
        assert_eq!(io.service.receive(objects[0], &mut [0; 3]), Ok(3));
    });
}
#[test]
fn established_tcp6_revoke_and_foreign_runtime_cannot_reuse_socket_owner() {
    connected(|io, r, i, worker, pids, handles, fixtures, objects| {
        let frame = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        let mut other = runtime(500_000);
        let foreign_pid = spawn(&mut other, 100_000).pid;
        let foreign = other.io_owner(foreign_pid).unwrap();
        assert!(
            matches!(io.service.rx_attribution(&other,i,&frame,foreign),RxAttribution::StreamControl6{owner,..} if owner==foreign)
        );
        let before = other.io_totals();
        assert!(matches!(
            io.service
                .ingest(&mut other, worker, i, &frame, &mut budget()),
            Err(OpenError::Owner(_))
        ));
        assert_eq!(other.io_totals(), before);
        io.service.deny_tcp_for_test(objects[0]).unwrap();
        assert_eq!(
            io.service.rx_attribution(r, i, &frame, worker).owner(),
            worker
        );
        assert_eq!(
            io.service.receive(objects[0], &mut [0; 3]),
            Err(Errno::Permission)
        );
    });
}
fn data_frame(
    io: &mut Actual<'_, '_>,
    r: &mut TestRuntime,
    i: InterfaceId,
    worker: IoOwner,
    client: Pid,
    handle: u64,
    fixture: u64,
) -> Vec<u8> {
    select(r, client);
    assert_eq!(
        abi(r, io, fixture, 1, [handle, STACK_BASE, 3, 0, 0, 0, 0, 0]),
        SysResult::Return(3)
    );
    io.service.advance(100).unwrap();
    io.service.poll_tcp(4).unwrap();
    let mut all = frames(io.service, r, worker, i);
    assert_eq!(all.len(), 1);
    let frame = all.pop().unwrap();
    assert!(frame.len() > 60 && frame[53] & 0x17 == 0x10);
    frame
}
#[test]
fn established_tcp6_data_owner_wait_keeps_original_frame_and_charges_exactly_once() {
    connected(|io, r, i, worker, pids, handles, fixtures, objects| {
        let frame = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        let owner = r.io_owner(pids[0]).unwrap();
        drain(r, owner);
        let before = r.io_totals();
        let mut b = budget();
        let credit = b.remaining();
        assert!(
            matches!(
                io.service.ingest(r, worker, i, &frame, &mut b),
                Ok(Ingest::Wait { .. })
            ),
            "TCP RX must wait for its readable socket task, not borrow worker credit"
        );
        assert_eq!(r.io_totals(), before);
        assert_eq!(b.remaining(), credit);
        io.service.poll_tcp(4).unwrap();
        assert_eq!(
            io.service.receive(objects[0], &mut [0; 3]),
            Err(Errno::Again)
        );
        r.tick().unwrap();
        assert!(
            matches!(io.service.ingest(r, worker, i, &frame, &mut b), Ok(Ingest::Processed { result: Ok(crate::network::Receive::Tcp), charged }) if charged == frame.len() as u64)
        );
        assert_eq!(r.io_totals().0 - before.0, frame.len() as u64);
        io.service.poll_tcp(4).unwrap();
        assert_eq!(io.service.receive(objects[0], &mut [0; 3]), Ok(3));
        assert_eq!(
            io.service.receive(objects[0], &mut [0; 3]),
            Err(Errno::Again)
        );
    });
}

#[test]
fn established_tcp6_description_guards_fail_closed_without_guessing_a_reader() {
    connected(|io, r, i, worker, pids, handles, fixtures, objects| {
        let frame = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        io.service
            .assert_tcp6_rx_description_guards(r, i, &frame, worker, objects[0]);
        assert!(matches!(
            io.service.rx_attribution(r, i, &frame, worker),
            RxAttribution::Stream6 { owner, .. } if owner == r.io_owner(pids[0]).unwrap()
        ));
    });
}

#[test]
fn established_tcp6_exhausted_worker_does_not_block_the_readers_original_credit() {
    connected(|io, r, i, worker, pids, handles, fixtures, objects| {
        let frame = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        drain(r, worker);
        let before = r.io_totals();
        assert!(
            matches!(
                io.service.ingest(r, worker, i, &frame, &mut budget()),
                Ok(Ingest::Processed { result: Ok(crate::network::Receive::Tcp), charged })
                    if charged == frame.len() as u64
            ),
            "a real established TCP6 frame must use its reader, not worker credit"
        );
        assert_eq!(r.io_totals().0 - before.0, frame.len() as u64);
        assert!(matches!(
            r.service_io(worker, 1, || ((), 0)),
            ServiceIo::Wait { .. }
        ));
        io.service.poll_tcp(4).unwrap();
        assert_eq!(io.service.receive(objects[0], &mut [0; 3]), Ok(3));
    });
}

#[test]
fn established_tcp6_extensions_truncation_and_fragments_remain_worker_owned() {
    connected(|io, r, i, worker, pids, handles, fixtures, _| {
        let frame = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        for header in [0, 43, 44, 50, 51, 60] {
            let mut extension = frame.clone();
            extension[6] = header;
            assert_eq!(
                io.service.rx_attribution(r, i, &extension, worker).owner(),
                worker
            );
        }
        for size in [0, 1, 39, 40, 59, frame.len() - 1] {
            assert_eq!(
                io.service
                    .rx_attribution(r, i, &frame[..size], worker)
                    .owner(),
                worker
            );
        }
        let mut wrong_version = frame.clone();
        wrong_version[0] = 0x40;
        assert_eq!(
            io.service
                .rx_attribution(r, i, &wrong_version, worker)
                .owner(),
            worker
        );
    });
}
