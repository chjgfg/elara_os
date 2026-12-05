//! Development candidate: only FinWait1/ACK and FinWait2/data gain reader admission.
use super::*;
use crate::network::tcp::State;
use crate::network_runtime::sockets::TcpRxControl;
use core::{assert, assert_eq, matches};

fn state(io: &Actual<'_, '_>, object: u64) -> State {
    io.service.tcp_rx_state_for_test(object)
}

fn poll_received(io: &mut Actual<'_, '_>, interface: InterfaceId) -> usize {
    let mut count = None;
    io.service
        .poll_tcp_observed(4, |actual, report| {
            assert_eq!(actual, interface);
            assert!(count.replace(report.received).is_none());
        })
        .unwrap();
    count.unwrap()
}

fn admitted(
    io: &mut Actual<'_, '_>,
    r: &mut TestRuntime,
    interface: InterfaceId,
    worker: IoOwner,
    frame: &[u8],
    b: &mut Budget,
    expected_owner: IoOwner,
) {
    let mut witness = None;
    assert_eq!(
        io.service
            .ingest_observed(r, worker, interface, frame, b, |owner, bytes| {
                assert!(witness.replace((owner, bytes)).is_none());
            }),
        Ok(Ingest::Processed {
            result: Ok(crate::network::Receive::Tcp),
            charged: frame.len() as u64,
        })
    );
    assert_eq!(witness, Some((expected_owner, frame.len() as u64)));
}

/// Uses the real close, original FIN, original peer poll, and original peer ACK.
/// The returned ACK has not reached the locally closing server yet.
fn first_fin_ack(
    io: &mut Actual<'_, '_>,
    r: &mut TestRuntime,
    interface: InterfaceId,
    worker: IoOwner,
    pids: [Pid; 2],
    objects: [u64; 2],
) -> Vec<u8> {
    assert_eq!(state(io, objects[0]), State::Established);
    assert_eq!(state(io, objects[1]), State::Established);
    io.service.close_write(objects[0]).unwrap();
    assert_eq!(state(io, objects[0]), State::FinWait1);
    assert_eq!(poll_received(io, interface), 0);
    let mut sent = frames(io.service, r, worker, interface);
    assert_eq!(sent.len(), 1, "only the actual first FIN is pending");
    let fin = sent.pop().unwrap();
    assert_eq!(fin.len(), 60);
    assert_eq!(fin[52] & 0x0f, 0);
    assert_eq!(fin[53], 0x11);
    assert_eq!(u16::from_be_bytes([fin[40], fin[41]]), 80);
    let peer_owner = r.io_owner(pids[1]).unwrap();
    admitted(io, r, interface, worker, &fin, &mut budget(), peer_owner);
    assert_eq!(
        state(io, objects[1]),
        State::Established,
        "ingest only queues"
    );
    assert_eq!(poll_received(io, interface), 1);
    assert_eq!(state(io, objects[1]), State::CloseWait);
    assert_eq!(io.service.receive(objects[1], &mut [0; 1]), Ok(0));
    let mut sent = frames(io.service, r, worker, interface);
    assert_eq!(
        sent.len(),
        1,
        "the original TCP stack generated the FIN ACK"
    );
    let ack = sent.pop().unwrap();
    assert_eq!(ack.len(), 60);
    assert_eq!(ack[52] & 0x0f, 0);
    assert_eq!(ack[53], 0x10);
    assert_eq!(u16::from_be_bytes([ack[40], ack[41]]), 53000);
    assert_eq!(state(io, objects[0]), State::FinWait1);
    ack
}

fn finwait2(
    io: &mut Actual<'_, '_>,
    r: &mut TestRuntime,
    interface: InterfaceId,
    worker: IoOwner,
    pids: [Pid; 2],
    objects: [u64; 2],
) -> Vec<u8> {
    let ack = first_fin_ack(io, r, interface, worker, pids, objects);
    let reader = r.io_owner(pids[0]).unwrap();
    admitted(io, r, interface, worker, &ack, &mut budget(), reader);
    assert_eq!(state(io, objects[0]), State::FinWait1);
    assert_eq!(poll_received(io, interface), 1);
    assert_eq!(state(io, objects[0]), State::FinWait2);
    assert_eq!(state(io, objects[1]), State::CloseWait);
    ack
}

#[test]
fn tcp6_finwait1_ack_wait_retries_once_before_original_poll_changes_phase() {
    connected(|io, r, i, worker, pids, _, _, objects| {
        let ack = first_fin_ack(io, r, i, worker, pids, objects);
        let retained = ack.clone();
        let reader = r.io_owner(pids[0]).unwrap();
        assert!(matches!(io.service.rx_attribution(r, i, &ack, worker),
            RxAttribution::Stream6 { owner, inherited: false, object, .. }
                if owner == reader && object == objects[0]));
        io.service
            .assert_tcp6_rx_description_guards(r, i, &ack, worker, objects[0]);
        drain(r, reader);
        let snapshots = objects.map(|object| io.service.tcp_rx_debug_for_test(object));
        let before = r.io_totals();
        let mut b = budget();
        let credit = b.remaining();
        let mut called = false;
        assert!(matches!(
            io.service
                .ingest_observed(r, worker, i, &ack, &mut b, |_, _| called = true),
            Ok(Ingest::Wait { .. })
        ));
        assert!(!called);
        assert_eq!(ack, retained);
        assert_eq!(r.io_totals(), before);
        assert_eq!(b.remaining(), credit);
        assert_eq!(
            objects.map(|object| io.service.tcp_rx_debug_for_test(object)),
            snapshots
        );
        assert_eq!(poll_received(io, i), 0);
        assert_eq!(state(io, objects[0]), State::FinWait1);
        r.tick().unwrap();
        admitted(io, r, i, worker, &ack, &mut b, reader);
        assert_eq!(ack, retained);
        assert_eq!(r.io_totals().0 - before.0, ack.len() as u64);
        assert_eq!(
            objects.map(|object| io.service.tcp_rx_debug_for_test(object)),
            snapshots
        );
        assert_eq!(state(io, objects[0]), State::FinWait1);
        assert_eq!(poll_received(io, i), 1);
        assert_eq!(state(io, objects[0]), State::FinWait2);
        assert_eq!(state(io, objects[1]), State::CloseWait);
        assert_eq!(
            io.service.receive(objects[0], &mut [0; 1]),
            Err(Errno::Again)
        );
    });
}

#[test]
fn tcp6_finwait2_data_wait_uses_reader_and_delivers_exact_bytes() {
    connected(|io, r, i, worker, pids, handles, fixtures, objects| {
        finwait2(io, r, i, worker, pids, objects);
        let frame = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        let header = 40 + usize::from(frame[52] >> 4) * 4;
        let payload = frame[header..].to_vec();
        assert_eq!(payload.len(), 3);
        assert_eq!(state(io, objects[0]), State::FinWait2);
        let reader = r.io_owner(pids[0]).unwrap();
        assert!(matches!(io.service.rx_attribution(r, i, &frame, worker),
            RxAttribution::Stream6 { owner, inherited: false, object, .. }
                if owner == reader && object == objects[0]));
        io.service
            .assert_tcp6_rx_description_guards(r, i, &frame, worker, objects[0]);
        let retained = frame.clone();
        drain(r, reader);
        let snapshots = objects.map(|object| io.service.tcp_rx_debug_for_test(object));
        let before = r.io_totals();
        let mut b = budget();
        let credit = b.remaining();
        let mut called = false;
        assert!(matches!(
            io.service
                .ingest_observed(r, worker, i, &frame, &mut b, |_, _| called = true),
            Ok(Ingest::Wait { .. })
        ));
        assert!(!called);
        assert_eq!(frame, retained);
        assert_eq!(r.io_totals(), before);
        assert_eq!(b.remaining(), credit);
        assert_eq!(
            objects.map(|object| io.service.tcp_rx_debug_for_test(object)),
            snapshots
        );
        assert_eq!(poll_received(io, i), 0);
        assert_eq!(
            io.service.receive(objects[0], &mut [0; 8]),
            Err(Errno::Again)
        );
        r.tick().unwrap();
        admitted(io, r, i, worker, &frame, &mut b, reader);
        assert_eq!(frame, retained);
        assert_eq!(
            objects.map(|object| io.service.tcp_rx_debug_for_test(object)),
            snapshots
        );
        assert_eq!(r.io_totals().0 - before.0, frame.len() as u64);
        assert_eq!(poll_received(io, i), 1);
        let mut out = [0; 8];
        assert_eq!(io.service.receive(objects[0], &mut out), Ok(payload.len()));
        assert_eq!(&out[..payload.len()], payload.as_slice());
        assert_eq!(io.service.receive(objects[0], &mut out), Err(Errno::Again));
        assert_eq!(state(io, objects[0]), State::FinWait2);
        assert_eq!(state(io, objects[1]), State::CloseWait);
    });
}

#[test]
fn tcp6_finwait2_ack_and_both_fin_phases_stay_worker_with_actual_wait() {
    connected(|io, r, i, worker, pids, _, _, objects| {
        let ack = first_fin_ack(io, r, i, worker, pids, objects);
        let mut fin = ack.clone();
        fin[53] = 0x11;
        fix(&mut fin);
        assert!(matches!(io.service.rx_attribution(r, i, &fin, worker),
            RxAttribution::StreamControl6 { owner, reason: TcpRxControl::Transport, .. }
                if owner == worker));
        let reader = r.io_owner(pids[0]).unwrap();
        admitted(io, r, i, worker, &ack, &mut budget(), reader);
        assert_eq!(poll_received(io, i), 1);
        assert_eq!(state(io, objects[0]), State::FinWait2);
        for packet in [&ack, &fin] {
            assert!(matches!(io.service.rx_attribution(r, i, packet, worker),
                RxAttribution::StreamControl6 { owner, reason: TcpRxControl::Transport, .. }
                    if owner == worker));
        }
        drain(r, worker);
        let before = r.io_totals();
        let snapshots = objects.map(|object| io.service.tcp_rx_debug_for_test(object));
        let mut b = budget();
        let credit = b.remaining();
        let mut called = false;
        assert!(matches!(
            io.service
                .ingest_observed(r, worker, i, &ack, &mut b, |_, _| called = true),
            Ok(Ingest::Wait { .. })
        ));
        assert!(!called);
        assert_eq!(r.io_totals(), before);
        assert_eq!(b.remaining(), credit);
        assert_eq!(
            objects.map(|object| io.service.tcp_rx_debug_for_test(object)),
            snapshots
        );
        assert_eq!(poll_received(io, i), 0);
        r.tick().unwrap();
        admitted(io, r, i, worker, &ack, &mut b, worker);
        assert_eq!(poll_received(io, i), 1);
        assert_eq!(state(io, objects[0]), State::FinWait2);
        assert_eq!(r.io_totals().0 - before.0, ack.len() as u64);
    });
}

#[test]
fn tcp6_finwait_both_read_phases_do_not_borrow_exhausted_worker_credit() {
    for with_data in [false, true] {
        connected(|io, r, i, worker, pids, handles, fixtures, objects| {
            let ack = first_fin_ack(io, r, i, worker, pids, objects);
            let reader = r.io_owner(pids[0]).unwrap();
            let packet = if with_data {
                admitted(io, r, i, worker, &ack, &mut budget(), reader);
                assert_eq!(poll_received(io, i), 1);
                data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1])
            } else {
                ack
            };
            assert_eq!(
                state(io, objects[0]),
                if with_data {
                    State::FinWait2
                } else {
                    State::FinWait1
                }
            );
            drain(r, worker);
            let before = r.io_totals();
            admitted(io, r, i, worker, &packet, &mut budget(), reader);
            assert_eq!(r.io_totals().0 - before.0, packet.len() as u64);
            assert!(matches!(
                r.service_io(worker, 1, || ((), 0)),
                ServiceIo::Wait { .. }
            ));
            assert_eq!(poll_received(io, i), 1);
            assert_eq!(state(io, objects[0]), State::FinWait2);
            let mut received = [0; 8];
            if with_data {
                let end = 40 + usize::from(packet[52] >> 4) * 4;
                assert_eq!(
                    io.service.receive(objects[0], &mut received),
                    Ok(packet.len() - end)
                );
                assert_eq!(&received[..packet.len() - end], &packet[end..]);
            }
            assert_eq!(
                io.service.receive(objects[0], &mut received),
                Err(Errno::Again)
            );
        });
    }
}

#[test]
fn tcp6_finwait_both_phases_dup_fork_exit_charge_actual_live_inherited_reader() {
    for with_data in [false, true] {
        connected(|io, r, i, worker, pids, handles, fixtures, objects| {
            let ack = first_fin_ack(io, r, i, worker, pids, objects);
            let creator = r.io_owner(pids[0]).unwrap();
            let packet = if with_data {
                admitted(io, r, i, worker, &ack, &mut budget(), creator);
                assert_eq!(poll_received(io, i), 1);
                data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1])
            } else {
                ack
            };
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
            for handle in [handles[0], copy as u64] {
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
            }
            let heir = r.io_owner(child.pid).unwrap();
            r.exit(pids[0], Exit::Code(0)).unwrap();
            assert!(matches!(io.service.rx_attribution(r, i, &packet, worker),
                RxAttribution::Stream6 { owner, inherited: true, object, .. }
                    if owner == heir && object == objects[0]));
            drain(r, heir);
            let before = r.io_totals();
            let snapshots = objects.map(|object| io.service.tcp_rx_debug_for_test(object));
            let mut b = budget();
            let credit = b.remaining();
            let mut called = false;
            assert!(matches!(
                io.service
                    .ingest_observed(r, worker, i, &packet, &mut b, |_, _| called = true),
                Ok(Ingest::Wait { .. })
            ));
            assert!(!called);
            assert_eq!(r.io_totals(), before);
            assert_eq!(b.remaining(), credit);
            assert_eq!(
                objects.map(|object| io.service.tcp_rx_debug_for_test(object)),
                snapshots
            );
            assert_eq!(poll_received(io, i), 0);
            r.tick().unwrap();
            admitted(io, r, i, worker, &packet, &mut b, heir);
            assert_eq!(r.io_totals().0 - before.0, packet.len() as u64);
            assert_eq!(poll_received(io, i), 1);
            assert_eq!(state(io, objects[0]), State::FinWait2);
        });
    }
}

#[test]
fn tcp6_finwait_frame_budget_foreign_runtime_and_revocation_keep_original_guards() {
    for with_data in [false, true] {
        connected(|io, r, i, worker, pids, handles, fixtures, objects| {
            let ack = first_fin_ack(io, r, i, worker, pids, objects);
            let reader = r.io_owner(pids[0]).unwrap();
            let packet = if with_data {
                admitted(io, r, i, worker, &ack, &mut budget(), reader);
                assert_eq!(poll_received(io, i), 1);
                data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1])
            } else {
                ack
            };
            let before = r.io_totals();
            let snapshots = objects.map(|object| io.service.tcp_rx_debug_for_test(object));
            let mut called = false;
            assert_eq!(
                io.service.ingest_observed(
                    r,
                    worker,
                    i,
                    &packet,
                    &mut Budget::new(0, 0, 0),
                    |_, _| called = true
                ),
                Err(OpenError::Network(Error::BudgetExhausted))
            );
            assert!(!called);
            assert_eq!(r.io_totals(), before);
            assert_eq!(
                objects.map(|object| io.service.tcp_rx_debug_for_test(object)),
                snapshots
            );
            assert_eq!(poll_received(io, i), 0);
            let mut other = runtime(500_000);
            let foreign_pid = spawn(&mut other, 100_000).pid;
            let foreign_owner = other.io_owner(foreign_pid).unwrap();
            assert!(
                matches!(io.service.rx_attribution(&other, i, &packet, foreign_owner),
                RxAttribution::StreamControl6 { owner, .. } if owner == foreign_owner)
            );
            let before = other.io_totals();
            let mut b = budget();
            let credit = b.remaining();
            let mut called = false;
            assert!(matches!(
                io.service
                    .ingest_observed(&mut other, worker, i, &packet, &mut b, |_, _| called = true),
                Err(OpenError::Owner(_))
            ));
            assert!(!called);
            assert_eq!(other.io_totals(), before);
            assert_eq!(b.remaining(), credit);
            assert_eq!(
                objects.map(|object| io.service.tcp_rx_debug_for_test(object)),
                snapshots
            );
            io.service
                .assert_tcp6_rx_description_guards(r, i, &packet, worker, objects[0]);
            io.service.deny_tcp_for_test(objects[0]).unwrap();
            assert!(matches!(io.service.rx_attribution(r, i, &packet, worker),
                RxAttribution::StreamControl6 { owner, reason: TcpRxControl::Transport, .. } if owner == worker));
            assert_eq!(
                io.service.receive(objects[0], &mut [0; 3]),
                Err(Errno::Permission)
            );
        });
    }
}

#[test]
fn tcp6_finwait1_data_cross_combination_uses_actual_worker_wait() {
    connected(|io, r, i, worker, pids, handles, fixtures, objects| {
        let frame = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        io.service.close_write(objects[0]).unwrap();
        assert_eq!(state(io, objects[0]), State::FinWait1);
        assert!(matches!(io.service.rx_attribution(r, i, &frame, worker),
            RxAttribution::StreamControl6 { owner, reason: TcpRxControl::Transport, .. } if owner == worker));
        drain(r, worker);
        let before = r.io_totals();
        let snapshots = objects.map(|object| io.service.tcp_rx_debug_for_test(object));
        let mut b = budget();
        let credit = b.remaining();
        let mut called = false;
        assert!(matches!(
            io.service
                .ingest_observed(r, worker, i, &frame, &mut b, |_, _| called = true),
            Ok(Ingest::Wait { .. })
        ));
        assert!(!called);
        assert_eq!(r.io_totals(), before);
        assert_eq!(b.remaining(), credit);
        assert_eq!(
            objects.map(|object| io.service.tcp_rx_debug_for_test(object)),
            snapshots
        );
        assert_eq!(poll_received(io, i), 0);
        r.tick().unwrap();
        admitted(io, r, i, worker, &frame, &mut b, worker);
        assert_eq!(r.io_totals().0 - before.0, frame.len() as u64);
        assert_eq!(poll_received(io, i), 1);
        assert_eq!(state(io, objects[0]), State::FinWait1);
    });
}
