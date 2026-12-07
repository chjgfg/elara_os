use super::*;
use crate::network_runtime::sockets::TcpRxControl;
use core::{assert, assert_eq, matches};

fn pure_fin(data: &[u8], after_payload: bool) -> Vec<u8> {
    let end = 40 + usize::from(data[52] >> 4) * 4;
    assert!(end >= 60 && end <= data.len());
    let mut fin = data[..end].to_vec();
    if after_payload {
        let sequence = u32::from_be_bytes(data[44..48].try_into().unwrap());
        fin[44..48].copy_from_slice(
            &sequence
                .wrapping_add((data.len() - end) as u32)
                .to_be_bytes(),
        );
    }
    fin[4..6].copy_from_slice(&((end - 40) as u16).to_be_bytes());
    fin[52] &= 0xf0;
    fin[53] = 0x11;
    fix(&mut fin);
    fin
}

fn poll_received(io: &mut Actual<'_, '_>, i: InterfaceId) -> usize {
    let mut received = None;
    io.service
        .poll_tcp_observed(4, |interface, report| {
            assert_eq!(interface, i, "the original TCP pool must consume ingress");
            assert!(received.replace(report.received).is_none());
        })
        .unwrap();
    received.unwrap()
}

fn admit(
    io: &mut Actual<'_, '_>,
    r: &mut TestRuntime,
    i: InterfaceId,
    worker: IoOwner,
    frame: &[u8],
    b: &mut Budget,
) {
    assert_eq!(
        io.service.ingest(r, worker, i, frame, b),
        Ok(Ingest::Processed {
            result: Ok(crate::network::Receive::Tcp),
            charged: frame.len() as u64,
        })
    );
}

#[test]
fn tcp6_pure_fin_reader_wait_preserves_frame_and_cached_tail_before_eof() {
    connected(|io, r, i, worker, pids, handles, fixtures, objects| {
        let data = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        let end = 40 + usize::from(data[52] >> 4) * 4;
        let payload = data[end..].to_vec();
        assert_eq!(payload.len(), 3);
        admit(io, r, i, worker, &data, &mut budget());
        assert_eq!(poll_received(io, i), 1);
        let mut first = [0; 1];
        assert_eq!(io.service.receive(objects[0], &mut first), Ok(1));
        assert_eq!(&first[..], &payload[..1]);
        // Settle ordinary ACK/window work before the Wait snapshot.
        assert_eq!(poll_received(io, i), 0);
        let fin = pure_fin(&data, true);
        let owner = r.io_owner(pids[0]).unwrap();
        assert!(matches!(
            io.service.rx_attribution(r, i, &fin, worker),
            RxAttribution::Stream6 { owner: selected, inherited: false, object, .. }
                if selected == owner && object == objects[0]
        ));
        drain(r, owner);
        let snapshot = io.service.tcp_rx_debug_for_test(objects[0]);
        let client = io.service.tcp_rx_debug_for_test(objects[1]);
        let before = r.io_totals();
        let mut b = budget();
        let credit = b.remaining();
        assert!(
            matches!(
                io.service.ingest(r, worker, i, &fin, &mut b),
                Ok(Ingest::Wait { .. })
            ),
            "TCP6 FIN waits for reader credit without borrowing worker credit"
        );
        assert_eq!(r.io_totals(), before);
        assert_eq!(b.remaining(), credit);
        assert_eq!(io.service.tcp_rx_debug_for_test(objects[0]), snapshot);
        assert_eq!(io.service.tcp_rx_debug_for_test(objects[1]), client);
        assert_eq!(poll_received(io, i), 0, "Wait cannot enqueue or apply FIN");
        assert!(matches!(
            io.service.rx_attribution(r, i, &fin, worker),
            RxAttribution::Stream6 { owner: selected, .. } if selected == owner
        ));
        r.tick().unwrap();
        let snapshot = io.service.tcp_rx_debug_for_test(objects[0]);
        admit(io, r, i, worker, &fin, &mut b); // Reuse the exact retained wire frame.
        assert_eq!(io.service.tcp_rx_debug_for_test(objects[0]), snapshot);
        assert_eq!(r.io_totals().0 - before.0, fin.len() as u64);
        assert_eq!(poll_received(io, i), 1);
        let mut tail = [0; 8];
        assert_eq!(
            io.service.receive(objects[0], &mut tail),
            Ok(payload.len() - 1)
        );
        assert_eq!(&tail[..payload.len() - 1], &payload[1..]);
        assert_eq!(io.service.receive(objects[0], &mut tail), Ok(0));
        assert_eq!(r.io_totals().0 - before.0, fin.len() as u64);
    });
}

#[test]
fn tcp6_pure_fin_exhausted_worker_cannot_block_reader_credit() {
    connected(|io, r, i, worker, pids, handles, fixtures, objects| {
        let data = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        let fin = pure_fin(&data, false);
        let reader = r.io_owner(pids[0]).unwrap();
        assert!(matches!(
            io.service.rx_attribution(r, i, &fin, worker),
            RxAttribution::Stream6 { owner, inherited: false, .. } if owner == reader
        ));
        drain(r, worker);
        let before = r.io_totals();
        admit(io, r, i, worker, &fin, &mut budget());
        assert_eq!(r.io_totals().0 - before.0, fin.len() as u64);
        assert!(matches!(
            r.service_io(worker, 1, || ((), 0)),
            ServiceIo::Wait { .. }
        ));
        assert_eq!(poll_received(io, i), 1);
        assert_eq!(io.service.receive(objects[0], &mut [0; 3]), Ok(0));
    });
}

#[test]
fn tcp6_pure_fin_each_pre_poll_arrival_charges_reader_then_close_wait_uses_worker() {
    connected(|io, r, i, worker, pids, handles, fixtures, objects| {
        const {
            assert!(crate::network::QUEUE_DEPTH >= 3);
        }
        let data = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        let fin = pure_fin(&data, false);
        let reader = r.io_owner(pids[0]).unwrap();
        let snapshot = io.service.tcp_rx_debug_for_test(objects[0]);
        let before = r.io_totals();
        for _ in 0..3 {
            assert!(matches!(
                io.service.rx_attribution(r, i, &fin, worker),
                RxAttribution::Stream6 { owner, .. } if owner == reader
            ));
            admit(io, r, i, worker, &fin, &mut budget());
            assert_eq!(io.service.tcp_rx_debug_for_test(objects[0]), snapshot);
        }
        assert_eq!(r.io_totals().0 - before.0, 3 * fin.len() as u64);
        assert_eq!(poll_received(io, i), 3);
        assert_eq!(io.service.receive(objects[0], &mut [0; 3]), Ok(0));
        assert!(matches!(
            io.service.rx_attribution(r, i, &fin, worker),
            RxAttribution::StreamControl6 { owner, reason: TcpRxControl::Transport, .. }
                if owner == worker
        ));
        drain(r, reader);
        let before = r.io_totals();
        admit(io, r, i, worker, &fin, &mut budget());
        assert_eq!(r.io_totals().0 - before.0, fin.len() as u64);
        assert!(matches!(
            r.service_io(reader, 1, || ((), 0)),
            ServiceIo::Wait { .. }
        ));
        assert_eq!(poll_received(io, i), 1);
        assert_eq!(io.service.receive(objects[0], &mut [0; 3]), Ok(0));
    });
}

#[test]
fn tcp6_pure_fin_invalid_sequence_does_not_publish_eof() {
    connected(|io, r, i, worker, pids, handles, fixtures, objects| {
        let data = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        let fin = pure_fin(&data, false);
        let mut invalid = fin.clone();
        let sequence = u32::from_be_bytes(fin[44..48].try_into().unwrap());
        invalid[44..48].copy_from_slice(&sequence.wrapping_add(1_000_000).to_be_bytes());
        fix(&mut invalid);
        let reader = r.io_owner(pids[0]).unwrap();
        let before = r.io_totals();
        assert!(matches!(
            io.service.rx_attribution(r, i, &invalid, worker),
            RxAttribution::Stream6 { owner, .. } if owner == reader
        ));
        admit(io, r, i, worker, &invalid, &mut budget());
        assert_eq!(poll_received(io, i), 1);
        assert_eq!(
            io.service.receive(objects[0], &mut [0; 3]),
            Err(Errno::Again)
        );
        assert!(matches!(
            io.service.rx_attribution(r, i, &fin, worker),
            RxAttribution::Stream6 { owner, .. } if owner == reader
        ));
        admit(io, r, i, worker, &fin, &mut budget());
        assert_eq!(poll_received(io, i), 1);
        assert_eq!(io.service.receive(objects[0], &mut [0; 3]), Ok(0));
        assert_eq!(r.io_totals().0 - before.0, 2 * fin.len() as u64);
    });
}

#[test]
fn tcp6_pure_fin_dup_fork_and_creator_exit_charge_live_inherited_reader() {
    connected(|io, r, i, worker, pids, handles, fixtures, objects| {
        let data = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        let fin = pure_fin(&data, false);
        let creator = r.io_owner(pids[0]).unwrap();
        assert!(matches!(
            io.service.rx_attribution(r, i, &fin, worker),
            RxAttribution::Stream6 { owner, inherited: false, .. } if owner == creator
        ));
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
        assert!(matches!(
            io.service.rx_attribution(r, i, &fin, worker),
            RxAttribution::Stream6 { owner, inherited: false, .. } if owner == creator
        ));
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
        assert!(matches!(
            io.service.rx_attribution(r, i, &fin, worker),
            RxAttribution::Stream6 { owner, inherited: true, .. } if owner == heir
        ));
        r.exit(pids[0], Exit::Code(0)).unwrap();
        drain(r, heir);
        let before = r.io_totals();
        let snapshot = io.service.tcp_rx_debug_for_test(objects[0]);
        let mut b = budget();
        let credit = b.remaining();
        assert!(matches!(
            io.service.ingest(r, worker, i, &fin, &mut b),
            Ok(Ingest::Wait { .. })
        ));
        assert_eq!(r.io_totals(), before);
        assert_eq!(b.remaining(), credit);
        assert_eq!(io.service.tcp_rx_debug_for_test(objects[0]), snapshot);
        assert_eq!(poll_received(io, i), 0);
        r.tick().unwrap();
        admit(io, r, i, worker, &fin, &mut b);
        assert_eq!(r.io_totals().0 - before.0, fin.len() as u64);
        assert_eq!(poll_received(io, i), 1);
        assert_eq!(io.service.receive(objects[0], &mut [0; 3]), Ok(0));
    });
}

#[test]
fn tcp6_pure_fin_description_revoke_and_foreign_runtime_keep_original_guards() {
    connected(|io, r, i, worker, pids, handles, fixtures, objects| {
        let data = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        let fin = pure_fin(&data, false);
        io.service
            .assert_tcp6_rx_description_guards(r, i, &fin, worker, objects[0]);
        assert!(matches!(
            io.service.rx_attribution(r, i, &fin, worker),
            RxAttribution::Stream6 { owner, .. } if owner == r.io_owner(pids[0]).unwrap()
        ));
        let mut other = runtime(500_000);
        let pid = spawn(&mut other, 100_000).pid;
        let foreign = other.io_owner(pid).unwrap();
        assert!(matches!(
            io.service.rx_attribution(&other, i, &fin, foreign),
            RxAttribution::StreamControl6 { owner, .. } if owner == foreign
        ));
        let before = other.io_totals();
        let snapshot = io.service.tcp_rx_debug_for_test(objects[0]);
        let mut b = budget();
        let credit = b.remaining();
        assert!(matches!(
            io.service.ingest(&mut other, worker, i, &fin, &mut b),
            Err(OpenError::Owner(_))
        ));
        assert_eq!(other.io_totals(), before);
        assert_eq!(b.remaining(), credit);
        assert_eq!(io.service.tcp_rx_debug_for_test(objects[0]), snapshot);
        io.service.deny_tcp_for_test(objects[0]).unwrap();
        assert!(matches!(
            io.service.rx_attribution(r, i, &fin, worker),
            RxAttribution::StreamControl6 {
                owner, reason: TcpRxControl::Transport, ..
            } if owner == worker
        ));
        assert_eq!(
            io.service.receive(objects[0], &mut [0; 3]),
            Err(Errno::Permission)
        );
    });
}

#[test]
fn tcp6_pure_fin_write_only_description_uses_worker_credit() {
    connected_rights(
        [2, 3],
        |io, r, i, worker, pids, handles, fixtures, objects| {
            let data = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
            let fin = pure_fin(&data, false);
            assert!(matches!(
                io.service.rx_attribution(r, i, &fin, worker),
                RxAttribution::StreamControl6 {
                    owner, reason: TcpRxControl::IneligibleDescription, ..
                } if owner == worker
            ));
            drain(r, r.io_owner(pids[0]).unwrap());
            let before = r.io_totals();
            admit(io, r, i, worker, &fin, &mut budget());
            assert_eq!(r.io_totals().0 - before.0, fin.len() as u64);
            assert_eq!(poll_received(io, i), 1);
            assert_eq!(
                io.service.receive(objects[0], &mut [0; 3]),
                Err(Errno::Permission)
            );
        },
    );
}

#[test]
fn tcp6_pure_fin_local_closing_uses_worker_credit() {
    connected(|io, r, i, worker, pids, handles, fixtures, objects| {
        let data = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        let fin = pure_fin(&data, false);
        io.service.close_write(objects[0]).unwrap();
        assert!(matches!(
            io.service.rx_attribution(r, i, &fin, worker),
            RxAttribution::StreamControl6 { owner, reason: TcpRxControl::Transport, .. }
                if owner == worker
        ));
        drain(r, r.io_owner(pids[0]).unwrap());
        let before = r.io_totals();
        admit(io, r, i, worker, &fin, &mut budget());
        assert_eq!(r.io_totals().0 - before.0, fin.len() as u64);
        assert_eq!(poll_received(io, i), 1);
    });
}

#[test]
fn tcp6_pure_fin_missing_frame_budget_never_charges_or_advances() {
    connected(|io, r, i, worker, pids, handles, fixtures, objects| {
        let data = data_frame(io, r, i, worker, pids[1], handles[1], fixtures[1]);
        let fin = pure_fin(&data, false);
        let snapshot = io.service.tcp_rx_debug_for_test(objects[0]);
        let before = r.io_totals();
        assert_eq!(
            io.service
                .ingest(r, worker, i, &fin, &mut Budget::new(0, 0, 0)),
            Err(OpenError::Network(Error::BudgetExhausted))
        );
        assert_eq!(r.io_totals(), before);
        assert_eq!(io.service.tcp_rx_debug_for_test(objects[0]), snapshot);
        assert_eq!(poll_received(io, i), 0);
        assert_eq!(
            io.service.receive(objects[0], &mut [0; 3]),
            Err(Errno::Again)
        );
    });
}
