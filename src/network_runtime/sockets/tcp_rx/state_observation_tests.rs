//! The public observer reads original state and never drives the transport.
use super::*;
use crate::network::tcp::State;
use core::{assert, assert_eq};

fn poll_count(io: &mut Actual<'_, '_>, interface: InterfaceId) -> usize {
    let mut received = None;
    io.service
        .poll_tcp_observed(4, |actual, report| {
            assert_eq!(actual, interface);
            assert!(received.replace(report.received).is_none());
        })
        .unwrap();
    received.unwrap()
}
fn admit(
    io: &mut Actual<'_, '_>,
    r: &mut TestRuntime,
    interface: InterfaceId,
    worker: IoOwner,
    frame: &[u8],
) {
    assert_eq!(
        io.service
            .ingest(r, worker, interface, frame, &mut budget()),
        Ok(Ingest::Processed {
            result: Ok(crate::network::Receive::Tcp),
            charged: frame.len() as u64
        })
    );
}

#[test]
fn tcp6_state_observer_waits_for_original_poll_before_fin_ack_transition() {
    connected(|io, r, interface, worker, _, _, _, objects| {
        assert_eq!(io.service.tcp_state(objects[0]), Ok(State::Established));
        io.service.close_write(objects[0]).unwrap();
        assert_eq!(io.service.tcp_state(objects[0]), Ok(State::FinWait1));
        assert_eq!(poll_count(io, interface), 0);
        let mut sent = frames(io.service, r, worker, interface);
        assert_eq!(sent.len(), 1);
        let fin = sent.pop().unwrap();
        assert_eq!((fin.len(), fin[53]), (60, 0x11));
        admit(io, r, interface, worker, &fin);
        assert_eq!(io.service.tcp_state(objects[1]), Ok(State::Established));
        assert_eq!(poll_count(io, interface), 1);
        assert_eq!(io.service.tcp_state(objects[1]), Ok(State::CloseWait));
        let mut sent = frames(io.service, r, worker, interface);
        assert_eq!(sent.len(), 1);
        let ack = sent.pop().unwrap();
        assert_eq!((ack.len(), ack[53]), (60, 0x10));
        assert_eq!(
            &ack[48..52],
            &u32::from_be_bytes(fin[44..48].try_into().unwrap())
                .wrapping_add(1)
                .to_be_bytes()
        );
        admit(io, r, interface, worker, &ack);
        for _ in 0..16 {
            assert_eq!(io.service.tcp_state(objects[0]), Ok(State::FinWait1));
        }
        assert_eq!(poll_count(io, interface), 1);
        assert_eq!(io.service.tcp_state(objects[0]), Ok(State::FinWait2));
    });
}

#[test]
fn tcp6_state_observer_invalid_and_closed_objects_return_error() {
    connected(|io, _, _, _, _, _, _, objects| {
        assert_eq!(io.service.tcp_state(0), Err(Errno::BadHandle));
        assert_eq!(io.service.tcp_state(u64::MAX), Err(Errno::BadHandle));
        assert_eq!(io.service.tcp_state(objects[0]), Ok(State::Established));
        io.service.close(objects[0]);
        assert_eq!(io.service.tcp_state(objects[0]), Err(Errno::BadHandle));
        assert_eq!(io.service.tcp_state(objects[1]), Ok(State::Established));
    });
}

#[test]
fn tcp6_state_observer_never_spends_runtime_credit_or_advances_protocol() {
    connected(|io, r, interface, worker, _, _, _, objects| {
        io.service.close_write(objects[0]).unwrap();
        let totals = r.io_totals();
        let statistics = io.service.stats();
        for _ in 0..1024 {
            assert_eq!(io.service.tcp_state(objects[0]), Ok(State::FinWait1));
            assert_eq!(io.service.tcp_state(objects[1]), Ok(State::Established));
            assert_eq!(io.service.tcp_state(u64::MAX), Err(Errno::BadHandle));
        }
        assert_eq!(r.io_totals(), totals);
        assert_eq!(io.service.stats(), statistics);
        assert_eq!(poll_count(io, interface), 0);
        let sent = frames(io.service, r, worker, interface);
        assert_eq!(sent.len(), 1, "only the original unconsumed FIN was staged");
        assert_eq!((sent[0].len(), sent[0][53]), (60, 0x11));
        assert_eq!(io.service.tcp_state(objects[0]), Ok(State::FinWait1));
    });
}
