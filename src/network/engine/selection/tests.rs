extern crate std;

use super::*;
use crate::network::{
    egress::Tuple,
    tcp::{
        channels::{Buffers, Pool},
        SocketStorage,
    },
    Endpoint6, Ipv6, RecordedTransmit, Rule, SENT_PACKETS,
};
use core::matches;
use std::vec::Vec;

fn credit() -> Budget {
    Budget::new(100_000, 100_000, 1000)
}
fn peer(port: u16) -> Endpoint {
    Endpoint {
        address: Ipv4::LOOPBACK,
        port,
    }
}
fn setup() -> (Network, InterfaceId, [SocketId; 2]) {
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let sockets = [n.bind_udp(i, 1000).unwrap(), n.bind_udp(i, 1001).unwrap()];
    (n, i, sockets)
}
fn send(n: &mut Network, s: SocketId, value: u8) {
    n.send_udp(s, peer(2000), &[value], 0).unwrap();
}
fn candidate(n: &Network, i: InterfaceId, position: usize) -> EgressCandidate {
    n.egress_candidates(i).unwrap()[position].unwrap()
}
fn accept(n: &mut Network, c: EgressCandidate, b: &mut Budget) -> Vec<u8> {
    let mut sent = Vec::new();
    let outcome = n
        .transmit_candidate_recorded_with(c, b, 0, |egress, bytes| {
            assert_eq!(egress, c.egress());
            assert_eq!(egress.wire_bytes, bytes.len());
            sent.extend_from_slice(bytes);
            TransmitStatus::<()>::Accepted
        })
        .unwrap();
    assert!(matches!(outcome, RecordedTransmit::Accepted(_)));
    sent
}
fn reject_selection(n: &mut Network, c: EgressCandidate, error: SelectionError) {
    let mut b = credit();
    let before = b.remaining();
    let stats = n.sent_stats();
    assert_eq!(
        n.transmit_candidate_recorded_with::<()>(c, &mut b, 0, |_, _| {
            panic!("invalid selection cannot reach backend")
        }),
        Err(error),
        "selection must reject stale or reordered frames before callback"
    );
    assert_eq!(b.remaining(), before);
    assert_eq!(n.sent_stats(), stats);
}

#[test]
fn selected_middle_entry_keeps_unselected_order_and_tracks_exact_bytes() {
    let (mut n, i, [a, b]) = setup();
    for (s, v) in [(a, 1), (a, 2), (b, 3)] {
        send(&mut n, s, v);
    }
    let first = candidate(&n, i, 0);
    let later = candidate(&n, i, 1);
    let other = candidate(&n, i, 2);
    let mut credit = credit();
    assert_eq!(*accept(&mut n, other, &mut credit).last().unwrap(), 3);
    assert_eq!(n.sent_stats().recorded, 1);
    assert_eq!(candidate(&n, i, 0), first);
    assert_eq!(candidate(&n, i, 1), later);
    reject_selection(&mut n, later, SelectionError::EarlierFlowPacket);
    assert_eq!(*accept(&mut n, first, &mut credit).last().unwrap(), 1);
    assert_eq!(*accept(&mut n, later, &mut credit).last().unwrap(), 2);
    assert_eq!(credit.remaining().transmit_bytes, 100_000 - 3 * 29);
    assert_eq!(n.sent_stats().recorded, 3);
    assert!(n.egress_candidates(i).unwrap().iter().all(Option::is_none));
}

#[test]
fn same_udp_socket_keeps_fifo_even_across_different_remote_peers() {
    let (mut n, i, [a, b]) = setup();
    send(&mut n, a, 1);
    n.send_udp(a, peer(2001), &[2], 0).unwrap();
    send(&mut n, b, 3);
    let later = candidate(&n, i, 1);
    reject_selection(&mut n, later, SelectionError::EarlierFlowPacket);
    let other = candidate(&n, i, 2);
    accept(&mut n, other, &mut credit());
    reject_selection(&mut n, later, SelectionError::EarlierFlowPacket);
}

#[test]
fn identical_replacement_and_replayed_tokens_never_alias_the_new_packet() {
    let (mut n, i, [a, _]) = setup();
    send(&mut n, a, 1);
    let old = candidate(&n, i, 0);
    let bytes = accept(&mut n, old, &mut credit());
    n.enqueue(0, Frame::from_bytes(&bytes).unwrap()).unwrap();
    let fresh = candidate(&n, i, 0);
    assert_eq!(old.egress(), fresh.egress());
    assert_ne!(
        old, fresh,
        "identical packet replacement requires a fresh ticket"
    );
    reject_selection(&mut n, old, SelectionError::StaleCandidate);
    assert_eq!(accept(&mut n, fresh, &mut credit()), bytes);
    reject_selection(&mut n, fresh, SelectionError::StaleCandidate);
}

#[test]
fn wrap_and_non_head_removal_never_treat_physical_slots_as_fifo_positions() {
    let (mut n, i, [a, b]) = setup();
    for value in 0..3 {
        send(&mut n, a, value);
        n.take_transmit(i, &mut credit()).unwrap();
    }
    for (s, v) in [(a, 10), (b, 20), (a, 11), (b, 21)] {
        send(&mut n, s, v);
    }
    let candidates = n.egress_candidates(i).unwrap().map(Option::unwrap);
    let mut values = Vec::new();
    for index in [1, 0, 3, 2] {
        values.push(
            *accept(&mut n, candidates[index], &mut credit())
                .last()
                .unwrap(),
        );
    }
    assert_eq!(
        values,
        [20, 10, 21, 11],
        "selected handoff must use the logical wrapped entry"
    );
}

#[test]
fn non_head_rejection_and_backpressure_leave_every_cursor_and_credit_untouched() {
    let (mut n, i, [a, b]) = setup();
    send(&mut n, a, 1);
    send(&mut n, b, 2);
    let before = n.egress_candidates(i).unwrap();
    let selected = before[1].unwrap();
    let mut budget = credit();
    let remaining = budget.remaining();
    let stats = n.stats(i).unwrap();
    assert_eq!(
        n.transmit_candidate_recorded_with(selected, &mut budget, 0, |_, _| {
            TransmitStatus::<u8>::Backpressured
        }),
        Ok(RecordedTransmit::Backpressured)
    );
    assert_eq!(
        n.transmit_candidate_recorded_with(selected, &mut budget, 0, |_, _| {
            TransmitStatus::Rejected(7u8)
        }),
        Ok(RecordedTransmit::Rejected(7))
    );
    assert_eq!(n.egress_candidates(i).unwrap(), before);
    assert_eq!(budget.remaining(), remaining);
    assert_eq!(n.stats(i).unwrap(), stats);
    assert_eq!(n.sent_stats().recorded, 0);
    accept(&mut n, selected, &mut budget);
    assert_eq!(candidate(&n, i, 0), before[0].unwrap());
}

#[test]
fn non_head_budget_clock_and_full_history_fail_before_any_backend_attempt() {
    let (mut n, i, [a, b]) = setup();
    send(&mut n, a, 1);
    send(&mut n, b, 2);
    let selected = candidate(&n, i, 1);
    for mut short in [Budget::new(100, 28, 10), Budget::new(100, 100, 0)] {
        assert_eq!(
            n.transmit_candidate_recorded_with::<()>(selected, &mut short, 0, |_, _| {
                panic!("original budget admission before selected backend")
            }),
            Err(SelectionError::Network(Error::BudgetExhausted))
        );
    }
    n.time(10).unwrap();
    assert_eq!(
        n.transmit_candidate_recorded_with::<()>(selected, &mut credit(), 9, |_, _| {
            panic!("original clock admission before selected backend")
        }),
        Err(SelectionError::Network(Error::ClockReversed))
    );
    assert_eq!(candidate(&n, i, 1), selected);
    // A separate fresh fixture avoids expiring the history in the clock check.
    let (mut n, i, [a, b]) = setup();
    for _ in 0..SENT_PACKETS {
        send(&mut n, a, 0);
        let head = candidate(&n, i, 0);
        accept(&mut n, head, &mut credit());
    }
    send(&mut n, a, 1);
    send(&mut n, b, 2);
    let selected = candidate(&n, i, 1);
    reject_selection(
        &mut n,
        selected,
        SelectionError::Network(Error::SentHistoryFull),
    );
    assert_eq!(n.sent_stats().recorded, SENT_PACKETS as u64);
    assert_eq!(candidate(&n, i, 1), selected);
}

#[test]
fn family_and_socket_generation_and_interface_instance_remain_exact() {
    let (mut n, i, [a, _]) = setup();
    let six = n.bind_udp6(i, 1000).unwrap();
    send(&mut n, a, 4);
    n.send_udp6(
        six,
        Endpoint6 {
            address: Ipv6::LOOPBACK,
            port: 2000,
        },
        &[6],
        0,
    )
    .unwrap();
    let four = candidate(&n, i, 0);
    let six = candidate(&n, i, 1);
    assert!(matches!(
        six.egress().origin,
        Origin::Udp {
            tuple: Tuple::V6 { .. },
            ..
        }
    ));
    accept(&mut n, six, &mut credit());
    n.close_udp(a).unwrap();
    let fresh = n.bind_udp(i, 1000).unwrap();
    send(&mut n, fresh, 4);
    reject_selection(&mut n, four, SelectionError::StaleCandidate);
    let (mut other, _, _) = setup();
    reject_selection(
        &mut other,
        candidate(&n, i, 0),
        SelectionError::Network(Error::StaleInterface),
    );
    let old = candidate(&n, i, 0);
    n.remove_interface(i).unwrap();
    n.add_interface(InterfaceConfig::loopback()).unwrap();
    reject_selection(&mut n, old, SelectionError::Network(Error::StaleInterface));
}

#[test]
fn original_filter_purge_and_link_reset_cannot_resurrect_selected_packets() {
    let (mut n, i, [a, b]) = setup();
    send(&mut n, a, 1);
    send(&mut n, b, 2);
    let first = candidate(&n, i, 0);
    let other = candidate(&n, i, 1);
    let mut filter = Policy::new(Action::Allow, Action::Allow);
    filter
        .push(Rule {
            direction: Direction::Egress,
            matcher: filter::Matcher::Ipv4 {
                source: None,
                destination: None,
                protocol: Some(17),
                source_port: Some(filter::PortRange::new(1000, 1000).unwrap()),
                destination_port: None,
            },
            action: Action::Drop,
        })
        .unwrap();
    assert_eq!(n.set_filter(i, filter).unwrap(), 1);
    reject_selection(&mut n, first, SelectionError::StaleCandidate);
    assert_eq!(candidate(&n, i, 0), other);
    n.set_link(i, false).unwrap();
    reject_selection(&mut n, other, SelectionError::Network(Error::LinkDown));
    n.set_link(i, true).unwrap();
    reject_selection(&mut n, other, SelectionError::StaleCandidate);
}

#[test]
fn tcp_distinct_tuples_may_interleave_but_same_stream_never_overtakes() {
    let (mut n, i, _) = setup();
    let mut storage = [SocketStorage::EMPTY; 2];
    let mut ar = [0; 128];
    let mut at = [0; 128];
    let mut br = [0; 128];
    let mut bt = [0; 128];
    let mut buffers = [
        Some(Buffers::new(&mut ar, &mut at).unwrap()),
        Some(Buffers::new(&mut br, &mut bt).unwrap()),
    ];
    let mut pool = Pool::open(&mut n, i, &mut storage, &mut buffers, 0, 1234, 5000).unwrap();
    pool.connect(&n, 3000, peer(4000)).unwrap();
    pool.connect(&n, 3001, peer(4000)).unwrap();
    pool.poll(&mut n, 0, 4).unwrap();
    let head_frame = n.transmit_head(i, &credit()).unwrap();
    n.enqueue(0, head_frame).unwrap();
    let first = candidate(&n, i, 0);
    let other = candidate(&n, i, 1);
    let same = candidate(&n, i, 2);
    assert!(matches!(first.egress().origin, Origin::Tcp(_)));
    assert_ne!(first.egress().origin, other.egress().origin);
    assert_eq!(first.egress().origin, same.egress().origin);
    reject_selection(&mut n, same, SelectionError::EarlierFlowPacket);
    accept(&mut n, other, &mut credit());
    accept(&mut n, first, &mut credit());
    accept(&mut n, same, &mut credit());
}

#[test]
fn control_flow_stays_fifo_while_an_independent_socket_can_pass() {
    let (mut n, i, [a, _]) = setup();
    n.send_echo(i, Ipv4::LOOPBACK, 1, 1, &[1], 0).unwrap();
    n.send_echo(i, Ipv4::LOOPBACK, 2, 2, &[2], 0).unwrap();
    send(&mut n, a, 3);
    let later = candidate(&n, i, 1);
    reject_selection(&mut n, later, SelectionError::EarlierFlowPacket);
    let udp = candidate(&n, i, 2);
    accept(&mut n, udp, &mut credit());
    reject_selection(&mut n, later, SelectionError::EarlierFlowPacket);
}

#[test]
fn selected_fragment_cursor_rejects_replay_and_keeps_original_origin_after_interleaving() {
    let mut n = Network::new().unwrap();
    let local = Ipv4([10, 0, 0, 1]);
    let peer = Ipv4([10, 0, 0, 2]);
    let i = n
        .add_interface(InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, 1]), local, 24, 68).unwrap())
        .unwrap();
    let a = n.bind_udp(i, 1000).unwrap();
    let b = n.bind_udp(i, 1001).unwrap();
    for (port, data) in [(1000, &[1][..]), (1001, &[9; 90][..])] {
        let udp = wire::udp_packet(local, peer, port, 2000, data);
        let packet = fragment::allow(wire::ipv4(local, peer, 17, udp.as_bytes()));
        n.enqueue(
            0,
            wire::wrap_ethernet(packet, Mac([2, 0, 0, 0, 0, 1]), Mac([2, 0, 0, 0, 0, 2])),
        )
        .unwrap();
    }
    let first = candidate(&n, i, 0);
    let fragmented = candidate(&n, i, 1);
    assert!(matches!(first.egress().origin,Origin::Udp{socket,..} if socket==a));
    assert!(matches!(fragmented.egress().origin,Origin::Udp{socket,..} if socket==b));
    let before = n.stats(i).unwrap();
    let mut credit = credit();
    let initial = accept(&mut n, fragmented, &mut credit);
    assert_eq!(wire::ip_header(&initial[14..]).unwrap().offset, 0);
    reject_selection(&mut n, fragmented, SelectionError::StaleCandidate);
    accept(&mut n, first, &mut credit);
    let mut sizes = [initial.len(), 0, 0];
    for (index, size) in sizes.iter_mut().enumerate().skip(1) {
        let piece = candidate(&n, i, 0);
        assert_eq!(piece.egress().origin, fragmented.egress().origin);
        let bytes = accept(&mut n, piece, &mut credit);
        *size = bytes.len();
        assert_eq!(wire::ip_header(&bytes[14..]).unwrap().offset, index * 48);
        reject_selection(&mut n, piece, SelectionError::StaleCandidate);
    }
    assert_eq!(sizes, [82, 82, 60]);
    assert_eq!(n.stats(i).unwrap().tx_bytes - before.tx_bytes, 284);
    assert_eq!(credit.remaining().transmit_bytes, 100_000 - 284);
    assert_eq!(n.sent_stats().recorded, 2);
}

#[test]
fn candidate_reads_are_pure_and_selected_dad_probe_commits_only_on_accept() {
    let mut n = Network::new().unwrap();
    let i = n
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, 1]), Ipv4([10, 0, 0, 1]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    let address = Ipv6([0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    n.configure_ipv6(
        i,
        crate::network::Ipv6Config::new(address, 64, None).unwrap(),
        0,
        0,
    )
    .unwrap();
    let state = n.poll_ipv6_dad(i, 0).unwrap();
    let selected = candidate(&n, i, 0);
    let stats = n.stats(i).unwrap();
    let history = n.sent_stats();
    for _ in 0..16 {
        assert_eq!(candidate(&n, i, 0), selected);
    }
    assert_eq!(n.ipv6_address(i).unwrap(), state);
    assert_eq!(n.stats(i).unwrap(), stats);
    assert_eq!(n.sent_stats(), history);
    assert_eq!(n.now, 0);
    let outcome = n
        .transmit_candidate_recorded_with(selected, &mut credit(), 0, |_, _| {
            TransmitStatus::<()>::Backpressured
        })
        .unwrap();
    assert_eq!(outcome, RecordedTransmit::Backpressured);
    assert_eq!(n.ipv6_address(i).unwrap(), state);
    accept(&mut n, selected, &mut credit());
    assert_eq!(
        n.poll_ipv6_dad(i, 0).unwrap().state,
        crate::network::AddressState6::Waiting { until: 1000 }
    );
}
