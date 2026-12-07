use super::*;
use crate::network::{
    Budget, Endpoint, InterfaceConfig, InterfaceId, Ipv4, Network, SocketId, TransmitStatus,
};

fn setup() -> (Network, InterfaceId, [SocketId; 2]) {
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let sockets = [n.bind_udp(i, 1000).unwrap(), n.bind_udp(i, 1001).unwrap()];
    (n, i, sockets)
}
fn enqueue(n: &mut Network, socket: SocketId) {
    n.send_udp(
        socket,
        Endpoint {
            address: Ipv4::LOOPBACK,
            port: 2000,
        },
        &[1; 1200],
        0,
    )
    .unwrap();
}
fn observe(n: &Network, i: InterfaceId) -> [Option<Observation<SocketId>>; QUEUE_DEPTH] {
    n.egress_candidates(i).unwrap().map(|candidate| {
        candidate.map(|candidate| {
            let crate::network::egress::Origin::Udp { socket, .. } = candidate.egress().origin
            else {
                panic!("UDP fixture")
            };
            Observation {
                key: socket,
                candidate,
            }
        })
    })
}
fn available(drr: &Drr<SocketId>, key: SocketId) -> usize {
    drr.flows
        .iter()
        .flatten()
        .find(|flow| flow.key == key)
        .expect("live flow")
        .deficit
}
fn accept(n: &mut Network, candidate: EgressCandidate) {
    n.transmit_candidate_recorded_with(
        candidate,
        &mut Budget::new(10000, 10000, 100),
        0,
        |_, _| TransmitStatus::<()>::Accepted,
    )
    .unwrap();
}

#[test]
fn drained_turn_advances_before_single_packet_flow_refills() {
    let (mut n, i, [a, b]) = setup();
    enqueue(&mut n, a);
    enqueue(&mut n, b);
    enqueue(&mut n, b);
    let mut drr = Drr::new();
    let items = observe(&n, i);
    drr.reconcile(&items);
    let (slot, pos) = drr.choose(&items, &[false; QUEUE_DEPTH]).unwrap();
    assert_eq!(items[pos].unwrap().key, a);
    drr.debit(slot, items[pos].unwrap().candidate.egress().wire_bytes);
    accept(&mut n, items[pos].unwrap().candidate);
    drr.reconcile(&observe(&n, i));
    enqueue(&mut n, a);
    let refilled = observe(&n, i);
    drr.reconcile(&refilled);
    let (_, pos) = drr.choose(&refilled, &[false; QUEUE_DEPTH]).unwrap();
    assert_eq!(
        refilled[pos].unwrap().key,
        b,
        "drained turn must advance before a single-packet flow refills"
    );
}

#[test]
fn continuous_datagram_preserves_credit_but_fifo_drain_and_refill_cannot_reuse_it() {
    let (mut n, i, [a, b]) = setup();
    enqueue(&mut n, a);
    enqueue(&mut n, a);
    enqueue(&mut n, b);
    let mut drr = Drr::new();
    let items = observe(&n, i);
    drr.reconcile(&items);
    let (slot, pos) = drr.choose(&items, &[false; QUEUE_DEPTH]).unwrap();
    assert_eq!(items[pos].unwrap().key, a);
    drr.debit(slot, 1228);
    accept(&mut n, items[pos].unwrap().candidate);
    let next = observe(&n, i);
    drr.reconcile(&next);
    assert_eq!(
        available(&drr, a),
        FRAME_BYTES - 1228,
        "still queued datagram must retain byte deficit"
    );
    // An old FIFO caller drains A between observations, then refills same socket.
    n.take_transmit(i, &mut Budget::new(10000, 10000, 100))
        .unwrap();
    enqueue(&mut n, a);
    drr.reconcile(&observe(&n, i));
    assert_eq!(
        available(&drr, a),
        0,
        "replacement datagram must not inherit drained queue credit"
    );
}

#[test]
fn changed_owner_key_cannot_inherit_credit_even_for_identical_live_datagram() {
    let (mut n, i, [a, b]) = setup();
    enqueue(&mut n, a);
    enqueue(&mut n, a);
    enqueue(&mut n, b);
    let mut drr = Drr::new();
    let initial = observe(&n, i).map(|o| {
        o.map(|o| Observation {
            key: if o.key == a { 1u8 } else { 2 },
            candidate: o.candidate,
        })
    });
    drr.reconcile(&initial);
    let (slot, _) = drr.choose(&initial, &[false; QUEUE_DEPTH]).unwrap();
    drr.debit(slot, 100);
    let changed = initial.map(|o| {
        o.map(|o| Observation {
            key: if o.key == 1 { 3 } else { o.key },
            ..o
        })
    });
    drr.reconcile(&changed);
    assert!(!drr.flows.iter().flatten().any(|f| f.key == 1));
    assert_eq!(
        drr.flows
            .iter()
            .flatten()
            .find(|f| f.key == 3)
            .unwrap()
            .deficit,
        0,
        "new owner key starts without creator credit"
    );
}

#[test]
fn blocked_flow_cannot_bank_quanta_across_repeated_waits() {
    let (mut n, i, [a, b]) = setup();
    enqueue(&mut n, a);
    enqueue(&mut n, b);
    let items = observe(&n, i);
    let mut drr = Drr::new();
    drr.reconcile(&items);
    for _ in 0..100 {
        let (slot, pos) = drr.choose(&items, &[false; QUEUE_DEPTH]).unwrap();
        let key = items[pos].unwrap().key;
        drr.block(slot);
        assert_eq!(
            available(&drr, key),
            0,
            "unadmitted flow must discard unused quantum"
        );
        drr.reconcile(&items);
    }
}

#[test]
fn unavailable_first_packet_never_selects_later_packet_of_same_key() {
    let (mut n, i, [a, b]) = setup();
    enqueue(&mut n, a);
    enqueue(&mut n, a);
    enqueue(&mut n, b);
    let items = observe(&n, i);
    let mut drr = Drr::new();
    drr.reconcile(&items);
    let (_, pos) = drr.choose(&items, &[true, false, false, false]).unwrap();
    assert_eq!(
        items[pos].unwrap().key,
        b,
        "blocked first packet cannot be bypassed within one flow"
    );
    assert_eq!(pos, 2);
}

#[test]
fn empty_observation_discards_every_flow_and_turn() {
    let (mut n, i, [a, _]) = setup();
    enqueue(&mut n, a);
    let items = observe(&n, i);
    let mut drr = Drr::new();
    drr.reconcile(&items);
    let (slot, _) = drr.choose(&items, &[false; QUEUE_DEPTH]).unwrap();
    drr.debit(slot, 100);
    drr.reconcile(&[None; QUEUE_DEPTH]);
    assert!(
        drr.flows.iter().all(Option::is_none),
        "idle queue must release every deficit"
    );
    assert!(!drr.turn_open);
    assert!(drr
        .choose(&[None; QUEUE_DEPTH], &[false; QUEUE_DEPTH])
        .is_none());
}
