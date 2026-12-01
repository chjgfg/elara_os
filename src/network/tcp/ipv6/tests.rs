use super::*;
use crate::network::ipv6::wire as wire6;
use crate::network::{
    Action, AddressState6, Budget, Direction, Endpoint6, InterfaceConfig, InterfaceId, Ipv4, Ipv6,
    Ipv6Config, Mac, Matcher, PacketError, Policy, PortRange, Receive, RecordedTransmit, Rule,
    TrackingExemption, TransmitStatus, TransmitTracking,
};
use core::{assert, assert_eq, assert_ne, panic};

fn address(n: u8) -> Ipv6 {
    Ipv6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, n])
}
fn credit() -> Budget {
    Budget::new(1_000_000, 1_000_000, 10000)
}
struct Node<'a> {
    n: Network,
    i: InterfaceId,
    t: Service<'a>,
}
fn ready(n: &mut Network, i: InterfaceId) {
    assert_eq!(
        n.poll_ipv6_dad(i, 0).unwrap().state,
        AddressState6::ProbeQueued
    );
    n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        n.poll_ipv6_dad(i, 0).unwrap().state,
        AddressState6::Waiting { until: 1000 }
    );
    assert_eq!(
        n.poll_ipv6_dad(i, 1000).unwrap().state,
        AddressState6::Preferred
    );
}
#[inline(never)]
fn configured(last: u8) -> (Network, InterfaceId) {
    let mut n = Network::new().unwrap();
    let i = n
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, last]), Ipv4([10, 0, 0, last]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    n.configure_ipv6(i, Ipv6Config::new(address(last), 64, None).unwrap(), 0, 0)
        .unwrap();
    ready(&mut n, i);
    (n, i)
}
#[inline(never)]
fn node<'a>(last: u8, storage: &'a mut [SocketStorage<'a>]) -> Node<'a> {
    let (mut n, i) = configured(last);
    let t = Service::open(&mut n, i, storage, 1000, 0x12345678 + last as u64, 5000).unwrap();
    Node { n, i, t }
}
fn relay(a: &mut Node<'_>, b: &mut Node<'_>, now: u64) {
    for _ in 0..4 {
        match a.n.take_transmit(a.i, &mut credit()) {
            Ok(frame) => {
                b.n.ingest(b.i, frame.as_bytes(), now, &mut credit())
                    .unwrap();
            }
            Err(Error::WouldBlock) => return,
            Err(other) => panic!("relay failed {other:?}"),
        }
    }
}
fn tick(a: &mut Node<'_>, b: &mut Node<'_>, now: u64) {
    a.t.poll(&mut a.n, now, 4).unwrap();
    b.t.poll(&mut b.n, now, 4).unwrap();
    relay(a, b, now);
    relay(b, a, now);
}
fn establish(a: &mut Node<'_>, b: &mut Node<'_>, client: Id, server: Id) -> u64 {
    for step in 0..200 {
        let now = 1000 + step * 10;
        tick(a, b, now);
        if a.t.state(&a.n, client) == Ok(State::Established)
            && b.t.state(&b.n, server) == Ok(State::Established)
        {
            return now;
        }
    }
    panic!("TCP6 real Ethernet/ND handshake not completed");
}
fn segment(source: u16, destination: u16) -> [u8; 20] {
    let mut bytes = [0; 20];
    bytes[..2].copy_from_slice(&source.to_be_bytes());
    bytes[2..4].copy_from_slice(&destination.to_be_bytes());
    bytes[12] = 0x50;
    bytes[13] = 2;
    bytes[14..16].copy_from_slice(&4096u16.to_be_bytes());
    bytes
}
fn packet6(source: Endpoint6, destination: Endpoint6) -> Frame {
    let mut f = Frame::empty();
    f.len = 60;
    f.bytes[0] = 0x60;
    f.bytes[4..6].copy_from_slice(&20u16.to_be_bytes());
    f.bytes[6] = 6;
    f.bytes[7] = 64;
    f.bytes[8..24].copy_from_slice(&source.address.0);
    f.bytes[24..40].copy_from_slice(&destination.address.0);
    f.bytes[40..60].copy_from_slice(&segment(source.port, destination.port));
    let checksum =
        wire6::transport_checksum(source.address, destination.address, 6, &f.bytes[40..60]);
    f.bytes[56..58].copy_from_slice(&checksum.to_be_bytes());
    f
}
fn incoming6(last: u8, port: u16) -> Frame {
    super::super::wire::wrap_ethernet(
        packet6(
            Endpoint6 {
                address: address(2),
                port: 53000,
            },
            Endpoint6 {
                address: address(last),
                port,
            },
        ),
        Mac([2, 0, 0, 0, 0, 2]),
        Mac([2, 0, 0, 0, 0, last]),
    )
}
#[test]
fn tcp6_ethernet_nd_real_stream_half_close_quiescence_and_reclaim() {
    let (mut ac, mut bc) = ([SocketStorage::EMPTY], [SocketStorage::EMPTY]);
    let (mut ar, mut at, mut br, mut bt) = ([0; 256], [0; 256], [0; 256], [0; 256]);
    let mut a = node(1, &mut ac);
    let mut b = node(2, &mut bc);
    let server = b.t.listen6(&b.n, 80, &mut br, &mut bt).unwrap();
    assert_eq!(b.t.accept6(&b.n, server), Ok(Accept6::Pending));
    assert_eq!(
        b.t.accept(&b.n, server),
        Err(Failure::Core(Error::AddressFamilyMismatch))
    );
    let client =
        a.t.connect6(
            &a.n,
            53000,
            Endpoint6 {
                address: address(2),
                port: 80,
            },
            &mut ar,
            &mut at,
        )
        .unwrap();
    let now = establish(&mut a, &mut b, client, server);
    assert_eq!(
        b.t.accept6(&b.n, server),
        Ok(Accept6::Connected(Endpoint6 {
            address: address(1),
            port: 53000
        }))
    );
    assert_eq!(a.t.send(&a.n, client, b"actual-tcp6"), Ok(11));
    a.t.close_write(&a.n, client).unwrap();
    assert_eq!(a.t.quiescence(&a.n, client), Ok(Quiescence::Pending));
    let mut data = [0; 32];
    let mut received = 0;
    let mut eof = false;
    let mut replied = false;
    let mut reverse = 0;
    for step in 1..300 {
        tick(&mut a, &mut b, now + step * 10);
        match b.t.receive(&b.n, server, &mut data[received..]).unwrap() {
            Read::Bytes(n) => received += n,
            Read::WouldBlock => {}
            Read::EndOfStream => eof = true,
        }
        if received == 11 && !replied {
            assert_eq!(b.t.send(&b.n, server, b"reply6"), Ok(6));
            b.t.close_write(&b.n, server).unwrap();
            replied = true;
        }
        let mut out = [0; 6];
        match a.t.receive(&a.n, client, &mut out).unwrap() {
            Read::Bytes(n) => {
                assert_eq!(&out[..n], &b"reply6"[reverse..reverse + n]);
                reverse += n;
            }
            Read::WouldBlock | Read::EndOfStream => {}
        }
        if eof
            && reverse == 6
            && a.t.quiescence(&a.n, client) == Ok(Quiescence::FinAcknowledged)
            && b.t.quiescence(&b.n, server) == Ok(Quiescence::ClosedUnconfirmed)
        {
            assert_eq!(a.t.state(&a.n, client), Ok(State::TimeWait));
            assert_eq!(b.t.state(&b.n, server), Ok(State::Closed));
            assert_eq!(&data[..received], b"actual-tcp6");
            let own = packet6(endpoint6(1, 53000), endpoint6(2, 80));
            assert!(a.t.outgoing.push(own.clone()).is_ok());
            assert_eq!(a.t.quiescence(&a.n, client), Ok(Quiescence::Pending));
            a.t.outgoing.pop().unwrap();
            let sibling = packet6(endpoint6(1, 53000), endpoint6(2, 81));
            assert!(a.t.outgoing.push(sibling).is_ok());
            assert_eq!(
                a.t.quiescence(&a.n, client),
                Ok(Quiescence::FinAcknowledged)
            );
            a.t.outgoing.pop().unwrap();
            a.n.tcp_send6(a.t.lease, own, now + step * 10).unwrap();
            assert_eq!(a.t.quiescence(&a.n, client), Ok(Quiescence::Pending));
            a.n.take_transmit(a.i, &mut credit()).unwrap();
            let reverse = ethernet(packet6(endpoint6(2, 80), endpoint6(1, 53000)), 2, 1);
            a.n.ingest(a.i, reverse.as_bytes(), now + step * 10, &mut credit())
                .unwrap();
            assert_eq!(a.t.quiescence(&a.n, client), Ok(Quiescence::Pending));
            a.n.tcp_take(a.t.lease).unwrap();
            assert_eq!(
                a.t.quiescence(&a.n, client),
                Ok(Quiescence::FinAcknowledged)
            );
            a.t.retire(&mut a.n, client, Remove::AbortUnconfirmed)
                .unwrap();
            b.t.retire(&mut b.n, server, Remove::AbortUnconfirmed)
                .unwrap();
            assert!(a.t.outgoing.front().is_none() && b.t.outgoing.front().is_none());
            assert_eq!(
                a.n.take_transmit(a.i, &mut credit()).err(),
                Some(Error::WouldBlock)
            );
            assert_eq!(
                b.n.take_transmit(b.i, &mut credit()).err(),
                Some(Error::WouldBlock)
            );
            return;
        }
    }
    panic!("TCP6 stream/FIN did not drain received={received} reverse={reverse} eof={eof} states={:?}/{:?} quiescence={:?}/{:?}", a.t.state(&a.n, client), b.t.state(&b.n, server), a.t.quiescence(&a.n, client), b.t.quiescence(&b.n, server));
}
#[test]
fn tcp6_reserved_failure_keeps_buffers_identity_port_and_passive_family() {
    let mut storage = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 64], [0; 64]);
    let mut a = node(1, &mut storage);
    let reserved = a.t.reserve(&a.n, &mut rx, &mut tx).unwrap();
    assert_eq!(
        a.t.reconnect6(
            &a.n,
            reserved,
            53000,
            Endpoint6 {
                address: address(2),
                port: 0
            }
        ),
        Err(Failure::InvalidConfig)
    );
    assert_eq!(a.t.state(&a.n, reserved), Ok(State::Closed));
    assert!(a.t.retired[reserved.slot].is_some());
    let first = a.t.listen6_reserved(&a.n, reserved, 80).unwrap();
    assert_ne!(first, reserved);
    assert_eq!(a.t.state(&a.n, reserved), Err(Failure::StaleSocket));
    a.t.retire(&mut a.n, first, Remove::AbortUnconfirmed)
        .unwrap();
    assert_eq!(a.t.listen_reserved(&a.n, first, 80), Err(Failure::PortUsed));
    assert_eq!(a.t.state(&a.n, first), Ok(State::Closed));
    let second = a.t.relisten(&a.n, first).unwrap();
    assert_ne!(first, second);
    assert_eq!(a.t.accept6(&a.n, second), Ok(Accept6::Pending));
    assert_eq!(
        a.t.accept(&a.n, second),
        Err(Failure::Core(Error::AddressFamilyMismatch))
    );
}
#[test]
fn tcp6_tentative_and_absent_routes_do_not_consume_reserved_buffers_or_ports() {
    let mut storage = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 64], [0; 64]);
    let mut n = Network::new().unwrap();
    let i = n
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, 1]), Ipv4([10, 0, 0, 1]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    let mut t = Service::open(&mut n, i, &mut storage, 0, 17, 5000).unwrap();
    let r = t.reserve(&n, &mut rx, &mut tx).unwrap();
    assert_eq!(
        t.reconnect6(
            &n,
            r,
            53000,
            Endpoint6 {
                address: address(2),
                port: 80
            }
        ),
        Err(Failure::Core(Error::InvalidConfig))
    );
    n.configure_ipv6(i, Ipv6Config::new(address(1), 64, None).unwrap(), 0, 0)
        .unwrap();
    assert_eq!(
        t.reconnect6(
            &n,
            r,
            53000,
            Endpoint6 {
                address: address(2),
                port: 80
            }
        ),
        Err(Failure::Core(Error::AddressTentative))
    );
    assert_eq!(t.unused_port(53000), Ok(()));
    assert!(t.retired[r.slot].is_some());
    ready(&mut n, i);
    assert_eq!(
        t.reconnect6(
            &n,
            r,
            53000,
            Endpoint6 {
                address: Ipv6::LOOPBACK,
                port: 80
            }
        ),
        Err(Failure::Core(Error::NoRoute))
    );
    let fresh = t
        .reconnect6(
            &n,
            r,
            53000,
            Endpoint6 {
                address: address(2),
                port: 80,
            },
        )
        .unwrap();
    assert_eq!(t.state(&n, fresh), Ok(State::SynSent));
}
#[test]
fn tcp6_filter_ports_reject_before_neighbor_disclosure() {
    let mut storage = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 64], [0; 64]);
    let mut a = node(1, &mut storage);
    let mut policy = Policy::new(Action::Allow, Action::Allow);
    policy
        .push(Rule {
            direction: Direction::Egress,
            matcher: Matcher::Ipv6 {
                source: None,
                destination: None,
                protocol: Some(6),
                source_port: None,
                destination_port: Some(PortRange::new(80, 80).unwrap()),
            },
            action: Action::Drop,
        })
        .unwrap();
    a.n.set_filter(a.i, policy).unwrap();
    a.t.connect6(
        &a.n,
        53000,
        Endpoint6 {
            address: address(2),
            port: 80,
        },
        &mut rx,
        &mut tx,
    )
    .unwrap();
    assert_eq!(
        a.t.poll(&mut a.n, 1000, 4).unwrap().egress,
        Egress::Rejected(Error::Filtered)
    );
    assert_eq!(
        a.n.take_transmit(a.i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
}
#[test]
fn tcp6_corrupt_checksum_header_ports_and_source_never_enter_receive_queue() {
    let mut storage = [SocketStorage::EMPTY];
    let mut a = node(1, &mut storage);
    let frame = incoming6(1, 80);
    let mut bad = frame.clone();
    bad.bytes[14 + 40 + 4] ^= 1;
    assert_eq!(
        a.n.ingest(a.i, bad.as_bytes(), 1000, &mut credit()),
        Err(Error::Packet(PacketError::Checksum))
    );
    let mut bad = frame.clone();
    bad.bytes[14 + 40 + 12] = 0x10;
    assert_eq!(
        a.n.ingest(a.i, bad.as_bytes(), 1000, &mut credit()),
        Err(Error::Packet(PacketError::Tcp))
    );
    let mut bad = frame.clone();
    bad.bytes[14 + 40..14 + 40 + 2].fill(0);
    bad.bytes[70..72].fill(0);
    let checksum = wire6::transport_checksum(address(2), address(1), 6, &bad.bytes[54..74]);
    bad.bytes[70..72].copy_from_slice(&checksum.to_be_bytes());
    assert_eq!(
        a.n.ingest(a.i, bad.as_bytes(), 1000, &mut credit()),
        Err(Error::Packet(PacketError::Tcp))
    );
    let mut bad = frame.clone();
    bad.bytes[22] = 0xff;
    bad.bytes[70..72].fill(0);
    let source = Ipv6(bad.bytes[22..38].try_into().unwrap());
    let checksum = wire6::transport_checksum(source, address(1), 6, &bad.bytes[54..74]);
    bad.bytes[70..72].copy_from_slice(&checksum.to_be_bytes());
    assert_eq!(
        a.n.ingest(a.i, bad.as_bytes(), 1000, &mut credit()),
        Err(Error::Packet(PacketError::Source))
    );
    assert_eq!(a.n.tcp_take(a.t.lease).err(), Some(Error::WouldBlock));
    assert_eq!(
        a.n.ingest(a.i, frame.as_bytes(), 1000, &mut credit()),
        Ok(Receive::Tcp)
    );
    assert_eq!(
        a.n.tcp_take(a.t.lease).unwrap().as_bytes(),
        &frame.as_bytes()[14..]
    );
}
#[test]
fn tcp6_original_four_ingress_slots_and_budget_remain_bounded() {
    let mut storage = [SocketStorage::EMPTY];
    let mut a = node(1, &mut storage);
    let frame = incoming6(1, 80);
    let mut empty = Budget::new(0, 0, 0);
    assert_eq!(
        a.n.ingest(a.i, frame.as_bytes(), 1000, &mut empty),
        Err(Error::BudgetExhausted)
    );
    assert_eq!(a.n.tcp_take(a.t.lease).err(), Some(Error::WouldBlock));
    for _ in 0..4 {
        assert_eq!(
            a.n.ingest(a.i, frame.as_bytes(), 1000, &mut credit()),
            Ok(Receive::Tcp)
        );
    }
    assert_eq!(
        a.n.ingest(a.i, frame.as_bytes(), 1000, &mut credit()),
        Err(Error::ReceiveFull)
    );
    for _ in 0..4 {
        assert!(a.n.tcp_take(a.t.lease).is_ok());
    }
    assert_eq!(a.n.tcp_take(a.t.lease).err(), Some(Error::WouldBlock));
}
#[test]
fn tcp6_wire_rejection_retains_frame_credit_and_explicit_history_exemption() {
    let mut storage = [SocketStorage::EMPTY];
    let mut a = node(1, &mut storage);
    let frame = packet6(
        Endpoint6 {
            address: address(1),
            port: 53000,
        },
        Endpoint6 {
            address: address(1),
            port: 80,
        },
    );
    a.n.tcp_send6(a.t.lease, frame, 1000).unwrap();
    let mut budget = credit();
    let before = budget.remaining();
    assert_eq!(
        a.n.transmit_with::<()>(a.i, &mut budget, |_| TransmitStatus::Backpressured),
        Ok(TransmitStatus::Backpressured)
    );
    assert_eq!(budget.remaining(), before);
    assert_eq!(
        a.n.transmit_with(a.i, &mut budget, |_| TransmitStatus::Rejected(7)),
        Ok(TransmitStatus::Rejected(7))
    );
    assert_eq!(budget.remaining(), before);
    assert_eq!(
        a.n.transmit_recorded_with::<()>(a.i, &mut budget, 1000, |_| TransmitStatus::Accepted),
        Ok(RecordedTransmit::Accepted(TransmitTracking::Exempt(
            TrackingExemption::NotIpv4
        )))
    );
    assert_ne!(budget.remaining(), before);
    assert_eq!(
        a.n.take_transmit(a.i, &mut budget).err(),
        Some(Error::WouldBlock)
    );
}

fn endpoint4(last: u8, port: u16) -> crate::network::Endpoint {
    crate::network::Endpoint {
        address: Ipv4([10, 0, 0, last]),
        port,
    }
}
fn endpoint6(last: u8, port: u16) -> Endpoint6 {
    Endpoint6 {
        address: address(last),
        port,
    }
}
fn packet4(source: crate::network::Endpoint, destination: crate::network::Endpoint) -> Frame {
    let mut tcp = segment(source.port, destination.port);
    let mut pseudo = [0; 32];
    pseudo[..4].copy_from_slice(&source.address.0);
    pseudo[4..8].copy_from_slice(&destination.address.0);
    pseudo[9] = 6;
    pseudo[11] = 20;
    pseudo[12..].copy_from_slice(&tcp);
    tcp[16..18].copy_from_slice(&crate::network::wire::checksum(&pseudo).to_be_bytes());
    crate::network::wire::ipv4(source.address, destination.address, 6, &tcp)
}
fn ethernet(frame: Frame, source: u8, destination: u8) -> Frame {
    crate::network::wire::wrap_ethernet(
        frame,
        Mac([2, 0, 0, 0, 0, source]),
        Mac([2, 0, 0, 0, 0, destination]),
    )
}
#[test]
fn tcp6_and_tcp4_compete_for_same_four_ingress_slots_in_fifo_order() {
    let mut storage = [SocketStorage::EMPTY];
    let mut a = node(1, &mut storage);
    let v4 = ethernet(packet4(endpoint4(2, 53000), endpoint4(1, 80)), 2, 1);
    let v6 = incoming6(1, 80);
    for f in [&v4, &v6, &v4, &v6] {
        assert_eq!(
            a.n.ingest(a.i, f.as_bytes(), 1000, &mut credit()),
            Ok(Receive::Tcp)
        );
    }
    for f in [&v4, &v6] {
        assert_eq!(
            a.n.ingest(a.i, f.as_bytes(), 1000, &mut credit()),
            Err(Error::ReceiveFull)
        );
    }
    for f in [&v4, &v6, &v4, &v6] {
        assert_eq!(a.n.tcp_take(a.t.lease).unwrap().as_bytes(), ethernet_ip(f));
    }
    assert_eq!(a.n.tcp_take(a.t.lease).err(), Some(Error::WouldBlock));
}
#[test]
fn tcp6_and_tcp4_share_four_descriptors_and_never_reuse_cross_family_ports() {
    let mut storage = [SocketStorage::EMPTY; 4];
    let (mut rx, mut tx) = ([[0; 64]; 4], [[0; 64]; 4]);
    let mut a = node(1, &mut storage);
    let mut ids = [None; 4];
    for (index, (r, t)) in rx.iter_mut().zip(tx.iter_mut()).enumerate() {
        let reserved = a.t.reserve(&a.n, r, t).unwrap();
        let id = if index % 2 == 0 {
            a.t.reconnect6(&a.n, reserved, 53000 + index as u16, endpoint6(2, 80))
        } else {
            a.t.reconnect(&a.n, reserved, 53000 + index as u16, endpoint4(2, 80))
        }
        .unwrap();
        ids[index] = Some(id);
    }
    assert_eq!(a.t.free_slot(), Err(Failure::Capacity));
    let id = ids[0].unwrap();
    a.t.retire(&mut a.n, id, Remove::AbortUnconfirmed).unwrap();
    assert_eq!(
        a.t.reconnect(&a.n, id, 53000, endpoint4(2, 80)),
        Err(Failure::PortUsed)
    );
    assert_eq!(a.t.state(&a.n, id), Ok(State::Closed));
    let fresh = a.t.reconnect(&a.n, id, 54000, endpoint4(2, 80)).unwrap();
    assert_eq!(a.t.state(&a.n, fresh), Ok(State::SynSent));
    assert_eq!(a.t.state(&a.n, id), Err(Failure::StaleSocket));
    a.t.retire(&mut a.n, fresh, Remove::AbortUnconfirmed)
        .unwrap();
    assert_eq!(
        a.t.reconnect6(&a.n, fresh, 54000, endpoint6(2, 80)),
        Err(Failure::PortUsed)
    );
    for id in ids.into_iter().flatten().skip(1) {
        a.t.retire(&mut a.n, id, Remove::AbortUnconfirmed).unwrap();
    }
}
#[test]
fn tcp6_flow_pending_and_purge_distinguish_both_families_and_remote_peers() {
    let mut storage = [SocketStorage::EMPTY];
    let mut a = node(1, &mut storage);
    let peer4 = endpoint4(1, 80);
    let peer6 = endpoint6(1, 80);
    let own4 = packet4(endpoint4(1, 53000), peer4);
    let own6 = packet6(endpoint6(1, 53000), peer6);
    let other6 = packet6(endpoint6(1, 53000), endpoint6(1, 81));
    a.n.tcp_send(a.t.lease, own4.clone(), 1000).unwrap();
    a.n.tcp_send6(a.t.lease, own6.clone(), 1000).unwrap();
    a.n.tcp_send6(a.t.lease, other6.clone(), 1000).unwrap();
    assert_eq!(a.n.tcp_flow_pending(a.t.lease, 53000, peer4), Ok(true));
    assert_eq!(a.n.tcp_flow_pending(a.t.lease, 53000, peer6), Ok(true));
    a.n.tcp_purge_flow(a.t.lease, 53000, peer6).unwrap();
    assert_eq!(a.n.tcp_flow_pending(a.t.lease, 53000, peer6), Ok(false));
    assert_eq!(a.n.tcp_flow_pending(a.t.lease, 53000, peer4), Ok(true));
    assert_eq!(
        a.n.tcp_flow_pending(a.t.lease, 53000, endpoint6(1, 81)),
        Ok(true)
    );
    for f in [own4, other6] {
        assert_eq!(
            ethernet_ip(&a.n.take_transmit(a.i, &mut credit()).unwrap()),
            f.as_bytes()
        );
    }
    let rx4 = ethernet(packet4(endpoint4(2, 80), endpoint4(1, 53000)), 2, 1);
    let rx6 = ethernet(packet6(endpoint6(2, 80), endpoint6(1, 53000)), 2, 1);
    let sibling6 = ethernet(packet6(endpoint6(2, 81), endpoint6(1, 53000)), 2, 1);
    for f in [&rx4, &rx6, &sibling6] {
        a.n.ingest(a.i, f.as_bytes(), 1000, &mut credit()).unwrap();
    }
    assert_eq!(
        a.n.tcp_flow_pending(a.t.lease, 53000, endpoint6(2, 80)),
        Ok(true)
    );
    a.n.tcp_purge_flow(a.t.lease, 53000, endpoint6(2, 80))
        .unwrap();
    assert_eq!(
        a.n.tcp_flow_pending(a.t.lease, 53000, endpoint6(2, 80)),
        Ok(false)
    );
    for f in [rx4, sibling6] {
        assert_eq!(a.n.tcp_take(a.t.lease).unwrap().as_bytes(), ethernet_ip(&f));
    }
}
#[test]
fn tcp6_retirement_purges_staged_core_tx_and_rx_but_keeps_ipv4_sibling() {
    let mut storage = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 64], [0; 64]);
    let mut a = node(1, &mut storage);
    let id =
        a.t.connect6(&a.n, 53000, endpoint6(1, 80), &mut rx, &mut tx)
            .unwrap();
    let own6 = packet6(endpoint6(1, 53000), endpoint6(1, 80));
    let other4 = packet4(endpoint4(1, 53001), endpoint4(1, 80));
    a.t.outgoing.push(own6.clone()).ok().unwrap();
    a.t.outgoing.push(other4.clone()).ok().unwrap();
    a.n.tcp_send6(a.t.lease, own6, 1000).unwrap();
    a.n.tcp_send(a.t.lease, other4.clone(), 1000).unwrap();
    let rx6 = ethernet(packet6(endpoint6(2, 80), endpoint6(1, 53000)), 2, 1);
    let rx4 = ethernet(packet4(endpoint4(2, 80), endpoint4(1, 53001)), 2, 1);
    for f in [&rx6, &rx4] {
        a.n.ingest(a.i, f.as_bytes(), 1000, &mut credit()).unwrap();
    }
    a.t.retire(&mut a.n, id, Remove::AbortUnconfirmed).unwrap();
    assert_eq!(a.t.outgoing.len(), 1);
    assert_eq!(a.t.outgoing.pop().unwrap().as_bytes(), other4.as_bytes());
    assert_eq!(
        ethernet_ip(&a.n.take_transmit(a.i, &mut credit()).unwrap()),
        other4.as_bytes()
    );
    assert_eq!(
        a.n.take_transmit(a.i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    assert_eq!(
        a.n.tcp_take(a.t.lease).unwrap().as_bytes(),
        ethernet_ip(&rx4)
    );
    assert_eq!(a.n.tcp_take(a.t.lease).err(), Some(Error::WouldBlock));
}
#[test]
fn tcp6_route_capacity_failure_rolls_back_address_port_identity_and_buffers() {
    let mut storage = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 64], [0; 64]);
    let mut a = node(1, &mut storage);
    let id = a.t.reserve(&a.n, &mut rx, &mut tx).unwrap();
    let route = smoltcp::iface::Route::new_ipv4_gateway([10, 0, 0, 2].into());
    a.t.interface
        .routes_mut()
        .update(|routes| while routes.push(route).is_ok() {});
    assert_eq!(
        a.t.reconnect6(&a.n, id, 53000, endpoint6(2, 80)),
        Err(Failure::Capacity)
    );
    assert!(!a
        .t
        .interface
        .has_ip_addr(IpAddress::Ipv6(address(1).0.into())));
    assert_eq!(a.t.unused_port(53000), Ok(()));
    assert_eq!(a.t.state(&a.n, id), Ok(State::Closed));
    assert!(a.t.retired[id.slot].is_some());
    a.t.interface
        .routes_mut()
        .update(|routes| routes.truncate(1));
    let fresh = a.t.reconnect6(&a.n, id, 53000, endpoint6(2, 80)).unwrap();
    assert_eq!(a.t.state(&a.n, fresh), Ok(State::SynSent));
    assert!(a
        .t
        .interface
        .routes_mut()
        .get_default_ipv6_route()
        .is_some());
}
#[test]
fn tcp6_forged_source_mtu_and_stale_lease_fail_before_nd_or_queue_commit() {
    let mut storage = [SocketStorage::EMPTY];
    let mut a = node(1, &mut storage);
    let bad = packet6(endpoint6(3, 53000), endpoint6(2, 80));
    assert_eq!(
        a.n.tcp_send6(a.t.lease, bad, 1000),
        Err(Error::Packet(PacketError::Source))
    );
    let mut large = packet6(endpoint6(1, 53000), endpoint6(2, 80));
    large.len = 1281;
    large.bytes[4..6].copy_from_slice(&1241u16.to_be_bytes());
    large.bytes[56..58].fill(0);
    let check = wire6::transport_checksum(address(1), address(2), 6, &large.bytes[40..large.len]);
    large.bytes[56..58].copy_from_slice(&check.to_be_bytes());
    let mut n = Network::new().unwrap();
    let i = n
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, 1]), Ipv4([10, 0, 0, 1]), 24, 1280)
                .unwrap(),
        )
        .unwrap();
    n.configure_ipv6(i, Ipv6Config::new(address(1), 64, None).unwrap(), 0, 0)
        .unwrap();
    ready(&mut n, i);
    let lease = n.tcp_open(i, 1000).unwrap();
    assert_eq!(n.tcp_send6(lease, large, 1000), Err(Error::MessageTooLarge));
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    assert_eq!(
        a.n.take_transmit(a.i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    a.n.set_link(a.i, false).unwrap();
    assert_eq!(
        a.n.tcp_send6(
            a.t.lease,
            packet6(endpoint6(1, 53000), endpoint6(2, 80)),
            1000
        ),
        Err(Error::LinkDown)
    );
    a.n.set_link(a.i, true).unwrap();
    assert_eq!(
        a.n.tcp_send6(lease, packet6(endpoint6(1, 53000), endpoint6(2, 80)), 1000),
        Err(Error::StaleInterface)
    );
    a.n.tcp_close(a.t.lease).unwrap();
    assert_eq!(
        a.n.tcp_send6(
            a.t.lease,
            packet6(endpoint6(1, 53000), endpoint6(2, 80)),
            1000
        ),
        Err(Error::StaleTransport)
    );
}
#[test]
fn tcp6_loopback_real_handshake_stream_uses_same_service_and_two_original_slots() {
    let mut storage = [SocketStorage::EMPTY; 2];
    let (mut ar, mut at, mut br, mut bt) = ([0; 64], [0; 64], [0; 64], [0; 64]);
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut t = Service::open(&mut n, i, &mut storage, 0, 42, 5000).unwrap();
    let server = t.listen6(&n, 80, &mut br, &mut bt).unwrap();
    let client = t
        .connect6(
            &n,
            53000,
            Endpoint6 {
                address: Ipv6::LOOPBACK,
                port: 80,
            },
            &mut ar,
            &mut at,
        )
        .unwrap();
    for now in (0..2000).step_by(10) {
        t.poll(&mut n, now, 4).unwrap();
        for _ in 0..4 {
            match n.take_transmit(i, &mut credit()) {
                Ok(f) => {
                    n.ingest(i, f.as_bytes(), now, &mut credit()).unwrap();
                }
                Err(Error::WouldBlock) => break,
                Err(e) => panic!("loopback relay {e:?}"),
            }
        }
        if t.state(&n, client) == Ok(State::Established)
            && t.state(&n, server) == Ok(State::Established)
        {
            assert_eq!(t.send(&n, client, b"loop6"), Ok(5));
            for later in 1..20 {
                t.poll(&mut n, now + later * 10, 4).unwrap();
                while let Ok(f) = n.take_transmit(i, &mut credit()) {
                    n.ingest(i, f.as_bytes(), now + later * 10, &mut credit())
                        .unwrap();
                }
                let mut out = [0; 8];
                if let Read::Bytes(count) = t.receive(&n, server, &mut out).unwrap() {
                    assert_eq!(&out[..count], b"loop6");
                    assert_eq!(
                        t.accept6(&n, server),
                        Ok(Accept6::Connected(Endpoint6 {
                            address: Ipv6::LOOPBACK,
                            port: 53000
                        }))
                    );
                    t.shutdown(&mut n).unwrap();
                    return;
                }
            }
            panic!("loopback payload not delivered");
        }
    }
    panic!("loopback handshake not completed");
}

fn ethernet_ip(frame: &Frame) -> &[u8] {
    let bytes = &frame.as_bytes()[14..];
    let length = if bytes[0] >> 4 == 4 {
        crate::network::wire::word(bytes, 2) as usize
    } else {
        40 + crate::network::wire::word(bytes, 4) as usize
    };
    &bytes[..length]
}

struct Pooled<'a> {
    n: Network,
    i: InterfaceId,
    p: channels::Pool<'a>,
}
#[inline(never)]
fn pooled<'a>(
    last: u8,
    storage: &'a mut [SocketStorage<'a>],
    buffers: &mut [Option<channels::Buffers<'a>>],
) -> Pooled<'a> {
    let (mut n, i) = configured(last);
    let p = channels::Pool::open(
        &mut n,
        i,
        storage,
        buffers,
        1000,
        0x12345678 + last as u64,
        5000,
    )
    .unwrap();
    Pooled { n, i, p }
}
fn pooled_tick(a: &mut Pooled<'_>, b: &mut Pooled<'_>, now: u64) {
    a.p.poll(&mut a.n, now, 4).unwrap();
    b.p.poll(&mut b.n, now, 4).unwrap();
    {
        for _ in 0..4 {
            match a.n.take_transmit(a.i, &mut credit()) {
                Ok(f) => {
                    b.n.ingest(b.i, f.as_bytes(), now, &mut credit()).unwrap();
                }
                Err(Error::WouldBlock) => break,
                Err(e) => panic!("pool relay {e:?}"),
            }
        }
        for _ in 0..4 {
            match b.n.take_transmit(b.i, &mut credit()) {
                Ok(f) => {
                    a.n.ingest(a.i, f.as_bytes(), now, &mut credit()).unwrap();
                }
                Err(Error::WouldBlock) => break,
                Err(e) => panic!("pool relay {e:?}"),
            }
        }
    }
}
#[test]
fn tcp6_original_pool_dual_family_streams_release_rearm_and_preserve_buffers() {
    let (mut ac, mut bc) = ([SocketStorage::EMPTY; 2], [SocketStorage::EMPTY; 2]);
    let (mut ar, mut at, mut br, mut bt) =
        ([[0; 128]; 2], [[0; 128]; 2], [[0; 128]; 2], [[0; 128]; 2]);
    let mut ab: [Option<channels::Buffers<'_>>; 2] = core::array::from_fn(|_| None);
    let mut bb: [Option<channels::Buffers<'_>>; 2] = core::array::from_fn(|_| None);
    for (slot, (r, t)) in ab.iter_mut().zip(ar.iter_mut().zip(at.iter_mut())) {
        *slot = Some(channels::Buffers::new(r, t).unwrap());
    }
    for (slot, (r, t)) in bb.iter_mut().zip(br.iter_mut().zip(bt.iter_mut())) {
        *slot = Some(channels::Buffers::new(r, t).unwrap());
    }
    let mut a = pooled(1, &mut ac, &mut ab);
    let mut b = pooled(2, &mut bc, &mut bb);
    let s4 = b.p.listen(&b.n, 80).unwrap();
    let s6 = b.p.listen6(&b.n, 81).unwrap();
    assert_eq!(
        b.p.peer6(&b.n, s4),
        Err(Failure::Core(Error::AddressFamilyMismatch))
    );
    assert_eq!(
        b.p.peer(&b.n, s6),
        Err(Failure::Core(Error::AddressFamilyMismatch))
    );
    let c4 = a.p.connect(&a.n, 53000, endpoint4(2, 80)).unwrap();
    let c6 = a.p.connect6(&a.n, 53001, endpoint6(2, 81)).unwrap();
    assert_eq!(
        a.p.connect6(&a.n, 53002, endpoint6(2, 81)),
        Err(Failure::Capacity)
    );
    let mut now = 1000;
    let mut established = false;
    for _ in 0..200 {
        pooled_tick(&mut a, &mut b, now);
        now += 10;
        if [c4, c6]
            .into_iter()
            .all(|id| a.p.state(&a.n, id) == Ok(State::Established))
            && [s4, s6]
                .into_iter()
                .all(|id| b.p.state(&b.n, id) == Ok(State::Established))
        {
            established = true;
            break;
        }
    }
    assert!(established);
    assert_eq!(
        a.p.peer6(&a.n, c6),
        Ok(Accept6::Connected(endpoint6(2, 81)))
    );
    assert_eq!(
        b.p.peer6(&b.n, s6),
        Ok(Accept6::Connected(endpoint6(1, 53001)))
    );
    assert_eq!(
        b.p.peer(&b.n, s4),
        Ok(Accept::Connected(endpoint4(1, 53000)))
    );
    assert_eq!(a.p.stats().buffer_bytes, 512);
    assert_eq!(a.p.stats().free, 0);
    assert_eq!(a.p.send(&a.n, c4, b"four"), Ok(4));
    assert_eq!(a.p.send(&a.n, c6, b"six"), Ok(3));
    let mut received = [false; 2];
    for _ in 0..40 {
        pooled_tick(&mut a, &mut b, now);
        now += 10;
        for (index, id, expected) in [(0, s4, b"four".as_slice()), (1, s6, b"six".as_slice())] {
            if received[index] {
                continue;
            }
            let mut out = [0; 8];
            if let Read::Bytes(n) = b.p.receive(&b.n, id, &mut out).unwrap() {
                assert_eq!(&out[..n], expected);
                received[index] = true;
            }
        }
        if received == [true; 2] {
            break;
        }
    }
    assert_eq!(received, [true; 2]);
    assert_eq!(
        a.p.release(&mut a.n, c6, Remove::AbortUnconfirmed),
        Ok(channels::Release::Reusable)
    );
    assert_eq!(
        b.p.release(&mut b.n, s6, Remove::AbortUnconfirmed),
        Ok(channels::Release::Reusable)
    );
    assert_eq!(a.p.state(&a.n, c6), Err(Failure::StaleSocket));
    assert_eq!(b.p.listen(&b.n, 81), Err(Failure::PortUsed));
    assert_eq!(
        a.p.connect(&a.n, 53001, endpoint4(2, 80)),
        Err(Failure::PortUsed)
    );
    let next_server = b.p.listen6(&b.n, 81).unwrap();
    let next_client = a.p.connect6(&a.n, 53002, endpoint6(2, 81)).unwrap();
    assert_ne!(next_server, s6);
    assert_ne!(next_client, c6);
    let mut ready = false;
    for _ in 0..200 {
        pooled_tick(&mut a, &mut b, now);
        now += 10;
        if a.p.state(&a.n, next_client) == Ok(State::Established)
            && b.p.state(&b.n, next_server) == Ok(State::Established)
        {
            ready = true;
            break;
        }
    }
    assert!(ready);
    assert_eq!(a.p.state(&a.n, c4), Ok(State::Established));
    assert_eq!(b.p.state(&b.n, s4), Ok(State::Established));
    assert_eq!(a.p.stats().buffer_bytes, 512);
    for c in [c4, next_client] {
        a.p.release(&mut a.n, c, Remove::AbortUnconfirmed).unwrap();
    }
    for c in [s4, next_server] {
        b.p.release(&mut b.n, c, Remove::AbortUnconfirmed).unwrap();
    }
    assert_eq!(b.p.listen6(&b.n, 80), Err(Failure::PortUsed));
    assert_eq!(b.p.stats().free, 2);
    a.p.shutdown(&mut a.n).unwrap();
    b.p.shutdown(&mut b.n).unwrap();
}
