use super::*;
use crate::network::{
    tcp::{
        channels::{Buffers, Pool},
        SocketStorage,
    },
    Ipv6Config, SENT_PACKETS,
};
use core::matches;

fn credit() -> Budget {
    Budget::new(100_000, 100_000, 1000)
}
fn setup() -> (Network, InterfaceId) {
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    (n, i)
}
fn peer(port: u16) -> Endpoint {
    Endpoint {
        address: Ipv4::LOOPBACK,
        port,
    }
}
fn peer6(port: u16) -> Endpoint6 {
    Endpoint6 {
        address: Ipv6::LOOPBACK,
        port,
    }
}
fn send(n: &mut Network, socket: SocketId) {
    n.send_udp(socket, peer(2000), b"a\0b", 0).unwrap();
}
fn accept(n: &mut Network, i: InterfaceId, b: &mut Budget) -> Egress {
    let mut seen = None;
    assert!(matches!(
        n.transmit_recorded_with_origin(i, b, 0, |egress, bytes| {
            assert_eq!(egress.wire_bytes, bytes.len());
            seen = Some(egress);
            TransmitStatus::<()>::Accepted
        }),
        Ok(RecordedTransmit::Accepted(_))
    ));
    seen.unwrap()
}

#[test]
fn dual_family_udp_same_port_has_exact_socket_generation_and_full_tuple() {
    let (mut n, i) = setup();
    let s4 = n.bind_udp(i, 1000).unwrap();
    let s6 = n.bind_udp6(i, 1000).unwrap();
    send(&mut n, s4);
    n.send_udp6(s6, peer6(2000), b"a\0b", 0).unwrap();
    let mut b = credit();
    assert_eq!(
        accept(&mut n, i, &mut b),
        Egress {
            interface: i,
            origin: Origin::Udp {
                socket: s4,
                tuple: Tuple::V4 {
                    local: peer(1000),
                    peer: peer(2000)
                }
            },
            wire_bytes: 31
        }
    );
    assert_eq!(
        accept(&mut n, i, &mut b),
        Egress {
            interface: i,
            origin: Origin::Udp {
                socket: s6,
                tuple: Tuple::V6 {
                    local: peer6(1000),
                    peer: peer6(2000)
                }
            },
            wire_bytes: 51
        }
    );
    assert_eq!(n.peek_egress(i, &b), Err(Error::WouldBlock));
}

#[test]
fn repeated_peek_preserves_budget_clock_history_and_original_fifo() {
    let (mut n, i) = setup();
    let s = n.bind_udp(i, 1000).unwrap();
    send(&mut n, s);
    let b = credit();
    let remaining = b.remaining();
    let history = n.sent_stats();
    let stats = n.stats(i).unwrap();
    let expected = n.peek_egress(i, &b).unwrap();
    for _ in 0..8 {
        assert_eq!(n.peek_egress(i, &b), Ok(expected));
    }
    assert_eq!(b.remaining(), remaining);
    assert_eq!(n.sent_stats(), history);
    assert_eq!(n.stats(i).unwrap(), stats);
    assert_eq!(n.now, 0);
    assert_eq!(n.interface(0).transmit.len(), 1);
}

#[test]
fn rejected_and_backpressured_handoffs_keep_origin_bytes_and_history() {
    let (mut n, i) = setup();
    let s = n.bind_udp(i, 1000).unwrap();
    send(&mut n, s);
    let mut b = credit();
    let expected = n.peek_egress(i, &b).unwrap();
    let remaining = b.remaining();
    let history = n.sent_stats();
    let mut bytes = [0; 31];
    assert_eq!(
        n.transmit_recorded_with_origin(i, &mut b, 0, |info, frame| {
            assert_eq!(info, expected);
            bytes.copy_from_slice(frame);
            TransmitStatus::<u8>::Backpressured
        }),
        Ok(RecordedTransmit::Backpressured)
    );
    assert_eq!(
        n.transmit_recorded_with_origin(i, &mut b, 0, |info, frame| {
            assert_eq!(info, expected);
            assert_eq!(frame, bytes);
            TransmitStatus::Rejected(7u8)
        }),
        Ok(RecordedTransmit::Rejected(7))
    );
    assert_eq!(b.remaining(), remaining);
    assert_eq!(n.sent_stats(), history);
    assert_eq!(n.peek_egress(i, &b), Ok(expected));
    assert_eq!(accept(&mut n, i, &mut b), expected);
}

#[test]
fn exhausted_packet_or_wire_credit_prevents_metadata_handoff_and_charge() {
    let (mut n, i) = setup();
    let s = n.bind_udp(i, 1000).unwrap();
    send(&mut n, s);
    for mut b in [Budget::new(100, 30, 10), Budget::new(100, 100, 0)] {
        let remaining = b.remaining();
        assert_eq!(n.peek_egress(i, &b), Err(Error::BudgetExhausted));
        assert_eq!(
            n.transmit_recorded_with_origin::<()>(i, &mut b, 0, |_, _| panic!("no wire admission")),
            Err(Error::BudgetExhausted)
        );
        assert_eq!(b.remaining(), remaining);
    }
    assert_eq!(n.interface(0).transmit.len(), 1);
    assert_eq!(n.sent_stats().recorded, 0);
}

#[test]
fn port_reuse_interface_recreation_and_foreign_instances_do_not_alias() {
    let (mut n, i) = setup();
    let old = n.bind_udp(i, 1000).unwrap();
    send(&mut n, old);
    let old_origin = n.peek_egress(i, &credit()).unwrap().origin;
    n.close_udp(old).unwrap();
    assert_eq!(n.peek_egress(i, &credit()), Err(Error::WouldBlock));
    let fresh = n.bind_udp(i, 1000).unwrap();
    send(&mut n, fresh);
    assert_ne!(n.peek_egress(i, &credit()).unwrap().origin, old_origin);
    assert_ne!(old, fresh);
    let (mut other, foreign) = setup();
    let other_socket = other.bind_udp(foreign, 1000).unwrap();
    send(&mut other, other_socket);
    assert_eq!(other.peek_egress(i, &credit()), Err(Error::StaleInterface));
    n.remove_interface(i).unwrap();
    let next = n.add_interface(InterfaceConfig::loopback()).unwrap();
    assert_eq!(n.peek_egress(i, &credit()), Err(Error::StaleInterface));
    assert_ne!(i, next);
}

#[test]
fn fragmented_udp_uses_original_tuple_even_when_last_piece_has_no_ports() {
    let mut n = Network::new().unwrap();
    let mut other = Network::new().unwrap();
    let ip = Ipv4([10, 0, 0, 1]);
    let dst = Ipv4([10, 0, 0, 2]);
    let i = n
        .add_interface(InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, 1]), ip, 24, 68).unwrap())
        .unwrap();
    let oi = other
        .add_interface(InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, 2]), dst, 24, 1500).unwrap())
        .unwrap();
    let s = n.bind_udp(i, 1000).unwrap();
    let destination = Endpoint {
        address: dst,
        port: 2000,
    };
    assert!(matches!(
        n.send_udp_fragmented(s, destination, &[9; 90], 0),
        Ok(SendOutcome::Resolving { .. })
    ));
    let mut b = credit();
    assert_eq!(
        n.peek_egress(i, &b).unwrap().origin,
        Origin::Control(ControlOrigin::Arp)
    );
    let arp = n.take_transmit(i, &mut b).unwrap();
    other.ingest(oi, arp.as_bytes(), 0, &mut b).unwrap();
    let response = other.take_transmit(oi, &mut b).unwrap();
    n.ingest(i, response.as_bytes(), 0, &mut b).unwrap();
    n.send_udp_fragmented(s, destination, &[9; 90], 0).unwrap();
    let wanted = Origin::Udp {
        socket: s,
        tuple: Tuple::V4 {
            local: Endpoint {
                address: ip,
                port: 1000,
            },
            peer: destination,
        },
    };
    let mut sizes = [0; 3];
    for (index, size) in sizes.iter_mut().enumerate() {
        assert!(matches!(
            n.transmit_recorded_with_origin(i, &mut b, 0, |egress, frame| {
                assert_eq!(egress.origin, wanted);
                assert_eq!(egress.wire_bytes, frame.len());
                let packet = wire::ip_header(&frame[14..]).unwrap();
                assert_eq!(packet.offset, index * 48);
                if index == 2 {
                    assert_eq!(packet.data.len(), 2);
                }
                *size = frame.len();
                TransmitStatus::<()>::Accepted
            }),
            Ok(RecordedTransmit::Accepted(_))
        ));
    }
    assert_eq!(sizes, [82, 82, 60]);
    assert_eq!(n.peek_egress(i, &b), Err(Error::WouldBlock));
}

fn tcp_syn(n: &mut Network, i: InterfaceId, six: bool) -> TcpOrigin {
    let mut storage = [SocketStorage::EMPTY];
    let mut rx = [0; 128];
    let mut tx = [0; 128];
    let mut buffers = [Some(Buffers::new(&mut rx, &mut tx).unwrap())];
    let mut pool = Pool::open(n, i, &mut storage, &mut buffers, 0, 1234, 5000).unwrap();
    if six {
        pool.connect6(n, 1000, peer6(2000)).unwrap();
    } else {
        pool.connect(n, 1000, peer(2000)).unwrap();
    }
    pool.poll(n, 0, 4).unwrap();
    let Origin::Tcp(origin) = n.peek_egress(i, &credit()).unwrap().origin else {
        panic!("actual TCP SYN origin")
    };
    assert_eq!(origin.interface(), i);
    assert_eq!(
        origin.tuple(),
        if six {
            Tuple::V6 {
                local: peer6(1000),
                peer: peer6(2000),
            }
        } else {
            Tuple::V4 {
                local: peer(1000),
                peer: peer(2000),
            }
        }
    );
    assert_eq!(origin.transport_epoch(), n.interface(0).tcp_epoch);
    let frame = n.transmit_head(i, &credit()).unwrap();
    pool.shutdown(n).unwrap();
    assert_eq!(n.peek_egress(i, &credit()), Err(Error::WouldBlock));
    n.enqueue(0, frame).unwrap();
    assert_eq!(
        accept(n, i, &mut credit()).origin,
        Origin::Control(ControlOrigin::InactiveTcp {
            tuple: origin.tuple()
        })
    );
    origin
}

#[test]
fn tcp_origin_includes_family_complete_tuple_and_fresh_transport_epoch() {
    let (mut n, i) = setup();
    let old = tcp_syn(&mut n, i, false);
    let next = tcp_syn(&mut n, i, false);
    let six = tcp_syn(&mut n, i, true);
    assert_ne!(
        old, next,
        "same port and tuple must not reuse a retired transport epoch"
    );
    assert!(
        old.transport_epoch() < next.transport_epoch()
            && next.transport_epoch() < six.transport_epoch()
    );
    assert_ne!(next.tuple(), six.tuple());
}

#[test]
fn control_and_unbound_transport_have_explicit_cost_paths_without_socket_guessing() {
    let (mut n, i) = setup();
    n.bind_udp(i, 1000).unwrap();
    n.send_echo(i, Ipv4::LOOPBACK, 1000, 2, b"x", 0).unwrap();
    assert_eq!(
        accept(&mut n, i, &mut credit()).origin,
        Origin::Echo {
            source: Ipv4::LOOPBACK,
            destination: Ipv4::LOOPBACK,
            identifier: 1000,
            sequence: 2
        }
    );
    let udp = wire::udp_packet(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 999, 1000, b"x");
    n.enqueue(
        0,
        wire::ipv4(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 17, udp.as_bytes()),
    )
    .unwrap();
    assert_eq!(
        n.peek_egress(i, &credit()).unwrap().origin,
        Origin::Control(ControlOrigin::UnboundUdp {
            tuple: Tuple::V4 {
                local: peer(999),
                peer: peer(1000)
            }
        })
    );
}

#[test]
fn echo_retirement_removes_exact_identifier_queues_and_sent_history() {
    let (mut n, i) = setup();
    let mut b = credit();
    n.send_echo(i, Ipv4::LOOPBACK, 100, 1, b"first", 0).unwrap();
    accept(&mut n, i, &mut b);
    assert_eq!(n.sent_stats().recorded, 1);
    n.send_echo(i, Ipv4::LOOPBACK, 200, 1, b"keep", 0).unwrap();
    n.send_echo(i, Ipv4::LOOPBACK, 100, 2, b"retire", 0)
        .unwrap();
    for id in [100, 200] {
        let echo = wire::echo(0, id, 1, b"reply");
        let packet = output_ip(n.config(i).unwrap(), Ipv4::LOOPBACK, 1, echo.as_bytes()).unwrap();
        assert_eq!(
            n.ingest(i, packet.as_bytes(), 0, &mut b),
            Ok(Receive::EchoReply)
        );
    }
    n.purge_echo(i, 100).unwrap();
    assert_eq!(n.sent_stats().revoked, 1);
    assert_eq!(n.stats(i).unwrap().tx_discarded, 1);
    assert!(matches!(
        accept(&mut n, i, &mut b).origin,
        Origin::Echo {
            identifier: 200,
            ..
        }
    ));
    assert_eq!(n.peek_egress(i, &b), Err(Error::WouldBlock));
    assert_eq!(n.receive_echo(i, &mut [0; 32]).unwrap().identifier, 200);
    assert_eq!(n.peek_echo(i), Err(Error::WouldBlock));
}

#[test]
fn dad_peek_never_marks_probe_submitted_or_starts_its_wait() {
    let mut n = Network::new().unwrap();
    let i = n
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, 1]), Ipv4([10, 0, 0, 1]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    let mut address = [0; 16];
    address[0] = 0x20;
    address[1] = 1;
    address[15] = 1;
    n.configure_ipv6(i, Ipv6Config::new(Ipv6(address), 64, None).unwrap(), 0, 0)
        .unwrap();
    let state = n.poll_ipv6_dad(i, 0).unwrap();
    for _ in 0..8 {
        assert_eq!(
            n.peek_egress(i, &credit()).unwrap().origin,
            Origin::Control(ControlOrigin::Icmp6 { kind: 135 })
        );
    }
    assert_eq!(n.ipv6_address(i).unwrap(), state);
    accept(&mut n, i, &mut credit());
    assert_eq!(
        n.poll_ipv6_dad(i, 0).unwrap().state,
        crate::network::AddressState6::Waiting { until: 1000 }
    );
}

#[test]
fn full_recorded_history_prevents_origin_callback_without_consuming_queued_packet() {
    let (mut n, i) = setup();
    let socket = n.bind_udp(i, 1000).unwrap();
    let mut b = credit();
    for _ in 0..SENT_PACKETS {
        send(&mut n, socket);
        accept(&mut n, i, &mut b);
    }
    send(&mut n, socket);
    let expected = n.peek_egress(i, &b).unwrap();
    let remaining = b.remaining();
    let mut called = false;
    assert_eq!(
        n.transmit_recorded_with_origin::<()>(i, &mut b, 0, |_, _| {
            called = true;
            TransmitStatus::Accepted
        }),
        Err(Error::SentHistoryFull)
    );
    assert!(!called, "history admission before callback");
    assert_eq!(n.peek_egress(i, &b), Ok(expected));
    assert_eq!(b.remaining(), remaining);
    assert_eq!(n.sent_stats().recorded, SENT_PACKETS as u64);
}
