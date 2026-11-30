use super::*;

fn queued_for_driver() -> (Network, InterfaceId) {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    let destination = Endpoint {
        address: Ipv4::LOOPBACK,
        port: 8,
    };
    n.send_udp(s, destination, b"first", 0).unwrap();
    n.send_udp(s, destination, b"second", 0).unwrap();
    (n, i)
}
#[test]
fn driver_backpressure_preserves_head_credit_and_stats() {
    let (mut n, i) = queued_for_driver();
    let mut b = Budget::new(77, 100, 2);
    let before = b.remaining();
    let stats = n.stats(i).unwrap();
    let mut calls = 0;
    assert_eq!(
        n.transmit_with(i, &mut b, |bytes| {
            calls += 1;
            assert!(bytes.ends_with(b"first"));
            TransmitStatus::<()>::Backpressured
        }),
        Ok(TransmitStatus::Backpressured)
    );
    assert_eq!(calls, 1);
    assert_eq!(b.remaining(), before);
    assert_eq!(n.stats(i).unwrap(), stats);
    assert!(n
        .take_transmit(i, &mut b)
        .unwrap()
        .as_bytes()
        .ends_with(b"first"));
    assert!(n
        .take_transmit(i, &mut b)
        .unwrap()
        .as_bytes()
        .ends_with(b"second"));
}
#[test]
fn driver_rejection_retains_ownership_and_opaque_error() {
    let (mut n, i) = queued_for_driver();
    let mut b = credit();
    let before = b.remaining();
    assert_eq!(
        n.transmit_with(i, &mut b, |_| TransmitStatus::Rejected(17u8)),
        Ok(TransmitStatus::Rejected(17))
    );
    assert_eq!(b.remaining(), before);
    assert_eq!(n.stats(i).unwrap().tx_frames, 0);
    assert!(n
        .take_transmit(i, &mut b)
        .unwrap()
        .as_bytes()
        .ends_with(b"first"));
}
#[test]
fn driver_acceptance_dequeues_and_charges_exactly_once() {
    let (mut n, i) = queued_for_driver();
    let mut b = Budget::new(77, 100, 2);
    let mut calls = 0;
    assert_eq!(
        n.transmit_with(i, &mut b, |bytes| {
            calls += 1;
            assert_eq!(bytes.len(), 33);
            TransmitStatus::<()>::Accepted
        }),
        Ok(TransmitStatus::Accepted)
    );
    assert_eq!(calls, 1);
    assert_eq!(
        b.remaining(),
        BudgetRemaining {
            receive_bytes: 77,
            transmit_bytes: 67,
            packets: 1
        }
    );
    assert_eq!(
        (n.stats(i).unwrap().tx_frames, n.stats(i).unwrap().tx_bytes),
        (1, 33)
    );
    assert!(n
        .take_transmit(i, &mut b)
        .unwrap()
        .as_bytes()
        .ends_with(b"second"));
    assert_eq!(b.remaining().packets, 0);
    assert_eq!(
        n.transmit_with::<()>(i, &mut b, |_| panic!("empty queue reached driver")),
        Err(Error::WouldBlock)
    );
}
#[test]
fn driver_is_not_called_without_byte_or_packet_admission() {
    let (mut n, i) = queued_for_driver();
    for mut b in [Budget::new(0, 32, 1), Budget::new(0, 100, 0)] {
        let before = b.remaining();
        let mut calls = 0;
        let result = n.transmit_with(i, &mut b, |_| {
            calls += 1;
            TransmitStatus::<()>::Accepted
        });
        assert_eq!(calls, 0);
        assert_eq!(result, Err(Error::BudgetExhausted));
        assert_eq!(b.remaining(), before);
        assert_eq!(n.stats(i).unwrap().tx_frames, 0);
    }
    assert!(n
        .take_transmit(i, &mut credit())
        .unwrap()
        .as_bytes()
        .ends_with(b"first"));
}
#[test]
fn driver_is_not_called_for_foreign_removed_down_or_empty_interface() {
    let (mut n, i) = queued_for_driver();
    let mut other = network();
    let foreign = other.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut b = credit();
    assert_eq!(
        n.transmit_with::<()>(foreign, &mut b, |_| panic!("foreign")),
        Err(Error::StaleInterface)
    );
    n.set_link(i, false).unwrap();
    assert_eq!(
        n.transmit_with::<()>(i, &mut b, |_| panic!("down")),
        Err(Error::LinkDown)
    );
    n.set_link(i, true).unwrap();
    assert_eq!(
        n.transmit_with::<()>(i, &mut b, |_| panic!("empty")),
        Err(Error::WouldBlock)
    );
    n.remove_interface(i).unwrap();
    assert_eq!(
        n.transmit_with::<()>(i, &mut b, |_| panic!("removed")),
        Err(Error::StaleInterface)
    );
}
#[test]
fn driver_callback_delivers_real_udp_bytes_to_another_stack() {
    let (mut a, ai) = queued_for_driver();
    let mut b = network();
    let bi = b.add_interface(InterfaceConfig::loopback()).unwrap();
    let socket = b.bind_udp(bi, 8).unwrap();
    let mut tx = credit();
    let mut rx = credit();
    assert_eq!(
        a.transmit_with(ai, &mut tx, |bytes| {
            assert_eq!(b.ingest(bi, bytes, 0, &mut rx), Ok(Receive::Udp));
            TransmitStatus::<()>::Accepted
        }),
        Ok(TransmitStatus::Accepted)
    );
    let mut output = [0; 5];
    assert_eq!(b.receive_udp(socket, &mut output).unwrap().bytes, 5);
    assert_eq!(output, *b"first");
    assert_eq!(a.stats(ai).unwrap().tx_bytes, b.stats(bi).unwrap().rx_bytes);
}
#[test]
fn driver_admission_charges_ethernet_padding() {
    let mut n = network();
    let i = n.add_interface(config(1)).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    n.send_udp(s, endpoint(2, 8), b"x", 0).unwrap();
    let mut b = Budget::new(0, 60, 1);
    assert_eq!(
        n.transmit_with(i, &mut b, |bytes| {
            assert_eq!(bytes.len(), 60);
            assert_eq!(&bytes[12..14], &[8, 6]);
            TransmitStatus::<()>::Accepted
        }),
        Ok(TransmitStatus::Accepted)
    );
    assert_eq!(b.remaining().transmit_bytes, 0);
    assert_eq!(n.stats(i).unwrap().tx_bytes, 60);
}
#[test]
fn foreign_interface_and_socket_ids_are_rejected() {
    let mut a = network();
    let mut b = network();
    let ai = a.add_interface(InterfaceConfig::loopback()).unwrap();
    let bi = b.add_interface(InterfaceConfig::loopback()).unwrap();
    let sa = a.bind_udp(ai, 7).unwrap();
    b.bind_udp(bi, 7).unwrap();
    assert_eq!(b.stats(ai), Err(Error::StaleInterface));
    assert_eq!(b.close_udp(sa), Err(Error::StaleSocket));
    assert_eq!(b.receive_udp(sa, &mut []), Err(Error::StaleSocket));
}
#[test]
fn reused_interface_and_socket_slots_do_not_revive_old_ids() {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let old = n.bind_udp(i, 7).unwrap();
    n.close_udp(old).unwrap();
    let new = n.bind_udp(i, 7).unwrap();
    assert_ne!(old, new);
    assert_eq!(n.close_udp(old), Err(Error::StaleSocket));
    n.remove_interface(i).unwrap();
    let next = n.add_interface(InterfaceConfig::loopback()).unwrap();
    assert_ne!(i, next);
    assert_eq!(n.config(i), Err(Error::StaleInterface));
    assert_eq!(n.close_udp(new), Err(Error::StaleSocket));
    n.bind_udp(next, 7).unwrap();
}
#[test]
fn interface_socket_and_route_capacity_are_bounded() {
    let mut n = network();
    let i = n.add_interface(config(1)).unwrap();
    for octet in 2..=INTERFACES as u8 {
        n.add_interface(config(octet)).unwrap();
    }
    assert_eq!(n.add_interface(config(99)), Err(Error::InterfaceFull));
    for port in 1..=SOCKETS as u16 {
        n.bind_udp(i, port).unwrap();
    }
    assert_eq!(n.bind_udp(i, 100), Err(Error::SocketFull));
    assert_eq!(n.bind_udp(i, 1), Err(Error::AddressInUse));
    for metric in 0..ROUTES as u16 {
        n.add_route(Route {
            interface: i,
            network: Ipv4([0; 4]),
            prefix: 0,
            gateway: Some(ip(254)),
            metric,
        })
        .unwrap();
    }
    assert_eq!(
        n.add_route(Route {
            interface: i,
            network: Ipv4([0; 4]),
            prefix: 0,
            gateway: Some(ip(253)),
            metric: 99
        }),
        Err(Error::RouteFull)
    );
}
#[test]
fn invalid_configuration_is_rejected_before_resources_are_taken() {
    for (address, prefix, mtu) in [
        (ip(0), 24, 1500),
        (ip(255), 24, 1500),
        (ip(1), 33, 1500),
        (ip(1), 24, 67),
        (ip(1), 24, 1501),
        (Ipv4::LOOPBACK, 8, 1500),
        (Ipv4([224, 1, 1, 1]), 24, 1500),
    ] {
        assert_eq!(
            InterfaceConfig::ethernet(mac(1), address, prefix, mtu),
            Err(Error::InvalidConfig)
        );
    }
    for address in [ip(0), ip(1)] {
        InterfaceConfig::ethernet(mac(1), address, 31, 1500).unwrap();
    }
    InterfaceConfig::ethernet(mac(1), ip(0), 32, 1500).unwrap();
    assert_eq!(
        InterfaceConfig::ethernet(Mac([1; 6]), ip(1), 24, 1500),
        Err(Error::InvalidConfig)
    );
    let mut n = network();
    let i = n.add_interface(config(1)).unwrap();
    assert_eq!(n.add_interface(config(1)), Err(Error::AddressInUse));
    assert_eq!(n.bind_udp(i, 0), Err(Error::InvalidEndpoint));
}
#[test]
fn transmit_credit_failure_preserves_packet_and_credit() {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    n.send_udp(
        s,
        Endpoint {
            address: Ipv4::LOOPBACK,
            port: 7,
        },
        b"abc",
        0,
    )
    .unwrap();
    let mut budget = Budget::new(0, 30, 2);
    let before = budget.remaining();
    assert_eq!(
        n.take_transmit(i, &mut budget).err(),
        Some(Error::BudgetExhausted)
    );
    assert_eq!(budget.remaining(), before);
    assert_eq!(n.stats(i).unwrap().tx_frames, 0);
    let frame = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(frame.as_bytes().len(), 31);
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
}
#[test]
fn receive_credit_is_shared_and_malformed_input_still_costs() {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut budget = Budget::new(2, 0, 1);
    assert_eq!(
        n.ingest(i, &[0, 0], 0, &mut budget),
        Err(Error::Packet(PacketError::Truncated))
    );
    assert_eq!(
        budget.remaining(),
        BudgetRemaining {
            receive_bytes: 0,
            transmit_bytes: 0,
            packets: 0
        }
    );
    assert_eq!(
        n.ingest(i, &[], 0, &mut budget),
        Err(Error::BudgetExhausted)
    );
    assert_eq!(n.stats(i).unwrap().rx_frames, 1);
    assert_eq!(n.stats(i).unwrap().rx_rejected, 1);
}
#[test]
fn one_packet_credit_cannot_be_spent_twice_across_interfaces() {
    let mut n = network();
    let a = n.add_interface(config(1)).unwrap();
    let b = n.add_interface(config(2)).unwrap();
    let mut budget = Budget::new(10, 0, 1);
    assert!(n.ingest(a, &[], 0, &mut budget).is_err());
    assert_eq!(
        n.ingest(b, &[], 0, &mut budget),
        Err(Error::BudgetExhausted)
    );
    assert_eq!(n.stats(b).unwrap().rx_frames, 0);
}
#[test]
fn transmit_queue_backpressure_preserves_fifo() {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    let destination = Endpoint {
        address: Ipv4::LOOPBACK,
        port: 7,
    };
    for value in 0..QUEUE_DEPTH as u8 {
        assert!(matches!(
            n.send_udp(s, destination, &[value], 0),
            Ok(SendOutcome::Queued { .. })
        ));
    }
    assert_eq!(
        n.send_udp(s, destination, &[99], 0),
        Err(Error::TransmitFull)
    );
    for value in 0..QUEUE_DEPTH as u8 {
        let frame = n.take_transmit(i, &mut credit()).unwrap();
        assert_eq!(frame.as_bytes()[28], value);
    }
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
}
#[test]
fn receive_queue_and_short_buffer_never_overwrite_or_consume_data() {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    for value in 0..QUEUE_DEPTH as u8 {
        let frame = udp_frame(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, 7, &[value, 42]);
        assert_eq!(
            n.ingest(i, frame.as_bytes(), 0, &mut credit()),
            Ok(Receive::Udp)
        );
    }
    let frame = udp_frame(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, 7, &[99, 42]);
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Err(Error::ReceiveFull)
    );
    assert_eq!(
        n.receive_udp(s, &mut [0; 1]),
        Err(Error::BufferTooSmall { needed: 2 })
    );
    for value in 0..QUEUE_DEPTH as u8 {
        let mut bytes = [0; 2];
        n.receive_udp(s, &mut bytes).unwrap();
        assert_eq!(bytes, [value, 42]);
    }
    assert_eq!(n.receive_udp(s, &mut [0; 2]), Err(Error::WouldBlock));
}
#[test]
fn link_down_discards_outgoing_state_and_preserves_socket_identity() {
    let mut n = network();
    let i = n.add_interface(config(1)).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    n.send_udp(s, endpoint(2, 7), b"abc", 0).unwrap();
    n.set_link(i, false).unwrap();
    assert_eq!(n.stats(i).unwrap().tx_discarded, 1);
    assert_eq!(
        n.send_udp(s, endpoint(2, 7), b"abc", 0),
        Err(Error::LinkDown)
    );
    assert_eq!(n.ingest(i, &[], 0, &mut credit()), Err(Error::LinkDown));
    n.set_link(i, true).unwrap();
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    assert!(matches!(
        n.send_udp(s, endpoint(2, 7), b"abc", 0),
        Ok(SendOutcome::Resolving { probes_sent: 1, .. })
    ));
}
#[test]
fn mtu_and_maximum_payload_are_enforced_before_arp() {
    let mut n = network();
    let i = n
        .add_interface(InterfaceConfig::ethernet(mac(1), ip(1), 24, 68).unwrap())
        .unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    assert_eq!(
        n.send_udp(s, endpoint(2, 7), &[0; 41], 0),
        Err(Error::MessageTooLarge)
    );
    assert_eq!(
        n.send_echo(i, ip(2), 0, 0, &[0; 41], 0),
        Err(Error::MessageTooLarge)
    );
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    let j = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let t = n.bind_udp(j, 7).unwrap();
    assert_eq!(
        n.send_udp(
            t,
            Endpoint {
                address: Ipv4::LOOPBACK,
                port: 7
            },
            &[0; UDP_BYTES + 1],
            0
        ),
        Err(Error::MessageTooLarge)
    );
    n.send_udp(
        t,
        Endpoint {
            address: Ipv4::LOOPBACK,
            port: 7,
        },
        &[42; UDP_BYTES],
        0,
    )
    .unwrap();
    loop_deliver(&mut n, j, 0);
    let mut output = [0; UDP_BYTES];
    assert_eq!(n.receive_udp(t, &mut output).unwrap().bytes, UDP_BYTES);
    assert_eq!(output, [42; UDP_BYTES]);
}
#[test]
fn reversed_and_overflowing_time_cannot_bypass_neighbor_limits() {
    let mut n = network();
    let i = n.add_interface(config(1)).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    n.send_udp(s, endpoint(2, 7), b"a", 50).unwrap();
    assert_eq!(
        n.send_udp(s, endpoint(2, 7), b"a", 49),
        Err(Error::ClockReversed)
    );
    assert_eq!(
        n.send_udp(s, endpoint(3, 7), b"a", u64::MAX),
        Err(Error::TimeOverflow)
    );
}
