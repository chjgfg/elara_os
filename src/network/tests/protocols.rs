use super::*;
#[test]
fn loopback_udp_and_icmp_exchange_real_packet_bytes() {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let a = n.bind_udp(i, 1000).unwrap();
    let b = n.bind_udp(i, 2000).unwrap();
    n.send_udp(
        a,
        Endpoint {
            address: Ipv4::LOOPBACK,
            port: 2000,
        },
        b"hello",
        1,
    )
    .unwrap();
    assert_eq!(loop_deliver(&mut n, i, 1), 1);
    let mut output = [0; 5];
    let info = n.receive_udp(b, &mut output).unwrap();
    assert_eq!(output, *b"hello");
    assert_eq!(info.source.port, 1000);
    n.send_udp(b, info.source, b"reply", 2).unwrap();
    loop_deliver(&mut n, i, 2);
    n.receive_udp(a, &mut output).unwrap();
    assert_eq!(output, *b"reply");
    n.send_echo(i, Ipv4::LOOPBACK, 123, 7, b"ping!", 3).unwrap();
    assert_eq!(loop_deliver(&mut n, i, 3), 2);
    assert_eq!(
        n.receive_echo(i, &mut [0; 4]),
        Err(Error::BufferTooSmall { needed: 5 })
    );
    let echo = n.receive_echo(i, &mut output).unwrap();
    assert_eq!(
        (echo.identifier, echo.sequence, output),
        (123, 7, *b"ping!")
    );
    assert_eq!(n.stats(i).unwrap().tx_frames, 4);
    assert_eq!(n.stats(i).unwrap().rx_frames, 4);
}
#[test]
fn ethernet_arp_udp_and_echo_work_between_independent_stacks() {
    let mut a = network();
    let mut b = network();
    let ai = a.add_interface(config(1)).unwrap();
    let bi = b.add_interface(config(2)).unwrap();
    let sa = a.bind_udp(ai, 1000).unwrap();
    let sb = b.bind_udp(bi, 2000).unwrap();
    assert!(matches!(
        a.send_udp(sa, endpoint(2, 2000), b"hello", 0),
        Ok(SendOutcome::Resolving { probes_sent: 1, .. })
    ));
    assert_eq!(deliver(&mut a, ai, &mut b, bi, 0), 1);
    assert_eq!(deliver(&mut b, bi, &mut a, ai, 0), 1);
    // The unresolved payload was not silently retained or sent twice.
    assert_eq!(b.receive_udp(sb, &mut [0; 5]), Err(Error::WouldBlock));
    assert_eq!(
        a.send_udp(sa, endpoint(2, 2000), b"hello", 1),
        Ok(SendOutcome::Queued { bytes: 33 })
    );
    deliver(&mut a, ai, &mut b, bi, 1);
    let mut output = [0; 5];
    let info = b.receive_udp(sb, &mut output).unwrap();
    assert_eq!(output, *b"hello");
    b.send_udp(sb, info.source, b"reply", 2).unwrap();
    deliver(&mut b, bi, &mut a, ai, 2);
    a.receive_udp(sa, &mut output).unwrap();
    assert_eq!(output, *b"reply");
    a.send_echo(ai, ip(2), 1, 2, b"ping!", 3).unwrap();
    deliver(&mut a, ai, &mut b, bi, 3);
    deliver(&mut b, bi, &mut a, ai, 3);
    assert_eq!(a.receive_echo(ai, &mut output).unwrap().source, ip(2));
    assert_eq!(output, *b"ping!");
}
#[test]
fn arp_retries_have_absolute_deadline_and_do_not_queue_extra_probes() {
    let mut n = network();
    let i = n.add_interface(config(1)).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    for now in 0..1000 {
        assert_eq!(
            n.send_udp(s, endpoint(2, 7), b"x", now),
            Ok(SendOutcome::Resolving {
                next_hop: ip(2),
                retry_at: 1000,
                probes_sent: 1
            })
        );
    }
    n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    for (now, attempts) in [(1000, 2), (2000, 3)] {
        assert!(
            matches!(n.send_udp(s, endpoint(2, 7), b"x", now), Ok(SendOutcome::Resolving { probes_sent, .. }) if probes_sent == attempts)
        );
        n.take_transmit(i, &mut credit()).unwrap();
    }
    assert_eq!(
        n.send_udp(s, endpoint(2, 7), b"x", 3000),
        Err(Error::NeighborTimeout)
    );
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    n.send_udp(s, endpoint(2, 7), b"x", 4000).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        n.send_udp(s, endpoint(2, 7), b"x", 1_000_000),
        Err(Error::NeighborTimeout)
    );
}
#[test]
fn delayed_pending_arp_reply_is_accepted_but_unsolicited_reply_is_not() {
    let mut n = network();
    let i = n.add_interface(config(1)).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    let reply = wire::arp_packet(2, mac(2), ip(2), mac(1), ip(1));
    assert_eq!(
        n.ingest(i, reply.as_bytes(), 0, &mut credit()),
        Ok(Receive::Ignored(Ignore::UnsolicitedArp))
    );
    n.send_udp(s, endpoint(2, 7), b"x", 0).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        n.ingest(i, reply.as_bytes(), 1500, &mut credit()),
        Ok(Receive::NeighborLearned)
    );
    assert!(matches!(
        n.send_udp(s, endpoint(2, 7), b"x", 1500),
        Ok(SendOutcome::Queued { .. })
    ));
}
#[test]
fn expired_neighbor_is_resolved_again_and_not_silently_used() {
    let mut n = network();
    let i = n.add_interface(config(1)).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    let request = wire::arp_packet(1, mac(2), ip(2), Mac([0; 6]), ip(1));
    n.ingest(i, request.as_bytes(), 0, &mut credit()).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    assert!(matches!(
        n.send_udp(s, endpoint(2, 7), b"x", NEIGHBOR_TTL_MS - 1),
        Ok(SendOutcome::Queued { .. })
    ));
    n.take_transmit(i, &mut credit()).unwrap();
    assert!(matches!(
        n.send_udp(s, endpoint(2, 7), b"x", NEIGHBOR_TTL_MS),
        Ok(SendOutcome::Resolving { probes_sent: 1, .. })
    ));
    assert_eq!(
        wire::word(n.take_transmit(i, &mut credit()).unwrap().as_bytes(), 12),
        0x0806
    );
}
#[test]
fn full_transmit_queue_does_not_commit_pending_arp_or_learn_request() {
    let mut n = network();
    let i = n.add_interface(config(1)).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    for octet in 2..2 + QUEUE_DEPTH as u8 {
        n.send_udp(s, endpoint(octet, 7), b"x", 0).unwrap();
    }
    assert_eq!(
        n.send_udp(s, endpoint(50, 7), b"x", 0),
        Err(Error::TransmitFull)
    );
    let request = wire::arp_packet(1, mac(50), ip(50), Mac([0; 6]), ip(1));
    assert_eq!(
        n.ingest(i, request.as_bytes(), 0, &mut credit()),
        Err(Error::TransmitFull)
    );
    for _ in 0..QUEUE_DEPTH {
        n.take_transmit(i, &mut credit()).unwrap();
    }
    assert!(matches!(
        n.send_udp(s, endpoint(50, 7), b"x", 0),
        Ok(SendOutcome::Resolving { probes_sent: 1, .. })
    ));
}
#[test]
fn neighbor_capacity_and_expiration_are_explicit() {
    let mut n = network();
    let i = n.add_interface(config(1)).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    for octet in 2..2 + NEIGHBORS as u8 {
        n.send_udp(s, endpoint(octet, 7), b"x", 0).unwrap();
        n.take_transmit(i, &mut credit()).unwrap();
    }
    assert_eq!(
        n.send_udp(s, endpoint(100, 7), b"x", 0),
        Err(Error::NeighborFull)
    );
    assert!(matches!(
        n.send_udp(s, endpoint(100, 7), b"x", 3000),
        Ok(SendOutcome::Resolving { probes_sent: 1, .. })
    ));
}
#[test]
fn route_longest_prefix_and_metric_select_gateway_without_changing_ip_destination() {
    let mut n = network();
    let i = n.add_interface(config(1)).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    for (network, prefix, gateway, metric) in [
        ([0, 0, 0, 0], 0, 254, 0),
        ([192, 168, 0, 0], 16, 253, 20),
        ([192, 168, 0, 0], 16, 252, 10),
    ] {
        n.add_route(Route {
            interface: i,
            network: Ipv4(network),
            prefix,
            gateway: Some(ip(gateway)),
            metric,
        })
        .unwrap();
    }
    let destination = Endpoint {
        address: Ipv4([192, 168, 1, 2]),
        port: 7,
    };
    assert!(
        matches!(n.send_udp(s, destination, b"x", 0), Ok(SendOutcome::Resolving { next_hop, .. }) if next_hop == ip(252))
    );
    let request = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(&request.as_bytes()[38..42], &ip(252).0);
    let reply = wire::arp_packet(2, mac(252), ip(252), mac(1), ip(1));
    n.ingest(i, reply.as_bytes(), 0, &mut credit()).unwrap();
    n.send_udp(s, destination, b"x", 0).unwrap();
    let frame = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(&frame.as_bytes()[..6], &mac(252).0);
    assert_eq!(&frame.as_bytes()[30..34], &destination.address.0);
}
#[test]
fn route_rejection_deletion_and_interface_retirement_are_consistent() {
    let mut n = network();
    let i = n.add_interface(config(1)).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    let destination = Endpoint {
        address: Ipv4([192, 168, 1, 2]),
        port: 7,
    };
    assert_eq!(n.send_udp(s, destination, b"x", 0), Err(Error::NoRoute));
    let route = Route {
        interface: i,
        network: Ipv4([0; 4]),
        prefix: 0,
        gateway: Some(ip(254)),
        metric: 1,
    };
    for bad in [
        Route {
            prefix: 33,
            ..route
        },
        Route {
            prefix: 24,
            network: ip(1),
            ..route
        },
        Route {
            gateway: Some(Ipv4([192, 168, 1, 1])),
            ..route
        },
        Route {
            gateway: Some(ip(1)),
            ..route
        },
    ] {
        assert_eq!(n.add_route(bad), Err(Error::InvalidRoute));
    }
    n.add_route(route).unwrap();
    n.remove_route(route).unwrap();
    assert_eq!(n.remove_route(route), Err(Error::NoRoute));
    n.add_route(route).unwrap();
    n.remove_interface(i).unwrap();
    assert_eq!(n.remove_route(route), Err(Error::StaleInterface));
    let next = n.add_interface(config(1)).unwrap();
    let t = n.bind_udp(next, 7).unwrap();
    assert_eq!(n.send_udp(t, destination, b"x", 0), Err(Error::NoRoute));
}
#[test]
fn unsupported_protocol_and_unbound_udp_are_reported_without_fake_success() {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let frame = wire::ipv4(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 99, &[0; 20]);
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Ok(Receive::ErrorReply {
            reason: Ignore::UnsupportedProtocol,
            reply: ErrorReply::Queued { bytes: 56 }
        })
    );
    let frame = udp_frame(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, 7, b"x");
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Ok(Receive::ErrorReply {
            reason: Ignore::UnboundPort,
            reply: ErrorReply::Queued { bytes: 56 }
        })
    );
}

#[test]
fn arp_reply_must_match_local_target_and_pending_address() {
    let mut n = network();
    let i = n.add_interface(config(1)).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    n.send_udp(s, endpoint(2, 7), b"x", 0).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    let reply = wire::arp_packet(2, mac(2), ip(2), mac(1), ip(3));
    assert_eq!(
        n.ingest(i, reply.as_bytes(), 0, &mut credit()),
        Ok(Receive::Ignored(Ignore::NotForUs))
    );
    let reply = wire::arp_packet(2, mac(3), ip(3), mac(1), ip(1));
    assert_eq!(
        n.ingest(i, reply.as_bytes(), 0, &mut credit()),
        Ok(Receive::Ignored(Ignore::UnsolicitedArp))
    );
    let mut reply = wire::arp_packet(2, mac(2), ip(2), mac(1), ip(1));
    reply.bytes[37] = 3;
    assert_eq!(
        n.ingest(i, reply.as_bytes(), 0, &mut credit()),
        Ok(Receive::Ignored(Ignore::UnsolicitedArp))
    );
    assert!(matches!(
        n.send_udp(s, endpoint(2, 7), b"x", 0),
        Ok(SendOutcome::Resolving { .. })
    ));
}

#[test]
fn zero_length_udp_and_ethernet_padding_preserve_datagram_boundary() {
    let mut n = network();
    let i = n.add_interface(config(2)).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    let frame = wire::wrap_ethernet(udp_frame(ip(1), ip(2), 1, 7, &[]), mac(1), mac(2));
    assert_eq!(frame.as_bytes().len(), 60);
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Ok(Receive::Udp)
    );
    assert_eq!(n.receive_udp(s, &mut []).unwrap().bytes, 0);
    assert_eq!(n.receive_udp(s, &mut []), Err(Error::WouldBlock));
}

#[test]
fn direct_onlink_route_outside_connected_prefix_exchanges_arp_and_udp() {
    let mut a = network();
    let mut b = network();
    let ai = a.add_interface(config(1)).unwrap();
    let target = Ipv4([192, 168, 1, 2]);
    let bi = b
        .add_interface(InterfaceConfig::ethernet(mac(2), target, 24, MTU).unwrap())
        .unwrap();
    let sa = a.bind_udp(ai, 7).unwrap();
    let sb = b.bind_udp(bi, 7).unwrap();
    a.add_route(Route {
        interface: ai,
        network: Ipv4([192, 168, 1, 0]),
        prefix: 24,
        gateway: None,
        metric: 1,
    })
    .unwrap();
    b.add_route(Route {
        interface: bi,
        network: Ipv4([10, 0, 0, 0]),
        prefix: 24,
        gateway: None,
        metric: 1,
    })
    .unwrap();
    a.send_udp(
        sa,
        Endpoint {
            address: target,
            port: 7,
        },
        b"x",
        0,
    )
    .unwrap();
    let request = a.take_transmit(ai, &mut credit()).unwrap();
    assert_eq!(
        b.ingest(bi, request.as_bytes(), 0, &mut credit()),
        Ok(Receive::ReplyQueued)
    );
    deliver(&mut b, bi, &mut a, ai, 0);
    assert!(matches!(
        a.send_udp(
            sa,
            Endpoint {
                address: target,
                port: 7
            },
            b"x",
            0
        ),
        Ok(SendOutcome::Queued { .. })
    ));
    deliver(&mut a, ai, &mut b, bi, 0);
    let mut output = [0];
    b.receive_udp(sb, &mut output).unwrap();
    assert_eq!(output, *b"x");
}
