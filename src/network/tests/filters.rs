use super::*;
fn any(direction: Direction, action: Action) -> Rule {
    Rule {
        direction,
        action,
        matcher: Matcher::Any,
    }
}
fn udp_rule(direction: Direction, action: Action, port: u16) -> Rule {
    Rule {
        direction,
        action,
        matcher: Matcher::Ipv4 {
            source: None,
            destination: None,
            protocol: Some(17),
            source_port: None,
            destination_port: Some(PortRange::new(port, port).unwrap()),
        },
    }
}
fn local() -> (Network, InterfaceId, SocketId) {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    (n, i, s)
}
fn local_endpoint(port: u16) -> Endpoint {
    Endpoint {
        address: Ipv4::LOOPBACK,
        port,
    }
}
#[test]
fn ordered_first_match_and_explicit_defaults_are_effective() {
    let (mut n, i, s) = local();
    let mut p = Policy::new(Action::Drop, Action::Drop);
    p.push(udp_rule(Direction::Both, Action::Allow, 7)).unwrap();
    p.push(any(Direction::Both, Action::Drop)).unwrap();
    n.set_filter(i, p).unwrap();
    n.send_udp(s, local_endpoint(7), b"allow", 0).unwrap();
    let frame = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Ok(Receive::Udp)
    );
    assert_eq!(n.receive_udp(s, &mut [0; 5]).unwrap().bytes, 5);
    assert_eq!(
        n.send_udp(s, local_endpoint(8), b"deny", 0),
        Err(Error::Filtered)
    );
    let unmatched = udp_frame(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, 8, b"deny");
    assert_eq!(
        n.ingest(i, unmatched.as_bytes(), 0, &mut credit()),
        Ok(Receive::Ignored(Ignore::Filtered))
    );
    let stats = n.filter_stats(i).unwrap();
    assert_eq!(stats.rule_hits[0], 2);
    assert_eq!(stats.ingress_dropped, 1);
    assert_eq!(stats.blocked_sends, 1);
}
#[test]
fn ingress_denial_charges_received_bytes_without_delivery_or_reply() {
    let (mut n, i, s) = local();
    n.set_filter(i, Policy::new(Action::Drop, Action::Allow))
        .unwrap();
    let frame = udp_frame(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, 7, b"abc");
    let mut b = Budget::new(frame.len, 0, 1);
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut b),
        Ok(Receive::Ignored(Ignore::Filtered))
    );
    assert_eq!(b.remaining().receive_bytes, 0);
    assert_eq!(b.remaining().packets, 0);
    assert_eq!(n.receive_udp(s, &mut [0; 3]), Err(Error::WouldBlock));
    assert!(matches!(
        n.take_transmit(i, &mut credit()),
        Err(Error::WouldBlock)
    ));
    assert_eq!(n.filter_stats(i).unwrap().ingress_drop_bytes, 31);
    assert_eq!(n.stats(i).unwrap().rx_rejected, 1);
}
#[test]
fn rejected_ip_send_cannot_publish_arp_or_neighbor_state() {
    let mut n = network();
    let i = n.add_interface(config(1)).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    let mut p = Policy::new(Action::Allow, Action::Allow);
    p.push(udp_rule(Direction::Egress, Action::Drop, 8))
        .unwrap();
    n.set_filter(i, p).unwrap();
    assert_eq!(n.send_udp(s, endpoint(2, 8), b"x", 0), Err(Error::Filtered));
    assert!(matches!(
        n.take_transmit(i, &mut credit()),
        Err(Error::WouldBlock)
    ));
    assert_eq!(n.filter_stats(i).unwrap().blocked_sends, 1);
    n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
        .unwrap();
    assert!(matches!(
        n.send_udp(s, endpoint(2, 8), b"x", 0),
        Ok(SendOutcome::Resolving { probes_sent: 1, .. })
    ));
}
#[test]
fn denied_arp_request_is_not_learned_and_cannot_trigger_reply() {
    let mut n = network();
    let i = n.add_interface(config(2)).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    let mut p = Policy::new(Action::Allow, Action::Allow);
    p.push(Rule {
        direction: Direction::Ingress,
        action: Action::Drop,
        matcher: Matcher::Arp,
    })
    .unwrap();
    n.set_filter(i, p).unwrap();
    let frame = wire::arp_packet(1, mac(1), ip(1), Mac([0; 6]), ip(2));
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Ok(Receive::Ignored(Ignore::Filtered))
    );
    assert!(matches!(
        n.take_transmit(i, &mut credit()),
        Err(Error::WouldBlock)
    ));
    n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
        .unwrap();
    assert!(matches!(
        n.send_udp(s, endpoint(1, 8), b"x", 0),
        Ok(SendOutcome::Resolving { probes_sent: 1, .. })
    ));
}
#[test]
fn egress_arp_policy_blocks_probes_and_auto_replies() {
    let mut n = network();
    let i = n.add_interface(config(2)).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    let mut p = Policy::new(Action::Allow, Action::Allow);
    p.push(Rule {
        direction: Direction::Egress,
        action: Action::Drop,
        matcher: Matcher::Arp,
    })
    .unwrap();
    n.set_filter(i, p).unwrap();
    assert_eq!(n.send_udp(s, endpoint(1, 8), b"x", 0), Err(Error::Filtered));
    let frame = wire::arp_packet(1, mac(1), ip(1), Mac([0; 6]), ip(2));
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Err(Error::Filtered)
    );
    assert!(matches!(
        n.take_transmit(i, &mut credit()),
        Err(Error::WouldBlock)
    ));
    assert_eq!(n.filter_stats(i).unwrap().egress_dropped, 2);
    assert_eq!(n.filter_stats(i).unwrap().egress_drop_bytes, 120);
    n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
        .unwrap();
    assert!(matches!(
        n.send_udp(s, endpoint(1, 8), b"x", 0),
        Ok(SendOutcome::Resolving { probes_sent: 1, .. })
    ));
}
#[test]
fn automatic_icmp_reply_cannot_bypass_egress_policy() {
    let (mut n, i, _) = local();
    n.set_filter(i, Policy::new(Action::Allow, Action::Drop))
        .unwrap();
    let echo = wire::echo(8, 1, 2, b"x");
    let frame = wire::ipv4(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, echo.as_bytes());
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Err(Error::Filtered)
    );
    assert!(matches!(
        n.take_transmit(i, &mut credit()),
        Err(Error::WouldBlock)
    ));
    assert_eq!(n.filter_stats(i).unwrap().egress_dropped, 1);
}
#[test]
fn policy_replacement_purges_forbidden_queue_and_preserves_survivor_order() {
    let (mut n, i, s) = local();
    for (port, data) in [
        (8, &b"first"[..]),
        (9, &b"second"[..]),
        (8, &b"third"[..]),
        (9, &b"fourth"[..]),
    ] {
        n.send_udp(s, local_endpoint(port), data, 0).unwrap();
    }
    let mut p = Policy::new(Action::Allow, Action::Drop);
    p.push(udp_rule(Direction::Egress, Action::Allow, 9))
        .unwrap();
    assert_eq!(n.set_filter(i, p), Ok(2));
    let mut calls = 0;
    for payload in [&b"second"[..], &b"fourth"[..]] {
        assert_eq!(
            n.transmit_with(i, &mut credit(), |bytes| {
                calls += 1;
                assert!(bytes.ends_with(payload));
                TransmitStatus::<()>::Accepted
            }),
            Ok(TransmitStatus::Accepted)
        );
    }
    assert_eq!(calls, 2);
    assert!(matches!(
        n.take_transmit(i, &mut credit()),
        Err(Error::WouldBlock)
    ));
    assert_eq!(n.stats(i).unwrap().tx_discarded, 2);
    assert_eq!(n.filter_stats(i).unwrap().egress_dropped, 2);
    assert_eq!(n.filter_stats(i).unwrap().egress_drop_bytes, 66);
}
#[test]
fn source_prefix_destination_prefix_and_udp_port_ranges_are_enforced() {
    let (mut n, i, s) = local();
    let mut p = Policy::new(Action::Drop, Action::Allow);
    p.push(Rule {
        direction: Direction::Ingress,
        action: Action::Allow,
        matcher: Matcher::Ipv4 {
            source: Some(Prefix::new(Ipv4([127, 0, 0, 2]), 32).unwrap()),
            destination: Some(Prefix::new(Ipv4([127, 0, 0, 0]), 8).unwrap()),
            protocol: Some(17),
            source_port: Some(PortRange::new(10, 20).unwrap()),
            destination_port: Some(PortRange::new(7, 7).unwrap()),
        },
    })
    .unwrap();
    n.set_filter(i, p).unwrap();
    for (source, port, wanted) in [
        (Ipv4([127, 0, 0, 2]), 10, true),
        (Ipv4([127, 0, 0, 2]), 20, true),
        (Ipv4([127, 0, 0, 2]), 9, false),
        (Ipv4([127, 0, 0, 3]), 15, false),
    ] {
        let f = udp_frame(source, Ipv4::LOOPBACK, port, 7, b"x");
        let result = n.ingest(i, f.as_bytes(), 0, &mut credit());
        if wanted {
            assert_eq!(result, Ok(Receive::Udp));
            n.receive_udp(s, &mut [0; 1]).unwrap();
        } else {
            assert_eq!(result, Ok(Receive::Ignored(Ignore::Filtered)));
            assert_eq!(n.receive_udp(s, &mut [0; 1]), Err(Error::WouldBlock));
        }
    }
}
#[test]
fn invalid_matcher_and_full_policy_do_not_modify_existing_rules() {
    assert_eq!(
        Prefix::new(Ipv4([127, 0, 0, 1]), 8),
        Err(Error::InvalidFilter)
    );
    assert_eq!(Prefix::new(Ipv4([0; 4]), 33), Err(Error::InvalidFilter));
    assert_eq!(PortRange::new(20, 10), Err(Error::InvalidFilter));
    let mut p = Policy::new(Action::Drop, Action::Drop);
    let bad = Rule {
        direction: Direction::Both,
        action: Action::Allow,
        matcher: Matcher::Ipv4 {
            source: None,
            destination: None,
            protocol: None,
            source_port: None,
            destination_port: Some(PortRange::new(1, 1).unwrap()),
        },
    };
    assert_eq!(p.push(bad), Err(Error::InvalidFilter));
    assert_eq!(p.rules().count(), 0);
    for _ in 0..FILTER_RULES {
        p.push(any(Direction::Ingress, Action::Drop)).unwrap();
    }
    let before = p.clone();
    assert_eq!(
        p.push(any(Direction::Both, Action::Allow)),
        Err(Error::FilterFull)
    );
    assert_eq!(p, before);
}
#[test]
fn malformed_udp_and_ipv4_do_not_become_valid_through_filtering() {
    let (mut n, i, s) = local();
    n.set_filter(i, Policy::new(Action::Drop, Action::Drop))
        .unwrap();
    let mut frame = udp_frame(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, 7, b"x");
    frame.bytes[28] ^= 1;
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::Checksum))
    );
    frame.bytes[28] ^= 1;
    frame.bytes[10] ^= 1;
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::Checksum))
    );
    assert_eq!(n.receive_udp(s, &mut [0; 1]), Err(Error::WouldBlock));
    assert_eq!(n.filter_stats(i).unwrap().ingress_dropped, 0);
}
#[test]
fn absent_receive_credit_cannot_execute_or_count_filter_policy() {
    let (mut n, i, _) = local();
    n.set_filter(i, Policy::new(Action::Drop, Action::Drop))
        .unwrap();
    let f = udp_frame(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, 7, b"x");
    assert_eq!(
        n.ingest(i, f.as_bytes(), 0, &mut Budget::new(0, 0, 0)),
        Err(Error::BudgetExhausted)
    );
    assert_eq!(n.filter_stats(i).unwrap(), FilterStats::default());
}
#[test]
fn foreign_and_stale_policy_targets_cannot_change_another_interface() {
    let (mut n, i, _) = local();
    let (mut other, foreign, _) = local();
    let before = n.filter_policy(i).unwrap().clone();
    assert_eq!(
        n.set_filter(foreign, Policy::new(Action::Drop, Action::Drop)),
        Err(Error::StaleInterface)
    );
    assert_eq!(n.filter_policy(i).unwrap(), &before);
    other.remove_interface(foreign).unwrap();
    n.remove_interface(i).unwrap();
    let new = n.add_interface(InterfaceConfig::loopback()).unwrap();
    assert_eq!(
        n.set_filter(i, Policy::new(Action::Drop, Action::Drop)),
        Err(Error::StaleInterface)
    );
    assert_eq!(n.filter_policy(new).unwrap(), &before);
    assert_eq!(n.filter_stats(new).unwrap(), FilterStats::default());
}
#[test]
fn link_cycle_preserves_deny_policy() {
    let (mut n, i, s) = local();
    n.set_filter(i, Policy::new(Action::Drop, Action::Drop))
        .unwrap();
    n.set_link(i, false).unwrap();
    n.set_link(i, true).unwrap();
    assert_eq!(
        n.send_udp(s, local_endpoint(8), b"x", 0),
        Err(Error::Filtered)
    );
}
#[test]
fn zero_udp_source_port_is_matchable_without_becoming_a_wildcard() {
    let (mut n, i, s) = local();
    let mut p = Policy::new(Action::Drop, Action::Allow);
    p.push(Rule {
        direction: Direction::Ingress,
        action: Action::Allow,
        matcher: Matcher::Ipv4 {
            source: None,
            destination: None,
            protocol: Some(17),
            source_port: Some(PortRange::new(0, 0).unwrap()),
            destination_port: None,
        },
    })
    .unwrap();
    n.set_filter(i, p).unwrap();
    for (port, result) in [(0, Receive::Udp), (1, Receive::Ignored(Ignore::Filtered))] {
        let f = udp_frame(Ipv4::LOOPBACK, Ipv4::LOOPBACK, port, 7, b"x");
        assert_eq!(n.ingest(i, f.as_bytes(), 0, &mut credit()), Ok(result));
    }
    assert_eq!(n.receive_udp(s, &mut [0; 1]).unwrap().source.port, 0);
    assert_eq!(n.receive_udp(s, &mut [0; 1]), Err(Error::WouldBlock));
}
