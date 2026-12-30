use super::*;
use crate::network::{ipv6::wire as wire6, wire as wire4, *};
use core::matches;
fn addr(last: u8) -> Ipv6 {
    Ipv6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
fn mac(last: u8) -> Mac {
    Mac([2, 0, 0, 0, 0, last])
}
fn credit() -> Budget {
    Budget::new(100_000, 100_000, 100)
}
fn endpoint(last: u8, port: u16) -> Endpoint6 {
    Endpoint6 {
        address: addr(last),
        port,
    }
}
fn setup(last: u8) -> (Network, InterfaceId) {
    let mut n = Network::new().unwrap();
    let i = n
        .add_interface(
            InterfaceConfig::ethernet(mac(last), Ipv4([10, 0, 0, last]), 24, 1500).unwrap(),
        )
        .unwrap();
    n.configure_ipv6(i, Ipv6Config::new(addr(last), 64, None).unwrap(), 0, 0)
        .unwrap();
    (n, i)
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
fn deliver(
    n: &mut Network,
    i: InterfaceId,
    ip: Frame,
    source: Mac,
    destination: Mac,
    now: u64,
) -> Result<Receive, Error> {
    n.ingest(
        i,
        wire4::wrap_ethernet(ip, source, destination).as_bytes(),
        now,
        &mut credit(),
    )
}
fn announce(target: u8, local: u8) -> Frame {
    advertisement(addr(target), addr(local), mac(target), true)
}
fn recalculate(packet: &mut Frame) {
    packet.bytes[42..44].fill(0);
    let ip = wire6::packet(packet.as_bytes()).unwrap();
    let check = wire6::transport_checksum(ip.source, ip.destination, 58, ip.data);
    packet.bytes[42..44].copy_from_slice(&check.to_be_bytes());
}
#[test]
fn configuration_requires_static_unicast_ethernet_mtu_and_unique_scoped_identity() {
    for a in [
        Ipv6::UNSPECIFIED,
        Ipv6::LOOPBACK,
        Ipv6::ALL_NODES,
        Ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 1, 2, 3, 4]),
    ] {
        assert_eq!(Ipv6Config::new(a, 64, None), Err(Error::InvalidConfig));
    }
    assert_eq!(
        Ipv6Config::new(addr(1), 129, None),
        Err(Error::InvalidConfig)
    );
    assert_eq!(
        Ipv6Config::new(addr(1), 64, Some(addr(1))),
        Err(Error::InvalidRoute)
    );
    let offlink = Ipv6([0x20, 1, 0xd, 0xb9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(
        Ipv6Config::new(addr(1), 64, Some(offlink)),
        Err(Error::InvalidRoute)
    );
    let (mut n, i) = setup(1);
    assert_eq!(
        n.configure_ipv6(i, Ipv6Config::new(addr(2), 64, None).unwrap(), 0, 0),
        Err(Error::AddressInUse)
    );
    let loopback = n.add_interface(InterfaceConfig::loopback()).unwrap();
    assert_eq!(
        n.configure_ipv6(loopback, Ipv6Config::new(addr(2), 64, None).unwrap(), 0, 0),
        Err(Error::InvalidConfig)
    );
    let small = n
        .add_interface(InterfaceConfig::ethernet(mac(2), Ipv4([10, 0, 0, 2]), 24, 1279).unwrap())
        .unwrap();
    assert_eq!(
        n.configure_ipv6(small, Ipv6Config::new(addr(2), 64, None).unwrap(), 0, 0),
        Err(Error::InvalidConfig)
    );
    let good = n
        .add_interface(InterfaceConfig::ethernet(mac(3), Ipv4([10, 0, 0, 3]), 24, 1280).unwrap())
        .unwrap();
    assert_eq!(
        n.configure_ipv6(good, Ipv6Config::new(addr(3), 64, None).unwrap(), 0, 1001),
        Err(Error::InvalidConfig)
    );
    assert_eq!(
        n.configure_ipv6(good, Ipv6Config::new(addr(1), 64, None).unwrap(), 0, 0),
        Err(Error::AddressInUse)
    );
    n.configure_ipv6(good, Ipv6Config::new(addr(3), 64, None).unwrap(), 0, 500)
        .unwrap();
    assert_eq!(
        n.poll_ipv6_dad(good, 499).unwrap().state,
        AddressState6::ProbeNeeded { not_before: 500 }
    );
    assert_eq!(
        n.poll_ipv6_dad(good, 500).unwrap().state,
        AddressState6::ProbeQueued
    );
    let (mut other, _) = setup(4);
    assert_eq!(other.poll_ipv6_dad(i, 500), Err(Error::StaleInterface));
    n.remove_interface(i).unwrap();
    assert_eq!(n.ipv6_address(i), Err(Error::StaleInterface));
}
#[test]
fn dad_never_completes_from_queue_age_failed_budget_or_backend_backpressure() {
    let (mut n, i) = setup(1);
    let socket = n.bind_udp6(i, 7).unwrap();
    assert_eq!(
        n.send_udp6(socket, endpoint(2, 7), b"held", 0),
        Err(Error::AddressTentative)
    );
    n.poll_ipv6_dad(i, 0).unwrap();
    assert_eq!(
        n.poll_ipv6_dad(i, 10_000).unwrap().state,
        AddressState6::ProbeQueued
    );
    assert_eq!(
        n.take_transmit(i, &mut Budget::new(0, 0, 0)).err(),
        Some(Error::BudgetExhausted)
    );
    assert_eq!(
        n.transmit_with(i, &mut credit(), |_| TransmitStatus::<()>::Backpressured),
        Ok(TransmitStatus::Backpressured)
    );
    assert_eq!(
        n.transmit_with(i, &mut credit(), |_| TransmitStatus::Rejected(9)),
        Ok(TransmitStatus::Rejected(9))
    );
    assert_eq!(n.ipv6_address(i).unwrap().state, AddressState6::ProbeQueued);
    assert_eq!(
        n.transmit_with(i, &mut credit(), |_| TransmitStatus::<()>::Accepted),
        Ok(TransmitStatus::Accepted)
    );
    assert_eq!(
        n.ipv6_address(i).unwrap().state,
        AddressState6::ProbeSubmitted
    );
    assert_eq!(
        n.poll_ipv6_dad(i, 20_000).unwrap().state,
        AddressState6::Waiting { until: 21_000 }
    );
    assert_eq!(
        n.poll_ipv6_dad(i, 20_999).unwrap().state,
        AddressState6::Waiting { until: 21_000 }
    );
    assert_eq!(
        n.poll_ipv6_dad(i, 21_000).unwrap().state,
        AddressState6::Preferred
    );
    assert_eq!(
        n.send_udp6(socket, endpoint(1, 7), b"local", 21_000),
        Ok(SendOutcome::Queued { bytes: 53 })
    );
}
#[test]
fn dad_probe_wire_has_unspecified_source_no_option_exact_multicast_and_checksum() {
    let (mut n, i) = setup(1);
    n.poll_ipv6_dad(i, 0).unwrap();
    let frame = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(frame.len, 78);
    let eth = wire4::ethernet(frame.as_bytes()).unwrap();
    assert_eq!(eth.destination, Mac([0x33, 0x33, 0xff, 0, 0, 1]));
    assert_eq!(eth.protocol, 0x86dd);
    let ip = wire6::packet(eth.data).unwrap();
    assert_eq!(ip.source, Ipv6::UNSPECIFIED);
    assert_eq!(ip.destination, addr(1).solicited_node());
    assert_eq!(ip.hop_limit, 255);
    assert_eq!(ip.data.len(), 24);
    assert_eq!(
        wire6::transport_checksum(ip.source, ip.destination, 58, ip.data),
        0
    );
    assert!(matches!(
        parse(&ip, mac(1)),
        Ok(Message::Solicitation {
            source_mac: None,
            ..
        })
    ));
}
#[test]
fn tentative_conflicts_from_valid_ns_or_na_disable_address_and_purge_own_wire() {
    for advertisement in [false, true] {
        let (mut n, i) = setup(1);
        let socket = n.bind_udp6(i, 7).unwrap();
        n.poll_ipv6_dad(i, 0).unwrap();
        let (packet, dest) = if advertisement {
            (
                super::advertisement(addr(1), Ipv6::ALL_NODES, mac(2), false),
                Ipv6::ALL_NODES,
            )
        } else {
            (
                solicitation(Ipv6::UNSPECIFIED, addr(1), mac(2)),
                addr(1).solicited_node(),
            )
        };
        assert_eq!(
            deliver(&mut n, i, packet, mac(2), dest.multicast_mac(), 0),
            Ok(Receive::DuplicateAddress)
        );
        assert_eq!(
            n.poll_ipv6_dad(i, 10_000).unwrap().state,
            AddressState6::Duplicate
        );
        assert_eq!(
            n.take_transmit(i, &mut credit()).err(),
            Some(Error::WouldBlock)
        );
        assert_eq!(
            n.send_udp6(socket, endpoint(2, 7), b"duplicate", 10_000),
            Err(Error::DuplicateAddress)
        );
    }
}
#[test]
fn malformed_nd_hop_code_checksum_target_and_options_cannot_poison_dad() {
    for change in 0..9 {
        let (mut n, i) = setup(1);
        let mut p = solicitation(Ipv6::UNSPECIFIED, addr(1), mac(2));
        match change {
            0 => p.bytes[7] = 254,
            1 => p.bytes[41] = 1,
            2 => p.bytes[42] ^= 1,
            3 => p.bytes[48] = 0xff,
            4 => {
                p.len = 66;
                p.bytes[65] = 0;
            }
            5 => {
                p.len = 72;
                p.bytes[64] = 99;
                p.bytes[65] = 2;
            }
            6 => {
                p.len = 72;
                p.bytes[64] = 1;
                p.bytes[65] = 1;
                p.bytes[66..72].copy_from_slice(&mac(2).0);
            }
            7 => {
                p.bytes[24..40].copy_from_slice(&addr(1).0);
            }
            _ => {
                p.len = 63;
            }
        }
        p.bytes[4..6].copy_from_slice(&((p.len - 40) as u16).to_be_bytes());
        if change != 2 {
            recalculate(&mut p);
        }
        assert!(deliver(
            &mut n,
            i,
            p,
            mac(2),
            if change == 7 {
                mac(1)
            } else {
                addr(1).solicited_node().multicast_mac()
            },
            0
        )
        .is_err());
        assert_eq!(
            n.ipv6_address(i).unwrap().state,
            AddressState6::ProbeNeeded { not_before: 0 }
        );
    }
}
#[test]
fn policy_purge_and_link_cycle_require_a_new_dad_handoff() {
    let (mut n, i) = setup(1);
    let s = n.bind_udp6(i, 7).unwrap();
    n.poll_ipv6_dad(i, 0).unwrap();
    assert_eq!(
        n.set_filter(i, Policy::new(Action::Allow, Action::Drop)),
        Ok(1)
    );
    assert_eq!(
        n.ipv6_address(i).unwrap().state,
        AddressState6::ProbeNeeded { not_before: 0 }
    );
    assert_eq!(n.poll_ipv6_dad(i, 1000), Err(Error::Filtered));
    n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
        .unwrap();
    n.poll_ipv6_dad(i, 1000).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_dad(i, 1000).unwrap();
    n.poll_ipv6_dad(i, 2000).unwrap();
    n.send_udp6(s, endpoint(1, 7), b"clear receive", 2000)
        .unwrap();
    let p = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        n.ingest(i, p.as_bytes(), 2000, &mut credit()),
        Ok(Receive::Udp)
    );
    n.set_link(i, false).unwrap();
    assert_eq!(n.peek_udp6(s), Err(Error::WouldBlock));
    n.set_link(i, true).unwrap();
    assert_eq!(
        n.send_udp6(s, endpoint(1, 7), b"wait", 2000),
        Err(Error::AddressTentative)
    );
    assert_eq!(
        n.poll_ipv6_dad(i, 2000).unwrap().state,
        AddressState6::ProbeQueued
    );
}
#[test]
fn two_original_stacks_resolve_nd_then_exchange_ethernet_udp_both_directions() {
    let (mut a, ia) = setup(1);
    let (mut b, ib) = setup(2);
    ready(&mut a, ia);
    ready(&mut b, ib);
    let sa = a.bind_udp6(ia, 7000).unwrap();
    let sb = b.bind_udp6(ib, 7000).unwrap();
    assert!(
        matches!(a.send_udp6(sa,endpoint(2,7000),b"hello6",1000),Ok(SendOutcome::Resolving { next_hop,retry_at:2000,probes_sent:1 }) if next_hop==addr(2))
    );
    let ns = a.take_transmit(ia, &mut credit()).unwrap();
    assert_eq!(
        b.ingest(ib, ns.as_bytes(), 1000, &mut credit()),
        Ok(Receive::ReplyQueued)
    );
    let na = b.take_transmit(ib, &mut credit()).unwrap();
    assert_eq!(
        a.ingest(ia, na.as_bytes(), 1000, &mut credit()),
        Ok(Receive::NeighborLearned)
    );
    assert_eq!(
        a.send_udp6(sa, endpoint(2, 7000), b"hello6", 1000),
        Ok(SendOutcome::Queued { bytes: 54 })
    );
    let p = a.take_transmit(ia, &mut credit()).unwrap();
    assert_eq!(&p.as_bytes()[..6], &mac(2).0);
    assert_eq!(
        b.ingest(ib, p.as_bytes(), 1000, &mut credit()),
        Ok(Receive::Udp)
    );
    let mut out = [0; 16];
    assert_eq!(
        b.receive_udp6(sb, &mut out).unwrap().source,
        endpoint(1, 7000)
    );
    assert_eq!(&out[..6], b"hello6");
    assert!(matches!(
        b.send_udp6(sb, endpoint(1, 7000), b"back6", 1000),
        Ok(SendOutcome::Resolving { .. })
    ));
    let ns = b.take_transmit(ib, &mut credit()).unwrap();
    assert_eq!(
        a.ingest(ia, ns.as_bytes(), 1000, &mut credit()),
        Ok(Receive::ReplyQueued)
    );
    let na = a.take_transmit(ia, &mut credit()).unwrap();
    assert_eq!(
        b.ingest(ib, na.as_bytes(), 1000, &mut credit()),
        Ok(Receive::NeighborLearned)
    );
    b.send_udp6(sb, endpoint(1, 7000), b"back6", 1000).unwrap();
    let p = b.take_transmit(ib, &mut credit()).unwrap();
    assert_eq!(
        a.ingest(ia, p.as_bytes(), 1000, &mut credit()),
        Ok(Receive::Udp)
    );
    assert_eq!(a.receive_udp6(sa, &mut out).unwrap().bytes, 5);
    assert_eq!(&out[..5], b"back6");
}
#[test]
fn unsolicited_unpublished_expired_and_missing_option_na_never_learn_neighbors() {
    let (mut n, i) = setup(1);
    ready(&mut n, i);
    let s = n.bind_udp6(i, 7).unwrap();
    assert_eq!(
        deliver(&mut n, i, announce(2, 1), mac(2), mac(1), 1000),
        Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor))
    );
    n.send_udp6(s, endpoint(2, 7), b"caller retains", 1000)
        .unwrap();
    assert_eq!(
        deliver(&mut n, i, announce(2, 1), mac(2), mac(1), 1000),
        Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor))
    );
    n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        deliver(
            &mut n,
            i,
            advertisement(addr(2), addr(1), mac(2), false),
            mac(2),
            mac(1),
            1000
        ),
        Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor))
    );
    let mut no_option = announce(2, 1);
    no_option.len = 64;
    no_option.bytes[4..6].copy_from_slice(&24u16.to_be_bytes());
    recalculate(&mut no_option);
    assert_eq!(
        deliver(&mut n, i, no_option, mac(2), mac(1), 1000),
        Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor))
    );
    assert_eq!(
        deliver(&mut n, i, announce(3, 1), mac(3), mac(1), 1000),
        Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor))
    );
    assert_eq!(
        deliver(&mut n, i, announce(2, 1), mac(2), mac(1), 4000),
        Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor))
    );
    assert_eq!(
        n.send_udp6(s, endpoint(2, 7), b"held", 4000),
        Err(Error::NeighborTimeout)
    );
}
#[test]
fn ipv4_and_ipv6_compete_for_original_eight_neighbor_slots_and_typed_hops() {
    let (mut n, i) = setup(1);
    ready(&mut n, i);
    let four = n.bind_udp(i, 7).unwrap();
    let six = n.bind_udp6(i, 7).unwrap();
    for last in 2..6 {
        assert!(matches!(
            n.send_udp(
                four,
                Endpoint {
                    address: Ipv4([10, 0, 0, last]),
                    port: 7
                },
                b"4",
                1000
            ),
            Ok(SendOutcome::Resolving { .. })
        ));
        n.take_transmit(i, &mut credit()).unwrap();
        assert!(
            matches!(n.send_udp6(six,endpoint(last,7),b"6",1000),Ok(SendOutcome::Resolving {next_hop,..}) if next_hop==addr(last))
        );
        n.take_transmit(i, &mut credit()).unwrap();
    }
    assert_eq!(
        n.send_udp6(six, endpoint(6, 7), b"full", 1000),
        Err(Error::NeighborFull)
    );
    assert_eq!(
        n.send_udp(
            four,
            Endpoint {
                address: Ipv4([10, 0, 0, 6]),
                port: 7
            },
            b"full",
            1000
        ),
        Err(Error::NeighborFull)
    );
    assert!(matches!(
        n.send_udp6(six, endpoint(6, 7), b"expired", 4000),
        Ok(SendOutcome::Resolving { .. })
    ));
}
#[test]
fn intended_udp_policy_blocks_before_probe_and_ingress_policy_blocks_learning() {
    let (mut n, i) = setup(1);
    ready(&mut n, i);
    let s = n.bind_udp6(i, 7).unwrap();
    let mut policy = Policy::new(Action::Allow, Action::Allow);
    policy
        .push(Rule {
            direction: Direction::Egress,
            matcher: Matcher::Ipv6 {
                source: None,
                destination: None,
                protocol: Some(17),
                source_port: None,
                destination_port: None,
            },
            action: Action::Drop,
        })
        .unwrap();
    n.set_filter(i, policy).unwrap();
    assert_eq!(
        n.send_udp6(s, endpoint(2, 7), b"secret", 1000),
        Err(Error::Filtered)
    );
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    n.set_filter(i, Policy::new(Action::Drop, Action::Allow))
        .unwrap();
    n.send_udp6(s, endpoint(2, 7), b"held", 1000).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        deliver(&mut n, i, announce(2, 1), mac(2), mac(1), 1000),
        Ok(Receive::Ignored(Ignore::Filtered))
    );
    assert!(matches!(
        n.send_udp6(s, endpoint(2, 7), b"held", 1000),
        Ok(SendOutcome::Resolving { .. })
    ));
}
#[test]
fn multicast_l2_mapping_membership_and_ipv6_destination_are_exact() {
    let (mut n, i) = setup(1);
    let multicast_udp = wire6::udp_packet(
        endpoint(2, 7),
        Endpoint6 {
            address: addr(1).solicited_node(),
            port: 7,
        },
        b"not ND",
    )
    .unwrap();
    assert_eq!(
        deliver(
            &mut n,
            i,
            multicast_udp,
            mac(2),
            addr(1).solicited_node().multicast_mac(),
            0
        ),
        Ok(Receive::Ignored(Ignore::NotForUs))
    );
    for destination in [mac(1), Mac::BROADCAST, Mac([0x33, 0x33, 0xff, 0, 0, 2])] {
        assert_eq!(
            deliver(
                &mut n,
                i,
                solicitation(Ipv6::UNSPECIFIED, addr(1), mac(2)),
                mac(2),
                destination,
                0
            ),
            Ok(Receive::Ignored(Ignore::NotForUs))
        );
    }
    assert_eq!(
        n.ipv6_address(i).unwrap().state,
        AddressState6::ProbeNeeded { not_before: 0 }
    );
    let foreign = addr(2).solicited_node();
    assert_eq!(
        deliver(
            &mut n,
            i,
            solicitation(Ipv6::UNSPECIFIED, addr(2), mac(2)),
            mac(2),
            foreign.multicast_mac(),
            0
        ),
        Ok(Receive::Ignored(Ignore::NotForUs))
    );
    assert_eq!(
        deliver(
            &mut n,
            i,
            solicitation(Ipv6::UNSPECIFIED, addr(1), mac(1)),
            mac(1),
            addr(1).solicited_node().multicast_mac(),
            0
        ),
        Ok(Receive::Ignored(Ignore::NotForUs))
    );
}
#[test]
fn static_gateway_resolves_next_hop_but_keeps_remote_ipv6_destination() {
    let mut n = Network::new().unwrap();
    let i = n
        .add_interface(InterfaceConfig::ethernet(mac(1), Ipv4([10, 0, 0, 1]), 24, 1500).unwrap())
        .unwrap();
    n.configure_ipv6(
        i,
        Ipv6Config::new(addr(1), 64, Some(addr(2))).unwrap(),
        0,
        0,
    )
    .unwrap();
    ready(&mut n, i);
    let s = n.bind_udp6(i, 7).unwrap();
    let remote = Ipv6([0x20, 1, 0xd, 0xb9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]);
    let endpoint = Endpoint6 {
        address: remote,
        port: 7,
    };
    assert!(
        matches!(n.send_udp6(s,endpoint,b"route",1000),Ok(SendOutcome::Resolving {next_hop,..}) if next_hop==addr(2))
    );
    n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        deliver(&mut n, i, announce(2, 1), mac(2), mac(1), 1000),
        Ok(Receive::NeighborLearned)
    );
    n.send_udp6(s, endpoint, b"route", 1000).unwrap();
    let f = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(&f.as_bytes()[..6], &mac(2).0);
    assert_eq!(&f.as_bytes()[38..54], &remote.0);
    let (mut no_gateway, j) = setup(3);
    ready(&mut no_gateway, j);
    let t = no_gateway.bind_udp6(j, 7).unwrap();
    assert_eq!(
        no_gateway.send_udp6(t, endpoint, b"route", 1000),
        Err(Error::NoRoute)
    );
}
#[test]
fn link_local_source_never_escapes_its_interface_scope_through_gateway() {
    let mut local = Network::new().unwrap();
    let k = local
        .add_interface(InterfaceConfig::ethernet(mac(4), Ipv4([10, 0, 0, 4]), 24, 1500).unwrap())
        .unwrap();
    let mut ll = addr(4);
    ll.0[..8].copy_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0]);
    let mut gateway = ll;
    gateway.0[15] = 5;
    local
        .configure_ipv6(k, Ipv6Config::new(ll, 64, Some(gateway)).unwrap(), 0, 0)
        .unwrap();
    ready(&mut local, k);
    let u = local.bind_udp6(k, 7).unwrap();
    assert_eq!(
        local.send_udp6(u, endpoint(2, 7), b"link scope", 1000),
        Err(Error::NoRoute)
    );
}
#[test]
fn ethernet_udp_mtu_queue_and_byte_packet_budgets_remain_original_and_bounded() {
    let (mut n, i) = setup(1);
    ready(&mut n, i);
    let s = n.bind_udp6(i, 7).unwrap();
    n.send_udp6(s, endpoint(2, 7), b"resolve", 1000).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    deliver(&mut n, i, announce(2, 1), mac(2), mac(1), 1000).unwrap();
    for v in 0..4 {
        n.send_udp6(s, endpoint(2, 7), &[v], 1000).unwrap();
    }
    assert_eq!(
        n.send_udp6(s, endpoint(2, 7), b"full", 1000),
        Err(Error::TransmitFull)
    );
    let before = n.stats(i).unwrap();
    assert_eq!(
        n.take_transmit(i, &mut Budget::new(0, 62, 0)).err(),
        Some(Error::BudgetExhausted)
    );
    assert_eq!(n.stats(i).unwrap(), before);
    let mut budget = Budget::new(0, 63, 1);
    let f = n.take_transmit(i, &mut budget).unwrap();
    assert_eq!(f.len, 63);
    assert_eq!(budget.remaining().transmit_bytes, 0);
    assert_eq!(
        n.send_udp6(s, endpoint(2, 7), &[0; UDP6_BYTES + 1], 1000),
        Err(Error::MessageTooLarge)
    );
    let ip = wire6::udp_packet(endpoint(2, 7), endpoint(1, 7), b"queued").unwrap();
    for _ in 0..4 {
        assert_eq!(
            deliver(&mut n, i, ip.clone(), mac(2), mac(1), 1000),
            Ok(Receive::Udp)
        );
    }
    assert_eq!(
        deliver(&mut n, i, ip.clone(), mac(2), mac(1), 1000),
        Err(Error::ReceiveFull)
    );
    assert_eq!(
        n.receive_udp6(s, &mut [0; 1]),
        Err(Error::BufferTooSmall { needed: 6 })
    );
    assert_eq!(n.peek_udp6(s).unwrap().bytes, 6);
}
#[test]
fn nd_unknown_options_are_skipped_but_duplicate_known_and_mac_mismatch_fail() {
    let mut p = solicitation(addr(2), addr(1), mac(2));
    p.len = 80;
    p.bytes[4..6].copy_from_slice(&40u16.to_be_bytes());
    p.bytes[72] = 99;
    p.bytes[73] = 1;
    recalculate(&mut p);
    assert!(matches!(
        parse(&wire6::packet(p.as_bytes()).unwrap(), mac(2)),
        Ok(Message::Solicitation { .. })
    ));
    p.bytes[72] = 1;
    p.bytes[74..80].copy_from_slice(&mac(2).0);
    recalculate(&mut p);
    assert!(matches!(
        parse(&wire6::packet(p.as_bytes()).unwrap(), mac(2)),
        Err(PacketError::Options)
    ));
    let p = solicitation(addr(2), addr(1), mac(2));
    assert!(matches!(
        parse(&wire6::packet(p.as_bytes()).unwrap(), mac(3)),
        Err(PacketError::Source)
    ));
    let mut p = advertisement(addr(2), Ipv6::ALL_NODES, mac(2), true);
    recalculate(&mut p);
    assert!(matches!(
        parse(&wire6::packet(p.as_bytes()).unwrap(), mac(2)),
        Err(PacketError::Source)
    ));
}
#[test]
fn neighbor_retry_deadline_queue_backpressure_and_reachability_expiry_are_explicit() {
    let (mut n, i) = setup(1);
    ready(&mut n, i);
    let s = n.bind_udp6(i, 7).unwrap();
    n.send_udp6(s, endpoint(2, 7), b"caller", 1000).unwrap();
    assert!(matches!(
        n.send_udp6(s, endpoint(2, 7), b"caller", 2000),
        Ok(SendOutcome::Resolving { probes_sent: 1, .. })
    ));
    n.take_transmit(i, &mut credit()).unwrap();
    assert!(matches!(
        n.send_udp6(s, endpoint(2, 7), b"caller", 2000),
        Ok(SendOutcome::Resolving { probes_sent: 2, .. })
    ));
    // An answer to the first published NS remains valid while its retry queues.
    assert_eq!(
        deliver(&mut n, i, announce(2, 1), mac(2), mac(1), 2000),
        Ok(Receive::NeighborLearned)
    );
    n.take_transmit(i, &mut credit()).unwrap();
    assert!(matches!(
        n.send_udp6(s, endpoint(2, 7), b"caller", 2000),
        Ok(SendOutcome::Queued { .. })
    ));
    n.take_transmit(i, &mut credit()).unwrap();
    assert!(matches!(
        n.send_udp6(s, endpoint(2, 7), b"expired", 62_000),
        Ok(SendOutcome::Resolving { probes_sent: 1, .. })
    ));
    assert_eq!(
        n.send_udp6(s, endpoint(2, 7), b"expired", 65_000),
        Err(Error::NeighborTimeout)
    );
}
#[test]
fn clock_reversal_and_overflow_never_promote_an_unusable_address() {
    let (mut n, i) = setup(1);
    n.poll_ipv6_dad(i, 0).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        n.poll_ipv6_dad(i, u64::MAX).unwrap().state,
        AddressState6::ClockExhausted
    );
    let s = n.bind_udp6(i, 7).unwrap();
    assert_eq!(
        n.send_udp6(s, endpoint(2, 7), b"overflow", u64::MAX),
        Err(Error::TimeOverflow)
    );
    assert_eq!(n.poll_ipv6_dad(i, 0), Err(Error::ClockReversed));
    let (mut n, i) = setup(1);
    ready(&mut n, i);
    let s = n.bind_udp6(i, 7).unwrap();
    assert_eq!(
        n.send_udp6(s, endpoint(2, 7), b"overflow", u64::MAX),
        Err(Error::TimeOverflow)
    );
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
}

#[test]
fn minimum_mtu_and_ethernet_source_and_destination_gates_apply_before_delivery() {
    let mut n = Network::new().unwrap();
    let i = n
        .add_interface(InterfaceConfig::ethernet(mac(1), Ipv4([10, 0, 0, 1]), 24, 1280).unwrap())
        .unwrap();
    n.configure_ipv6(i, Ipv6Config::new(addr(1), 64, None).unwrap(), 0, 0)
        .unwrap();
    let s = n.bind_udp6(i, 7).unwrap();
    let p = wire6::udp_packet(endpoint(2, 7), endpoint(1, 7), b"tentative").unwrap();
    assert_eq!(
        deliver(&mut n, i, p, mac(2), mac(1), 0),
        Ok(Receive::Ignored(Ignore::TentativeAddress))
    );
    ready(&mut n, i);
    assert_eq!(
        n.send_udp6(s, endpoint(2, 7), &[0; 1233], 1000),
        Err(Error::MessageTooLarge)
    );
    assert!(matches!(
        n.send_udp6(s, endpoint(2, 7), &[0; 1232], 1000),
        Ok(SendOutcome::Resolving { .. })
    ));
    n.take_transmit(i, &mut credit()).unwrap();
    let p = wire6::udp_packet(endpoint(2, 7), endpoint(1, 7), &[0; 1233]).unwrap();
    assert_eq!(
        deliver(&mut n, i, p, mac(2), mac(1), 1000),
        Err(Error::Packet(PacketError::Oversize))
    );
    for (source, destination, ether_source, expected) in [
        (
            Ipv6::UNSPECIFIED,
            addr(1),
            mac(2),
            Err(Error::Packet(PacketError::Source)),
        ),
        (
            Ipv6::ALL_NODES,
            addr(1),
            mac(2),
            Err(Error::Packet(PacketError::Source)),
        ),
        (
            Ipv6::LOOPBACK,
            addr(1),
            mac(2),
            Err(Error::Packet(PacketError::Source)),
        ),
        (
            addr(1),
            addr(1),
            mac(2),
            Err(Error::Packet(PacketError::Source)),
        ),
        (
            addr(2),
            addr(1),
            Mac::BROADCAST,
            Err(Error::Packet(PacketError::Ethernet)),
        ),
        (
            addr(2),
            addr(3),
            mac(2),
            Ok(Receive::Ignored(Ignore::NotForUs)),
        ),
    ] {
        let p = wire6::udp_packet(
            Endpoint6 {
                address: source,
                port: 7,
            },
            Endpoint6 {
                address: destination,
                port: 7,
            },
            b"invalid",
        )
        .unwrap();
        assert_eq!(deliver(&mut n, i, p, ether_source, mac(1), 1000), expected);
    }
    assert_eq!(n.peek_udp6(s), Err(Error::WouldBlock));
}
#[test]
fn ethernet_socket_close_purges_only_owned_udp_family_and_keeps_sibling_fifo() {
    let (mut n, i) = setup(1);
    ready(&mut n, i);
    let a = n.bind_udp6(i, 7).unwrap();
    let b = n.bind_udp6(i, 8).unwrap();
    let v4 = n.bind_udp(i, 7).unwrap();
    n.send_udp6(a, endpoint(1, 7), b"drop", 1000).unwrap();
    n.send_udp(
        v4,
        Endpoint {
            address: Ipv4([10, 0, 0, 1]),
            port: 7,
        },
        b"four",
        1000,
    )
    .unwrap();
    n.send_udp6(b, endpoint(1, 8), b"keep", 1000).unwrap();
    assert_eq!(n.close_udp(a), Ok(()));
    assert_eq!(
        n.send_udp6(a, endpoint(1, 7), b"stale", 1000),
        Err(Error::StaleSocket)
    );
    let p = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(wire4::ethernet(p.as_bytes()).unwrap().protocol, 0x0800);
    let p = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        n.ingest(i, p.as_bytes(), 1000, &mut credit()),
        Ok(Receive::Udp)
    );
    let mut out = [0; 4];
    assert_eq!(n.receive_udp6(b, &mut out).unwrap().bytes, 4);
    assert_eq!(&out, b"keep");
    n.remove_interface(i).unwrap();
    assert_eq!(n.peek_udp6(b), Err(Error::StaleSocket));
}
#[test]
fn preferred_address_defends_dad_with_unsolicited_all_nodes_advertisement() {
    let (mut n, i) = setup(1);
    ready(&mut n, i);
    assert_eq!(
        deliver(
            &mut n,
            i,
            solicitation(Ipv6::UNSPECIFIED, addr(1), mac(2)),
            mac(2),
            addr(1).solicited_node().multicast_mac(),
            1000
        ),
        Ok(Receive::ReplyQueued)
    );
    let f = n.take_transmit(i, &mut credit()).unwrap();
    let eth = wire4::ethernet(f.as_bytes()).unwrap();
    assert_eq!(eth.destination, Ipv6::ALL_NODES.multicast_mac());
    let ip = wire6::packet(eth.data).unwrap();
    assert_eq!(ip.destination, Ipv6::ALL_NODES);
    assert!(
        matches!(parse(&ip,mac(1)),Ok(Message::Advertisement {solicited:false,target_mac:Some(m),target,..}) if m==mac(1) && target==addr(1))
    );
    assert_eq!(n.ipv6_address(i).unwrap().state, AddressState6::Preferred);
}
#[test]
fn filtered_unsent_neighbor_probe_is_revoked_and_rx_budget_is_charged_once() {
    let (mut n, i) = setup(1);
    ready(&mut n, i);
    let s = n.bind_udp6(i, 7).unwrap();
    n.send_udp6(s, endpoint(2, 7), b"held", 1000).unwrap();
    assert_eq!(
        n.set_filter(i, Policy::new(Action::Allow, Action::Drop)),
        Ok(1)
    );
    n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
        .unwrap();
    assert_eq!(
        deliver(&mut n, i, announce(2, 1), mac(2), mac(1), 1000),
        Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor))
    );
    assert!(matches!(
        n.send_udp6(s, endpoint(2, 7), b"held", 1000),
        Ok(SendOutcome::Resolving { probes_sent: 1, .. })
    ));
    let mut malformed = announce(2, 1);
    malformed.bytes[42] ^= 1;
    let f = wire4::wrap_ethernet(malformed, mac(2), mac(1));
    let mut budget = Budget::new(f.len, 0, 1);
    assert_eq!(
        n.ingest(i, f.as_bytes(), 1000, &mut budget),
        Err(Error::Packet(PacketError::Checksum))
    );
    assert_eq!(
        budget.remaining(),
        BudgetRemaining {
            receive_bytes: 0,
            transmit_bytes: 0,
            packets: 0
        }
    );
    let before = n.stats(i).unwrap();
    assert_eq!(
        n.ingest(i, f.as_bytes(), 1000, &mut budget),
        Err(Error::BudgetExhausted)
    );
    assert_eq!(n.stats(i).unwrap(), before);
}
#[test]
fn three_neighbor_probes_timeout_without_retaining_or_silently_sending_payload() {
    let (mut n, i) = setup(1);
    ready(&mut n, i);
    let s = n.bind_udp6(i, 7).unwrap();
    for attempt in 1..=3 {
        let now = u64::from(attempt) * 1000;
        assert!(
            matches!(n.send_udp6(s,endpoint(2,7),b"caller owned",now),Ok(SendOutcome::Resolving {probes_sent,..}) if probes_sent==attempt)
        );
        let frame = n.take_transmit(i, &mut credit()).unwrap();
        let eth = wire4::ethernet(frame.as_bytes()).unwrap();
        assert_eq!(wire6::packet(eth.data).unwrap().protocol, 58);
        assert_eq!(
            n.take_transmit(i, &mut credit()).err(),
            Some(Error::WouldBlock)
        );
    }
    assert_eq!(
        n.send_udp6(s, endpoint(2, 7), b"caller owned", 4000),
        Err(Error::NeighborTimeout)
    );
}
#[test]
fn bounded_nd_truncation_and_mutation_sweep_never_panics_or_accepts_partial_header() {
    let packet = solicitation(addr(2), addr(1), mac(2));
    for length in 0..packet.len {
        assert!(wire6::packet(&packet.as_bytes()[..length]).is_err());
    }
    for index in 0..packet.len {
        for byte in [0, 1, 0x7f, 0xff] {
            let mut mutated = packet.clone();
            mutated.bytes[index] = byte;
            if let Ok(ip) = wire6::packet(mutated.as_bytes()) {
                let _ = parse(&ip, mac(2));
            }
        }
    }
}
