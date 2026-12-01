use super::{wire as wire6, *};
use crate::network::{fragment::Outbound, types::DatagramSource, wire, *};
use core::matches;
fn credit() -> Budget {
    Budget::new(100_000, 100_000, 100)
}
fn setup() -> (Network, InterfaceId) {
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    (n, i)
}
fn peer(port: u16) -> Endpoint6 {
    Endpoint6 {
        address: Ipv6::LOOPBACK,
        port,
    }
}
fn peer4(port: u16) -> Endpoint {
    Endpoint {
        address: Ipv4::LOOPBACK,
        port,
    }
}
fn packet(source: u16, destination: u16, bytes: &[u8]) -> Frame {
    wire6::udp_packet(peer(source), peer(destination), bytes).unwrap()
}
fn relay(n: &mut Network, i: InterfaceId) {
    let mut b = credit();
    loop {
        match n.take_transmit(i, &mut b) {
            Ok(frame) => assert_eq!(n.ingest(i, frame.as_bytes(), 0, &mut b), Ok(Receive::Udp)),
            Err(Error::WouldBlock) => return,
            Err(error) => panic!("unexpected loopback error: {error:?}"),
        }
    }
}
#[test]
fn dual_family_same_port_uses_shared_eight_socket_slots_and_distinct_datagrams() {
    for six_first in [false, true] {
        let (mut n, i) = setup();
        let (v6, v4) = if six_first {
            let v6 = n.bind_udp6(i, 7).unwrap();
            let v4 = n.bind_udp(i, 7);
            assert_eq!(
                v4.as_ref().err(),
                None,
                "IPv4 must coexist with the original IPv6 port"
            );
            (v6, v4.unwrap())
        } else {
            let v4 = n.bind_udp(i, 7).unwrap();
            let v6 = n.bind_udp6(i, 7);
            assert_eq!(
                v6.as_ref().err(),
                None,
                "IPv6 must coexist with the original IPv4 port"
            );
            (v6.unwrap(), v4)
        };
        assert_eq!(n.bind_udp6(i, 7), Err(Error::AddressInUse));
        assert_eq!(n.bind_udp(i, 7), Err(Error::AddressInUse));
        assert_eq!(n.bind_udp6(i, 0), Err(Error::InvalidEndpoint));
        for port in 8..14 {
            n.bind_udp(i, port).unwrap();
        }
        assert_eq!(n.bind_udp6(i, 14), Err(Error::SocketFull));
        assert_eq!(n.bind_udp(i, 14), Err(Error::SocketFull));
        n.send_udp6(v6, peer(7), b"six\0\xff", 0).unwrap();
        n.send_udp(v4, peer4(7), b"four", 0).unwrap();
        relay(&mut n, i);
        let mut out = [0; 8];
        assert_eq!(
            n.receive_udp6(v6, &mut out),
            Ok(DatagramInfo6 {
                source: peer(7),
                bytes: 5
            })
        );
        assert_eq!(&out[..5], b"six\0\xff");
        assert_eq!(
            n.receive_udp(v4, &mut out),
            Ok(DatagramInfo {
                source: peer4(7),
                bytes: 4
            })
        );
        assert_eq!(&out[..4], b"four");
        assert_eq!(n.receive_udp6(v6, &mut out), Err(Error::WouldBlock));
        assert_eq!(n.receive_udp(v4, &mut out), Err(Error::WouldBlock));
    }
}
#[test]
fn wrong_family_and_foreign_handles_cannot_inspect_send_or_consume_the_other_family() {
    let (mut n, i) = setup();
    let a = n.bind_udp6(i, 7).unwrap();
    let b = n.bind_udp(i, 7).unwrap();
    n.send_udp6(a, peer(7), b"retained", 0).unwrap();
    n.send_udp(b, peer4(7), b"ipv4", 0).unwrap();
    relay(&mut n, i);
    assert_eq!(n.udp_endpoint(a), Err(Error::AddressFamilyMismatch));
    assert_eq!(n.udp_endpoint6(b), Err(Error::AddressFamilyMismatch));
    assert_eq!(n.peek_udp(a), Err(Error::AddressFamilyMismatch));
    assert_eq!(n.peek_udp6(b), Err(Error::AddressFamilyMismatch));
    assert_eq!(
        n.receive_udp(a, &mut [0; 8]),
        Err(Error::AddressFamilyMismatch)
    );
    assert_eq!(
        n.receive_udp6(b, &mut [0; 8]),
        Err(Error::AddressFamilyMismatch)
    );
    assert_eq!(
        n.send_udp(a, peer4(7), b"bad", 0),
        Err(Error::AddressFamilyMismatch)
    );
    assert_eq!(
        n.send_udp_fragmented(a, peer4(7), b"bad", 0),
        Err(Error::AddressFamilyMismatch)
    );
    assert_eq!(
        n.send_udp6(b, peer(7), b"bad", 0),
        Err(Error::AddressFamilyMismatch)
    );
    assert_eq!(
        n.receive_udp6(a, &mut [0; 2]),
        Err(Error::BufferTooSmall { needed: 8 })
    );
    assert_eq!(n.peek_udp6(a).unwrap().bytes, 8);
    assert_eq!(n.receive_udp6(a, &mut [0; 8]).unwrap().bytes, 8);
    assert_eq!(n.receive_udp(b, &mut [0; 8]).unwrap().bytes, 4);
    let (mut other, _) = setup();
    assert_eq!(other.udp_endpoint6(a), Err(Error::StaleSocket));
    assert_eq!(other.close_udp(a), Err(Error::StaleSocket));
    n.close_udp(a).unwrap();
    let fresh = n.bind_udp6(i, 7).unwrap();
    assert_ne!(fresh, a);
    assert_eq!(
        n.send_udp6(a, peer(7), b"stale", 0),
        Err(Error::StaleSocket)
    );
    assert_eq!(n.udp_endpoint6(fresh).unwrap(), peer(7));
    assert_eq!(
        DatagramSource::Ipv4(peer4(1)).v6(),
        Err(Error::AddressFamilyMismatch)
    );
    assert_eq!(
        DatagramSource::Ipv6(peer(1)).v4(),
        Err(Error::AddressFamilyMismatch)
    );
}
#[test]
fn closing_either_family_purges_only_its_own_same_port_wire_and_preserves_fifo() {
    for close_six in [false, true] {
        let (mut n, i) = setup();
        let a = n.bind_udp6(i, 7).unwrap();
        let b = n.bind_udp(i, 7).unwrap();
        let other = n.bind_udp6(i, 8).unwrap();
        n.send_udp6(a, peer(8), b"six", 0).unwrap();
        n.send_udp(b, peer4(7), b"four", 0).unwrap();
        n.send_udp6(other, peer(8), b"other", 0).unwrap();
        n.close_udp(if close_six { a } else { b }).unwrap();
        let first = n.take_transmit(i, &mut credit()).unwrap();
        assert_eq!(first.as_bytes()[0] >> 4, if close_six { 4 } else { 6 });
        if close_six {
            assert_eq!(&first.as_bytes()[28..], b"four");
        } else {
            assert_eq!(&first.as_bytes()[48..], b"six");
        }
        let second = n.take_transmit(i, &mut credit()).unwrap();
        assert_eq!(&second.as_bytes()[48..], b"other");
        assert_eq!(
            n.take_transmit(i, &mut credit()).err(),
            Some(Error::WouldBlock)
        );
        assert_eq!(n.stats(i).unwrap().tx_discarded, 1);
    }
}
#[test]
fn selective_udp6_purge_keeps_shared_queue_siblings_and_owned_payload_order() {
    let (mut n, i) = setup();
    let a = n.bind_udp6(i, 7).unwrap();
    let b = n.bind_udp(i, 7).unwrap();
    n.send_udp6(a, peer(7), b"keep", 0).unwrap();
    n.send_udp(b, peer4(7), b"drop", 0).unwrap();
    n.send_udp6(a, peer(7), b"drop", 0).unwrap();
    assert_eq!(n.purge_udp_transmit(a, |data| data == b"drop"), Ok(1));
    assert_eq!(
        &n.take_transmit(i, &mut credit()).unwrap().as_bytes()[48..],
        b"keep"
    );
    assert_eq!(
        &n.take_transmit(i, &mut credit()).unwrap().as_bytes()[28..],
        b"drop"
    );
}
#[test]
fn ipv6_checksum_is_mandatory_and_covers_payload_both_addresses_and_length() {
    let (mut n, i) = setup();
    let s = n.bind_udp6(i, 7).unwrap();
    let original = packet(1, 7, b"odd");
    for at in [8, 23, 24, 39, 48, 50] {
        let mut changed = original.clone();
        changed.bytes[at] ^= 1;
        assert_eq!(
            n.ingest(i, changed.as_bytes(), 0, &mut credit()),
            Err(Error::Packet(PacketError::Checksum))
        );
    }
    let mut zero = original.clone();
    zero.bytes[46..48].fill(0);
    assert_eq!(
        n.ingest(i, zero.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::Checksum))
    );
    for at in [44, 45] {
        let mut changed = original.clone();
        changed.bytes[at] ^= 1;
        assert_eq!(
            n.ingest(i, changed.as_bytes(), 0, &mut credit()),
            Err(Error::Packet(PacketError::Udp))
        );
    }
    let mut zero_port = original.clone();
    zero_port.bytes[42..44].fill(0);
    assert_eq!(
        n.ingest(i, zero_port.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::Udp))
    );
    assert_eq!(n.peek_udp6(s), Err(Error::WouldBlock));
    assert_eq!(
        n.ingest(i, original.as_bytes(), 0, &mut credit()),
        Ok(Receive::Udp)
    );
    n.receive_udp6(s, &mut [0; 3]).unwrap();
    // Independent RFC pseudo-header sum gives zero for source 1, dest 7,
    // two-byte payload ffd0: encode as ffff, never omit the checksum.
    let mut computed_zero = packet(1, 7, &[0xff, 0xd0]);
    assert_eq!(&computed_zero.as_bytes()[46..48], &[0xff, 0xff]);
    assert_eq!(
        n.ingest(i, computed_zero.as_bytes(), 0, &mut credit()),
        Ok(Receive::Udp)
    );
    computed_zero.bytes[46..48].fill(0);
    assert_eq!(
        n.ingest(i, computed_zero.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::Checksum))
    );
    let source_zero = packet(0, 7, b"no source port");
    assert_eq!(
        n.ingest(i, source_zero.as_bytes(), 0, &mut credit()),
        Ok(Receive::Udp)
    );
}
#[test]
fn ipv6_base_header_lengths_extensions_and_ethertype_never_become_ipv4_fragments() {
    let (mut n, i) = setup();
    let original = packet(1, 7, b"abc");
    for length in 0..40 {
        assert_eq!(
            n.ingest(i, &original.as_bytes()[..length], 0, &mut credit()),
            Err(Error::Packet(PacketError::Truncated))
        );
    }
    let mut truncated = original.clone();
    truncated.bytes[5] += 1;
    assert_eq!(
        n.ingest(i, truncated.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::Truncated))
    );
    let mut oversize = original.clone();
    oversize.bytes[4..6].copy_from_slice(&1461u16.to_be_bytes());
    oversize.len = 1501;
    assert_eq!(
        n.ingest(i, oversize.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::Oversize))
    );
    for next in [0, 43, 44, 50, 51, 60, 135, 139, 140, 253, 254] {
        let mut changed = original.clone();
        changed.bytes[6] = next;
        assert_eq!(
            n.ingest(i, changed.as_bytes(), 0, &mut credit()),
            Err(Error::Packet(PacketError::ExtensionHeader))
        );
    }
    let mut jumbo = original.clone();
    jumbo.bytes[4..6].fill(0);
    jumbo.bytes[6] = 0;
    assert_eq!(
        n.ingest(i, jumbo.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::ExtensionHeader))
    );
    let mut unknown = original.clone();
    unknown.bytes[6] = 59;
    unknown.bytes[4..6].fill(0);
    assert_eq!(
        n.ingest(i, unknown.as_bytes(), 0, &mut credit()),
        Ok(Receive::Ignored(Ignore::UnsupportedProtocol))
    );
    let mac = Mac([2, 0, 0, 0, 0, 1]);
    let ethernet = wire::wrap_ethernet(original, Mac([2, 0, 0, 0, 0, 2]), mac);
    assert_eq!(wire::word(ethernet.as_bytes(), 12), 0x86dd);
    let mut wrong = ethernet.clone();
    wrong.bytes[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    assert!(matches!(
        crate::network::filter::frame(Link::Ethernet(mac), wrong.as_bytes()),
        Err(Error::Packet(PacketError::Ipv4))
    ));
    let mut wrong_version = ethernet;
    wrong_version.bytes[14] = 0x40;
    assert!(matches!(
        crate::network::filter::frame(Link::Ethernet(mac), wrong_version.as_bytes()),
        Err(Error::Packet(PacketError::Ipv6))
    ));
    assert_eq!(n.reassembly_stats(), ReassemblyStats::default());
}
#[test]
fn ipv6_hop_zero_is_local_and_tx_preserves_flow_label_without_ipv4_id_or_checksum_writes() {
    let (mut n, i) = setup();
    let s = n.bind_udp6(i, 7).unwrap();
    let mut frame = packet(1, 7, b"hop-zero");
    frame.bytes[..4].copy_from_slice(&[0x6a, 0xbf, 0xfe, 0xed]);
    frame.bytes[7] = 0;
    for link in [Link::Loopback, Link::Ethernet(Mac([2, 0, 0, 0, 0, 1]))] {
        let original = if link == Link::Loopback {
            frame.clone()
        } else {
            wire::wrap_ethernet(
                frame.clone(),
                Mac([2, 0, 0, 0, 0, 2]),
                Mac([2, 0, 0, 0, 0, 1]),
            )
        };
        let out = Outbound::new(original.clone(), link, 1280).unwrap();
        assert_eq!(out.cost(link, 1280), (1, original.len));
        assert_eq!(out.next(link, 1280).0.as_bytes(), original.as_bytes());
        assert_eq!(out.next(link, 1280).1, 0);
        assert!(matches!(
            Outbound::new(original, link, 1279),
            Err(Error::MessageTooLarge)
        ));
    }
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Ok(Receive::Udp)
    );
    assert_eq!(n.receive_udp6(s, &mut [0; 8]).unwrap().bytes, 8);
}
#[test]
fn ipv6_max_datagram_and_zero_payload_charge_original_packet_and_byte_budgets() {
    let (mut n, i) = setup();
    let s = n.bind_udp6(i, 7).unwrap();
    assert_eq!(
        n.send_udp6(s, peer(7), &[0; UDP6_BYTES + 1], 0),
        Err(Error::MessageTooLarge)
    );
    assert_eq!(
        n.send_udp6(s, peer(7), &[0xa5; UDP6_BYTES], 0),
        Ok(SendOutcome::Queued { bytes: 1500 })
    );
    let mut small = Budget::new(1500, 1499, 2);
    assert_eq!(
        n.take_transmit(i, &mut small).err(),
        Some(Error::BudgetExhausted)
    );
    assert_eq!(small.remaining().transmit_bytes, 1499);
    let mut exact = Budget::new(1500, 1500, 2);
    let frame = n.take_transmit(i, &mut exact).unwrap();
    assert_eq!(frame.len, 1500);
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut exact),
        Ok(Receive::Udp)
    );
    assert_eq!(
        exact.remaining(),
        BudgetRemaining {
            receive_bytes: 0,
            transmit_bytes: 0,
            packets: 0
        }
    );
    assert_eq!(
        n.receive_udp6(s, &mut [0; UDP6_BYTES]).unwrap().bytes,
        UDP6_BYTES
    );
    assert_eq!(n.stats(i).unwrap().rx_bytes, 1500);
    assert_eq!(n.stats(i).unwrap().tx_bytes, 1500);
    n.send_udp6(s, peer(7), b"", 0).unwrap();
    relay(&mut n, i);
    assert_eq!(n.receive_udp6(s, &mut []).unwrap().bytes, 0);
}
#[test]
fn ipv6_send_and_receive_backpressure_keep_payload_and_share_four_entry_queues() {
    let (mut n, i) = setup();
    let s = n.bind_udp6(i, 7).unwrap();
    let s4 = n.bind_udp(i, 7).unwrap();
    for value in 0..QUEUE_DEPTH as u8 {
        n.send_udp6(s, peer(7), &[value], 0).unwrap();
    }
    assert_eq!(
        n.send_udp(s4, peer4(7), b"four", 0),
        Err(Error::TransmitFull)
    );
    relay(&mut n, i);
    let extra = packet(1, 7, b"overflow");
    assert_eq!(
        n.ingest(i, extra.as_bytes(), 0, &mut credit()),
        Err(Error::ReceiveFull)
    );
    for value in 0..QUEUE_DEPTH as u8 {
        let mut out = [0];
        n.receive_udp6(s, &mut out).unwrap();
        assert_eq!(out, [value]);
    }
    assert_eq!(n.peek_udp6(s), Err(Error::WouldBlock));
}
#[test]
fn ipv6_recorded_handoff_is_typed_exemption_and_preserves_ipv4_same_port_history() {
    let (mut n, i) = setup();
    let s6 = n.bind_udp6(i, 7).unwrap();
    let s4 = n.bind_udp(i, 7).unwrap();
    n.send_udp(s4, peer4(7), b"tracked", 0).unwrap();
    let record: RecordedTransmit<()> = n
        .transmit_recorded_with(i, &mut credit(), 0, |_| TransmitStatus::Accepted)
        .unwrap();
    let RecordedTransmit::Accepted(TransmitTracking::Recorded(id)) = record else {
        panic!("IPv4 tracked");
    };
    assert_eq!(n.sent_packet(id.id, 0).unwrap().origin, SentOrigin::Udp(s4));
    let baseline = n.sent_stats();
    n.send_udp6(s6, peer(7), b"typed", 0).unwrap();
    let mut budget = credit();
    let before = budget.remaining();
    assert_eq!(
        n.transmit_recorded_with::<()>(i, &mut budget, 0, |_| TransmitStatus::Backpressured),
        Ok(RecordedTransmit::Backpressured)
    );
    assert_eq!(budget.remaining(), before);
    assert_eq!(
        n.transmit_recorded_with(i, &mut budget, 0, |_| TransmitStatus::Rejected(42)),
        Ok(RecordedTransmit::Rejected(42))
    );
    assert_eq!(budget.remaining(), before);
    assert_eq!(
        n.transmit_recorded_with::<()>(i, &mut budget, 0, |_| TransmitStatus::Accepted),
        Ok(RecordedTransmit::Accepted(TransmitTracking::Exempt(
            TrackingExemption::NotIpv4
        )))
    );
    assert_eq!(n.sent_stats(), baseline);
    n.close_udp(s6).unwrap();
    assert_eq!(n.sent_packet(id.id, 0).unwrap().origin, SentOrigin::Udp(s4));
}
#[test]
fn ipv6_routes_sources_interfaces_time_and_link_lifecycle_are_explicit() {
    let (mut n, i) = setup();
    let s = n.bind_udp6(i, 7).unwrap();
    let eth = n
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, 1]), Ipv4([10, 0, 0, 1]), 24, 68)
                .unwrap(),
        )
        .unwrap();
    assert_eq!(n.bind_udp6(eth, 7), Err(Error::InvalidConfig));
    let disabled = wire::wrap_ethernet(
        packet(1, 7, b"disabled"),
        Mac([2, 0, 0, 0, 0, 2]),
        Mac([2, 0, 0, 0, 0, 1]),
    );
    assert_eq!(
        n.ingest(eth, disabled.as_bytes(), 0, &mut credit()),
        Ok(Receive::Ignored(Ignore::UnsupportedProtocol))
    );
    assert_eq!(n.peek_udp6(s), Err(Error::WouldBlock));
    assert_eq!(n.send_udp6(s, peer(0), b"", 0), Err(Error::InvalidEndpoint));
    assert_eq!(
        n.send_udp6(
            s,
            Endpoint6 {
                address: Ipv6::UNSPECIFIED,
                port: 7
            },
            b"",
            0
        ),
        Err(Error::NoRoute)
    );
    let invalid = wire6::udp_packet(
        Endpoint6 {
            address: Ipv6::UNSPECIFIED,
            port: 1,
        },
        peer(7),
        b"spoof",
    )
    .unwrap();
    assert_eq!(
        n.ingest(i, invalid.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::Source))
    );
    let foreign = wire6::udp_packet(
        peer(1),
        Endpoint6 {
            address: Ipv6::UNSPECIFIED,
            port: 7,
        },
        b"other",
    )
    .unwrap();
    assert_eq!(
        n.ingest(i, foreign.as_bytes(), 0, &mut credit()),
        Ok(Receive::Ignored(Ignore::NotForUs))
    );
    n.send_udp6(s, peer(7), b"down", 1).unwrap();
    assert_eq!(
        n.send_udp6(s, peer(7), b"backward", 0),
        Err(Error::ClockReversed)
    );
    n.set_link(i, false).unwrap();
    assert_eq!(n.send_udp6(s, peer(7), b"down", 1), Err(Error::LinkDown));
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::LinkDown)
    );
    n.set_link(i, true).unwrap();
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    assert_eq!(n.stats(i).unwrap().tx_discarded, 1);
    n.remove_interface(i).unwrap();
    assert_eq!(n.udp_endpoint6(s), Err(Error::StaleSocket));
    let next = n.add_interface(InterfaceConfig::loopback()).unwrap();
    assert_ne!(next, i);
    assert_eq!(n.bind_udp6(i, 7), Err(Error::StaleInterface));
    assert!(n.bind_udp6(next, 7).is_ok());
}
#[test]
fn closing_ipv6_does_not_revoke_incomplete_ipv4_reassembly() {
    let (mut n, i) = setup();
    let a = n.bind_udp6(i, 7).unwrap();
    let b = n.bind_udp(i, 7).unwrap();
    let mut first = wire::ipv4(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 17, &[0; 8]);
    first.bytes[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    wire::fix_ip_checksum(&mut first.bytes[..20]);
    assert!(matches!(
        n.ingest(i, first.as_bytes(), 0, &mut credit()),
        Ok(Receive::FragmentBuffered(_))
    ));
    n.close_udp(a).unwrap();
    assert_eq!(n.reassembly_stats().discarded, 0);
    n.close_udp(b).unwrap();
    assert_eq!(n.reassembly_stats().discarded, 1);
}
#[test]
fn ipv6_filter_prefix_boundaries_family_scope_ports_and_order_are_exact() {
    assert_eq!(
        Prefix6::new(Ipv6::UNSPECIFIED, 129),
        Err(Error::InvalidFilter)
    );
    assert_eq!(Prefix6::new(Ipv6::LOOPBACK, 127), Err(Error::InvalidFilter));
    assert!(Prefix6::new(Ipv6::UNSPECIFIED, 0)
        .unwrap()
        .contains(Ipv6([255; 16])));
    assert!(!Prefix6::new(Ipv6::LOOPBACK, 128)
        .unwrap()
        .contains(Ipv6::UNSPECIFIED));
    let mut p = Policy::new(Action::Drop, Action::Drop);
    let rule = Rule {
        direction: Direction::Both,
        matcher: Matcher::Ipv6 {
            source: Some(Prefix6::new(Ipv6::LOOPBACK, 128).unwrap()),
            destination: Some(Prefix6::new(Ipv6::LOOPBACK, 128).unwrap()),
            protocol: Some(17),
            source_port: Some(PortRange::new(1, 1).unwrap()),
            destination_port: Some(PortRange::new(7, 7).unwrap()),
        },
        action: Action::Allow,
    };
    p.push(rule).unwrap();
    for (src, dst, proto, ports, allow) in [
        (Ipv6::LOOPBACK, Ipv6::LOOPBACK, 17, Some((1, 7)), true),
        (Ipv6::UNSPECIFIED, Ipv6::LOOPBACK, 17, Some((1, 7)), false),
        (Ipv6::LOOPBACK, Ipv6::UNSPECIFIED, 17, Some((1, 7)), false),
        (Ipv6::LOOPBACK, Ipv6::LOOPBACK, 6, Some((1, 7)), false),
        (Ipv6::LOOPBACK, Ipv6::LOOPBACK, 17, Some((2, 7)), false),
        (Ipv6::LOOPBACK, Ipv6::LOOPBACK, 17, Some((1, 8)), false),
        (Ipv6::LOOPBACK, Ipv6::LOOPBACK, 17, None, false),
    ] {
        let view = crate::network::filter::View::Ipv6 {
            source: src,
            destination: dst,
            protocol: proto,
            ports,
        };
        assert_eq!(
            p.decide(Direction::Ingress, view).action == Action::Allow,
            allow
        );
    }
    let four = crate::network::filter::View::Ipv4 {
        source: Ipv4::LOOPBACK,
        destination: Ipv4::LOOPBACK,
        protocol: 17,
        ports: Some((1, 7)),
    };
    assert_eq!(p.decide(Direction::Ingress, four).action, Action::Drop);
    let mut invalid = rule;
    if let Matcher::Ipv6 {
        ref mut protocol, ..
    } = invalid.matcher
    {
        *protocol = Some(58);
    }
    assert_eq!(p.push(invalid), Err(Error::InvalidFilter));
    assert_eq!(p.rules().count(), 1);
}
#[test]
fn ipv6_policy_replacement_purges_only_newly_forbidden_family_and_enforces_both_directions() {
    let (mut n, i) = setup();
    let s6 = n.bind_udp6(i, 7).unwrap();
    let s4 = n.bind_udp(i, 7).unwrap();
    n.send_udp6(s6, peer(7), b"purge", 0).unwrap();
    n.send_udp(s4, peer4(7), b"keep", 0).unwrap();
    let mut p = Policy::new(Action::Allow, Action::Allow);
    p.push(Rule {
        direction: Direction::Both,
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
    assert_eq!(n.set_filter(i, p), Ok(1));
    assert_eq!(n.send_udp6(s6, peer(7), b"deny", 0), Err(Error::Filtered));
    assert_eq!(n.filter_stats(i).unwrap().blocked_sends, 1);
    assert_eq!(
        n.ingest(i, packet(1, 7, b"deny").as_bytes(), 0, &mut credit()),
        Ok(Receive::Ignored(Ignore::Filtered))
    );
    assert_eq!(n.peek_udp6(s6), Err(Error::WouldBlock));
    assert_eq!(n.filter_stats(i).unwrap().rule_hits[0], 3);
    assert_eq!(
        &n.take_transmit(i, &mut credit()).unwrap().as_bytes()[28..],
        b"keep"
    );
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
}
