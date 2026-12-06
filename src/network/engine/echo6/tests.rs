use super::*;
use crate::network::{
    egress::{ControlOrigin, Origin, SelectionError},
    ingress::{Echo6Preview, Echo6Skip},
    AddressState6, Ipv6Config,
};
use core::matches;

fn credit() -> Budget {
    Budget::new(1_000_000, 1_000_000, 1000)
}
fn setup() -> (Network, InterfaceId, Echo6Binding) {
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let binding = n.echo6_binding(i).unwrap();
    (n, i, binding)
}
fn reply(identifier: u16, payload: &[u8]) -> Frame {
    echo::packet(
        Ipv6::LOOPBACK,
        Ipv6::LOOPBACK,
        echo::Kind::Reply,
        identifier,
        7,
        payload,
    )
    .unwrap()
}
fn address(last: u8) -> Ipv6 {
    Ipv6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
fn mac(last: u8) -> Mac {
    Mac([2, 0, 0, 0, 0, last])
}
fn ethernet() -> (Network, InterfaceId) {
    let mut n = Network::new().unwrap();
    let i = n
        .add_interface(InterfaceConfig::ethernet(mac(1), Ipv4([10, 0, 0, 1]), 24, MTU).unwrap())
        .unwrap();
    n.configure_ipv6(i, Ipv6Config::new(address(1), 64, None).unwrap(), 0, 0)
        .unwrap();
    (n, i)
}
fn preferred(n: &mut Network, i: InterfaceId) {
    n.poll_ipv6_dad(i, 0).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_dad(i, 0).unwrap();
    assert_eq!(
        n.poll_ipv6_dad(i, 1000).unwrap().state,
        AddressState6::Preferred
    );
}

#[test]
fn echo6_binding_checks_complete_interface_instance_and_generation() {
    let (mut n, i, binding) = setup();
    assert_eq!(
        (binding.interface(), binding.epoch(), binding.local()),
        (i, 1, Ipv6::LOOPBACK)
    );
    let (other, _, _) = setup();
    assert_eq!(
        other.validate_echo6_binding(binding),
        Err(Error::StaleInterface)
    );
    n.remove_interface(i).unwrap();
    let replacement = n.add_interface(InterfaceConfig::loopback()).unwrap();
    assert_ne!(replacement, i);
    assert_eq!(
        n.validate_echo6_binding(binding),
        Err(Error::StaleInterface)
    );
    assert_eq!(n.purge_echo6(binding, 1), Err(Error::StaleInterface));
}

#[test]
fn echo6_receive_metadata_and_short_buffer_do_not_consume_reply() {
    let (mut n, i, binding) = setup();
    let frame = reply(10, b"odd");
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Ok(Receive::EchoReply)
    );
    let info = EchoInfo6 {
        source: Ipv6::LOOPBACK,
        destination: Ipv6::LOOPBACK,
        identifier: 10,
        sequence: 7,
        bytes: 3,
    };
    assert_eq!(n.peek_echo6(binding), Ok(info));
    assert_eq!(
        n.receive_echo6(binding, &mut [0; 2]),
        Err(Error::BufferTooSmall { needed: 3 })
    );
    assert_eq!(n.peek_echo6(binding), Ok(info));
    let mut output = [0; 3];
    assert_eq!(n.receive_echo6(binding, &mut output), Ok(info));
    assert_eq!(&output, b"odd");
    assert_eq!(n.peek_echo6(binding), Err(Error::WouldBlock));
}

#[test]
fn echo6_reply_queue_is_bounded_and_preserves_original_front_on_overflow() {
    let (mut n, i, binding) = setup();
    for identifier in 0..QUEUE_DEPTH {
        let frame = reply(identifier as u16, b"q");
        assert_eq!(
            n.ingest(i, frame.as_bytes(), 0, &mut credit()),
            Ok(Receive::EchoReply)
        );
    }
    let frame = reply(99, b"overflow");
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Err(Error::ReceiveFull)
    );
    for identifier in 0..QUEUE_DEPTH {
        assert_eq!(
            n.receive_echo6(binding, &mut [0; 1]).unwrap().identifier,
            identifier as u16
        );
    }
}

#[test]
fn echo6_and_echo4_reply_queues_and_numeric_identifiers_are_independent() {
    let (mut n, i, binding) = setup();
    let frame = reply(17, b"six");
    n.ingest(i, frame.as_bytes(), 0, &mut credit()).unwrap();
    let four = wire::echo(0, 17, 7, b"four");
    let four = wire::ipv4(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, four.as_bytes());
    n.ingest(i, four.as_bytes(), 0, &mut credit()).unwrap();
    n.purge_echo6(binding, 17).unwrap();
    assert_eq!(n.peek_echo6(binding), Err(Error::WouldBlock));
    assert_eq!(n.peek_echo(i).unwrap().identifier, 17);
    assert_eq!(n.receive_echo(i, &mut [0; 4]).unwrap().bytes, 4);
}

#[test]
fn echo6_request_tx_origin_has_its_own_family_and_complete_binding() {
    let (mut n, i, binding) = setup();
    assert_eq!(
        n.send_echo6(binding, Ipv6::LOOPBACK, 10, 20, b"six", 0),
        Ok(SendOutcome::Queued { bytes: 51 })
    );
    assert_eq!(
        n.peek_egress(i, &credit()).unwrap().origin,
        Origin::Echo6 {
            binding,
            destination: Ipv6::LOOPBACK,
            identifier: 10,
            sequence: 20
        }
    );
    let packet = n.take_transmit(i, &mut credit()).unwrap();
    let ip = wire6::packet(packet.as_bytes()).unwrap();
    assert_eq!(echo::parse(&ip).unwrap().kind, echo::Kind::Request);
}

#[test]
fn echo6_purge_preserves_other_tx_candidate_identity_and_family() {
    let (mut n, i, binding) = setup();
    n.send_echo6(binding, Ipv6::LOOPBACK, 10, 1, b"retire", 0)
        .unwrap();
    n.send_echo6(binding, Ipv6::LOOPBACK, 20, 1, b"survive", 0)
        .unwrap();
    let candidate = n.egress_candidates(i).unwrap()[1].unwrap();
    n.purge_echo6(binding, 10).unwrap();
    assert!(n
        .transmit_candidate_recorded_with(candidate, &mut credit(), 0, |_, _| {
            TransmitStatus::<()>::Accepted
        })
        .is_ok());
    n.send_echo(i, Ipv4::LOOPBACK, 10, 1, b"v4", 0).unwrap();
    n.purge_echo6(binding, 10).unwrap();
    assert!(matches!(
        n.peek_egress(i, &credit()).unwrap().origin,
        Origin::Echo { identifier: 10, .. }
    ));
}

#[test]
fn echo6_same_binding_fifo_cannot_be_skipped_by_tx_candidate_selection() {
    let (mut n, i, binding) = setup();
    n.send_echo6(binding, Ipv6::LOOPBACK, 10, 1, b"first", 0)
        .unwrap();
    n.send_echo6(binding, Ipv6::LOOPBACK, 20, 1, b"second", 0)
        .unwrap();
    let candidate = n.egress_candidates(i).unwrap()[1].unwrap();
    let mut called = false;
    assert_eq!(
        n.transmit_candidate_recorded_with(candidate, &mut credit(), 0, |_, _| {
            called = true;
            TransmitStatus::<()>::Accepted
        })
        .err(),
        Some(SelectionError::EarlierFlowPacket)
    );
    assert!(!called);
}

#[test]
fn echo6_link_cycle_retires_without_service_observing_the_down_state() {
    let (mut n, i, old) = setup();
    n.send_echo6(old, Ipv6::LOOPBACK, 10, 1, b"old-tx", 0)
        .unwrap();
    n.ingest(i, reply(10, b"old-rx").as_bytes(), 0, &mut credit())
        .unwrap();
    n.set_link(i, false).unwrap();
    n.set_link(i, true).unwrap();
    let fresh = n.echo6_binding(i).unwrap();
    assert_eq!(fresh.local(), old.local());
    assert_ne!(fresh.epoch(), old.epoch());
    assert_eq!(n.validate_echo6_binding(old), Err(Error::StaleTransport));
    assert_eq!(n.peek_echo6(old), Err(Error::StaleTransport));
    assert_eq!(n.peek_echo6(fresh), Err(Error::WouldBlock));
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    n.send_echo6(fresh, Ipv6::LOOPBACK, 10, 2, b"fresh", 0)
        .unwrap();
    n.ingest(i, reply(10, b"fresh").as_bytes(), 0, &mut credit())
        .unwrap();
    assert_eq!(n.purge_echo6(old, 10), Ok(()));
    assert_eq!(n.purge_echo6(old, 10), Ok(()));
    assert_eq!(n.peek_echo6(fresh).unwrap().bytes, 5);
    assert!(matches!(
        n.peek_egress(i, &credit()).unwrap().origin,
        Origin::Echo6 { identifier: 10, .. }
    ));
}

#[test]
fn echo6_epoch_exhaustion_never_wraps_and_old_close_is_idempotent() {
    let (mut n, i, _) = setup();
    n.interface_mut(i.slot).echo6_epoch = Some(u64::MAX);
    let last = n.echo6_binding(i).unwrap();
    n.send_echo6(last, Ipv6::LOOPBACK, 10, 1, b"last", 0)
        .unwrap();
    n.set_link(i, false).unwrap();
    assert_eq!(n.purge_echo6(last, 10), Ok(()));
    n.set_link(i, true).unwrap();
    assert_eq!(n.echo6_binding(i), Err(Error::IdentityExhausted));
    assert_eq!(
        n.send_echo6(last, Ipv6::LOOPBACK, 10, 1, b"forbidden", 0),
        Err(Error::IdentityExhausted)
    );
    n.set_link(i, false).unwrap();
    n.set_link(i, true).unwrap();
    assert_eq!(n.echo6_binding(i), Err(Error::IdentityExhausted));
    assert_eq!(n.purge_echo6(last, 10), Ok(()));
}

#[test]
fn echo6_purge_is_allowed_while_down_and_before_static_dad_recovers() {
    let (mut n, i, binding) = setup();
    n.send_echo6(binding, Ipv6::LOOPBACK, 10, 1, b"close", 0)
        .unwrap();
    n.set_link(i, false).unwrap();
    assert_eq!(n.purge_echo6(binding, 10), Ok(()));
    let (mut n, i) = ethernet();
    preferred(&mut n, i);
    let binding = n.echo6_binding(i).unwrap();
    n.interface_mut(i.slot).ipv6.as_mut().unwrap().state = AddressState6::Duplicate;
    assert_eq!(
        n.validate_echo6_binding(binding),
        Err(Error::DuplicateAddress)
    );
    assert_eq!(n.purge_echo6(binding, 10), Ok(()));
}

#[test]
fn echo6_ethernet_requires_dad_and_reuses_the_original_nd_resolution() {
    let (mut n, i) = ethernet();
    assert_eq!(n.echo6_binding(i), Err(Error::AddressTentative));
    preferred(&mut n, i);
    let binding = n.echo6_binding(i).unwrap();
    assert!(
        matches!(n.send_echo6(binding, address(2), 10, 1, b"nd", 1000), Ok(SendOutcome::Resolving { next_hop, .. }) if next_hop == address(2))
    );
    assert_eq!(
        n.peek_egress(i, &credit()).unwrap().origin,
        Origin::Control(ControlOrigin::Icmp6 { kind: 135 })
    );
}

#[test]
fn echo6_configure_replacement_is_rejected_without_retiring_live_binding() {
    let (mut n, i) = ethernet();
    preferred(&mut n, i);
    let binding = n.echo6_binding(i).unwrap();
    for address in [address(1), address(2)] {
        assert_eq!(
            n.configure_ipv6(i, Ipv6Config::new(address, 64, None).unwrap(), 1000, 0),
            Err(Error::AddressInUse)
        );
        assert_eq!(n.echo6_binding(i), Ok(binding));
    }
}

#[test]
fn echo6_preview_is_read_only_and_carries_complete_wire_identity() {
    let (mut n, i, binding) = setup();
    let frame = reply(10, b"odd");
    n.send_echo6(binding, Ipv6::LOOPBACK, 20, 1, b"queued", 0)
        .unwrap();
    let before = (
        n.now,
        n.stats(i).unwrap(),
        n.filter_stats(i).unwrap(),
        n.interface(i.slot).transmit.len(),
        n.interface(i.slot).echoes6.len(),
    );
    for _ in 0..8 {
        let Echo6Preview::Candidate(observed) =
            n.preview_echo6_ingress(i, frame.as_bytes()).unwrap()
        else {
            panic!("valid Echo6 reply needs a candidate");
        };
        assert_eq!(
            (
                observed.interface(),
                observed.epoch(),
                observed.local(),
                observed.peer(),
                observed.identifier(),
                observed.sequence()
            ),
            (i, binding.epoch(), Ipv6::LOOPBACK, Ipv6::LOOPBACK, 10, 7)
        );
        assert_eq!(observed.binding(), binding);
    }
    let after = (
        n.now,
        n.stats(i).unwrap(),
        n.filter_stats(i).unwrap(),
        n.interface(i.slot).transmit.len(),
        n.interface(i.slot).echoes6.len(),
    );
    assert_eq!(before, after);
    assert_eq!(n.peek_echo6(binding), Err(Error::WouldBlock));
}

#[test]
fn echo6_preview_checksum_filter_and_down_fallbacks_are_typed() {
    let (mut n, i, _) = setup();
    let mut frame = reply(10, b"odd");
    frame.bytes[frame.len - 1] ^= 1;
    assert_eq!(
        n.preview_echo6_ingress(i, frame.as_bytes()),
        Ok(Echo6Preview::Worker(Echo6Skip::Packet(
            PacketError::Checksum
        )))
    );
    let frame = reply(10, b"odd");
    n.set_filter(i, Policy::new(Action::Drop, Action::Allow))
        .unwrap();
    assert_eq!(
        n.preview_echo6_ingress(i, frame.as_bytes()),
        Ok(Echo6Preview::Worker(Echo6Skip::Filtered))
    );
    n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
        .unwrap();
    n.set_link(i, false).unwrap();
    assert_eq!(
        n.preview_echo6_ingress(i, frame.as_bytes()),
        Ok(Echo6Preview::Worker(Echo6Skip::InterfaceDown))
    );
}

#[test]
fn echo6_requests_are_explicitly_unsupported_without_tx_or_neighbor_learning() {
    let (mut n, i) = ethernet();
    preferred(&mut n, i);
    let binding = n.echo6_binding(i).unwrap();
    let request = echo::packet(
        address(2),
        address(1),
        echo::Kind::Request,
        10,
        7,
        b"request",
    )
    .unwrap();
    let frame = wire::wrap_ethernet(request, mac(2), mac(1));
    assert_eq!(
        n.preview_echo6_ingress(i, frame.as_bytes()),
        Ok(Echo6Preview::Worker(Echo6Skip::NotReply))
    );
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 1000, &mut credit()),
        Ok(Receive::Ignored(Ignore::UnsupportedProtocol))
    );
    assert_eq!(n.peek_echo6(binding), Err(Error::WouldBlock));
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    assert!(n.interface(i.slot).neighbors.iter().all(Option::is_none));
    let mut corrupt = frame;
    corrupt.bytes[corrupt.len - 1] ^= 1;
    assert_eq!(
        n.ingest(i, corrupt.as_bytes(), 1000, &mut credit()),
        Err(Error::Packet(PacketError::Checksum))
    );
    assert!(n.interface(i.slot).neighbors.iter().all(Option::is_none));
}

#[test]
fn echo6_request_dispatch_retains_original_static_dad_gate() {
    let (mut n, i) = ethernet();
    let request = echo::packet(
        address(2),
        address(1),
        echo::Kind::Request,
        10,
        7,
        b"tentative",
    )
    .unwrap();
    let frame = wire::wrap_ethernet(request, mac(2), mac(1));
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Ok(Receive::Ignored(Ignore::TentativeAddress))
    );
    assert!(n.interface(i.slot).neighbors.iter().all(Option::is_none));
    assert_eq!(n.interface(i.slot).transmit.len(), 0);
    assert_eq!(n.interface(i.slot).echoes6.len(), 0);
}

#[test]
fn echo6_dispatch_preserves_ns_na_original_paths_and_the_binding() {
    use crate::network::ipv6::nd;
    let (mut n, i) = ethernet();
    preferred(&mut n, i);
    let binding = n.echo6_binding(i).unwrap();
    let frame = wire::wrap_ethernet(
        nd::solicitation(address(2), address(1), mac(2)),
        mac(2),
        address(1).solicited_node().multicast_mac(),
    );
    assert_eq!(
        n.preview_echo6_ingress(i, frame.as_bytes()),
        Ok(Echo6Preview::Worker(Echo6Skip::NotEcho))
    );
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 1000, &mut credit()),
        Ok(Receive::ReplyQueued)
    );
    let response = n.take_transmit(i, &mut credit()).unwrap();
    let ethernet = wire::ethernet(response.as_bytes()).unwrap();
    let ip = wire6::packet(ethernet.data).unwrap();
    assert!(
        matches!(nd::parse(&ip, mac(1)).unwrap(), nd::Message::Advertisement { target, .. } if target == address(1))
    );
    assert!(matches!(
        n.send_echo6(binding, address(2), 10, 1, b"resolve", 1000),
        Ok(SendOutcome::Resolving { .. })
    ));
    n.take_transmit(i, &mut credit()).unwrap();
    let frame = wire::wrap_ethernet(
        nd::advertisement(address(2), address(1), mac(2), true),
        mac(2),
        mac(1),
    );
    assert_eq!(
        n.preview_echo6_ingress(i, frame.as_bytes()),
        Ok(Echo6Preview::Worker(Echo6Skip::NotEcho))
    );
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 1000, &mut credit()),
        Ok(Receive::NeighborLearned)
    );
    assert_eq!(n.echo6_binding(i), Ok(binding));
    assert!(matches!(
        n.send_echo6(binding, address(2), 10, 1, b"resolved", 1000),
        Ok(SendOutcome::Queued { .. })
    ));
    assert!(
        matches!(n.peek_egress(i, &credit()).unwrap().origin, Origin::Echo6 { binding: observed, .. } if observed == binding)
    );
}

fn router() -> Ipv6 {
    Ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])
}

fn router_advertisement(lifetime: u16) -> Frame {
    let mut packet = Frame::empty();
    packet.len = 64;
    packet.bytes[0] = 0x60;
    packet.bytes[4..6].copy_from_slice(&24u16.to_be_bytes());
    packet.bytes[6] = 58;
    packet.bytes[7] = 255;
    packet.bytes[8..24].copy_from_slice(&router().0);
    packet.bytes[24..40].copy_from_slice(&Ipv6::ALL_NODES.0);
    packet.bytes[40] = 134;
    packet.bytes[46..48].copy_from_slice(&lifetime.to_be_bytes());
    packet.bytes[56] = 1;
    packet.bytes[57] = 1;
    packet.bytes[58..64].copy_from_slice(&mac(2).0);
    let ip = wire6::packet(packet.as_bytes()).unwrap();
    let checksum = wire6::transport_checksum(ip.source, ip.destination, 58, ip.data);
    packet.bytes[42..44].copy_from_slice(&checksum.to_be_bytes());
    wire::wrap_ethernet(packet, mac(2), Ipv6::ALL_NODES.multicast_mac())
}

#[test]
fn echo6_dispatch_preserves_opt_in_router_advertisement_134() {
    let (mut n, i) = ethernet();
    preferred(&mut n, i);
    let binding = n.echo6_binding(i).unwrap();
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    let frame = router_advertisement(30);
    assert_eq!(
        n.preview_echo6_ingress(i, frame.as_bytes()),
        Ok(Echo6Preview::Worker(Echo6Skip::NotEcho))
    );
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 1000, &mut credit()),
        Ok(Receive::RouterAdvertisement)
    );
    assert_eq!(n.echo6_binding(i), Ok(binding));
    assert!(n.interface(i.slot).neighbors.iter().all(Option::is_none));
    let mut remote = address(2);
    remote.0[7] = 9;
    assert_eq!(
        n.ipv6_route(i, remote),
        Ok(crate::network::ipv6::ra::Route6::LearnedRouter { next_hop: router() })
    );
}

#[test]
fn echo6_queued_request_rechecks_ra_expiry_before_backend_or_budget() {
    use crate::network::ipv6::nd;
    let (mut n, i) = ethernet();
    preferred(&mut n, i);
    let binding = n.echo6_binding(i).unwrap();
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    n.ingest(i, router_advertisement(1).as_bytes(), 1000, &mut credit())
        .unwrap();
    let mut remote = address(2);
    remote.0[7] = 9;
    assert!(
        matches!(n.send_echo6(binding, remote, 10, 1, b"resolve", 1000), Ok(SendOutcome::Resolving { next_hop, .. }) if next_hop == router())
    );
    n.take_transmit(i, &mut credit()).unwrap();
    let advertisement = wire::wrap_ethernet(
        nd::advertisement(router(), address(1), mac(2), true),
        mac(2),
        mac(1),
    );
    assert_eq!(
        n.ingest(i, advertisement.as_bytes(), 1000, &mut credit()),
        Ok(Receive::NeighborLearned)
    );
    n.send_echo6(binding, remote, 10, 1, b"queued", 1000)
        .unwrap();
    let candidate = n.egress_candidates(i).unwrap()[0].unwrap();
    let mut budget = credit();
    let before = budget.remaining();
    assert_eq!(
        n.transmit_candidate_recorded_with::<()>(candidate, &mut budget, 2000, |_, _| panic!(
            "expired Echo6 route cannot reach backend"
        )),
        Err(SelectionError::Network(Error::NoRoute))
    );
    assert_eq!(budget.remaining(), before);
    assert_eq!(n.egress_candidates(i).unwrap()[0], Some(candidate));
    assert_eq!(n.poll_ipv6_router_discovery(i, 2000), Ok(1));
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
}

#[test]
fn echo6_ethernet_preview_preserves_mac_source_local_dad_and_mtu_gates() {
    let (mut n, i) = ethernet();
    let packet =
        || echo::packet(address(2), address(1), echo::Kind::Reply, 10, 7, b"reply").unwrap();
    let frame = wire::wrap_ethernet(packet(), mac(2), mac(1));
    assert_eq!(
        n.preview_echo6_ingress(i, frame.as_bytes()),
        Ok(Echo6Preview::Worker(Echo6Skip::Binding(
            Error::AddressTentative
        )))
    );
    preferred(&mut n, i);
    assert!(matches!(
        n.preview_echo6_ingress(i, frame.as_bytes()),
        Ok(Echo6Preview::Candidate(_))
    ));
    let wrong_mac = wire::wrap_ethernet(packet(), mac(2), mac(3));
    assert_eq!(
        n.preview_echo6_ingress(i, wrong_mac.as_bytes()),
        Ok(Echo6Preview::Worker(Echo6Skip::WrongDestination))
    );
    let multicast_source = wire::wrap_ethernet(packet(), Mac([1, 0, 0, 0, 0, 2]), mac(1));
    assert_eq!((frame.len, multicast_source.len), (67, 67));
    assert_eq!(&frame.as_bytes()[..6], &multicast_source.as_bytes()[..6]);
    assert_eq!(&frame.as_bytes()[6..12], &mac(2).0);
    assert_eq!(&multicast_source.as_bytes()[6..12], &[1, 0, 0, 0, 0, 2]);
    assert_eq!(
        &frame.as_bytes()[12..14],
        &multicast_source.as_bytes()[12..14]
    );
    assert_eq!(&frame.as_bytes()[14..], &multicast_source.as_bytes()[14..]);
    let ip = wire6::packet(&multicast_source.as_bytes()[14..]).unwrap();
    assert_eq!((ip.source, ip.destination), (address(2), address(1)));
    let message = echo::parse(&ip).unwrap();
    assert_eq!(message.kind, echo::Kind::Reply);
    assert_eq!((message.identifier, message.sequence), (10, 7));
    assert_eq!(message.data, b"reply");
    // The original Ethernet parser rejects this source before IPv6 admission.
    assert_eq!(
        wire::ethernet(multicast_source.as_bytes()).err(),
        Some(PacketError::Ethernet)
    );
    assert_eq!(
        n.preview_echo6_ingress(i, multicast_source.as_bytes()),
        Err(Error::Packet(PacketError::Ethernet))
    );
    for source in [Ipv6::UNSPECIFIED, address(1)] {
        let packet = echo::packet(source, address(1), echo::Kind::Reply, 10, 7, b"reply").unwrap();
        let frame = wire::wrap_ethernet(packet, mac(2), mac(1));
        assert_eq!(
            n.preview_echo6_ingress(i, frame.as_bytes()),
            Ok(Echo6Preview::Worker(Echo6Skip::InvalidSource))
        );
    }
    let packet = echo::packet(address(2), address(3), echo::Kind::Reply, 10, 7, b"reply").unwrap();
    let frame = wire::wrap_ethernet(packet, mac(2), mac(1));
    assert_eq!(
        n.preview_echo6_ingress(i, frame.as_bytes()),
        Ok(Echo6Preview::Worker(Echo6Skip::NotLocal))
    );
    n.interface_mut(i.slot).config.mtu = 1280;
    let packet =
        echo::packet(address(2), address(1), echo::Kind::Reply, 10, 7, &[0; 1300]).unwrap();
    let frame = wire::wrap_ethernet(packet, mac(2), mac(1));
    assert_eq!(
        n.preview_echo6_ingress(i, frame.as_bytes()),
        Ok(Echo6Preview::Worker(Echo6Skip::Oversized))
    );
    assert_eq!(n.interface(i.slot).echoes6.len(), 0);
}

#[test]
fn echo6_send_filter_mtu_and_wire_checksum_failure_do_not_pollute_queues() {
    let (mut n, i, binding) = setup();
    assert_eq!(
        n.send_echo6(
            binding,
            Ipv6::LOOPBACK,
            10,
            1,
            &[0; echo::PAYLOAD_BYTES + 1],
            1
        ),
        Err(Error::MessageTooLarge)
    );
    assert_eq!(n.now, 0);
    n.interface_mut(i.slot).config.mtu = 1280;
    assert_eq!(
        n.send_echo6(binding, Ipv6::LOOPBACK, 10, 1, &[0; 1233], 1),
        Err(Error::MessageTooLarge)
    );
    assert_eq!(n.now, 0);
    n.set_filter(i, Policy::new(Action::Allow, Action::Drop))
        .unwrap();
    assert_eq!(
        n.send_echo6(binding, Ipv6::LOOPBACK, 10, 1, b"filtered", 1),
        Err(Error::Filtered)
    );
    assert_eq!(n.filter_stats(i).unwrap().blocked_sends, 1);
    assert_eq!(n.interface(i.slot).transmit.len(), 0);
    let mut frame = reply(10, b"corrupt");
    frame.bytes[frame.len - 1] ^= 1;
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 1, &mut credit()),
        Err(Error::Packet(PacketError::Checksum))
    );
    assert_eq!(n.peek_echo6(binding), Err(Error::WouldBlock));
}
