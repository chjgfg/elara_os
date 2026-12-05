use super::*;
use core::{assert, assert_eq, assert_ne, matches, panic};

fn local() -> (Network, InterfaceId) {
    let mut network = Network::new().unwrap();
    let interface = network.add_interface(InterfaceConfig::loopback()).unwrap();
    (network, interface)
}
fn reply(source: Ipv4, destination: Ipv4, identifier: u16, sequence: u16) -> Frame {
    let echo = wire::echo(0, identifier, sequence, b"odd");
    wire::ipv4(source, destination, 1, echo.as_bytes())
}
fn local_reply() -> Frame {
    reply(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 0x1234, 0xabcd)
}
fn fix_ip(packet: &mut Frame) {
    packet.bytes[10..12].fill(0);
    let checksum = wire::checksum(&packet.bytes[..20]);
    packet.bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
}
fn fix_echo(packet: &mut Frame) {
    packet.bytes[22..24].fill(0);
    let checksum = wire::checksum(&packet.bytes[20..packet.len]);
    packet.bytes[22..24].copy_from_slice(&checksum.to_be_bytes());
}
fn worker(reason: Echo4Skip) -> Result<Echo4Preview, Error> {
    Ok(Echo4Preview::Worker(reason))
}

#[test]
fn echo4_preview_carries_complete_interface_and_wire_tuple_without_acceptance() {
    let (mut network, interface) = local();
    let packet = local_reply();
    let Echo4Preview::Candidate(observation) = network
        .preview_echo4_ingress(interface, packet.as_bytes())
        .unwrap()
    else {
        panic!("valid Echo reply must be a candidate");
    };
    assert_eq!(observation.interface(), interface);
    assert_eq!(observation.local(), Ipv4::LOOPBACK);
    assert_eq!(observation.peer(), Ipv4::LOOPBACK);
    assert_eq!(observation.identifier(), 0x1234);
    assert_eq!(observation.sequence(), 0xabcd);
    assert_eq!(network.peek_echo(interface), Err(Error::WouldBlock));
    // Legacy ingest permits queued replies without a prior accepted request.
    assert_eq!(
        network.ingest(
            interface,
            packet.as_bytes(),
            0,
            &mut Budget::new(1000, 0, 1)
        ),
        Ok(Receive::EchoReply)
    );
    assert_eq!(network.peek_echo(interface).unwrap().identifier, 0x1234);
    let empty = wire::echo(0, 0, 0, &[]);
    let empty = wire::ipv4(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, empty.as_bytes());
    assert!(matches!(
        network.preview_echo4_ingress(interface, empty.as_bytes()),
        Ok(Echo4Preview::Candidate(_))
    ));
}

#[test]
fn echo4_preview_is_read_only_for_clock_queues_history_counters_and_budget() {
    let (mut network, interface) = local();
    let packet = local_reply();
    let mut budget = Budget::new(1000, 1000, 10);
    network
        .ingest(interface, packet.as_bytes(), 17, &mut budget)
        .unwrap();
    let before = (
        network.now,
        network.stats(interface).unwrap(),
        network.filter_stats(interface).unwrap(),
        network.sent_history.stats(),
        network.reassembly.stats(),
        network.peek_echo(interface).unwrap(),
        budget.remaining(),
    );
    for _ in 0..32 {
        assert!(matches!(
            network.preview_echo4_ingress(interface, packet.as_bytes()),
            Ok(Echo4Preview::Candidate(_))
        ));
    }
    assert_eq!(
        (
            network.now,
            network.stats(interface).unwrap(),
            network.filter_stats(interface).unwrap(),
            network.sent_history.stats(),
            network.reassembly.stats(),
            network.peek_echo(interface).unwrap(),
            budget.remaining(),
        ),
        before
    );
    assert_eq!(network.interface(0).echoes.len(), 1);
    assert_eq!(network.interface(0).transmit.len(), 0);
    assert_eq!(
        network.receive_echo(interface, &mut [0; 3]).unwrap().bytes,
        3
    );
    assert_eq!(network.peek_echo(interface), Err(Error::WouldBlock));
}

#[test]
fn echo4_preview_keeps_non_echo_and_malformed_other_transports_on_original_path() {
    let (network, interface) = local();
    for protocol in [6, 17, 99] {
        let mut packet = wire::ipv4(Ipv4::LOOPBACK, Ipv4::LOOPBACK, protocol, &[0; 8]);
        packet.bytes[10] ^= 1;
        assert_eq!(
            network.preview_echo4_ingress(interface, packet.as_bytes()),
            worker(Echo4Skip::NotEcho)
        );
    }
    assert_eq!(
        network.preview_echo4_ingress(interface, &[0x60; 40]),
        worker(Echo4Skip::NotEcho)
    );
    assert_eq!(
        network.preview_echo4_ingress(interface, &[]),
        worker(Echo4Skip::NotEcho)
    );
}

#[test]
fn echo4_preview_requires_reply_type_zero_code_length_and_checksum() {
    let (network, interface) = local();
    let mut request = local_reply();
    request.bytes[20] = 8;
    fix_echo(&mut request);
    assert_eq!(
        network.preview_echo4_ingress(interface, request.as_bytes()),
        worker(Echo4Skip::NotReply)
    );
    let mut code = local_reply();
    code.bytes[21] = 1;
    fix_echo(&mut code);
    assert_eq!(
        network.preview_echo4_ingress(interface, code.as_bytes()),
        worker(Echo4Skip::InvalidCode)
    );
    let short = wire::ipv4(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, &[0; 7]);
    assert_eq!(
        network.preview_echo4_ingress(interface, short.as_bytes()),
        worker(Echo4Skip::Truncated)
    );
    let mut corrupt = local_reply();
    corrupt.bytes[28] ^= 1;
    assert_eq!(
        network.preview_echo4_ingress(interface, corrupt.as_bytes()),
        worker(Echo4Skip::Checksum)
    );
}

#[test]
fn echo4_preview_reuses_original_ipv4_checksum_fragment_and_local_source_gates() {
    let (network, interface) = local();
    let mut checksum = local_reply();
    checksum.bytes[10] ^= 1;
    assert_eq!(
        network.preview_echo4_ingress(interface, checksum.as_bytes()),
        Err(PacketError::Checksum.into())
    );
    let echo = wire::echo(0, 1, 2, &[]);
    let mut fragment = wire::ipv4(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, echo.as_bytes());
    fragment.bytes[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    fix_ip(&mut fragment);
    assert_eq!(
        network.preview_echo4_ingress(interface, fragment.as_bytes()),
        worker(Echo4Skip::Fragmented)
    );
    let not_local = reply(Ipv4::LOOPBACK, Ipv4([127, 0, 0, 2]), 1, 2);
    assert_eq!(
        network.preview_echo4_ingress(interface, not_local.as_bytes()),
        worker(Echo4Skip::NotLocal)
    );
    let bad_source = reply(Ipv4([10, 0, 0, 2]), Ipv4::LOOPBACK, 1, 2);
    assert_eq!(
        network.preview_echo4_ingress(interface, bad_source.as_bytes()),
        Err(PacketError::Source.into())
    );
}

#[test]
fn echo4_preview_reuses_original_filter_without_recording_hits() {
    let (mut network, interface) = local();
    network
        .set_filter(interface, Policy::new(Action::Drop, Action::Allow))
        .unwrap();
    let before = network.filter_stats(interface).unwrap();
    assert_eq!(
        network.preview_echo4_ingress(interface, local_reply().as_bytes()),
        worker(Echo4Skip::Filtered)
    );
    assert_eq!(network.filter_stats(interface).unwrap(), before);
}

#[test]
fn echo4_preview_reuses_original_ethernet_destination_and_source_validation() {
    let mut network = Network::new().unwrap();
    let local = Ipv4([10, 0, 0, 1]);
    let peer = Ipv4([10, 0, 0, 2]);
    let mac = Mac([2, 0, 0, 0, 0, 1]);
    let source = Mac([2, 0, 0, 0, 0, 2]);
    let interface = network
        .add_interface(InterfaceConfig::ethernet(mac, local, 24, MTU).unwrap())
        .unwrap();
    let packet = wire::wrap_ethernet(reply(peer, local, 3, 4), source, mac);
    let Echo4Preview::Candidate(observation) = network
        .preview_echo4_ingress(interface, packet.as_bytes())
        .unwrap()
    else {
        panic!("local Ethernet Echo reply must be a candidate");
    };
    assert_eq!((observation.local(), observation.peer()), (local, peer));
    let wrong = wire::wrap_ethernet(reply(peer, local, 3, 4), source, Mac::BROADCAST);
    assert_eq!(
        network.preview_echo4_ingress(interface, wrong.as_bytes()),
        worker(Echo4Skip::WrongDestination)
    );
    let invalid = wire::wrap_ethernet(reply(peer, local, 3, 4), Mac::BROADCAST, mac);
    assert_eq!(
        network.preview_echo4_ingress(interface, invalid.as_bytes()),
        Err(PacketError::Ethernet.into())
    );
}

#[test]
fn echo4_preview_requires_live_full_interface_and_frame_bound() {
    let (mut network, interface) = local();
    let packet = local_reply();
    let (foreign, _) = local();
    assert_eq!(
        foreign.preview_echo4_ingress(interface, packet.as_bytes()),
        Err(Error::StaleInterface)
    );
    let mut oversized = [0; FRAME_BYTES + 1];
    oversized[..packet.len].copy_from_slice(packet.as_bytes());
    assert_eq!(
        network.preview_echo4_ingress(interface, &oversized),
        worker(Echo4Skip::Oversized)
    );
    network.set_link(interface, false).unwrap();
    assert_eq!(
        network.preview_echo4_ingress(interface, packet.as_bytes()),
        worker(Echo4Skip::InterfaceDown)
    );
    network.remove_interface(interface).unwrap();
    let replacement = network.add_interface(InterfaceConfig::loopback()).unwrap();
    assert_ne!(interface, replacement);
    assert_eq!(
        network.preview_echo4_ingress(interface, packet.as_bytes()),
        Err(Error::StaleInterface)
    );
    assert!(matches!(
        network.preview_echo4_ingress(replacement, packet.as_bytes()),
        Ok(Echo4Preview::Candidate(_))
    ));
}
