use super::*;
#[test]
fn checksum_reference_and_odd_length() {
    assert_eq!(
        wire::checksum(&[0, 1, 0xf2, 3, 0xf4, 0xf5, 0xf6, 0xf7]),
        0x220d
    );
    assert_eq!(wire::checksum(&[1, 2, 3]), 0xfbfd);
    assert_eq!(wire::checksum(&[]), 0xffff);
}
#[test]
fn ipv4_checksum_is_required() {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    let mut frame = udp_frame(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, 7, b"abc");
    frame.bytes[4] ^= 1;
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::Checksum))
    );
    assert_eq!(n.receive_udp(s, &mut [0; 3]), Err(Error::WouldBlock));
}
#[test]
fn udp_checksum_includes_pseudo_header_and_odd_payload() {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    let mut frame = udp_frame(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, 7, b"abc");
    // Rebind the IP source while preserving a valid IPv4 header checksum.
    frame.bytes[15] = 2;
    fix_ip(&mut frame);
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::Checksum))
    );
    assert_eq!(n.receive_udp(s, &mut [0; 3]), Err(Error::WouldBlock));
}
#[test]
fn udp_payload_corruption_is_rejected() {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    n.bind_udp(i, 7).unwrap();
    let mut frame = udp_frame(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, 7, b"abc");
    frame.bytes[28] ^= 1;
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::Checksum))
    );
}
#[test]
fn ipv4_zero_udp_checksum_and_zero_source_port_are_supported() {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    let mut frame = udp_frame(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 0, 7, b"abc");
    frame.bytes[26..28].fill(0);
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Ok(Receive::Udp)
    );
    assert_eq!(n.receive_udp(s, &mut [0; 3]).unwrap().source.port, 0);
}
#[test]
fn udp_zero_computed_checksum_uses_all_ones() {
    let data = wire::udp_packet(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, 7, &[1, 0xd4]);
    // Exhaust the 16-bit data domain without assuming the fixture's checksum.
    let mut found = false;
    for value in 0..=u16::MAX {
        let frame = wire::udp_packet(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, 7, &value.to_be_bytes());
        if wire::word(frame.as_bytes(), 6) == 0xffff {
            assert_eq!(
                wire::udp_checksum(Ipv4::LOOPBACK, Ipv4::LOOPBACK, frame.as_bytes()),
                0
            );
            found = true;
            break;
        }
    }
    assert!(found);
    assert_ne!(wire::word(data.as_bytes(), 6), 0);
}
#[test]
fn malformed_fragments_are_rejected_even_with_valid_checksums() {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    n.bind_udp(i, 7).unwrap();
    for flags in [0x2000u16, 0x4001, 0x8000] {
        let mut frame = udp_frame(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, 7, b"abc");
        frame.bytes[6..8].copy_from_slice(&flags.to_be_bytes());
        fix_ip(&mut frame);
        assert_eq!(
            n.ingest(i, frame.as_bytes(), 0, &mut credit()),
            Err(Error::Packet(PacketError::Fragment))
        );
    }
}
#[test]
fn malformed_ipv4_lengths_ttl_and_options_are_rejected() {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let original = udp_frame(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, 7, b"abc");
    for length in 0..20 {
        assert_eq!(
            n.ingest(i, &original.as_bytes()[..length], 0, &mut credit()),
            Err(Error::Packet(PacketError::Truncated))
        );
    }
    for (index, value, error) in [
        (0, 0x44, PacketError::Ipv4),
        // IPv6 now has its own dispatch: this 31-byte fixture lacks its header.
        (0, 0x65, PacketError::Truncated),
        (0, 0x46, PacketError::Options),
        (8, 0, PacketError::Ipv4),
        (3, 19, PacketError::Ipv4),
        (3, 50, PacketError::Truncated),
    ] {
        let mut frame = original.clone();
        frame.bytes[index] = value;
        fix_ip(&mut frame);
        assert_eq!(
            n.ingest(i, frame.as_bytes(), 0, &mut credit()),
            Err(Error::Packet(error))
        );
    }
}
#[test]
fn udp_lengths_and_destination_port_are_checked() {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    for (offset, value) in [(25, 7), (25, 12), (22, 0), (23, 0)] {
        let mut frame = udp_frame(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, 7, b"abc");
        frame.bytes[26..28].fill(0);
        frame.bytes[offset] = value;
        if offset == 22 {
            frame.bytes[23] = 0;
        }
        assert_eq!(
            n.ingest(i, frame.as_bytes(), 0, &mut credit()),
            Err(Error::Packet(PacketError::Udp))
        );
    }
}
#[test]
fn icmp_checksum_is_required() {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut echo = wire::echo(8, 4, 9, b"odd");
    echo.bytes[8] ^= 1;
    let frame = wire::ipv4(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, echo.as_bytes());
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::Checksum))
    );
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
}
#[test]
fn ethernet_source_and_arp_shape_are_checked() {
    let mut n = network();
    let i = n.add_interface(config(2)).unwrap();
    let original = wire::arp_packet(1, mac(1), ip(1), Mac([0; 6]), ip(2));
    for (offset, value, error) in [
        (6, 1, PacketError::Ethernet),
        (15, 2, PacketError::Arp),
        (18, 5, PacketError::Arp),
        (21, 4, PacketError::Arp),
        (22, 4, PacketError::Source),
    ] {
        let mut frame = original.clone();
        frame.bytes[offset] = value;
        assert_eq!(
            n.ingest(i, frame.as_bytes(), 0, &mut credit()),
            Err(Error::Packet(error))
        );
    }
}
#[test]
fn truncation_sweep_cannot_panic_or_accept_partial_arp() {
    let mut n = network();
    let i = n.add_interface(config(2)).unwrap();
    let frame = wire::arp_packet(1, mac(1), ip(1), Mac([0; 6]), ip(2));
    for length in 0..42 {
        assert!(n
            .ingest(i, &frame.as_bytes()[..length], 0, &mut credit())
            .is_err());
    }
}
#[test]
fn source_and_destination_filters_prevent_cross_link_delivery() {
    let mut n = network();
    let i = n.add_interface(config(2)).unwrap();
    let socket = n.bind_udp(i, 7).unwrap();
    for address in [
        Ipv4::LOOPBACK,
        Ipv4([0; 4]),
        Ipv4([224, 1, 1, 1]),
        ip(0),
        ip(255),
    ] {
        let frame = wire::wrap_ethernet(udp_frame(address, ip(2), 1, 7, b"x"), mac(1), mac(2));
        assert_eq!(
            n.ingest(i, frame.as_bytes(), 0, &mut credit()),
            Err(Error::Packet(PacketError::Source))
        );
    }
    let frame = wire::wrap_ethernet(udp_frame(ip(1), ip(3), 1, 7, b"x"), mac(1), mac(2));
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Ok(Receive::Ignored(Ignore::NotForUs))
    );
    let frame = wire::wrap_ethernet(udp_frame(ip(1), ip(2), 1, 7, b"x"), mac(1), mac(3));
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Ok(Receive::Ignored(Ignore::NotForUs))
    );
    assert_eq!(n.receive_udp(socket, &mut [0; 1]), Err(Error::WouldBlock));
}

#[test]
fn every_udp_truncation_is_rejected_without_delivery() {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let socket = n.bind_udp(i, 7).unwrap();
    let frame = udp_frame(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, 7, b"test");
    for length in 0..frame.as_bytes().len() {
        assert!(n
            .ingest(i, &frame.as_bytes()[..length], 0, &mut credit())
            .is_err());
    }
    assert_eq!(n.receive_udp(socket, &mut [0; 4]), Err(Error::WouldBlock));
}

#[test]
fn deterministic_malformed_frame_sweep_is_bounded_and_panic_free() {
    let mut n = network();
    let i = n.add_interface(config(2)).unwrap();
    n.bind_udp(i, 7).unwrap();
    let mut bytes = [0; FRAME_BYTES + 1];
    let mut state = 0x12345678u32;
    for length in 0..=FRAME_BYTES + 1 {
        for byte in &mut bytes[..length] {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *byte = state as u8;
        }
        let _outcome = n.ingest(i, &bytes[..length], 0, &mut credit());
    }
    assert_eq!(n.stats(i).unwrap().rx_frames, (FRAME_BYTES + 2) as u64);
}

#[test]
fn ingress_mtu_and_oversize_frames_are_rejected_after_credit_charge() {
    let mut n = network();
    let i = n
        .add_interface(InterfaceConfig::ethernet(mac(2), ip(2), 24, 68).unwrap())
        .unwrap();
    let frame = wire::wrap_ethernet(udp_frame(ip(1), ip(2), 1, 7, &[0; 41]), mac(1), mac(2));
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::Oversize))
    );
    let mut budget = credit();
    let before = budget.remaining();
    assert_eq!(
        n.ingest(i, &[0; FRAME_BYTES + 1], 0, &mut budget),
        Err(Error::Packet(PacketError::Oversize))
    );
    assert_eq!(
        before.receive_bytes - budget.remaining().receive_bytes,
        FRAME_BYTES + 1
    );
}
