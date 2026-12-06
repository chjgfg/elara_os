use super::*;

const SOURCE: Ipv6 = Ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
const DESTINATION: Ipv6 = Ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);

fn request(data: &[u8]) -> Frame {
    packet(SOURCE, DESTINATION, Kind::Request, 0x1234, 0xabcd, data).unwrap()
}

fn repair_checksum(frame: &mut Frame) {
    frame.bytes[42..44].fill(0);
    let checksum = wire::transport_checksum(SOURCE, DESTINATION, 58, &frame.bytes[40..frame.len]);
    frame.bytes[42..44].copy_from_slice(&checksum.to_be_bytes());
}

#[test]
fn empty_request_and_reply_keep_type_identifier_sequence_and_zero_code() {
    for kind in [Kind::Request, Kind::Reply] {
        let frame = packet(SOURCE, DESTINATION, kind, 0x1234, 0xabcd, &[]).unwrap();
        assert_eq!(frame.len, 48);
        assert_eq!(&frame.as_bytes()[4..8], &[0, 8, 58, 64]);
        assert_eq!(&frame.as_bytes()[40..42], &[kind.wire(), 0]);
        assert_eq!(&frame.as_bytes()[44..48], &[0x12, 0x34, 0xab, 0xcd]);
        let ip = wire::packet(frame.as_bytes()).unwrap();
        assert_eq!(
            parse(&ip),
            Ok(Message {
                kind,
                identifier: 0x1234,
                sequence: 0xabcd,
                data: &[]
            })
        );
    }
}

#[test]
fn odd_payload_matches_independent_fixed_pseudo_header_checksum_vector() {
    let frame = request(b"abc");
    // Independent big-endian one's-complement calculation: checksum = 0x0051.
    assert_eq!(
        &frame.as_bytes()[40..],
        &[128, 0, 0, 0x51, 0x12, 0x34, 0xab, 0xcd, 97, 98, 99]
    );
    let ip = wire::packet(frame.as_bytes()).unwrap();
    assert_eq!(parse(&ip).unwrap().data, b"abc");
}

#[test]
fn even_payload_roundtrips_and_addresses_remain_in_the_ipv6_header() {
    let frame = request(b"abcd");
    assert_eq!(&frame.as_bytes()[8..24], &SOURCE.0);
    assert_eq!(&frame.as_bytes()[24..40], &DESTINATION.0);
    let ip = wire::packet(frame.as_bytes()).unwrap();
    assert_eq!(parse(&ip).unwrap().data, b"abcd");
}

#[test]
fn maximum_payload_fits_exactly_one_original_mtu_packet() {
    assert_eq!(PAYLOAD_BYTES, 1452);
    let payload = [0xa5; PAYLOAD_BYTES];
    let frame = request(&payload);
    assert_eq!(frame.len, MTU);
    let ip = wire::packet(frame.as_bytes()).unwrap();
    assert_eq!(parse(&ip).unwrap().data, &payload);
}

#[test]
fn oversized_builder_payload_is_rejected_before_writing_the_frame() {
    assert_eq!(
        packet(
            SOURCE,
            DESTINATION,
            Kind::Request,
            1,
            1,
            &[0; PAYLOAD_BYTES + 1]
        )
        .err(),
        Some(Error::MessageTooLarge)
    );
}

#[test]
fn parser_rejects_every_header_shorter_than_eight_bytes() {
    for size in 0..8 {
        let bytes = [128, 0, 0, 0, 0, 0, 0, 0];
        let ip = wire::Packet {
            source: SOURCE,
            destination: DESTINATION,
            protocol: 58,
            hop_limit: 64,
            data: &bytes[..size],
        };
        assert_eq!(parse(&ip), Err(PacketError::Truncated), "size={size}");
    }
}

#[test]
fn parser_mtu_gate_also_bounds_direct_packet_inputs() {
    let bytes = [0; 8 + PAYLOAD_BYTES + 1];
    let ip = wire::Packet {
        source: SOURCE,
        destination: DESTINATION,
        protocol: 58,
        hop_limit: 64,
        data: &bytes,
    };
    assert_eq!(parse(&ip), Err(PacketError::Oversize));
}

#[test]
fn only_echo_request_and_reply_types_pass_even_with_valid_checksums() {
    for kind in [0, 8, 127, 130, 134, 135, 136, 255] {
        let mut frame = request(b"abc");
        frame.bytes[40] = kind;
        repair_checksum(&mut frame);
        let ip = wire::packet(frame.as_bytes()).unwrap();
        assert_eq!(parse(&ip), Err(PacketError::Icmp), "kind={kind}");
    }
}

#[test]
fn nonzero_echo_code_is_rejected_even_with_valid_checksums() {
    for code in [1, 127, 255] {
        let mut frame = request(b"abc");
        frame.bytes[41] = code;
        repair_checksum(&mut frame);
        let ip = wire::packet(frame.as_bytes()).unwrap();
        assert_eq!(parse(&ip), Err(PacketError::Icmp), "code={code}");
    }
}

#[test]
fn different_next_header_cannot_be_parsed_as_echo() {
    let frame = request(b"abc");
    for protocol in [1, 6, 17, 59] {
        let mut ip = wire::packet(frame.as_bytes()).unwrap();
        ip.protocol = protocol;
        assert_eq!(parse(&ip), Err(PacketError::Icmp), "protocol={protocol}");
    }
}

#[test]
fn checksum_gate_rejects_each_header_and_payload_corruption() {
    for offset in [42, 43, 44, 45, 46, 47, 48, 49, 50] {
        let mut frame = request(b"abc");
        frame.bytes[offset] ^= 1;
        let ip = wire::packet(frame.as_bytes()).unwrap();
        assert_eq!(parse(&ip), Err(PacketError::Checksum), "offset={offset}");
    }
}

#[test]
fn pseudo_header_binds_both_addresses_and_transport_length() {
    for offset in [8, 23, 24, 39] {
        let mut frame = request(b"abc");
        frame.bytes[offset] ^= 1;
        let ip = wire::packet(frame.as_bytes()).unwrap();
        assert_eq!(parse(&ip), Err(PacketError::Checksum), "offset={offset}");
    }
    let frame = request(b"abcd");
    let mut ip = wire::packet(frame.as_bytes()).unwrap();
    ip.data = &ip.data[..ip.data.len() - 1];
    assert_eq!(parse(&ip), Err(PacketError::Checksum));
}

#[test]
fn computed_zero_checksum_stays_zero_and_is_accepted() {
    let frame = packet(SOURCE, DESTINATION, Kind::Request, 0x1285, 0xabcd, b"abc").unwrap();
    assert_eq!(&frame.as_bytes()[42..44], &[0, 0]);
    let ip = wire::packet(frame.as_bytes()).unwrap();
    assert_eq!(parse(&ip).unwrap().identifier, 0x1285);
}

#[test]
fn original_ipv6_parser_still_rejects_extensions_truncation_and_oversize() {
    let mut frame = request(b"abc");
    for protocol in [0, 43, 44, 50, 51, 60, 135, 139, 140, 253, 254] {
        frame.bytes[6] = protocol;
        assert_eq!(
            wire::packet(frame.as_bytes()).err(),
            Some(PacketError::ExtensionHeader)
        );
    }
    frame.bytes[6] = 58;
    assert_eq!(
        wire::packet(&frame.as_bytes()[..frame.len - 1]).err(),
        Some(PacketError::Truncated)
    );
    frame.bytes[4..6].copy_from_slice(&10_u16.to_be_bytes());
    let shorter = wire::packet(frame.as_bytes()).unwrap();
    assert_eq!(shorter.data.len(), 10);
    assert_eq!(parse(&shorter), Err(PacketError::Checksum));
    frame.bytes[4..6].copy_from_slice(&11_u16.to_be_bytes());
    frame.bytes[frame.len..frame.len + 8].fill(0xa5);
    frame.len += 8;
    let padded = wire::packet(frame.as_bytes()).unwrap();
    assert_eq!(padded.data.len(), 11);
    assert_eq!(parse(&padded).unwrap().data, b"abc");
    let mut bytes = [0; MTU + 1];
    bytes[0] = 0x60;
    bytes[4..6].copy_from_slice(&((MTU + 1 - 40) as u16).to_be_bytes());
    bytes[6] = 58;
    assert_eq!(wire::packet(&bytes).err(), Some(PacketError::Oversize));
}
