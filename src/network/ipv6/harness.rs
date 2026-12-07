//! Real shared-core UDP6 loopback bytes; no host socket or replacement stack.
use elara_network::network::*;
pub fn run(input: Option<&str>) -> Result<(), Error> {
    let mut n = Network::new()?;
    let i = n.add_interface(InterfaceConfig::loopback())?;
    let server = n.bind_udp6(i, 4321)?;
    let client = n.bind_udp6(i, 1234)?;
    let four = n.bind_udp(i, 4321)?;
    let mut budget = Budget::new(20_000, 20_000, 20);
    let incoming = if let Some(input) = input {
        super::decode(input)?
    } else {
        n.send_udp6(
            client,
            Endpoint6 {
                address: Ipv6::LOOPBACK,
                port: 4321,
            },
            b"IPv6\0shared\xff",
            0,
        )?;
        n.take_transmit(i, &mut budget)?
    };
    assert_eq!(
        n.ingest(i, incoming.as_bytes(), 0, &mut budget)?,
        Receive::Udp
    );
    let mut payload = [0; UDP6_BYTES];
    let info = n.receive_udp6(server, &mut payload)?;
    assert_eq!(
        info.source,
        Endpoint6 {
            address: Ipv6::LOOPBACK,
            port: 1234
        }
    );
    assert_eq!(n.peek_udp(four), Err(Error::WouldBlock));
    super::emit("IPV6_RECEIVED_HEX", &payload[..info.bytes]);
    n.send_udp6(server, info.source, &payload[..info.bytes], 0)?;
    let mut copied = Frame::from_bytes(&[])?;
    let handoff = n.transmit_recorded_with::<()>(i, &mut budget, 0, |bytes| {
        super::emit("IPV6_UDP_HEX", bytes);
        copied = Frame::from_bytes(bytes).expect("bounded handoff");
        TransmitStatus::Accepted
    })?;
    assert_eq!(
        handoff,
        RecordedTransmit::Accepted(TransmitTracking::Exempt(TrackingExemption::NotIpv4))
    );
    assert_eq!(
        n.ingest(i, copied.as_bytes(), 0, &mut budget)?,
        Receive::Udp
    );
    let mut response = [0; UDP6_BYTES];
    let reply = n.receive_udp6(client, &mut response)?;
    assert_eq!(reply.bytes, info.bytes);
    assert_eq!(&response[..reply.bytes], &payload[..info.bytes]);
    assert_eq!(n.stats(i)?.tx_discarded, 0);
    let received_bytes = n.stats(i)?.rx_bytes;
    assert_eq!(received_bytes, ((48 + info.bytes) * 2) as u64);
    println!(
        "IPV6_LOOPBACK_OK bytes={} sockets=3 shared_slots={} tracking=NotIpv4 backend=in_process",
        info.bytes, SOCKETS
    );
    Ok(())
}
