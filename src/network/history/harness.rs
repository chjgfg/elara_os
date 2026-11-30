//! Independent Python inputs exercise the public recorded-handoff API.
use super::{credit, decode, emit};
use elara_network::network::*;
use std::matches;

fn accept(n: &mut Network, i: InterfaceId) -> Result<(Frame, SentPacket), Error> {
    let mut frame = Frame::from_bytes(&[])?;
    let result = n.transmit_recorded_with::<()>(i, &mut credit(), 0, |bytes| {
        frame = Frame::from_bytes(bytes).unwrap();
        TransmitStatus::Accepted
    })?;
    assert!(matches!(
        result,
        RecordedTransmit::Accepted(TransmitTracking::Recorded(_))
    ));
    let RecordedTransmit::Accepted(TransmitTracking::Recorded(packet)) = result else {
        unreachable!();
    };
    Ok((frame, packet))
}

pub fn run(args: &[String]) -> Result<(), Error> {
    let mut n = Network::new()?;
    let i = n.add_interface(InterfaceConfig::ethernet(
        Mac([2, 0, 0, 0, 0, 2]),
        Ipv4([10, 0, 0, 2]),
        24,
        MTU,
    )?)?;
    let socket = n.bind_udp(i, 1200)?;
    assert_eq!(
        n.ingest(i, decode(&args[0])?.as_bytes(), 0, &mut credit())?,
        Receive::ReplyQueued
    );
    n.take_transmit(i, &mut credit())?;
    let original = decode(&args[1])?;
    n.ingest(i, original.as_bytes(), 0, &mut credit())?;
    let send = |n: &mut Network| {
        n.send_udp(
            socket,
            Endpoint {
                address: Ipv4([10, 0, 0, 1]),
                port: 1300,
            },
            b"sent\0independent\xff",
            0,
        )
    };
    assert!(matches!(send(&mut n)?, SendOutcome::Queued { .. }));
    let (frame, packet) = accept(&mut n, i)?;
    emit("SENT_FRAME_HEX", frame.as_bytes());
    emit("SENT_QUOTE_HEX", packet.quote.as_bytes());
    assert_eq!(packet.origin, SentOrigin::Udp(socket));
    assert_eq!(
        n.receive_icmp_notification(i)?.association,
        IcmpAssociation::Unmatched(AssociationMiss::NoRetainedPacket)
    );
    n.ingest(i, decode(&args[2])?.as_bytes(), 0, &mut credit())?;
    let routed = n.receive_icmp_notification(i)?;
    assert_ne!(routed.error.quote, packet.quote);
    assert_eq!(routed.association, IcmpAssociation::Candidate(packet));
    assert!(matches!(send(&mut n)?, SendOutcome::Queued { .. }));
    let (_, duplicate) = accept(&mut n, i)?;
    assert_ne!(packet.id, duplicate.id);
    n.ingest(i, original.as_bytes(), 0, &mut credit())?;
    assert_eq!(
        n.receive_icmp_notification(i)?.association,
        IcmpAssociation::Ambiguous { candidates: 2 }
    );
    n.ingest(i, decode(&args[3])?.as_bytes(), 0, &mut credit())?;
    assert_eq!(
        n.receive_icmp_notification(i)?.association,
        IcmpAssociation::Unmatched(AssociationMiss::NoRetainedPacket)
    );
    n.ingest(i, original.as_bytes(), SENT_PACKET_MS, &mut credit())?;
    assert_eq!(
        n.receive_icmp_notification(i)?.association,
        IcmpAssociation::Unmatched(AssociationMiss::NoRetainedPacket)
    );
    assert_eq!(
        n.sent_packet(packet.id, SENT_PACKET_MS),
        Err(Error::StaleSentPacket)
    );
    assert_eq!((n.sent_stats().recorded, n.sent_stats().expired), (2, 2));
    assert_eq!(n.config(i)?.mtu(), MTU);
    println!("NETWORK_SENT_WIRE_OK recorded=2 notifications=5 expired=2 mtu_unchanged=1500 backend=in_process");
    Ok(())
}
