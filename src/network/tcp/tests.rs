use super::*;
#[path = "reserved_tests.rs"]
mod reserved_tests;
use crate::network::{
    Action, Budget, Direction, InterfaceConfig, Mac, Matcher, PacketError, Policy, PortRange,
    Receive, Rule,
};
struct Node<'a> {
    n: Network,
    i: InterfaceId,
    t: Service<'a>,
}
fn ip(n: u8) -> Ipv4 {
    Ipv4([10, 0, 0, n])
}
fn node<'a>(n: u8, storage: &'a mut [SocketStorage<'a>]) -> Node<'a> {
    let mut net = Network::new().unwrap();
    let i = net
        .add_interface(InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, n]), ip(n), 24, 1500).unwrap())
        .unwrap();
    let t = Service::open(&mut net, i, storage, 0, 0x12345678 + n as u64, 5000).unwrap();
    Node { n: net, i, t }
}
fn budget() -> Budget {
    Budget::new(1_000_000, 1_000_000, 10000)
}
#[test]
fn recorded_tcp_origin_is_original_lease_and_abort_revokes_without_applying_error() {
    use crate::network::{
        icmp, IcmpAssociation, IcmpErrorKind, RecordedTransmit, SentOrigin, TransmitStatus,
        TransmitTracking,
    };
    let mut storage = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 128], [0; 128]);
    let mut a = node(1, &mut storage);
    let id =
        a.t.connect(
            &a.n,
            53000,
            Endpoint {
                address: ip(1),
                port: 80,
            },
            &mut rx,
            &mut tx,
        )
        .unwrap();
    a.t.poll(&mut a.n, 0, 4).unwrap();
    let lease = a.t.lease;
    let mut frame = Frame::empty();
    let handoff =
        a.n.transmit_recorded_with::<()>(a.i, &mut budget(), 0, |bytes| {
            frame = Frame::from_bytes(bytes).unwrap();
            TransmitStatus::Accepted
        })
        .unwrap();
    let RecordedTransmit::Accepted(TransmitTracking::Recorded(packet)) = handoff else {
        panic!("TCP record required: {handoff:?}");
    };
    assert_eq!(
        packet.origin,
        SentOrigin::Tcp {
            transport_epoch: lease.epoch,
            local_port: 53000,
            peer: Endpoint {
                address: ip(1),
                port: 80
            },
        }
    );
    let control = icmp::packet(
        IcmpErrorKind::DestinationUnreachable {
            code: 3,
            next_hop_mtu: 0,
        },
        &frame.as_bytes()[14..],
    );
    let control = wire::wrap_ethernet(
        wire::ipv4(ip(1), ip(1), 1, control.as_bytes()),
        Mac([2, 0, 0, 0, 0, 1]),
        Mac([2, 0, 0, 0, 0, 1]),
    );
    for _ in 0..2 {
        a.n.ingest(a.i, control.as_bytes(), 0, &mut budget())
            .unwrap();
    }
    assert_eq!(
        a.n.receive_icmp_notification(a.i).unwrap().association,
        IcmpAssociation::Candidate(packet)
    );
    assert_eq!(a.t.state(&a.n, id), Ok(State::SynSent));
    assert_eq!(a.n.config(a.i).unwrap().mtu(), 1500);
    a.t.retire(&mut a.n, id, Remove::AbortUnconfirmed).unwrap();
    assert_eq!(a.n.sent_packet(packet.id, 0), Err(Error::StaleSentPacket));
    assert_eq!(a.n.receive_icmp_notification(a.i), Err(Error::WouldBlock));
    assert_eq!(a.t.free(53000), Err(Failure::PortUsed));
    a.t.shutdown(&mut a.n).unwrap();
    let mut fresh_storage = [SocketStorage::EMPTY];
    let mut reopened = Service::open(&mut a.n, a.i, &mut fresh_storage, 0, 17, 5000).unwrap();
    assert_ne!(reopened.lease.epoch, lease.epoch);
    assert_eq!(a.n.sent_packet(packet.id, 0), Err(Error::StaleSentPacket));
    let (mut fresh_rx, mut fresh_tx) = ([0; 128], [0; 128]);
    reopened
        .connect(
            &a.n,
            53000,
            Endpoint {
                address: ip(1),
                port: 80,
            },
            &mut fresh_rx,
            &mut fresh_tx,
        )
        .unwrap();
    reopened.poll(&mut a.n, 0, 4).unwrap();
    let accepted =
        a.n.transmit_recorded_with::<()>(a.i, &mut budget(), 0, |_| TransmitStatus::Accepted)
            .unwrap();
    assert!(matches!(
        accepted,
        RecordedTransmit::Accepted(TransmitTracking::Recorded(_))
    ));
    let RecordedTransmit::Accepted(TransmitTracking::Recorded(fresh)) = accepted else {
        unreachable!();
    };
    assert_eq!(
        fresh.origin,
        SentOrigin::Tcp {
            transport_epoch: reopened.lease.epoch,
            local_port: 53000,
            peer: Endpoint {
                address: ip(1),
                port: 80
            },
        }
    );
    assert_ne!(fresh.id, packet.id);
    assert_eq!(a.n.sent_packet(fresh.id, 0), Ok(fresh));
    reopened.shutdown(&mut a.n).unwrap();
    assert_eq!(a.n.sent_packet(fresh.id, 0), Err(Error::StaleSentPacket));
}
#[test]
fn fragmented_segment_uses_original_tcp_service_and_abort_clears_partial_reassembly() {
    let mut ac = [SocketStorage::EMPTY];
    let mut bc = [SocketStorage::EMPTY];
    let (mut ar, mut at, mut br, mut bt) = ([0; 128], [0; 128], [0; 128], [0; 128]);
    let mut a = node(1, &mut ac);
    let mut b = node(2, &mut bc);
    let s = b.t.listen(&b.n, 80, &mut br, &mut bt).unwrap();
    let c =
        a.t.connect(
            &a.n,
            53000,
            Endpoint {
                address: ip(2),
                port: 80,
            },
            &mut ar,
            &mut at,
        )
        .unwrap();
    let now = establish(&mut a, &mut b, c, s) + 10;
    a.t.send(&a.n, c, b"fragmented TCP bytes").unwrap();
    a.t.poll(&mut a.n, now, 4).unwrap();
    let f = a.n.take_transmit(a.i, &mut budget()).unwrap();
    let packet = wire::ip(&f.as_bytes()[14..]).unwrap();
    let mut pieces: [Option<Frame>; 2] = core::array::from_fn(|_| None);
    for (index, piece) in pieces.iter_mut().enumerate() {
        let data = if index == 0 {
            &packet.data[..16]
        } else {
            &packet.data[16..]
        };
        let mut p = wire::ipv4(ip(1), ip(2), 6, data);
        p.bytes[4..6].copy_from_slice(&123u16.to_be_bytes());
        p.bytes[6..8].copy_from_slice(&(if index == 0 { 0x2000u16 } else { 2 }).to_be_bytes());
        wire::fix_ip_checksum(&mut p.bytes[..20]);
        *piece = Some(wire::wrap_ethernet(
            p,
            Mac([2, 0, 0, 0, 0, 1]),
            Mac([2, 0, 0, 0, 0, 2]),
        ));
    }
    assert!(core::matches!(
        b.n.ingest(
            b.i,
            pieces[1].as_ref().unwrap().as_bytes(),
            now,
            &mut budget()
        ),
        Ok(Receive::FragmentBuffered(_))
    ));
    assert_eq!(b.t.poll(&mut b.n, now, 4).unwrap().received, 0);
    assert_eq!(
        b.n.ingest(
            b.i,
            pieces[0].as_ref().unwrap().as_bytes(),
            now,
            &mut budget()
        ),
        Ok(Receive::Tcp)
    );
    assert_eq!(b.t.poll(&mut b.n, now, 4).unwrap().received, 1);
    let mut output = [0; 32];
    assert_eq!(b.t.receive(&b.n, s, &mut output), Ok(Read::Bytes(20)));
    assert_eq!(&output[..20], b"fragmented TCP bytes");
    b.n.ingest(
        b.i,
        pieces[0].as_ref().unwrap().as_bytes(),
        now,
        &mut budget(),
    )
    .unwrap();
    b.t.retire(&mut b.n, s, Remove::AbortUnconfirmed).unwrap();
    assert_eq!(b.n.reassembly_stats().discarded, 1);
    assert!(core::matches!(
        b.n.ingest(
            b.i,
            pieces[1].as_ref().unwrap().as_bytes(),
            now,
            &mut budget()
        ),
        Ok(Receive::FragmentBuffered(_))
    ));
}
#[test]
fn tcp_ingress_policy_blocks_valid_data_and_still_charges_receive_credit() {
    let mut ac = [SocketStorage::EMPTY];
    let mut bc = [SocketStorage::EMPTY];
    let (mut ar, mut at, mut br, mut bt) = ([0; 128], [0; 128], [0; 128], [0; 128]);
    let mut a = node(1, &mut ac);
    let mut b = node(2, &mut bc);
    let s = b.t.listen(&b.n, 80, &mut br, &mut bt).unwrap();
    let c =
        a.t.connect(
            &a.n,
            53000,
            Endpoint {
                address: ip(2),
                port: 80,
            },
            &mut ar,
            &mut at,
        )
        .unwrap();
    let now = establish(&mut a, &mut b, c, s) + 10;
    b.n.set_filter(b.i, Policy::new(Action::Drop, Action::Allow))
        .unwrap();
    a.t.send(&a.n, c, b"denied").unwrap();
    a.t.poll(&mut a.n, now, 4).unwrap();
    let frame = a.n.take_transmit(a.i, &mut budget()).unwrap();
    let mut credit = budget();
    assert_eq!(
        b.n.ingest(b.i, frame.as_bytes(), now, &mut credit),
        Ok(Receive::Ignored(crate::network::Ignore::Filtered))
    );
    assert_eq!(credit.remaining().receive_bytes, 1_000_000 - frame.len);
    assert_eq!(b.t.poll(&mut b.n, now, 4).unwrap().received, 0);
    assert_eq!(b.t.receive(&b.n, s, &mut [0; 32]), Ok(Read::WouldBlock));
}
#[test]
fn out_of_window_reset_does_not_kill_established_connection() {
    let mut ac = [SocketStorage::EMPTY];
    let mut bc = [SocketStorage::EMPTY];
    let (mut ar, mut at, mut br, mut bt) = ([0; 128], [0; 128], [0; 128], [0; 128]);
    let mut a = node(1, &mut ac);
    let mut b = node(2, &mut bc);
    let s = b.t.listen(&b.n, 80, &mut br, &mut bt).unwrap();
    let c =
        a.t.connect(
            &a.n,
            53000,
            Endpoint {
                address: ip(2),
                port: 80,
            },
            &mut ar,
            &mut at,
        )
        .unwrap();
    let now = establish(&mut a, &mut b, c, s) + 10;
    a.t.send(&a.n, c, b"valid").unwrap();
    a.t.poll(&mut a.n, now, 4).unwrap();
    let original = a.n.take_transmit(a.i, &mut budget()).unwrap();
    let mut forged = original.clone();
    forged.len = 60;
    forged.bytes[16..18].copy_from_slice(&40u16.to_be_bytes());
    let seq = u32::from_be_bytes(forged.bytes[38..42].try_into().unwrap()).wrapping_add(1_000_000);
    forged.bytes[38..42].copy_from_slice(&seq.to_be_bytes());
    forged.bytes[46] = 0x50;
    forged.bytes[47] = 4;
    forged.bytes[24..26].fill(0);
    let check = wire::checksum(&forged.bytes[14..34]);
    forged.bytes[24..26].copy_from_slice(&check.to_be_bytes());
    forged.bytes[50..52].fill(0);
    let mut pseudo = [0; 32];
    pseudo[..8].copy_from_slice(&forged.bytes[26..34]);
    pseudo[9] = 6;
    pseudo[11] = 20;
    pseudo[12..].copy_from_slice(&forged.bytes[34..54]);
    let check = wire::checksum(&pseudo);
    forged.bytes[50..52].copy_from_slice(&check.to_be_bytes());
    assert_eq!(
        b.n.ingest(b.i, forged.as_bytes(), now, &mut budget()),
        Ok(Receive::Tcp)
    );
    b.t.poll(&mut b.n, now, 4).unwrap();
    assert_eq!(b.t.state(&b.n, s), Ok(State::Established));
    assert_eq!(b.t.receive(&b.n, s, &mut [0; 32]), Ok(Read::WouldBlock));
    b.n.ingest(b.i, original.as_bytes(), now, &mut budget())
        .unwrap();
    b.t.poll(&mut b.n, now, 4).unwrap();
    let mut bytes = [0; 32];
    assert_eq!(b.t.receive(&b.n, s, &mut bytes), Ok(Read::Bytes(5)));
    assert_eq!(&bytes[..5], b"valid");
}
fn relay(a: &mut Node<'_>, b: &mut Node<'_>, now: u64) -> usize {
    let mut credit = budget();
    let mut count = 0;
    loop {
        match a.n.take_transmit(a.i, &mut credit) {
            Ok(frame) => {
                b.n.ingest(b.i, frame.as_bytes(), now, &mut credit).unwrap();
                count += 1;
            }
            Err(Error::WouldBlock) => return count,
            Err(e) => panic!("relay {e:?}"),
        }
    }
}
fn tick(a: &mut Node<'_>, b: &mut Node<'_>, now: u64) {
    a.t.poll(&mut a.n, now, 4).unwrap();
    relay(a, b, now);
    b.t.poll(&mut b.n, now, 4).unwrap();
    relay(b, a, now);
}
fn establish(a: &mut Node<'_>, b: &mut Node<'_>, client: Id, server: Id) -> u64 {
    for now in (0..1000).step_by(10) {
        tick(a, b, now);
        if a.t.state(&a.n, client).unwrap() == State::Established
            && b.t.state(&b.n, server).unwrap() == State::Established
        {
            return now;
        }
    }
    panic!(
        "handshake failed client={:?} server={:?}",
        a.t.state(&a.n, client),
        b.t.state(&b.n, server)
    )
}
#[test]
fn two_independent_stacks_handshake_stream_echo_and_fin_eof() {
    let mut ac = [SocketStorage::EMPTY];
    let mut bc = [SocketStorage::EMPTY];
    let (mut ar, mut at, mut br, mut bt) = ([0; 1024], [0; 1024], [0; 1024], [0; 1024]);
    let mut a = node(1, &mut ac);
    let mut b = node(2, &mut bc);
    let s = b.t.listen(&b.n, 80, &mut br, &mut bt).unwrap();
    let c =
        a.t.connect(
            &a.n,
            53000,
            Endpoint {
                address: ip(2),
                port: 80,
            },
            &mut ar,
            &mut at,
        )
        .unwrap();
    assert_eq!(b.t.accept(&b.n, s), Ok(Accept::Pending));
    let mut now = establish(&mut a, &mut b, c, s) + 10;
    assert_eq!(
        b.t.accept(&b.n, s),
        Ok(Accept::Connected(Endpoint {
            address: ip(1),
            port: 53000
        }))
    );
    assert_eq!(a.t.send(&a.n, c, b"real TCP\0payload"), Ok(16));
    a.t.close_write(&a.n, c).unwrap();
    let mut data = [0; 64];
    let mut count = 0;
    let mut eof = false;
    for _ in 0..200 {
        tick(&mut a, &mut b, now);
        now += 10;
        match b.t.receive(&b.n, s, &mut data[count..]).unwrap() {
            Read::Bytes(n) => count += n,
            Read::EndOfStream => {
                eof = true;
                break;
            }
            Read::WouldBlock => {}
        }
    }
    assert_eq!(&data[..count], b"real TCP\0payload");
    assert!(eof, "peer FIN must produce EOF after data");
    assert_eq!(b.t.send(&b.n, s, b"reply after EOF"), Ok(15));
    b.t.close_write(&b.n, s).unwrap();
    let mut count = 0;
    let mut eof = false;
    for _ in 0..200 {
        tick(&mut a, &mut b, now);
        now += 10;
        match a.t.receive(&a.n, c, &mut data[count..]).unwrap() {
            Read::Bytes(n) => count += n,
            Read::EndOfStream => {
                eof = true;
                break;
            }
            Read::WouldBlock => {}
        }
    }
    assert_eq!(&data[..count], b"reply after EOF");
    assert!(eof);
    a.t.shutdown(&mut a.n).unwrap();
    b.t.shutdown(&mut b.n).unwrap();
}
#[test]
fn dropped_syn_and_data_are_retransmitted_without_duplicate_stream_bytes() {
    let mut ac = [SocketStorage::EMPTY];
    let mut bc = [SocketStorage::EMPTY];
    let (mut ar, mut at, mut br, mut bt) = ([0; 2048], [0; 4096], [0; 4096], [0; 2048]);
    let mut a = node(1, &mut ac);
    let mut b = node(2, &mut bc);
    let s = b.t.listen(&b.n, 80, &mut br, &mut bt).unwrap();
    let c =
        a.t.connect(
            &a.n,
            53000,
            Endpoint {
                address: ip(2),
                port: 80,
            },
            &mut ar,
            &mut at,
        )
        .unwrap();
    a.t.poll(&mut a.n, 0, 4).unwrap();
    relay(&mut a, &mut b, 0);
    relay(&mut b, &mut a, 0); // ARP
    a.t.poll(&mut a.n, 10, 4).unwrap();
    let dropped = a.n.take_transmit(a.i, &mut budget()).unwrap();
    let p = wire::ip(&dropped.as_bytes()[14..]).unwrap();
    assert_eq!(p.protocol, 6);
    assert_ne!(p.data[13] & 2, 0);
    let mut now = 20;
    let mut connected = false;
    for _ in 0..400 {
        tick(&mut a, &mut b, now);
        now += 10;
        if a.t.state(&a.n, c).unwrap() == State::Established
            && b.t.state(&b.n, s).unwrap() == State::Established
        {
            connected = true;
            break;
        }
    }
    assert!(connected, "SYN retransmission required");
    let payload = [0x5a; 3000];
    assert_eq!(a.t.send(&a.n, c, &payload), Ok(3000));
    a.t.poll(&mut a.n, now, 4).unwrap();
    let first = a.n.take_transmit(a.i, &mut budget()).unwrap();
    let p = wire::ip(&first.as_bytes()[14..]).unwrap();
    assert!(p.data.len() > 20); // Drop first data segment.
    relay(&mut a, &mut b, now);
    b.t.poll(&mut b.n, now, 4).unwrap();
    relay(&mut b, &mut a, now);
    let mut out = [0; 3100];
    let mut count = 0;
    for _ in 0..450 {
        now += 10;
        tick(&mut a, &mut b, now);
        if let Read::Bytes(n) = b.t.receive(&b.n, s, &mut out[count..]).unwrap() {
            count += n;
        }
        if count == payload.len() {
            break;
        }
    }
    assert_eq!(&out[..count], &payload);
    assert_eq!(b.t.receive(&b.n, s, &mut out), Ok(Read::WouldBlock));
}
#[test]
fn reordering_and_duplicate_packets_preserve_exact_stream() {
    let mut ac = [SocketStorage::EMPTY];
    let mut bc = [SocketStorage::EMPTY];
    let (mut ar, mut at, mut br, mut bt) = ([0; 4096], [0; 8192], [0; 8192], [0; 4096]);
    let mut a = node(1, &mut ac);
    let mut b = node(2, &mut bc);
    let s = b.t.listen(&b.n, 80, &mut br, &mut bt).unwrap();
    let c =
        a.t.connect(
            &a.n,
            53000,
            Endpoint {
                address: ip(2),
                port: 80,
            },
            &mut ar,
            &mut at,
        )
        .unwrap();
    let mut now = establish(&mut a, &mut b, c, s) + 10;
    // Read the protocol gate first: Reno starts at 2048 bytes, and Nagle holds
    // a second short segment while data is outstanding. Establish a real ACK
    // history before requiring multiple full-sized reorderable segments.
    let warm = [9; 1460];
    assert_eq!(a.t.send(&a.n, c, &warm), Ok(warm.len()));
    let mut warmed = 0;
    let mut scratch = [0; 1460];
    for _ in 0..100 {
        tick(&mut a, &mut b, now);
        now += 10;
        if let Read::Bytes(n) = b.t.receive(&b.n, s, &mut scratch).unwrap() {
            assert_eq!(&scratch[..n], &warm[warmed..warmed + n]);
            warmed += n;
        }
        if warmed == warm.len()
            && a.t
                .sockets
                .get::<protocol::Socket>(a.t.entries[c.slot].unwrap().handle().unwrap())
                .send_queue()
                == 0
        {
            break;
        }
    }
    assert_eq!(warmed, warm.len());
    assert_eq!(
        a.t.sockets
            .get::<protocol::Socket>(a.t.entries[c.slot].unwrap().handle().unwrap())
            .send_queue(),
        0,
        "warm-up must actually be ACKed"
    );
    let mut payload = [0; 3000];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    assert_eq!(a.t.send(&a.n, c, &payload), Ok(3000));
    a.t.poll(&mut a.n, now, 4).unwrap();
    let mut frames: [Option<Frame>; 4] = core::array::from_fn(|_| None);
    let mut count = 0;
    while let Ok(frame) = a.n.take_transmit(a.i, &mut budget()) {
        frames[count] = Some(frame);
        count += 1;
    }
    assert!(count >= 2, "test requires multiple actual TCP segments");
    for at in (0..count).rev() {
        let f = frames[at].as_ref().unwrap();
        b.n.ingest(b.i, f.as_bytes(), now, &mut budget()).unwrap();
    }
    b.t.poll(&mut b.n, now, 4).unwrap();
    relay(&mut b, &mut a, now);
    b.n.ingest(
        b.i,
        frames[0].as_ref().unwrap().as_bytes(),
        now,
        &mut budget(),
    )
    .unwrap();
    let mut out = [0; 3100];
    let mut got = 0;
    for _ in 0..400 {
        now += 10;
        tick(&mut a, &mut b, now);
        if let Read::Bytes(n) = b.t.receive(&b.n, s, &mut out[got..]).unwrap() {
            got += n;
        }
        if got == payload.len() {
            break;
        }
    }
    assert_eq!(&out[..got], &payload);
    assert_eq!(b.t.receive(&b.n, s, &mut out), Ok(Read::WouldBlock));
}
#[test]
fn full_receive_window_applies_backpressure_and_recovers_after_read() {
    let mut ac = [SocketStorage::EMPTY];
    let mut bc = [SocketStorage::EMPTY];
    let (mut ar, mut at, mut br, mut bt) = ([0; 128], [0; 64], [0; 32], [0; 128]);
    let mut a = node(1, &mut ac);
    let mut b = node(2, &mut bc);
    let s = b.t.listen(&b.n, 80, &mut br, &mut bt).unwrap();
    let c =
        a.t.connect(
            &a.n,
            53000,
            Endpoint {
                address: ip(2),
                port: 80,
            },
            &mut ar,
            &mut at,
        )
        .unwrap();
    let mut now = establish(&mut a, &mut b, c, s) + 10;
    assert_eq!(a.t.send(&a.n, c, &[7; 100]), Ok(64));
    assert_eq!(a.t.send(&a.n, c, b"x"), Err(Failure::WouldBlock));
    for _ in 0..50 {
        tick(&mut a, &mut b, now);
        now += 10;
    }
    assert_eq!(
        b.t.sockets
            .get::<protocol::Socket>(b.t.entries[s.slot].unwrap().handle().unwrap())
            .recv_queue(),
        32
    );
    let mut bytes = [0; 64];
    assert_eq!(b.t.receive(&b.n, s, &mut bytes), Ok(Read::Bytes(32)));
    assert_eq!(&bytes[..32], &[7; 32]);
    let mut rest = 0;
    for _ in 0..250 {
        tick(&mut a, &mut b, now);
        now += 10;
        if let Read::Bytes(n) = b.t.receive(&b.n, s, &mut bytes).unwrap() {
            assert_eq!(&bytes[..n], &[7; 32][..n]);
            rest += n;
        }
        if rest == 32 {
            break;
        }
    }
    assert_eq!(rest, 32);
}
#[test]
fn tcp_egress_port_policy_blocks_before_any_arp() {
    let mut ac = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 128], [0; 128]);
    let mut a = node(1, &mut ac);
    let mut p = Policy::new(Action::Allow, Action::Allow);
    p.push(Rule {
        direction: Direction::Egress,
        action: Action::Drop,
        matcher: Matcher::Ipv4 {
            source: None,
            destination: None,
            protocol: Some(6),
            source_port: None,
            destination_port: Some(PortRange::new(80, 80).unwrap()),
        },
    })
    .unwrap();
    a.n.set_filter(a.i, p).unwrap();
    a.t.connect(
        &a.n,
        53000,
        Endpoint {
            address: ip(2),
            port: 80,
        },
        &mut rx,
        &mut tx,
    )
    .unwrap();
    assert_eq!(
        a.t.poll(&mut a.n, 0, 4).unwrap().egress,
        Egress::Rejected(Error::Filtered)
    );
    assert_eq!(
        a.n.take_transmit(a.i, &mut budget()).err(),
        Some(Error::WouldBlock)
    );
    assert_eq!(a.n.filter_stats(a.i).unwrap().blocked_sends, 1);
}
#[test]
fn tcp_ingress_checksum_and_budget_are_required_before_delivery() {
    let mut ac = [SocketStorage::EMPTY];
    let mut bc = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 128], [0; 128]);
    let mut a = node(1, &mut ac);
    let mut b = node(2, &mut bc);
    a.t.connect(
        &a.n,
        53000,
        Endpoint {
            address: ip(2),
            port: 80,
        },
        &mut rx,
        &mut tx,
    )
    .unwrap();
    a.t.poll(&mut a.n, 0, 4).unwrap();
    relay(&mut a, &mut b, 0);
    relay(&mut b, &mut a, 0);
    a.t.poll(&mut a.n, 1, 4).unwrap();
    let mut frame = a.n.take_transmit(a.i, &mut budget()).unwrap();
    assert_eq!(
        b.n.ingest(b.i, frame.as_bytes(), 1, &mut Budget::new(0, 0, 1)),
        Err(Error::BudgetExhausted)
    );
    frame.bytes[14 + 20 + 4] ^= 1;
    let mut credit = budget();
    assert_eq!(
        b.n.ingest(b.i, frame.as_bytes(), 1, &mut credit),
        Err(Error::Packet(PacketError::Checksum))
    );
    assert_eq!(credit.remaining().receive_bytes, 1_000_000 - frame.len);
    assert_eq!(b.t.poll(&mut b.n, 1, 4).unwrap().received, 0);
}
#[test]
fn abort_purges_staged_and_core_owned_copies_and_rejects_old_id() {
    let mut ac = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 128], [0; 128]);
    let mut a = node(1, &mut ac);
    let id =
        a.t.connect(
            &a.n,
            53000,
            Endpoint {
                address: ip(2),
                port: 80,
            },
            &mut rx,
            &mut tx,
        )
        .unwrap();
    a.t.poll(&mut a.n, 0, 4).unwrap();
    assert_eq!(a.t.outgoing.len(), 1);
    assert_eq!(
        a.t.remove(&mut a.n, id, Remove::OnlyClosed),
        Err(Failure::InvalidState)
    );
    a.t.remove(&mut a.n, id, Remove::AbortUnconfirmed).unwrap();
    assert_eq!(a.t.outgoing.len(), 0);
    assert_eq!(a.t.state(&a.n, id), Err(Failure::StaleSocket));
    assert_eq!(a.t.free(53000), Err(Failure::PortUsed));
    a.t.shutdown(&mut a.n).unwrap();
    assert_eq!(a.t.poll(&mut a.n, 0, 1), Err(Failure::Closed));
}
#[test]
fn foreign_network_service_epoch_and_interface_retirement_are_checked() {
    let mut ac = [SocketStorage::EMPTY];
    let mut bc = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 128], [0; 128]);
    let mut a = node(1, &mut ac);
    let mut b = node(2, &mut bc);
    let id = a.t.listen(&a.n, 80, &mut rx, &mut tx).unwrap();
    assert_eq!(b.t.state(&b.n, id), Err(Failure::StaleSocket));
    assert_eq!(
        a.t.poll(&mut b.n, 0, 1),
        Err(Failure::Core(Error::StaleInterface))
    );
    assert_eq!(
        a.t.shutdown(&mut b.n),
        Err(Failure::Core(Error::StaleInterface))
    );
    a.n.remove_interface(a.i).unwrap();
    assert_eq!(
        a.t.state(&a.n, id),
        Err(Failure::Core(Error::StaleInterface))
    );
    assert_eq!(a.t.shutdown(&mut a.n), Ok(Retirement::AlreadyRemoved));
}
#[test]
fn core_queue_backpressure_keeps_tcp_ownership_and_zero_work_does_not_send() {
    let mut ac = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 128], [0; 128]);
    let mut a = node(1, &mut ac);
    let id =
        a.t.connect(
            &a.n,
            53000,
            Endpoint {
                address: ip(2),
                port: 80,
            },
            &mut rx,
            &mut tx,
        )
        .unwrap();
    assert_eq!(a.t.poll(&mut a.n, 0, 0).unwrap().generated, 0);
    assert_eq!(
        a.n.take_transmit(a.i, &mut budget()).err(),
        Some(Error::WouldBlock)
    );
    // Fill the shared physical queue using legitimate self-directed UDP.
    let udp = a.n.bind_udp(a.i, 5000).unwrap();
    for _ in 0..4 {
        a.n.send_udp(
            udp,
            Endpoint {
                address: ip(1),
                port: 5001,
            },
            b"x",
            0,
        )
        .unwrap();
    }
    let report = a.t.poll(&mut a.n, 0, 4).unwrap();
    assert_eq!(report.egress, Egress::Backpressured);
    assert_eq!(report.staged, 1);
    assert_eq!(report.queued, 0);
    a.t.remove(&mut a.n, id, Remove::AbortUnconfirmed).unwrap();
    assert_eq!(a.t.outgoing.len(), 0);
}
#[test]
fn invalid_configuration_clock_and_open_failure_leave_registration_reusable() {
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut storage = [SocketStorage::EMPTY];
    assert!(matches!(
        Service::open(&mut n, i, &mut storage, 0, 0, 1000),
        Err(Failure::InvalidConfig)
    ));
    let lease = n.tcp_open(i, 10).unwrap();
    n.tcp_close(lease).unwrap();
    assert_eq!(n.tcp_open(i, 9), Err(Error::ClockReversed));
    let next = n.tcp_open(i, 10).unwrap();
    assert_ne!(lease, next);
    assert_eq!(n.tcp_config(lease), Err(Error::StaleTransport));
    n.tcp_close(next).unwrap();
    assert_eq!(instant(u64::MAX), Err(Failure::TimeOverflow));
}
#[test]
fn timeout_retires_tcp_copies_even_while_core_output_is_backpressured() {
    let mut ac = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 128], [0; 128]);
    let mut a = node(1, &mut ac);
    let id =
        a.t.connect(
            &a.n,
            53000,
            Endpoint {
                address: ip(2),
                port: 80,
            },
            &mut rx,
            &mut tx,
        )
        .unwrap();
    let udp = a.n.bind_udp(a.i, 5000).unwrap();
    for _ in 0..4 {
        a.n.send_udp(
            udp,
            Endpoint {
                address: ip(1),
                port: 5001,
            },
            b"other",
            0,
        )
        .unwrap();
    }
    assert_eq!(
        a.t.poll(&mut a.n, 0, 4).unwrap().egress,
        Egress::Backpressured
    );
    let report = a.t.poll(&mut a.n, 5001, 4).unwrap();
    assert_eq!(report.closed_connections, 1);
    assert_eq!(report.staged, 0);
    assert_eq!(a.t.state(&a.n, id), Ok(State::Closed));
    assert_eq!(a.t.send(&a.n, id, b"stale"), Err(Failure::ConnectionClosed));
    let mut count = 0;
    while let Ok(frame) = a.n.take_transmit(a.i, &mut budget()) {
        let p = wire::ip(&frame.as_bytes()[14..]).unwrap();
        assert_eq!(p.protocol, 17);
        count += 1;
    }
    assert_eq!(count, 4);
    assert_eq!(a.t.poll(&mut a.n, 5002, 4).unwrap().queued, 0);
    a.t.remove(&mut a.n, id, Remove::OnlyClosed).unwrap();
    assert_eq!(a.t.state(&a.n, id), Err(Failure::StaleSocket));
}
#[test]
fn accepted_tcp_staging_is_committed_exactly_once() {
    let mut ac = [SocketStorage::EMPTY];
    let mut bc = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 128], [0; 128]);
    let mut a = node(1, &mut ac);
    let mut b = node(2, &mut bc);
    a.t.connect(
        &a.n,
        53000,
        Endpoint {
            address: ip(2),
            port: 80,
        },
        &mut rx,
        &mut tx,
    )
    .unwrap();
    assert!(matches!(
        a.t.poll(&mut a.n, 0, 4).unwrap().egress,
        Egress::Resolving { .. }
    ));
    relay(&mut a, &mut b, 0);
    relay(&mut b, &mut a, 0);
    let report = a.t.poll(&mut a.n, 1, 4).unwrap();
    assert_eq!(report.queued, 1);
    assert_eq!(report.staged, 0);
    let frame = a.n.take_transmit(a.i, &mut budget()).unwrap();
    assert_eq!(wire::ip(&frame.as_bytes()[14..]).unwrap().protocol, 6);
    assert_eq!(
        a.n.take_transmit(a.i, &mut budget()).err(),
        Some(Error::WouldBlock)
    );
}
#[test]
fn socket_capacity_generation_and_exclusive_interface_ownership_are_bounded() {
    let mut ac = [SocketStorage::EMPTY];
    let mut other = [SocketStorage::EMPTY];
    let mut a = node(1, &mut ac);
    assert!(matches!(
        Service::open(&mut a.n, a.i, &mut other, 0, 99, 1000),
        Err(Failure::Core(Error::TransportInUse))
    ));
    let (mut r1, mut t1, mut r2, mut t2, mut r3, mut t3) =
        ([0; 128], [0; 128], [0; 128], [0; 128], [0; 128], [0; 128]);
    let first = a.t.listen(&a.n, 80, &mut r1, &mut t1).unwrap();
    assert_eq!(
        a.t.listen(&a.n, 81, &mut r2, &mut t2),
        Err(Failure::Capacity)
    );
    a.t.remove(&mut a.n, first, Remove::AbortUnconfirmed)
        .unwrap();
    let second = a.t.listen(&a.n, 81, &mut r3, &mut t3).unwrap();
    assert_ne!(first, second);
    assert_eq!(a.t.state(&a.n, first), Err(Failure::StaleSocket));
    assert_eq!(a.t.generations[0], 2);
    a.t.remove(&mut a.n, second, Remove::AbortUnconfirmed)
        .unwrap();
    a.t.generations[0] = u64::MAX;
    assert_eq!(a.t.free(82), Err(Failure::Capacity));
}
#[test]
fn busy_first_socket_cannot_starve_another_sockets_expiry() {
    let mut storage = [SocketStorage::EMPTY, SocketStorage::EMPTY];
    let (mut r0, mut t0, mut r1, mut t1, mut r2, mut t2) =
        ([0; 128], [0; 128], [0; 128], [0; 128], [0; 128], [0; 128]);
    let mut network = Network::new().unwrap();
    let interface = network.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut service = Service::open(&mut network, interface, &mut storage, 0, 123, 5000).unwrap();
    let first = service.listen(&network, 80, &mut r0, &mut t0).unwrap();
    let endpoint = Endpoint {
        address: Ipv4::LOOPBACK,
        port: 90,
    };
    let old = service
        .connect(&network, 53001, endpoint, &mut r1, &mut t1)
        .unwrap();
    service.poll(&mut network, 0, 4).unwrap();
    service.poll(&mut network, 4000, 4).unwrap();
    service
        .remove(&mut network, first, Remove::AbortUnconfirmed)
        .unwrap();
    let fresh = service
        .connect(&network, 53002, endpoint, &mut r2, &mut t2)
        .unwrap();
    let udp = network.bind_udp(interface, 100).unwrap();
    while network.send_udp(udp, endpoint, b"other", 4000).is_ok() {}
    assert_eq!(
        service.poll(&mut network, 4001, 4).unwrap().egress,
        Egress::Backpressured
    );
    assert_eq!(service.state(&network, old), Ok(State::SynSent));
    service.poll(&mut network, 7500, 4).unwrap();
    assert_eq!(service.state(&network, old), Ok(State::Closed));
    assert_eq!(service.state(&network, fresh), Ok(State::SynSent));
}
#[test]
fn reserved_buffers_survive_many_timeouts_without_reviving_old_ids_or_ports() {
    let mut storage = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 128], [0; 128]);
    let mut a = node(1, &mut storage);
    let mut id = a.t.reserve(&a.n, &mut rx, &mut tx).unwrap();
    assert_eq!(a.t.state(&a.n, id), Ok(State::Closed));
    let endpoint = Endpoint {
        address: ip(2),
        port: 80,
    };
    for round in 0..32u64 {
        let old = id;
        id =
            a.t.reconnect(&a.n, id, 53000 + round as u16, endpoint)
                .unwrap();
        assert_eq!(a.t.state(&a.n, old), Err(Failure::StaleSocket));
        assert_eq!(
            a.t.reconnect(&a.n, id, 54000, endpoint),
            Err(Failure::InvalidState)
        );
        let start = round * 5002;
        a.t.poll(&mut a.n, start, 0).unwrap();
        a.t.poll(&mut a.n, start + 5001, 0).unwrap();
        assert_eq!(a.t.state(&a.n, id), Ok(State::Closed));
        assert!(a.t.retired[id.slot].is_some());
        assert_eq!(
            a.t.reconnect(&a.n, id, 53000 + round as u16, endpoint),
            Err(Failure::PortUsed)
        );
    }
    a.t.generations[id.slot] = u64::MAX;
    assert_eq!(
        a.t.reconnect(&a.n, id, 55000, endpoint),
        Err(Failure::Capacity)
    );
    assert_eq!(a.t.state(&a.n, id), Ok(State::Closed));
}
#[test]
fn reused_active_and_passive_connections_start_with_fresh_congestion_windows() {
    fn burst(a: &mut Node<'_>, b: &mut Node<'_>, now: u64) -> usize {
        a.t.poll(&mut a.n, now, 4).unwrap();
        let mut bytes = 0;
        while let Ok(frame) = a.n.take_transmit(a.i, &mut budget()) {
            let packet = frame.as_bytes();
            if packet[12..14] == [8, 0] && packet[23] == 6 {
                let length = u16::from_be_bytes([packet[16], packet[17]]) as usize;
                bytes += length - 20 - usize::from(packet[46] >> 4) * 4;
            }
            b.n.ingest(b.i, packet, now, &mut budget()).unwrap();
        }
        bytes
    }
    let (mut ac, mut bc) = ([SocketStorage::EMPTY], [SocketStorage::EMPTY]);
    let (mut ar, mut at, mut br, mut bt) = ([0; 8192], [0; 8192], [0; 8192], [0; 8192]);
    let mut a = node(1, &mut ac);
    let mut b = node(2, &mut bc);
    let endpoint = Endpoint {
        address: ip(2),
        port: 80,
    };
    let mut c =
        a.t.connect(&a.n, 53000, endpoint, &mut ar, &mut at)
            .unwrap();
    let mut s = b.t.listen(&b.n, 80, &mut br, &mut bt).unwrap();
    let mut initial = (0, 0);
    let mut now = 0;
    for round in 0..3 {
        let end = now + 1000;
        while now < end {
            tick(&mut a, &mut b, now);
            now += 10;
            if a.t.state(&a.n, c) == Ok(State::Established)
                && b.t.state(&b.n, s) == Ok(State::Established)
            {
                break;
            }
        }
        assert_eq!(a.t.state(&a.n, c), Ok(State::Established));
        assert_eq!(b.t.state(&b.n, s), Ok(State::Established));
        assert_eq!(a.t.send(&a.n, c, &[1; 4096]), Ok(4096));
        assert_eq!(b.t.send(&b.n, s, &[2; 4096]), Ok(4096));
        // Hold both initial bursts before delivering either, excluding ACK-driven growth.
        a.t.poll(&mut a.n, now, 4).unwrap();
        b.t.poll(&mut b.n, now, 4).unwrap();
        let measured = (burst(&mut a, &mut b, now), burst(&mut b, &mut a, now));
        if round == 0 {
            assert!(measured.0 > 0 && measured.0 < 4096);
            assert!(measured.1 > 0 && measured.1 < 4096);
            initial = measured;
        } else {
            assert_eq!(
                measured, initial,
                "new tuple must not inherit old Reno window"
            );
        }
        let (mut received_a, mut received_b) = (0, 0);
        let mut output = [0; 8192];
        for _ in 0..100 {
            now += 10;
            tick(&mut a, &mut b, now);
            if let Ok(Read::Bytes(count)) = a.t.receive(&a.n, c, &mut output) {
                received_a += count;
            }
            if let Ok(Read::Bytes(count)) = b.t.receive(&b.n, s, &mut output) {
                received_b += count;
            }
        }
        assert_eq!((received_a, received_b), (4096, 4096));
        // New ACKs have grown both previous windows before buffer reuse.
        a.t.retire(&mut a.n, c, Remove::AbortUnconfirmed).unwrap();
        b.t.retire(&mut b.n, s, Remove::AbortUnconfirmed).unwrap();
        let (old_c, old_s) = (c, s);
        c = a.t.reconnect(&a.n, c, 53001 + round, endpoint).unwrap();
        s = b.t.relisten(&b.n, s).unwrap();
        assert_eq!(a.t.state(&a.n, old_c), Err(Failure::StaleSocket));
        assert_eq!(b.t.state(&b.n, old_s), Err(Failure::StaleSocket));
        now += 10;
    }
}
