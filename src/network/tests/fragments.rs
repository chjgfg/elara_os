use super::*;
use core::sync::atomic::AtomicU64;

#[test]
fn fragmented_echo_replies_fragment_and_keep_checksum_and_egress_policy() {
    for denied in [false, true] {
        let mut a = network();
        let mut b = network();
        let ai = a.add_interface(small(1, 68)).unwrap();
        let bi = b.add_interface(small(2, 68)).unwrap();
        let sa = a.bind_udp(ai, 7).unwrap();
        learned(&mut a, ai, sa);
        if denied {
            b.set_filter(bi, Policy::new(Action::Allow, Action::Drop))
                .unwrap();
        }
        let data = [0xa5; 100];
        a.send_echo_fragmented(ai, ip(2), 123, 456, &data, 0)
            .unwrap();
        let mut pieces = 0;
        while let Ok(f) = a.take_transmit(ai, &mut credit()) {
            let result = b.ingest(bi, f.as_bytes(), 0, &mut credit());
            pieces += 1;
            if pieces == 3 {
                assert_eq!(
                    result,
                    if denied {
                        Err(Error::Filtered)
                    } else {
                        Ok(Receive::ReplyQueued)
                    }
                );
            } else {
                assert!(matches!(result, Ok(Receive::FragmentBuffered(_))));
            }
        }
        assert_eq!(pieces, 3);
        if denied {
            assert_eq!(
                b.take_transmit(bi, &mut credit()).err(),
                Some(Error::WouldBlock)
            );
        } else {
            assert_eq!(deliver(&mut b, bi, &mut a, ai, 0), 3);
            let mut output = [0; 100];
            let info = a.receive_echo(ai, &mut output).unwrap();
            assert_eq!((info.identifier, info.sequence, output), (123, 456, data));
        }
    }
}

#[test]
fn fragment_denial_precedes_arp_and_queue_exhaustion_retains_complete_datagrams() {
    let mut n = network();
    let i = n.add_interface(small(1, 68)).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    n.set_filter(i, Policy::new(Action::Allow, Action::Drop))
        .unwrap();
    assert_eq!(
        n.send_udp_fragmented(s, endpoint(2, 7), &[1; 100], 0),
        Err(Error::Filtered)
    );
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
        .unwrap();
    learned(&mut n, i, s);
    for value in 0..QUEUE_DEPTH as u8 {
        n.send_udp_fragmented(s, endpoint(2, 7), &[value; 100], 0)
            .unwrap();
    }
    assert_eq!(
        n.send_udp_fragmented(s, endpoint(2, 7), &[0xff; 100], 0),
        Err(Error::TransmitFull)
    );
    for value in 0..QUEUE_DEPTH as u8 {
        for index in 0..3 {
            let f = n.take_transmit(i, &mut credit()).unwrap();
            let p = wire::ip_header(&f.as_bytes()[14..]).unwrap();
            assert_eq!(p.offset, index * 48);
            if index != 0 {
                assert!(p.data.iter().all(|b| *b == value));
            }
        }
    }
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
}

#[test]
fn identification_and_protocol_are_part_of_the_reassembly_key() {
    let p = loop_packet(&[1; 32]);
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    n.ingest(i, piece(&p, 0, 16, true, 1).as_bytes(), 0, &mut credit())
        .unwrap();
    buffered(
        n.ingest(i, piece(&p, 16, 40, false, 2).as_bytes(), 0, &mut credit()),
        24,
        Some(40),
        REASSEMBLY_MS,
    );
    let echo = wire::echo(8, 1, 1, &[1; 32]);
    let other = wire::ipv4(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, echo.as_bytes());
    buffered(
        n.ingest(
            i,
            piece(&other, 16, 40, false, 1).as_bytes(),
            0,
            &mut credit(),
        ),
        24,
        Some(40),
        REASSEMBLY_MS,
    );
    assert_eq!(n.receive_udp(s, &mut [0; 32]), Err(Error::WouldBlock));
    assert_eq!(
        n.ingest(i, piece(&p, 16, 40, false, 1).as_bytes(), 0, &mut credit()),
        Ok(Receive::Udp)
    );
}

fn small(n: u8, mtu: usize) -> InterfaceConfig {
    InterfaceConfig::ethernet(mac(n), ip(n), 24, mtu).unwrap()
}
#[test]
fn definite_header_deny_never_reserves_reassembly_but_prior_port_allow_defers() {
    let p = loop_packet(&[1; 32]);
    let f = piece(&p, 0, 16, true, 1);
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    n.set_filter(i, Policy::new(Action::Drop, Action::Allow))
        .unwrap();
    let mut b = Budget::new(f.len, 0, 1);
    assert_eq!(
        n.ingest(i, f.as_bytes(), 0, &mut b),
        Ok(Receive::Ignored(Ignore::Filtered))
    );
    assert_eq!(b.remaining().receive_bytes, 0);
    assert_eq!(n.reassembly_stats().accepted_fragments, 0);
    assert_eq!(n.filter_stats(i).unwrap().ingress_dropped, 1);
    let mut p = Policy::new(Action::Drop, Action::Allow);
    p.push(Rule {
        direction: Direction::Ingress,
        matcher: Matcher::Ipv4 {
            source: None,
            destination: None,
            protocol: Some(17),
            source_port: None,
            destination_port: Some(PortRange::new(7, 7).unwrap()),
        },
        action: Action::Allow,
    })
    .unwrap();
    p.push(Rule {
        direction: Direction::Ingress,
        matcher: Matcher::Any,
        action: Action::Drop,
    })
    .unwrap();
    n.set_filter(i, p).unwrap();
    buffered(
        n.ingest(i, f.as_bytes(), 0, &mut credit()),
        16,
        None,
        REASSEMBLY_MS,
    );
}
#[test]
fn odd_mtu_rounds_nonfinal_payload_down_to_eight_bytes_and_keeps_last_padding_zero() {
    for mtu in [69, 75, 127, 1499] {
        let mut n = network();
        let i = n.add_interface(small(1, mtu)).unwrap();
        let s = n.bind_udp(i, 7).unwrap();
        learned(&mut n, i, s);
        n.send_udp_fragmented(s, endpoint(2, 7), &[0xaa; UDP_BYTES], 0)
            .unwrap();
        let mut end = 0;
        let mut count = 0;
        while let Ok(f) = n.take_transmit(i, &mut credit()) {
            let bytes = &f.as_bytes()[14..];
            if wire::word(bytes, 6) & 0x2000 != 0 {
                assert_eq!((wire::word(bytes, 2) as usize - 20) % 8, 0);
            }
            let p = wire::ip_header(&f.as_bytes()[14..]).unwrap();
            assert_eq!(p.offset, end);
            assert!(p.data.len() + 20 <= mtu);
            if p.more {
                assert_eq!(p.data.len() % 8, 0);
            } else {
                assert!(f.as_bytes()[34 + p.data.len()..].iter().all(|b| *b == 0));
            }
            end += p.data.len();
            count += 1;
        }
        assert_eq!(end, MTU - 20);
        assert!(count >= 2);
    }
}
fn learned(n: &mut Network, i: InterfaceId, socket: SocketId) {
    assert!(matches!(
        n.send_udp(socket, endpoint(2, 7), b"", 0),
        Ok(SendOutcome::Resolving { .. })
    ));
    n.take_transmit(i, &mut credit()).unwrap();
    let reply = wire::arp_packet(2, mac(2), ip(2), mac(1), ip(1));
    assert_eq!(
        n.ingest(i, reply.as_bytes(), 0, &mut credit()),
        Ok(Receive::NeighborLearned)
    );
}
fn piece(packet: &Frame, start: usize, end: usize, more: bool, id: u16) -> Frame {
    let p = wire::ip(packet.as_bytes()).unwrap();
    let mut f = wire::ipv4(p.source, p.destination, p.protocol, &p.data[start..end]);
    f.bytes[4..6].copy_from_slice(&id.to_be_bytes());
    let bits = (start / 8) as u16 | if more { 0x2000 } else { 0 };
    f.bytes[6..8].copy_from_slice(&bits.to_be_bytes());
    fix_ip(&mut f);
    f
}
fn loop_packet(data: &[u8]) -> Frame {
    udp_frame(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 8, 7, data)
}
#[test]
fn full_receive_queue_rejects_completed_datagram_without_overwriting_or_retaining_assembly() {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    for value in 0..QUEUE_DEPTH as u8 {
        assert_eq!(
            n.ingest(i, loop_packet(&[value]).as_bytes(), 0, &mut credit()),
            Ok(Receive::Udp)
        );
    }
    let p = loop_packet(&[0x55; 32]);
    let first = piece(&p, 0, 16, true, 1);
    let last = piece(&p, 16, 40, false, 1);
    n.ingest(i, first.as_bytes(), 0, &mut credit()).unwrap();
    assert_eq!(
        n.ingest(i, last.as_bytes(), 0, &mut credit()),
        Err(Error::ReceiveFull)
    );
    assert_eq!(n.reassembly_stats().completed, 1);
    for value in 0..QUEUE_DEPTH as u8 {
        let mut output = [0];
        assert_eq!(n.receive_udp(s, &mut output).unwrap().bytes, 1);
        assert_eq!(output, [value]);
    }
    n.ingest(i, first.as_bytes(), 0, &mut credit()).unwrap();
    assert_eq!(
        n.ingest(i, last.as_bytes(), 0, &mut credit()),
        Ok(Receive::Udp)
    );
    let mut output = [0; 32];
    assert_eq!(n.receive_udp(s, &mut output).unwrap().bytes, 32);
    assert_eq!(output, [0x55; 32]);
}
fn buffered(result: Result<Receive, Error>, bytes: usize, total: Option<usize>, deadline: u64) {
    assert_eq!(
        result,
        Ok(Receive::FragmentBuffered(FragmentProgress {
            received_bytes: bytes,
            total_bytes: total,
            expires_at: deadline
        }))
    );
}

#[test]
fn minimum_mtu_maximum_udp_reassembles_reverse_order_and_charges_real_frames() {
    let mut a = network();
    let mut b = network();
    let ai = a.add_interface(small(1, 68)).unwrap();
    let bi = b.add_interface(small(2, 68)).unwrap();
    let sa = a.bind_udp(ai, 7).unwrap();
    let sb = b.bind_udp(bi, 7).unwrap();
    learned(&mut a, ai, sa);
    let data = core::array::from_fn::<_, UDP_BYTES, _>(|n| n as u8);
    assert_eq!(
        a.send_udp_fragmented(sa, endpoint(2, 7), &data, 1),
        Ok(SendOutcome::Queued { bytes: MTU })
    );
    let mut frames: [Option<Frame>; 31] = core::array::from_fn(|_| None);
    let mut bytes = 0;
    let mut tx = credit();
    for (n, entry) in frames.iter_mut().enumerate() {
        let frame = a.take_transmit(ai, &mut tx).unwrap();
        let e = wire::ethernet(frame.as_bytes()).unwrap();
        let p = wire::ip_header(e.data).unwrap();
        assert_eq!(p.offset, n * 48);
        assert_eq!(p.more, n != 30);
        assert!(p.data.len() + 20 <= 68);
        assert_eq!(wire::checksum(&e.data[..20]), 0);
        bytes += frame.len;
        *entry = Some(frame);
    }
    assert_eq!(a.take_transmit(ai, &mut tx).err(), Some(Error::WouldBlock));
    assert_eq!(1_000_000 - tx.remaining().transmit_bytes, bytes);
    assert_eq!(1000 - tx.remaining().packets, 31);
    let mut rx = Budget::new(bytes, 0, 31);
    for (n, frame) in frames.iter().rev().enumerate() {
        let result = b.ingest(bi, frame.as_ref().unwrap().as_bytes(), 1, &mut rx);
        if n == 30 {
            assert_eq!(result, Ok(Receive::Udp));
        } else {
            assert!(matches!(result, Ok(Receive::FragmentBuffered(_))));
        }
        if n != 30 {
            assert_eq!(
                b.receive_udp(sb, &mut [0; UDP_BYTES]),
                Err(Error::WouldBlock)
            );
        }
    }
    assert_eq!(rx.remaining().receive_bytes, 0);
    assert_eq!(rx.remaining().packets, 0);
    assert_eq!(
        b.receive_udp(sb, &mut [0; 4]),
        Err(Error::BufferTooSmall { needed: UDP_BYTES })
    );
    let mut output = [0; UDP_BYTES];
    assert_eq!(b.receive_udp(sb, &mut output).unwrap().bytes, UDP_BYTES);
    assert_eq!(output, data);
    assert_eq!(b.reassembly_stats().completed, 1);
    assert_eq!(b.filter_stats(bi).unwrap().ingress_allowed, 31);
    assert_eq!(a.filter_stats(ai).unwrap().egress_allowed, 32); // ARP + 31 pieces
}

#[test]
fn fragment_backpressure_rejection_and_credit_do_not_advance_or_dequeue_fifo() {
    let mut n = network();
    let i = n.add_interface(small(1, 68)).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    learned(&mut n, i, s);
    n.send_udp_fragmented(s, endpoint(2, 7), &[0x31; 100], 0)
        .unwrap();
    n.send_udp(s, endpoint(2, 7), b"after", 0).unwrap();
    let mut b = Budget::new(0, 82, 1);
    let before = n.stats(i).unwrap();
    let mut first = Frame::empty();
    assert_eq!(
        n.transmit_with(i, &mut b, |bytes| {
            first = Frame::from_bytes(bytes).unwrap();
            TransmitStatus::<u8>::Backpressured
        }),
        Ok(TransmitStatus::Backpressured)
    );
    assert_eq!(
        n.transmit_with(i, &mut b, |bytes| {
            assert_eq!(bytes, first.as_bytes());
            TransmitStatus::Rejected(5u8)
        }),
        Ok(TransmitStatus::Rejected(5))
    );
    assert_eq!(n.stats(i).unwrap(), before);
    assert_eq!(b.remaining().transmit_bytes, 82);
    assert_eq!(
        n.transmit_with::<()>(i, &mut Budget::new(0, 81, 1), |_| panic!("no admission")),
        Err(Error::BudgetExhausted)
    );
    assert_eq!(
        n.transmit_with::<()>(i, &mut Budget::new(0, 82, 0), |_| panic!("no packet")),
        Err(Error::BudgetExhausted)
    );
    assert_eq!(
        n.transmit_with::<()>(i, &mut b, |bytes| {
            assert_eq!(bytes, first.as_bytes());
            TransmitStatus::Accepted
        }),
        Ok(TransmitStatus::Accepted)
    );
    assert_eq!(b.remaining().packets, 0);
    assert_eq!(b.remaining().transmit_bytes, 0);
    for offset in [48, 96] {
        let f = n.take_transmit(i, &mut credit()).unwrap();
        assert_eq!(wire::ip_header(&f.as_bytes()[14..]).unwrap().offset, offset);
    }
    let f = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        wire::udp(&wire::ip(&f.as_bytes()[14..]).unwrap())
            .unwrap()
            .data,
        b"after"
    );
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
}

#[test]
fn overlap_duplicate_and_terminal_conflict_poison_the_tuple_until_absolute_deadline() {
    let p = loop_packet(&[0; 32]);
    for conflict in [
        piece(&p, 0, 16, true, 9),
        piece(&p, 8, 24, true, 9),
        piece(&p, 8, 16, false, 9),
    ] {
        let mut n = network();
        let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
        let s = n.bind_udp(i, 7).unwrap();
        let first = piece(&p, 0, 16, true, 9);
        buffered(
            n.ingest(i, first.as_bytes(), 0, &mut credit()),
            16,
            None,
            REASSEMBLY_MS,
        );
        assert_eq!(
            n.ingest(i, conflict.as_bytes(), 5, &mut credit()),
            Err(Error::Packet(PacketError::Fragment))
        );
        let rest = piece(&p, 16, 40, false, 9);
        assert_eq!(
            n.ingest(i, rest.as_bytes(), REASSEMBLY_MS - 1, &mut credit()),
            Err(Error::Packet(PacketError::Fragment))
        );
        assert_eq!(n.receive_udp(s, &mut [0; 32]), Err(Error::WouldBlock));
        assert_eq!(
            n.expire_fragments(REASSEMBLY_MS)
                .map(|report| report.expired),
            Ok(1)
        );
        n.ingest(i, first.as_bytes(), REASSEMBLY_MS, &mut credit())
            .unwrap();
        assert_eq!(
            n.ingest(i, rest.as_bytes(), REASSEMBLY_MS, &mut credit()),
            Ok(Receive::Udp)
        );
    }
}

#[test]
fn tail_first_holes_and_conflicting_last_length_never_deliver() {
    let p = loop_packet(&[0x2a; 32]);
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    let last = piece(&p, 32, 40, false, 4);
    buffered(
        n.ingest(i, last.as_bytes(), 0, &mut credit()),
        8,
        Some(40),
        REASSEMBLY_MS,
    );
    let first = piece(&p, 0, 16, true, 4);
    buffered(
        n.ingest(i, first.as_bytes(), 50, &mut credit()),
        24,
        Some(40),
        REASSEMBLY_MS,
    );
    assert_eq!(n.receive_udp(s, &mut [0; 32]), Err(Error::WouldBlock));
    let middle = piece(&p, 16, 32, true, 4);
    assert_eq!(
        n.ingest(i, middle.as_bytes(), 51, &mut credit()),
        Ok(Receive::Udp)
    );
    assert_eq!(n.receive_udp(s, &mut [0; 32]).unwrap().bytes, 32);
    n.ingest(i, last.as_bytes(), 52, &mut credit()).unwrap();
    let shorter = piece(&p, 16, 24, false, 4);
    assert_eq!(
        n.ingest(i, shorter.as_bytes(), 52, &mut credit()),
        Err(Error::Packet(PacketError::Fragment))
    );
    let beyond = piece(&p, 24, 40, true, 4);
    assert_eq!(
        n.ingest(i, beyond.as_bytes(), 52, &mut credit()),
        Err(Error::Packet(PacketError::Fragment))
    );
}

#[test]
fn capacity_never_evicts_live_tuples_and_time_is_not_refreshed_by_traffic() {
    let p = loop_packet(&[1; 32]);
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    for id in 0..REASSEMBLIES as u16 {
        let f = piece(&p, 0, 16, true, id);
        n.ingest(i, f.as_bytes(), 0, &mut credit()).unwrap();
    }
    let f = piece(&p, 0, 16, true, 20);
    assert_eq!(
        n.ingest(i, f.as_bytes(), 1, &mut credit()),
        Err(Error::ReassemblyFull)
    );
    let f = piece(&p, 16, 32, true, 0);
    buffered(
        n.ingest(i, f.as_bytes(), REASSEMBLY_MS - 1, &mut credit()),
        32,
        None,
        REASSEMBLY_MS,
    );
    let f = piece(&p, 32, 40, false, 0);
    buffered(
        n.ingest(i, f.as_bytes(), REASSEMBLY_MS, &mut credit()),
        8,
        Some(40),
        2 * REASSEMBLY_MS,
    );
    assert_eq!(n.receive_udp(s, &mut [0; 32]), Err(Error::WouldBlock));
    assert_eq!(n.reassembly_stats().expired, REASSEMBLIES as u64);
    assert_eq!(n.reassembly_stats().capacity_drops, 1);
    assert_eq!(
        n.expire_fragments(REASSEMBLY_MS - 1),
        Err(Error::ClockReversed)
    );
}

#[test]
fn fragment_budget_failure_cannot_create_or_expire_state_and_overflow_is_explicit() {
    let p = loop_packet(b"abcdefghijk");
    let f = piece(&p, 0, 8, true, 1);
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let before = n.reassembly_stats();
    assert_eq!(
        n.ingest(i, f.as_bytes(), 0, &mut Budget::new(f.len - 1, 0, 1)),
        Err(Error::BudgetExhausted)
    );
    assert_eq!(n.reassembly_stats(), before);
    n.ingest(i, f.as_bytes(), 0, &mut credit()).unwrap();
    assert_eq!(
        n.ingest(
            i,
            f.as_bytes(),
            REASSEMBLY_MS,
            &mut Budget::new(f.len, 0, 0)
        ),
        Err(Error::BudgetExhausted)
    );
    assert_eq!(n.reassembly_stats().expired, 0);
    assert_eq!(
        n.expire_fragments(REASSEMBLY_MS)
            .map(|report| report.expired),
        Ok(1)
    );
    assert_eq!(
        n.ingest(i, f.as_bytes(), u64::MAX, &mut credit()),
        Err(Error::TimeOverflow)
    );
    assert_eq!(n.reassembly_stats().accepted_fragments, 1);
}

#[test]
fn transport_checksum_and_complete_port_policy_are_mandatory_after_reassembly() {
    let p = loop_packet(&[7; 32]);
    for corrupt in [false, true] {
        let mut n = network();
        let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
        let s = n.bind_udp(i, 7).unwrap();
        let mut policy = Policy::new(Action::Drop, Action::Allow);
        policy
            .push(Rule {
                direction: Direction::Ingress,
                matcher: Matcher::Ipv4 {
                    source: None,
                    destination: None,
                    protocol: Some(17),
                    source_port: None,
                    destination_port: Some(PortRange::new(8, 8).unwrap()),
                },
                action: Action::Allow,
            })
            .unwrap();
        n.set_filter(i, policy).unwrap();
        let first = piece(&p, 0, 16, true, 5);
        let mut last = piece(&p, 16, 40, false, 5);
        if corrupt {
            last.bytes[20] ^= 1;
        }
        n.ingest(i, last.as_bytes(), 0, &mut credit()).unwrap();
        assert_eq!(n.filter_stats(i).unwrap().ingress_allowed, 0);
        let result = n.ingest(i, first.as_bytes(), 0, &mut credit());
        if corrupt {
            assert_eq!(result, Err(Error::Packet(PacketError::Checksum)));
        } else {
            assert_eq!(result, Ok(Receive::Ignored(Ignore::Filtered)));
            assert_eq!(n.filter_stats(i).unwrap().ingress_dropped, 2);
            assert_eq!(
                n.filter_stats(i).unwrap().ingress_drop_bytes,
                (first.len + last.len) as u64
            );
        }
        assert_eq!(n.receive_udp(s, &mut [0; 32]), Err(Error::WouldBlock));
    }
}

#[test]
fn mtu_and_link_destination_are_checked_before_allocating_reassembly() {
    let mut n = network();
    let i = n.add_interface(small(2, 68)).unwrap();
    let p = udp_frame(ip(1), ip(2), 8, 7, &[0; 100]);
    let f = piece(&p, 0, 56, true, 1);
    let f = wire::wrap_ethernet(f, mac(1), mac(2));
    assert_eq!(
        n.ingest(i, f.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::Oversize))
    );
    let f = wire::wrap_ethernet(piece(&p, 0, 48, true, 1), mac(1), mac(3));
    assert_eq!(
        n.ingest(i, f.as_bytes(), 0, &mut credit()),
        Ok(Receive::Ignored(Ignore::NotForUs))
    );
    assert_eq!(n.reassembly_stats().accepted_fragments, 0);
}

#[test]
fn full_tuple_and_ethernet_source_bind_each_record() {
    let mut n = network();
    let i = n.add_interface(small(2, 68)).unwrap();
    let j = n.add_interface(small(3, 68)).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    let p = udp_frame(ip(1), ip(2), 8, 7, &[0x55; 32]);
    let first = wire::wrap_ethernet(piece(&p, 0, 16, true, 10), mac(1), mac(2));
    n.ingest(i, first.as_bytes(), 0, &mut credit()).unwrap();
    let other = udp_frame(ip(4), ip(2), 8, 7, &[0x55; 32]);
    let f = wire::wrap_ethernet(piece(&other, 16, 40, false, 10), mac(4), mac(2));
    buffered(
        n.ingest(i, f.as_bytes(), 0, &mut credit()),
        24,
        Some(40),
        REASSEMBLY_MS,
    );
    let other = udp_frame(ip(1), ip(3), 8, 7, &[0x55; 32]);
    let f = wire::wrap_ethernet(piece(&other, 16, 40, false, 10), mac(1), mac(3));
    buffered(
        n.ingest(j, f.as_bytes(), 0, &mut credit()),
        24,
        Some(40),
        REASSEMBLY_MS,
    );
    assert_eq!(n.receive_udp(s, &mut [0; 32]), Err(Error::WouldBlock));
    let bad = wire::wrap_ethernet(piece(&p, 16, 40, false, 10), mac(4), mac(2));
    assert_eq!(
        n.ingest(i, bad.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::Fragment))
    );
    assert_eq!(n.receive_udp(s, &mut [0; 32]), Err(Error::WouldBlock));
}

#[test]
fn ingress_retirement_on_policy_link_socket_and_interface_changes_is_explicit() {
    let p = loop_packet(&[1; 32]);
    for operation in 0..4 {
        let mut n = network();
        let mut i = n.add_interface(InterfaceConfig::loopback()).unwrap();
        let mut s = n.bind_udp(i, 7).unwrap();
        n.ingest(i, piece(&p, 0, 16, true, 4).as_bytes(), 0, &mut credit())
            .unwrap();
        match operation {
            0 => {
                n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
                    .unwrap();
            }
            1 => {
                n.set_link(i, false).unwrap();
                n.set_link(i, true).unwrap();
            }
            2 => {
                n.close_udp(s).unwrap();
                s = n.bind_udp(i, 7).unwrap();
            }
            _ => {
                n.remove_interface(i).unwrap();
                i = n.add_interface(InterfaceConfig::loopback()).unwrap();
                s = n.bind_udp(i, 7).unwrap();
            }
        }
        buffered(
            n.ingest(i, piece(&p, 16, 40, false, 4).as_bytes(), 0, &mut credit()),
            24,
            Some(40),
            REASSEMBLY_MS,
        );
        assert_eq!(n.receive_udp(s, &mut [0; 32]), Err(Error::WouldBlock));
        assert_eq!(n.reassembly_stats().discarded, 1);
    }
}

#[test]
fn partially_emitted_udp_is_revoked_by_original_payload_and_other_fifo_survives() {
    let mut n = network();
    let i = n.add_interface(small(1, 68)).unwrap();
    let s = n.bind_udp(i, 7).unwrap();
    learned(&mut n, i, s);
    n.send_udp_fragmented(s, endpoint(2, 7), &[3; 100], 0)
        .unwrap();
    n.send_udp(s, endpoint(2, 7), b"survivor", 0).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    let mut inspected = 0;
    assert_eq!(
        n.purge_udp_transmit(s, |p| {
            inspected += 1;
            p.len() == 100 && p == [3; 100]
        }),
        Ok(1)
    );
    assert_eq!(inspected, 2);
    assert_eq!(n.stats(i).unwrap().tx_discarded, 2);
    let f = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        wire::udp(&wire::ip(&f.as_bytes()[14..]).unwrap())
            .unwrap()
            .data,
        b"survivor"
    );
}

#[test]
fn egress_policy_and_close_retire_every_remaining_fragment_at_original_ports() {
    for close in [false, true] {
        let mut n = network();
        let i = n.add_interface(small(1, 68)).unwrap();
        let s = n.bind_udp(i, 7).unwrap();
        learned(&mut n, i, s);
        n.send_udp_fragmented(s, endpoint(2, 7), &[3; 100], 0)
            .unwrap();
        n.take_transmit(i, &mut credit()).unwrap();
        if close {
            n.close_udp(s).unwrap();
        } else {
            let mut p = Policy::new(Action::Allow, Action::Allow);
            p.push(Rule {
                direction: Direction::Egress,
                matcher: Matcher::Ipv4 {
                    source: None,
                    destination: None,
                    protocol: Some(17),
                    source_port: None,
                    destination_port: Some(PortRange::new(7, 7).unwrap()),
                },
                action: Action::Drop,
            })
            .unwrap();
            assert_eq!(n.set_filter(i, p), Ok(1));
            assert_eq!(n.filter_stats(i).unwrap().egress_dropped, 2);
            assert_eq!(n.filter_stats(i).unwrap().egress_drop_bytes, 82 + 60);
        }
        assert_eq!(n.stats(i).unwrap().tx_discarded, 2);
        assert_eq!(
            n.take_transmit(i, &mut credit()).err(),
            Some(Error::WouldBlock)
        );
    }
}

#[test]
fn non_atomic_ids_are_unique_across_networks_and_exhaustion_never_wraps() {
    let ids = AtomicU64::new(u16::MAX as u64);
    assert_eq!(super::super::fragment::identifier(&ids), Ok(u16::MAX));
    assert_eq!(
        super::super::fragment::identifier(&ids),
        Err(Error::IdentityExhausted)
    );
    let exhausted = AtomicU64::new(u64::MAX);
    assert_eq!(
        super::super::fragment::identifier(&exhausted),
        Err(Error::IdentityExhausted)
    );
    let mut previous = None;
    for _ in 0..3 {
        let mut n = network();
        let i = n.add_interface(small(1, 68)).unwrap();
        let s = n.bind_udp(i, 7).unwrap();
        learned(&mut n, i, s);
        n.send_udp_fragmented(s, endpoint(2, 7), &[1; 100], 0)
            .unwrap();
        let first = n.take_transmit(i, &mut credit()).unwrap();
        let id = wire::word(first.as_bytes(), 18);
        assert!(previous.is_none_or(|p| id > p));
        previous = Some(id);
    }
}

#[test]
fn malformed_fragment_shape_bounds_and_traffic_conflicts_are_rejected() {
    let p = loop_packet(&[1; 32]);
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    for flags in [0x8000u16, 0x6000, 0x4001, 0x3fff, 0x2000] {
        let mut f = piece(&p, 0, 9, true, 1);
        f.bytes[6..8].copy_from_slice(&flags.to_be_bytes());
        fix_ip(&mut f);
        assert_eq!(
            n.ingest(i, f.as_bytes(), 0, &mut credit()),
            Err(Error::Packet(PacketError::Fragment))
        );
    }
    let mut empty = piece(&p, 0, 0, true, 1);
    fix_ip(&mut empty);
    assert_eq!(
        n.ingest(i, empty.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::Fragment))
    );
    n.ingest(i, piece(&p, 0, 16, true, 1).as_bytes(), 0, &mut credit())
        .unwrap();
    let mut last = piece(&p, 16, 40, false, 1);
    last.bytes[1] = 3;
    fix_ip(&mut last);
    assert_eq!(
        n.ingest(i, last.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::Fragment))
    );
}
