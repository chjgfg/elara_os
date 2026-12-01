use super::*;
use crate::network::icmp;

fn local() -> (Network, InterfaceId, SocketId) {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let s = n.bind_udp(i, 1000).unwrap();
    (n, i, s)
}
fn queue(n: &mut Network, s: SocketId, byte: u8, now: u64) {
    assert!(matches!(
        n.send_udp(
            s,
            Endpoint {
                address: Ipv4::LOOPBACK,
                port: 9
            },
            &[byte; 13],
            now
        ),
        Ok(SendOutcome::Queued { .. })
    ));
}
fn accept(n: &mut Network, i: InterfaceId, now: u64) -> (Frame, TransmitTracking) {
    let mut frame = Frame::empty();
    let result = n
        .transmit_recorded_with::<()>(i, &mut credit(), now, |bytes| {
            frame = Frame::from_bytes(bytes).unwrap();
            TransmitStatus::Accepted
        })
        .unwrap();
    match result {
        RecordedTransmit::Accepted(tracking) => (frame, tracking),
        other => panic!("expected accepted handoff: {other:?}"),
    }
}
fn recorded(tracking: TransmitTracking) -> SentPacket {
    assert!(matches!(tracking, TransmitTracking::Recorded(_)));
    match tracking {
        TransmitTracking::Recorded(p) => p,
        other => panic!("expected retained packet: {other:?}"),
    }
}
fn error(n: &mut Network, i: InterfaceId, packet: &Frame, now: u64) {
    let data = icmp::packet(
        IcmpErrorKind::DestinationUnreachable {
            code: 3,
            next_hop_mtu: 0,
        },
        packet.as_bytes(),
    );
    let local = n.config(i).unwrap().address;
    let frame = wire::ipv4(local, local, 1, data.as_bytes());
    assert_eq!(
        n.ingest(i, frame.as_bytes(), now, &mut credit()),
        Ok(Receive::IcmpError)
    );
}
#[test]
fn accepted_backend_handoff_is_required_and_exactly_once() {
    let (mut n, i, s) = local();
    queue(&mut n, s, 7, 0);
    let mut called = 0;
    let mut short = Budget::new(0, 40, 1);
    assert_eq!(
        n.transmit_recorded_with::<()>(i, &mut short, 0, |_| {
            called += 1;
            TransmitStatus::Accepted
        }),
        Err(Error::BudgetExhausted)
    );
    assert_eq!(called, 0);
    let mut budget = credit();
    let before = budget.remaining();
    assert_eq!(
        n.transmit_recorded_with::<()>(i, &mut budget, 0, |_| TransmitStatus::Backpressured),
        Ok(RecordedTransmit::Backpressured)
    );
    assert_eq!(
        n.transmit_recorded_with(i, &mut budget, 0, |_| TransmitStatus::Rejected(19)),
        Ok(RecordedTransmit::Rejected(19))
    );
    assert_eq!(n.sent_stats().recorded, 0);
    assert_eq!(budget.remaining(), before);
    let (frame, tracking) = accept(&mut n, i, 1);
    let p = recorded(tracking);
    assert_eq!(p.origin, SentOrigin::Udp(s));
    assert_eq!(p.quote.as_bytes(), &frame.as_bytes()[..28]);
    assert_eq!((p.accepted_at, p.expires_at), (1, 1 + SENT_PACKET_MS));
    assert_eq!(n.sent_stats().recorded, 1);
    error(&mut n, i, &frame, 2);
    assert_eq!(
        n.receive_icmp_notification(i).unwrap().association,
        IcmpAssociation::Candidate(p)
    );
    assert_eq!(
        n.transmit_recorded_with::<()>(i, &mut credit(), 2, |_| panic!("empty callback")),
        Err(Error::WouldBlock)
    );
    assert_eq!(n.sent_stats().recorded, 1);
}
#[test]
fn receive_association_is_frozen_before_later_transmit() {
    let (mut n, i, s) = local();
    queue(&mut n, s, 1, 0);
    let original = udp_frame(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1000, 9, &[1; 13]);
    error(&mut n, i, &original, 0);
    accept(&mut n, i, 0);
    assert_eq!(
        n.receive_icmp_notification(i).unwrap().association,
        IcmpAssociation::Unmatched(AssociationMiss::NoRetainedPacket)
    );
    error(&mut n, i, &original, 1);
    assert!(matches!(
        n.receive_icmp_notification(i).unwrap().association,
        IcmpAssociation::Candidate(_)
    ));
}
#[test]
fn capacity_rejects_before_backend_and_retains_fifo_budget_and_live_ids() {
    let (mut n, i, s) = local();
    let mut first = None;
    for k in 0..SENT_PACKETS {
        queue(&mut n, s, k as u8, 0);
        let (_, tracking) = accept(&mut n, i, 0);
        let p = recorded(tracking);
        if first.is_none() {
            first = Some(p);
        }
    }
    let first = first.unwrap();
    queue(&mut n, s, 99, 0);
    let mut called = 0;
    let mut budget = credit();
    let before = budget.remaining();
    assert_eq!(
        n.transmit_recorded_with::<()>(i, &mut budget, 0, |_| {
            called += 1;
            TransmitStatus::Accepted
        }),
        Err(Error::SentHistoryFull)
    );
    assert_eq!(called, 0);
    assert_eq!(budget.remaining(), before);
    assert_eq!(n.sent_packet(first.id, 0), Ok(first));
    n.forget_sent_packet(first.id).unwrap();
    assert_eq!(n.sent_packet(first.id, 0), Err(Error::StaleSentPacket));
    let (frame, tracking) = accept(&mut n, i, 0);
    let p = recorded(tracking);
    assert_ne!(p.id, first.id);
    assert_eq!(&frame.as_bytes()[28..], &[99; 13]);
    assert_eq!(n.sent_stats().recorded, (SENT_PACKETS + 1) as u64);
}
#[test]
fn immutable_quote_fields_and_all_transport_prefix_bytes_are_required() {
    let (mut n, i, s) = local();
    queue(&mut n, s, 6, 0);
    let (frame, tracking) = accept(&mut n, i, 0);
    let p = recorded(tracking);
    for at in [2, 4, 6, 9, 19, 20, 21, 22, 23, 24, 25, 26, 27] {
        let mut changed = frame.clone();
        changed.bytes[at] ^= if at == 6 { 0x20 } else { 1 };
        fix_ip(&mut changed);
        error(&mut n, i, &changed, 0);
        assert_eq!(
            n.receive_icmp_notification(i).unwrap().association,
            IcmpAssociation::Unmatched(AssociationMiss::NoRetainedPacket),
            "field {at}"
        );
    }
    let mut routed = frame;
    routed.bytes[1] = 0xbb;
    routed.bytes[8] = 0;
    fix_ip(&mut routed);
    error(&mut n, i, &routed, 0);
    assert_eq!(
        n.receive_icmp_notification(i).unwrap().association,
        IcmpAssociation::Candidate(p)
    );
}
#[test]
fn duplicate_keys_are_ambiguous_and_never_apply_path_or_tcp_changes() {
    let (mut n, i, s) = local();
    queue(&mut n, s, 8, 0);
    let (frame, a) = accept(&mut n, i, 0);
    let a = recorded(a);
    queue(&mut n, s, 8, 0);
    let (_, b) = accept(&mut n, i, 0);
    let b = recorded(b);
    assert_ne!(a.id, b.id);
    let config = n.config(i).unwrap();
    error(&mut n, i, &frame, 0);
    assert_eq!(
        n.receive_icmp_notification(i).unwrap().association,
        IcmpAssociation::Ambiguous { candidates: 2 }
    );
    assert_eq!(n.config(i).unwrap(), config);
    n.forget_sent_packet(a.id).unwrap();
    error(&mut n, i, &frame, 0);
    assert_eq!(
        n.receive_icmp_notification(i).unwrap().association,
        IcmpAssociation::Candidate(b)
    );
}
#[test]
fn absolute_expiry_and_clock_reversal_cannot_revive_history() {
    let (mut n, i, s) = local();
    queue(&mut n, s, 9, 0);
    let (frame, tracking) = accept(&mut n, i, 0);
    let p = recorded(tracking);
    error(&mut n, i, &frame, SENT_PACKET_MS - 1);
    assert_eq!(
        n.receive_icmp_notification(i).unwrap().association,
        IcmpAssociation::Candidate(p)
    );
    error(&mut n, i, &frame, SENT_PACKET_MS);
    assert_eq!(
        n.receive_icmp_notification(i).unwrap().association,
        IcmpAssociation::Unmatched(AssociationMiss::NoRetainedPacket)
    );
    assert_eq!(
        n.sent_packet(p.id, SENT_PACKET_MS),
        Err(Error::StaleSentPacket)
    );
    assert_eq!(n.sent_stats().expired, 1);
    queue(&mut n, s, 10, SENT_PACKET_MS);
    assert_eq!(
        n.transmit_recorded_with::<()>(i, &mut credit(), 0, |_| panic!("reversed callback")),
        Err(Error::ClockReversed)
    );
    let (_, tracking) = accept(&mut n, i, SENT_PACKET_MS);
    assert_ne!(recorded(tracking).id, p.id);
}
#[test]
fn raw_handoff_invalidates_potentially_confused_retained_candidates() {
    let (mut n, i, s) = local();
    queue(&mut n, s, 1, 0);
    let (frame, tracking) = accept(&mut n, i, 0);
    let p = recorded(tracking);
    error(&mut n, i, &frame, 0);
    queue(&mut n, s, 2, 0);
    assert_eq!(
        n.transmit_with::<()>(i, &mut credit(), |_| TransmitStatus::Backpressured),
        Ok(TransmitStatus::Backpressured)
    );
    assert_eq!(n.sent_packet(p.id, 0), Ok(p));
    n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(n.sent_packet(p.id, 0), Err(Error::StaleSentPacket));
    assert_eq!(
        n.receive_icmp_notification(i).unwrap().association,
        IcmpAssociation::Unmatched(AssociationMiss::UntrackedEgress)
    );
    assert_eq!(n.sent_stats().untracked_invalidated, 1);
}
#[test]
fn close_policy_down_and_remove_revoke_original_ownership() {
    for operation in 0..4 {
        let (mut n, i, s) = local();
        queue(&mut n, s, 1, 0);
        let (frame, tracking) = accept(&mut n, i, 0);
        let p = recorded(tracking);
        error(&mut n, i, &frame, 0);
        match operation {
            0 => {
                n.close_udp(s).unwrap();
                let fresh = n.bind_udp(i, 1000).unwrap();
                assert_ne!(s, fresh);
            }
            1 => {
                n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
                    .unwrap();
            }
            2 => {
                n.set_link(i, false).unwrap();
                n.set_link(i, true).unwrap();
            }
            _ => {
                n.remove_interface(i).unwrap();
                assert_ne!(n.add_interface(InterfaceConfig::loopback()).unwrap(), i);
            }
        }
        assert_eq!(n.sent_packet(p.id, 0), Err(Error::StaleSentPacket));
        assert_eq!(n.sent_stats().revoked, 1);
        if operation != 3 {
            assert_eq!(n.receive_icmp_notification(i), Err(Error::WouldBlock));
        }
    }
}
#[test]
fn foreign_packet_ids_cannot_inspect_forget_or_advance_another_history() {
    let (mut a, ai, asocket) = local();
    queue(&mut a, asocket, 1, 0);
    let (_, tracking) = accept(&mut a, ai, 0);
    let foreign = recorded(tracking);
    let (mut b, bi, bsocket) = local();
    queue(&mut b, bsocket, 2, 0);
    let (_, tracking) = accept(&mut b, bi, 0);
    let own = recorded(tracking);
    assert_eq!(
        b.sent_packet(foreign.id, u64::MAX),
        Err(Error::StaleSentPacket)
    );
    assert_eq!(
        b.forget_sent_packet(foreign.id),
        Err(Error::StaleSentPacket)
    );
    assert_eq!(b.sent_packet(own.id, 0), Ok(own));
}
#[test]
fn overflow_never_calls_backend_consumes_queue_or_creates_record() {
    let (mut n, i, s) = local();
    queue(&mut n, s, 1, u64::MAX);
    let mut called = 0;
    assert_eq!(
        n.transmit_recorded_with::<()>(i, &mut credit(), u64::MAX, |_| {
            called += 1;
            TransmitStatus::Accepted
        }),
        Err(Error::TimeOverflow)
    );
    assert_eq!(called, 0);
    assert_eq!(n.sent_stats().recorded, 0);
    assert_eq!(
        n.take_transmit(i, &mut credit()).unwrap().as_bytes()[28..],
        [1; 13]
    );
}

#[test]
fn only_first_fragment_uses_history_even_when_all_slots_are_live() {
    let mut n = network();
    let i = n
        .add_interface(InterfaceConfig::ethernet(mac(1), ip(1), 24, 68).unwrap())
        .unwrap();
    let s = n.bind_udp(i, 1000).unwrap();
    for byte in 0..SENT_PACKETS - 1 {
        n.send_udp(s, endpoint(1, 9), &[byte as u8], 0).unwrap();
        recorded(accept(&mut n, i, 0).1);
    }
    let mut payload = [7; 100];
    // Noninitial bytes deliberately resemble the live UDP source port.
    payload[40..42].copy_from_slice(&1000u16.to_be_bytes());
    payload[88..90].copy_from_slice(&1000u16.to_be_bytes());
    n.send_udp_fragmented(s, endpoint(1, 9), &payload, 0)
        .unwrap();
    let (first, tracking) = accept(&mut n, i, 0);
    let p = recorded(tracking);
    assert_eq!(p.quote.as_bytes(), &first.as_bytes()[14..42]);
    assert_eq!(wire::word(p.quote.as_bytes(), 6), 0x2000);
    for expected_offset in [48, 96] {
        let mut f = Frame::empty();
        let result = n.transmit_recorded_with::<()>(i, &mut credit(), 0, |bytes| {
            f = Frame::from_bytes(bytes).unwrap();
            TransmitStatus::Accepted
        });
        assert_eq!(
            result,
            Ok(RecordedTransmit::Accepted(TransmitTracking::Exempt(
                TrackingExemption::NonInitialFragment
            )))
        );
        assert_eq!(
            wire::ip_header(&f.as_bytes()[14..]).unwrap().offset,
            expected_offset
        );
    }
    assert_eq!(n.sent_stats().recorded, SENT_PACKETS as u64);
    assert_eq!(n.sent_packet(p.id, 0), Ok(p));
}

#[test]
fn arp_and_error_are_exempt_but_echo_retains_original_identity() {
    let (mut n, i, _) = local();
    n.send_echo(i, Ipv4::LOOPBACK, 321, 654, b"echo", 0)
        .unwrap();
    let (f, tracking) = accept(&mut n, i, 0);
    let p = recorded(tracking);
    assert_eq!(
        p.origin,
        SentOrigin::Echo {
            kind: 8,
            identifier: 321,
            sequence: 654
        }
    );
    error(&mut n, i, &f, 0);
    assert_eq!(
        n.receive_icmp_notification(i).unwrap().association,
        IcmpAssociation::Candidate(p)
    );
    let closed = udp_frame(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 2000, 9999, b"closed");
    assert!(matches!(
        n.ingest(i, closed.as_bytes(), 0, &mut credit()),
        Ok(Receive::ErrorReply { .. })
    ));
    assert_eq!(
        accept(&mut n, i, 0).1,
        TransmitTracking::Exempt(TrackingExemption::IcmpError)
    );
    let e = n.add_interface(config(1)).unwrap();
    let s = n.bind_udp(e, 7).unwrap();
    assert!(matches!(
        n.send_udp(s, endpoint(2, 9), b"resolve", 0),
        Ok(SendOutcome::Resolving { .. })
    ));
    assert_eq!(
        accept(&mut n, e, 0).1,
        TransmitTracking::Exempt(TrackingExemption::NotIpv4)
    );
    assert_eq!(n.sent_stats().recorded, 1);
}

#[test]
fn interface_and_origin_revocation_preserve_other_notifications_in_fifo() {
    let (mut n, a, sa) = local();
    let mut other_config = InterfaceConfig::loopback();
    other_config.address = Ipv4([127, 0, 0, 2]);
    let b = n.add_interface(other_config).unwrap();
    let sb = n.bind_udp(b, 1000).unwrap();
    let second = n.bind_udp(a, 1001).unwrap();
    queue(&mut n, sa, 1, 0);
    let (fa, ta) = accept(&mut n, a, 0);
    let pa = recorded(ta);
    assert!(matches!(
        n.send_udp(
            sb,
            Endpoint {
                address: other_config.address,
                port: 9
            },
            &[2; 13],
            0
        ),
        Ok(SendOutcome::Queued { .. })
    ));
    let (fb, tb) = accept(&mut n, b, 0);
    let pb = recorded(tb);
    queue(&mut n, second, 3, 0);
    let (fc, tc) = accept(&mut n, a, 0);
    let pc = recorded(tc);
    error(&mut n, b, &fb, 0);
    error(&mut n, a, &fa, 0);
    error(&mut n, a, &fc, 0);
    error(&mut n, b, &fb, 0);
    n.close_udp(sa).unwrap();
    assert_eq!(n.icmp_stats().notifications_revoked, 1);
    assert_eq!(n.sent_packet(pa.id, 0), Err(Error::StaleSentPacket));
    assert_eq!(
        n.receive_icmp_notification(a).unwrap().association,
        IcmpAssociation::Candidate(pc)
    );
    assert_eq!(n.receive_icmp_notification(a), Err(Error::WouldBlock));
    assert_eq!(
        n.receive_icmp_notification(b).unwrap().association,
        IcmpAssociation::Candidate(pb)
    );
    n.set_link(a, false).unwrap();
    assert_eq!(n.sent_packet(pb.id, 0), Ok(pb));
    assert_eq!(
        n.receive_icmp_notification(b).unwrap().association,
        IcmpAssociation::Candidate(pb)
    );
    assert_eq!(n.receive_icmp_notification(b), Err(Error::WouldBlock));
}

#[test]
fn tcp_flow_revocation_preserves_sibling_and_udp_ambiguous_notifications() {
    let (mut n, i, socket) = local();
    let lease = n.tcp_open(i, 0).unwrap();
    for remote in [53000u16, 53001] {
        let mut tcp = [0; 20];
        tcp[..2].copy_from_slice(&80u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&remote.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 2;
        tcp[14..16].copy_from_slice(&128u16.to_be_bytes());
        let mut pseudo = [0; 32];
        pseudo[..4].copy_from_slice(&Ipv4::LOOPBACK.0);
        pseudo[4..8].copy_from_slice(&Ipv4::LOOPBACK.0);
        pseudo[9] = 6;
        pseudo[11] = 20;
        pseudo[12..].copy_from_slice(&tcp);
        tcp[16..18].copy_from_slice(&wire::checksum(&pseudo).to_be_bytes());
        let frame = wire::ipv4(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 6, &tcp);
        for _ in 0..2 {
            n.tcp_send(lease, frame.clone(), 0).unwrap();
            recorded(accept(&mut n, i, 0).1);
        }
        error(&mut n, i, &frame, 0);
    }
    let mut udp = Frame::empty();
    for _ in 0..2 {
        queue(&mut n, socket, 7, 0);
        udp = accept(&mut n, i, 0).0;
    }
    error(&mut n, i, &udp, 0);
    n.tcp_purge_flow(
        lease,
        80,
        Endpoint {
            address: Ipv4::LOOPBACK,
            port: 53000,
        },
    )
    .unwrap();
    assert_eq!(
        n.icmp_stats().notifications_revoked,
        1,
        "only this flow's ambiguity is revoked"
    );
    for (protocol, remote) in [(6, 53001), (17, 9)] {
        let notice = n.receive_icmp_notification(i).unwrap();
        assert_eq!(
            notice.association,
            IcmpAssociation::Ambiguous { candidates: 2 }
        );
        assert_eq!(notice.error.quote.protocol(), protocol);
        assert_eq!(wire::word(notice.error.quote.transport_prefix(), 2), remote);
    }
    assert_eq!(n.receive_icmp_notification(i), Err(Error::WouldBlock));
}

#[test]
fn malformed_short_budget_and_notification_full_cannot_replace_live_candidates() {
    let (mut n, i, s) = local();
    queue(&mut n, s, 1, 0);
    let (frame, tracking) = accept(&mut n, i, 0);
    let p = recorded(tracking);
    let data = icmp::packet(
        IcmpErrorKind::DestinationUnreachable {
            code: 3,
            next_hop_mtu: 0,
        },
        frame.as_bytes(),
    );
    let f = wire::ipv4(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, data.as_bytes());
    for len in 0..f.len {
        assert!(n.ingest(i, &f.as_bytes()[..len], 0, &mut credit()).is_err());
        assert_eq!(n.receive_icmp_notification(i), Err(Error::WouldBlock));
    }
    assert_eq!(
        n.ingest(i, f.as_bytes(), 0, &mut Budget::new(0, 0, 0)),
        Err(Error::BudgetExhausted)
    );
    assert_eq!(n.receive_icmp_notification(i), Err(Error::WouldBlock));
    for _ in 0..QUEUE_DEPTH {
        error(&mut n, i, &frame, 0);
    }
    assert_eq!(
        n.ingest(i, f.as_bytes(), 0, &mut credit()),
        Err(Error::ReceiveFull)
    );
    assert_eq!(n.sent_packet(p.id, 0), Ok(p));
    for _ in 0..QUEUE_DEPTH {
        assert_eq!(
            n.receive_icmp_notification(i).unwrap().association,
            IcmpAssociation::Candidate(p)
        );
    }
    assert_eq!(n.receive_icmp_notification(i), Err(Error::WouldBlock));
    // Explicit retirement also invalidates an already queued candidate.
    error(&mut n, i, &frame, 0);
    n.forget_sent_packet(p.id).unwrap();
    assert_eq!(
        n.receive_icmp_notification(i).unwrap().association,
        IcmpAssociation::Unmatched(AssociationMiss::ExplicitlyForgotten)
    );
}
