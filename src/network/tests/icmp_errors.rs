use super::*;
use crate::network::icmp;

fn local() -> (Network, InterfaceId) {
    let mut n = network();
    let id = n.add_interface(InterfaceConfig::loopback()).unwrap();
    (n, id)
}
fn request() -> Frame {
    udp_frame(
        Ipv4::LOOPBACK,
        Ipv4::LOOPBACK,
        1000,
        9,
        b"binary\0quote\xff",
    )
}
fn error_frame(kind: IcmpErrorKind, quoted: &Frame) -> Frame {
    let error = icmp::packet(kind, quoted.as_bytes());
    wire::ipv4(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, error.as_bytes())
}
fn unreachable() -> IcmpErrorKind {
    IcmpErrorKind::DestinationUnreachable {
        code: 3,
        next_hop_mtu: 0,
    }
}
fn piece(original: &Frame, start: usize, end: usize, more: bool, id: u16) -> Frame {
    let mut f = wire::ipv4(
        Ipv4::LOOPBACK,
        Ipv4::LOOPBACK,
        original.bytes[9],
        &original.bytes[20 + start..20 + end],
    );
    f.bytes[4..6].copy_from_slice(&id.to_be_bytes());
    f.bytes[6..8]
        .copy_from_slice(&((start / 8) as u16 | if more { 0x2000 } else { 0 }).to_be_bytes());
    fix_ip(&mut f);
    f
}
fn reply(result: Result<Receive, Error>) -> ErrorReply {
    match result.unwrap() {
        Receive::ErrorReply { reply, .. } => reply,
        other => panic!("expected explicit reply: {other:?}"),
    }
}
#[test]
fn closed_udp_generates_exact_original_quote_and_unverified_notification() {
    let (mut n, i) = local();
    let p = request();
    assert_eq!(
        reply(n.ingest(i, p.as_bytes(), 0, &mut credit())),
        ErrorReply::Queued { bytes: 56 }
    );
    let f = n.take_transmit(i, &mut credit()).unwrap();
    let ip = wire::ip(f.as_bytes()).unwrap();
    assert_eq!(
        (ip.protocol, ip.data.len(), ip.data[0], ip.data[1]),
        (1, 36, 3, 3)
    );
    assert_eq!(wire::checksum(ip.data), 0);
    assert_eq!(&ip.data[8..], &p.as_bytes()[..28]);
    assert_eq!(
        n.ingest(i, f.as_bytes(), 0, &mut credit()),
        Ok(Receive::IcmpError)
    );
    let e = n.receive_icmp_error(i).unwrap();
    assert_eq!((e.reporter, e.kind), (Ipv4::LOOPBACK, unreachable()));
    assert_eq!(e.quote.as_bytes(), &p.as_bytes()[..28]);
    assert_eq!(
        (e.quote.source(), e.quote.destination(), e.quote.protocol()),
        (Ipv4::LOOPBACK, Ipv4::LOOPBACK, 17)
    );
    assert_eq!(e.quote.transport_prefix(), &p.as_bytes()[20..28]);
    assert_eq!(n.receive_icmp_error(i), Err(Error::WouldBlock));
    assert_eq!(n.icmp_stats().notifications, 1);
}
#[test]
fn unknown_protocol_generates_protocol_unreachable_not_fake_delivery() {
    let (mut n, i) = local();
    let p = wire::ipv4(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 99, &[0x5a; 16]);
    assert_eq!(
        n.ingest(i, p.as_bytes(), 0, &mut credit()),
        Ok(Receive::ErrorReply {
            reason: Ignore::UnsupportedProtocol,
            reply: ErrorReply::Queued { bytes: 56 }
        })
    );
    let f = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(&f.as_bytes()[20..22], &[3, 2]);
}
#[test]
fn notifications_parse_supported_codes_and_mtu_without_changing_configuration() {
    let (mut n, i) = local();
    let p = request();
    let original = n.config(i).unwrap();
    for kind in [
        unreachable(),
        IcmpErrorKind::DestinationUnreachable {
            code: 4,
            next_hop_mtu: 1280,
        },
        IcmpErrorKind::TimeExceeded { reassembly: false },
        IcmpErrorKind::TimeExceeded { reassembly: true },
        IcmpErrorKind::ParameterProblem {
            code: 0,
            pointer: 17,
        },
    ] {
        let f = error_frame(kind, &p);
        assert_eq!(
            n.ingest(i, f.as_bytes(), 0, &mut credit()),
            Ok(Receive::IcmpError)
        );
        assert_eq!(n.receive_icmp_error(i).unwrap().kind, kind);
        assert_eq!(n.config(i).unwrap(), original);
        assert_eq!(
            n.take_transmit(i, &mut credit()).err(),
            Some(Error::WouldBlock)
        );
    }
}
#[test]
fn malformed_or_nonlocal_quotes_cannot_publish_notifications() {
    let (mut n, i) = local();
    let p = request();
    for edit in 0..7 {
        let mut quoted = p.clone();
        match edit {
            0 => quoted.bytes[0] = 0x46,
            1 => quoted.bytes[2..4].copy_from_slice(&27u16.to_be_bytes()),
            2 => quoted.bytes[10] ^= 1,
            3 => quoted.bytes[15] = 2,
            4 => quoted.bytes[6..8].copy_from_slice(&1u16.to_be_bytes()),
            5 => quoted.bytes[16] = 224,
            _ => {
                quoted.bytes[9] = 1;
                quoted.bytes[20] = 3;
            }
        }
        if edit != 2 {
            fix_ip(&mut quoted);
        }
        let f = error_frame(unreachable(), &quoted);
        assert_eq!(
            n.ingest(i, f.as_bytes(), 0, &mut credit()),
            Err(Error::Packet(PacketError::Icmp)),
            "quote edit {edit}"
        );
        assert_eq!(n.receive_icmp_error(i), Err(Error::WouldBlock));
    }
    let mut zero_ttl = p;
    zero_ttl.bytes[8] = 0;
    fix_ip(&mut zero_ttl);
    let f = error_frame(IcmpErrorKind::TimeExceeded { reassembly: false }, &zero_ttl);
    assert_eq!(
        n.ingest(i, f.as_bytes(), 0, &mut credit()),
        Ok(Receive::IcmpError)
    );
}
#[test]
fn error_checksum_code_and_minimum_quote_are_required() {
    let (mut n, i) = local();
    let p = request();
    let mut f = error_frame(unreachable(), &p);
    f.bytes[55] ^= 1;
    assert_eq!(
        n.ingest(i, f.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::Checksum))
    );
    for (kind, code) in [(3, 16), (11, 2), (12, 3)] {
        let mut icmp = icmp::packet(unreachable(), p.as_bytes());
        icmp.bytes[0] = kind;
        icmp.bytes[1] = code;
        icmp.bytes[2..4].fill(0);
        let check = wire::checksum(icmp.as_bytes());
        icmp.bytes[2..4].copy_from_slice(&check.to_be_bytes());
        let f = wire::ipv4(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, icmp.as_bytes());
        assert_eq!(
            n.ingest(i, f.as_bytes(), 0, &mut credit()),
            Err(Error::Packet(PacketError::Icmp))
        );
    }
    let short = wire::echo(3, 0, 0, &[0; 27]);
    let f = wire::ipv4(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1, short.as_bytes());
    assert_eq!(
        n.ingest(i, f.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::Truncated))
    );
    assert_eq!(n.icmp_stats().notifications, 0);
}
#[test]
fn invalid_udp_checksum_never_causes_an_error_reply() {
    let (mut n, i) = local();
    let mut p = request();
    p.bytes[28] ^= 1;
    assert_eq!(
        n.ingest(i, p.as_bytes(), 0, &mut credit()),
        Err(Error::Packet(PacketError::Checksum))
    );
    assert_eq!(n.icmp_stats().error_attempts, 0);
}
#[test]
fn error_replies_obey_ingress_and_egress_filter_before_arp() {
    let mut n = network();
    let i = n.add_interface(config(2)).unwrap();
    let p = wire::wrap_ethernet(udp_frame(ip(1), ip(2), 1000, 9, b"filter"), mac(1), mac(2));
    n.set_filter(i, Policy::new(Action::Drop, Action::Allow))
        .unwrap();
    assert_eq!(
        n.ingest(i, p.as_bytes(), 0, &mut credit()),
        Ok(Receive::Ignored(Ignore::Filtered))
    );
    assert_eq!(n.icmp_stats().error_attempts, 0);
    n.set_filter(i, Policy::new(Action::Allow, Action::Drop))
        .unwrap();
    assert_eq!(
        reply(n.ingest(i, p.as_bytes(), 0, &mut credit())),
        ErrorReply::Failed(Error::Filtered)
    );
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    assert_eq!(n.filter_stats(i).unwrap().blocked_sends, 1);
}
#[test]
fn full_transmit_queue_preserves_existing_fifo_and_defers_error() {
    let (mut n, i) = local();
    for value in 0..QUEUE_DEPTH {
        n.send_echo(i, Ipv4::LOOPBACK, value as u16, 0, b"old", 0)
            .unwrap();
    }
    let result = reply(n.ingest(i, request().as_bytes(), 0, &mut credit()));
    let ErrorReply::Deferred {
        id,
        retry_at: 1,
        expires_at: ERROR_DEADLINE_MS,
    } = result
    else {
        panic!("{result:?}")
    };
    for value in 0..QUEUE_DEPTH {
        let f = n.take_transmit(i, &mut credit()).unwrap();
        assert_eq!(wire::word(f.as_bytes(), 24), value as u16);
    }
    assert_eq!(n.poll_icmp_errors(1, 1).unwrap().completed, 1);
    assert_eq!(
        n.take_deferred_error(id),
        Ok(DeferredErrorCompletion::Queued { bytes: 56 })
    );
    assert_eq!(n.icmp_stats().deferred_queued, 1);
}
#[test]
fn error_rate_limit_is_global_survives_interface_recreation_and_refills_exactly() {
    let (mut n, i) = local();
    let p = request();
    for _ in 0..ERROR_BURST {
        assert_eq!(
            reply(n.ingest(i, p.as_bytes(), 0, &mut credit())),
            ErrorReply::Queued { bytes: 56 }
        );
        n.take_transmit(i, &mut credit()).unwrap();
    }
    n.remove_interface(i).unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    assert_eq!(
        reply(n.ingest(i, p.as_bytes(), 249, &mut credit())),
        ErrorReply::RateLimited { retry_after_ms: 1 }
    );
    assert_eq!(
        reply(n.ingest(i, p.as_bytes(), 250, &mut credit())),
        ErrorReply::Queued { bytes: 56 }
    );
    assert_eq!(
        reply(n.ingest(i, p.as_bytes(), 250, &mut credit())),
        ErrorReply::RateLimited {
            retry_after_ms: 250
        }
    );
    assert_eq!(n.icmp_stats().rate_limited, 2);
}
#[test]
fn expiry_quotes_original_first_fragment_header_and_exact_eight_bytes() {
    let (mut n, i) = local();
    let p = request();
    let first = piece(&p, 0, 8, true, 0x1234);
    n.ingest(i, first.as_bytes(), 0, &mut credit()).unwrap();
    assert_eq!(n.expire_fragments(REASSEMBLY_MS - 1).unwrap().expired, 0);
    let report = n.expire_fragments(REASSEMBLY_MS).unwrap();
    assert_eq!(report.expired, 1);
    assert_eq!(
        report.entries[0],
        FragmentExpiry::Removed {
            interface: i,
            reply: ErrorReply::Queued { bytes: 56 }
        }
    );
    let f = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(&f.as_bytes()[20..22], &[11, 1]);
    assert_eq!(&f.as_bytes()[28..], &first.as_bytes()[..28]);
    assert_eq!(n.expire_fragments(REASSEMBLY_MS).unwrap().expired, 0);
}
#[test]
fn no_first_poisoned_and_icmp_error_assemblies_expire_without_recursive_reply() {
    for case in 0..3 {
        let (mut n, i) = local();
        let p = if case == 2 {
            error_frame(unreachable(), &request())
        } else {
            request()
        };
        let first = piece(
            &p,
            if case == 0 { 8 } else { 0 },
            if case == 0 { 16 } else { 8 },
            true,
            55,
        );
        n.ingest(i, first.as_bytes(), 0, &mut credit()).unwrap();
        if case == 1 {
            assert_eq!(
                n.ingest(i, first.as_bytes(), 0, &mut credit()),
                Err(Error::Packet(PacketError::Fragment))
            );
        }
        let report = n.expire_fragments(REASSEMBLY_MS).unwrap();
        let reason = match case {
            0 => ErrorSuppression::NoFirstFragment,
            1 => ErrorSuppression::PoisonedAssembly,
            _ => ErrorSuppression::IcmpError,
        };
        assert_eq!(
            report.entries[0],
            FragmentExpiry::Removed {
                interface: i,
                reply: ErrorReply::Suppressed(reason)
            }
        );
        assert_eq!(
            n.take_transmit(i, &mut credit()).err(),
            Some(Error::WouldBlock)
        );
    }
}
#[test]
fn reassembled_closed_udp_quotes_original_first_header_not_canonical_header() {
    let (mut n, i) = local();
    let p = request();
    let first = piece(&p, 0, 8, true, 99);
    let last = piece(&p, 8, p.len - 20, false, 99);
    n.ingest(i, last.as_bytes(), 0, &mut credit()).unwrap();
    assert_eq!(
        reply(n.ingest(i, first.as_bytes(), 0, &mut credit())),
        ErrorReply::Queued { bytes: 56 }
    );
    let f = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(&f.as_bytes()[28..], &first.as_bytes()[..28]);
}
#[test]
fn exhausted_receive_budget_cannot_expire_or_generate_frames() {
    let (mut n, i) = local();
    let first = piece(&request(), 0, 8, true, 1);
    n.ingest(i, first.as_bytes(), 0, &mut credit()).unwrap();
    assert_eq!(
        n.ingest(i, &[], REASSEMBLY_MS, &mut Budget::new(0, 0, 0)),
        Err(Error::BudgetExhausted)
    );
    assert_eq!(
        (n.reassembly_stats().expired, n.icmp_stats().error_attempts),
        (0, 0)
    );
    assert_eq!(
        n.ingest(i, &[], REASSEMBLY_MS, &mut credit()),
        Err(Error::Packet(PacketError::Truncated))
    );
    assert_eq!(
        (n.reassembly_stats().expired, n.icmp_stats().queued),
        (1, 1)
    );
}
#[test]
fn error_output_budget_and_backend_rejection_preserve_the_same_frame() {
    let (mut n, i) = local();
    n.ingest(i, request().as_bytes(), 0, &mut credit()).unwrap();
    let mut blocked = Budget::new(0, 55, 1);
    assert_eq!(
        n.take_transmit(i, &mut blocked).err(),
        Some(Error::BudgetExhausted)
    );
    let mut budget = credit();
    let before = budget.remaining();
    assert_eq!(
        n.transmit_with(i, &mut budget, |_| TransmitStatus::Rejected(7)),
        Ok(TransmitStatus::Rejected(7))
    );
    assert_eq!(budget.remaining(), before);
    assert_eq!(n.stats(i).unwrap().tx_frames, 0);
    assert_eq!(n.take_transmit(i, &mut budget).unwrap().len, 56);
    assert_eq!(
        budget.remaining().transmit_bytes,
        before.transmit_bytes - 56
    );
}
#[test]
fn missing_route_and_neighbor_resolution_are_explicit_best_effort_outcomes() {
    let mut n = network();
    let i = n.add_interface(config(2)).unwrap();
    for source in [Ipv4([11, 0, 0, 1]), ip(1)] {
        let p = wire::wrap_ethernet(udp_frame(source, ip(2), 1000, 9, b"route"), mac(1), mac(2));
        let result = reply(n.ingest(i, p.as_bytes(), 0, &mut credit()));
        if source == ip(1) {
            let ErrorReply::Deferred {
                id,
                retry_at: 1000,
                expires_at: ERROR_DEADLINE_MS,
            } = result
            else {
                panic!("{result:?}")
            };
            assert_eq!(
                n.deferred_error_status(id),
                Ok(DeferredErrorStatus::Pending {
                    reason: ErrorWait::Neighbor {
                        next_hop: ip(1),
                        probes_sent: 1
                    },
                    retry_at: 1000,
                    expires_at: ERROR_DEADLINE_MS,
                })
            );
        } else {
            assert_eq!(result, ErrorReply::Failed(Error::NoRoute));
        }
    }
    let arp = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(wire::word(arp.as_bytes(), 12), 0x0806);
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
}
#[test]
fn notification_fifo_capacity_revocation_and_identity_are_enforced() {
    let (mut n, i) = local();
    for k in 0..QUEUE_DEPTH {
        let f = error_frame(
            IcmpErrorKind::ParameterProblem {
                code: 0,
                pointer: k as u8,
            },
            &request(),
        );
        assert_eq!(
            n.ingest(i, f.as_bytes(), 0, &mut credit()),
            Ok(Receive::IcmpError)
        );
    }
    let f = error_frame(unreachable(), &request());
    assert_eq!(
        n.ingest(i, f.as_bytes(), 0, &mut credit()),
        Err(Error::ReceiveFull)
    );
    for k in 0..QUEUE_DEPTH {
        assert_eq!(
            n.receive_icmp_error(i).unwrap().kind,
            IcmpErrorKind::ParameterProblem {
                code: 0,
                pointer: k as u8
            }
        );
    }
    n.ingest(i, f.as_bytes(), 0, &mut credit()).unwrap();
    n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
        .unwrap();
    assert_eq!(n.receive_icmp_error(i), Err(Error::WouldBlock));
    n.ingest(i, f.as_bytes(), 0, &mut credit()).unwrap();
    n.set_link(i, false).unwrap();
    n.set_link(i, true).unwrap();
    assert_eq!(n.receive_icmp_error(i), Err(Error::WouldBlock));
    let (mut foreign, _) = local();
    assert_eq!(foreign.receive_icmp_error(i), Err(Error::StaleInterface));
    n.ingest(i, f.as_bytes(), 0, &mut credit()).unwrap();
    n.remove_interface(i).unwrap();
    assert_eq!(n.receive_icmp_error(i), Err(Error::StaleInterface));
    assert_eq!(
        (
            n.icmp_stats().notification_overflow,
            n.icmp_stats().notifications_revoked
        ),
        (1, 3)
    );
}
#[test]
fn suppressed_errors_do_not_consume_tokens_and_relative_limit_handles_max_time() {
    let mut limiter = icmp::Limiter::new();
    for _ in 0..ERROR_BURST {
        assert_eq!(limiter.admit(u64::MAX), Ok(()));
    }
    assert!(matches!(limiter.admit(u64::MAX), Err(1..=ERROR_REFILL_MS)));
    let (mut n, i) = local();
    let mut p = wire::ipv4(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 99, &[0; 7]);
    assert_eq!(
        reply(n.ingest(i, p.as_bytes(), 0, &mut credit())),
        ErrorReply::Suppressed(ErrorSuppression::ShortQuote)
    );
    p = wire::ipv4(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 99, &[0; 8]);
    for _ in 0..ERROR_BURST {
        assert_eq!(
            reply(n.ingest(i, p.as_bytes(), 0, &mut credit())),
            ErrorReply::Queued { bytes: 56 }
        );
        n.take_transmit(i, &mut credit()).unwrap();
    }
    n.expire_fragments(10).unwrap();
    assert_eq!(n.expire_fragments(9), Err(Error::ClockReversed));
}
