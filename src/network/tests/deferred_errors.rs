use super::*;
use crate::network::DeferredErrorCompletion as Completion;

fn incoming(source: u8, destination: u8, value: u8) -> Frame {
    wire::wrap_ethernet(
        udp_frame(ip(source), ip(destination), 1000, 9, &[value; 13]),
        mac(source),
        mac(destination),
    )
}
fn deferred(n: &mut Network, i: InterfaceId, packet: &Frame, now: u64) -> DeferredErrorId {
    let result = n.ingest(i, packet.as_bytes(), now, &mut credit()).unwrap();
    match result {
        Receive::ErrorReply {
            reply: ErrorReply::Deferred { id, expires_at, .. },
            ..
        } => {
            assert_eq!(expires_at, now + ERROR_DEADLINE_MS);
            id
        }
        other => panic!("expected owned deferred error: {other:?}"),
    }
}
fn ethernet() -> (Network, InterfaceId) {
    let mut n = network();
    let i = n.add_interface(config(2)).unwrap();
    (n, i)
}
fn pending_at(n: &Network, id: DeferredErrorId) -> (ErrorWait, u64, u64) {
    let status = n.deferred_error_status(id).unwrap();
    assert!(matches!(status, DeferredErrorStatus::Pending { .. }));
    match status {
        DeferredErrorStatus::Pending {
            reason,
            retry_at,
            expires_at,
        } => (reason, retry_at, expires_at),
        other => panic!("expected pending: {other:?}"),
    }
}
fn fill(n: &mut Network, i: InterfaceId, now: u64) {
    for k in 0..QUEUE_DEPTH {
        n.send_echo(i, Ipv4::LOOPBACK, k as u16, 0, b"original", now)
            .unwrap();
    }
}
fn drain(n: &mut Network, i: InterfaceId) {
    while n.take_transmit(i, &mut credit()).is_ok() {}
}
fn loopback() -> (Network, InterfaceId, Frame) {
    let mut n = network();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let packet = udp_frame(Ipv4::LOOPBACK, Ipv4::LOOPBACK, 1000, 9, b"owned\0quote");
    (n, i, packet)
}
#[test]
fn arp_learning_wakes_owned_quote_before_retry_and_transfers_exactly_once() {
    let (mut n, i) = ethernet();
    let mut p = incoming(1, 2, 0xa5);
    let quote = p.as_bytes()[14..42].to_vec();
    let ticket = deferred(&mut n, i, &p, 0);
    p.bytes.fill(0);
    assert_eq!(
        pending_at(&n, ticket),
        (
            ErrorWait::Neighbor {
                next_hop: ip(1),
                probes_sent: 1
            },
            1000,
            5000
        )
    );
    assert_eq!(n.take_deferred_error(ticket), Err(Error::WouldBlock));
    assert_eq!(n.poll_icmp_errors(0, 8).unwrap().attempted, 0);
    let mut peer = network();
    let pi = peer.add_interface(config(1)).unwrap();
    let arp = n.take_transmit(i, &mut credit()).unwrap();
    peer.ingest(pi, arp.as_bytes(), 0, &mut credit()).unwrap();
    let response = peer.take_transmit(pi, &mut credit()).unwrap();
    assert_eq!(
        n.ingest(i, response.as_bytes(), 1, &mut credit()),
        Ok(Receive::NeighborLearned)
    );
    assert_eq!(n.poll_icmp_errors(1, 0).unwrap().attempted, 0);
    assert_eq!(
        n.poll_icmp_errors(1, 1).unwrap(),
        ErrorPollReport {
            attempted: 1,
            expired: 0,
            completed: 1
        }
    );
    assert_eq!(
        n.cancel_deferred_error(ticket),
        Ok(Completion::Queued { bytes: 56 })
    );
    assert_eq!(
        n.take_deferred_error(ticket),
        Ok(Completion::Queued { bytes: 56 })
    );
    assert_eq!(
        n.deferred_error_status(ticket),
        Err(Error::StaleDeferredError)
    );
    assert_eq!(n.poll_icmp_errors(1, usize::MAX).unwrap().attempted, 0);
    let frame = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(&frame.as_bytes()[42..70], quote.as_slice());
    assert_eq!(wire::checksum(&frame.as_bytes()[34..]), 0);
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    assert_eq!(
        (
            n.icmp_stats().deferred,
            n.icmp_stats().retry_attempts,
            n.icmp_stats().deferred_queued
        ),
        (1, 1, 1)
    );
}
#[test]
fn backpressured_quote_keeps_deadline_and_real_ethernet_budget_backend_gate() {
    let (mut n, i) = ethernet();
    let p = incoming(1, 2, 7);
    let ticket = deferred(&mut n, i, &p, 0);
    n.take_transmit(i, &mut credit()).unwrap();
    let arp = wire::arp_packet(2, mac(1), ip(1), mac(2), ip(2));
    n.ingest(i, arp.as_bytes(), 1, &mut credit()).unwrap();
    assert_eq!(n.poll_icmp_errors(1, 1).unwrap().completed, 1);
    let mut short = Budget::new(0, 69, 1);
    let before = short.remaining();
    assert_eq!(
        n.take_transmit(i, &mut short).err(),
        Some(Error::BudgetExhausted)
    );
    assert_eq!(short.remaining(), before);
    let mut exact = Budget::new(0, 70, 1);
    assert_eq!(
        n.transmit_with(i, &mut exact, |_| TransmitStatus::Rejected(19)),
        Ok(TransmitStatus::Rejected(19))
    );
    assert_eq!(exact.remaining().transmit_bytes, 70);
    assert_eq!(
        n.transmit_with::<()>(i, &mut exact, |_| TransmitStatus::Backpressured),
        Ok(TransmitStatus::Backpressured)
    );
    assert_eq!(exact.remaining().transmit_bytes, 70);
    assert_eq!(
        n.take_deferred_error(ticket),
        Ok(Completion::Queued { bytes: 56 })
    );
    assert_eq!(n.take_transmit(i, &mut exact).unwrap().as_bytes().len(), 70);
    assert_eq!(exact.remaining(), Budget::new(0, 0, 0).remaining());
}
#[test]
fn capacity_preserves_all_tickets_and_completed_metadata_until_taken() {
    let (mut n, i, p) = loopback();
    fill(&mut n, i, 0);
    let ids = core::array::from_fn::<_, DEFERRED_ERRORS, _>(|k| {
        deferred(&mut n, i, &p, (k * 250) as u64)
    });
    let before = n.deferred_errors();
    let result = n.ingest(i, p.as_bytes(), 1000, &mut credit()).unwrap();
    assert_eq!(
        result,
        Receive::ErrorReply {
            reason: Ignore::UnboundPort,
            reply: ErrorReply::Failed(Error::DeferredErrorFull)
        }
    );
    assert_eq!(n.deferred_errors(), before);
    for id in ids {
        assert_eq!(n.cancel_deferred_error(id), Ok(Completion::Cancelled));
    }
    assert_eq!(
        n.ingest(i, p.as_bytes(), 1250, &mut credit()).unwrap(),
        result
    );
    assert_eq!(n.take_deferred_error(ids[0]), Ok(Completion::Cancelled));
    let fresh = deferred(&mut n, i, &p, 1500);
    assert_ne!(fresh, ids[0]);
    assert_eq!(
        n.cancel_deferred_error(ids[0]),
        Err(Error::StaleDeferredError)
    );
    assert!(matches!(n.deferred_errors()[0],DeferredErrorEntry::Occupied{id,..} if id==fresh));
}
#[test]
fn foreign_ids_and_stale_slots_cannot_query_cancel_or_take_ownership() {
    let (mut n, i, p) = loopback();
    fill(&mut n, i, 0);
    let id = deferred(&mut n, i, &p, 0);
    let (mut other, oi, op) = loopback();
    fill(&mut other, oi, 0);
    let own = deferred(&mut other, oi, &op, 0);
    assert_eq!(
        other.deferred_error_status(id),
        Err(Error::StaleDeferredError)
    );
    assert_eq!(
        other.cancel_deferred_error(id),
        Err(Error::StaleDeferredError)
    );
    assert_eq!(
        other.take_deferred_error(id),
        Err(Error::StaleDeferredError)
    );
    assert!(matches!(
        other.deferred_error_status(own),
        Ok(DeferredErrorStatus::Pending { .. })
    ));
    assert_eq!(n.cancel_deferred_error(id), Ok(Completion::Cancelled));
    assert_eq!(n.cancel_deferred_error(id), Ok(Completion::Cancelled));
    assert_eq!(n.icmp_stats().deferred_cancelled, 1);
    assert_eq!(n.take_deferred_error(id), Ok(Completion::Cancelled));
    assert_eq!(n.take_deferred_error(id), Err(Error::StaleDeferredError));
}
#[test]
fn policy_down_and_remove_revoke_only_original_interface_and_never_revive() {
    for reason in [
        ErrorRevocation::PolicyChanged,
        ErrorRevocation::LinkDown,
        ErrorRevocation::InterfaceRemoved,
    ] {
        let (mut n, i) = ethernet();
        let j = n.add_interface(config(3)).unwrap();
        let old = deferred(&mut n, i, &incoming(1, 2, 2), 0);
        let peer = deferred(&mut n, j, &incoming(4, 3, 3), 0);
        match reason {
            ErrorRevocation::Ipv4Reconfigured => {
                unreachable!("DHCP reconfiguration is exercised by its dedicated tests")
            }
            ErrorRevocation::PolicyChanged => {
                n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
                    .unwrap();
            }
            ErrorRevocation::LinkDown => {
                n.set_link(i, false).unwrap();
                n.set_link(i, true).unwrap();
            }
            ErrorRevocation::InterfaceRemoved => {
                n.remove_interface(i).unwrap();
                assert_ne!(n.add_interface(config(2)).unwrap(), i);
            }
        }
        assert_eq!(n.take_deferred_error(old), Ok(Completion::Revoked(reason)));
        assert!(matches!(
            n.deferred_error_status(peer),
            Ok(DeferredErrorStatus::Pending { .. })
        ));
        assert_eq!(n.icmp_stats().deferred_revoked, 1);
        assert_eq!(n.poll_icmp_errors(0, 4).unwrap().attempted, 0);
    }
}
#[test]
fn zero_work_scans_all_absolute_deadlines_and_never_sends_expired_payloads() {
    let (mut n, i, p) = loopback();
    fill(&mut n, i, 0);
    let ids = core::array::from_fn::<_, DEFERRED_ERRORS, _>(|_| deferred(&mut n, i, &p, 0));
    drain(&mut n, i);
    assert_eq!(
        n.poll_icmp_errors(ERROR_DEADLINE_MS, 0),
        Ok(ErrorPollReport {
            attempted: 0,
            expired: 4,
            completed: 0
        })
    );
    for id in ids {
        assert_eq!(n.take_deferred_error(id), Ok(Completion::Expired));
    }
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    assert_eq!(n.poll_icmp_errors(ERROR_DEADLINE_MS, 4).unwrap().expired, 0);
    assert_eq!(n.icmp_stats().deferred_expired, 4);
}
#[test]
fn one_work_round_robin_cannot_starve_other_tickets_or_bypass_shared_limiter() {
    let (mut n, i, p) = loopback();
    fill(&mut n, i, 0);
    let ids = core::array::from_fn::<_, DEFERRED_ERRORS, _>(|_| deferred(&mut n, i, &p, 0));
    drain(&mut n, i);
    for id in ids {
        assert_eq!(n.poll_icmp_errors(1, 1).unwrap().attempted, 1);
        assert_eq!(pending_at(&n, id), (ErrorWait::RateLimit, 250, 5000));
    }
    for (k, id) in ids.into_iter().enumerate() {
        assert_eq!(
            n.poll_icmp_errors((k as u64 + 1) * 250, 1)
                .unwrap()
                .completed,
            1
        );
        assert_eq!(
            n.take_deferred_error(id),
            Ok(Completion::Queued { bytes: 56 })
        );
    }
    assert_eq!(n.icmp_stats().retry_attempts, 8);
    assert_eq!(n.icmp_stats().deferred_queued, 4);
}
#[test]
fn repeated_backpressure_and_rate_wait_never_extend_original_deadline() {
    let (mut n, i, p) = loopback();
    fill(&mut n, i, 0);
    let id = deferred(&mut n, i, &p, 0);
    for now in [1, 2, 3, 250, 1000, 4999] {
        n.poll_icmp_errors(now, 4).unwrap();
        assert_eq!(pending_at(&n, id).2, 5000);
    }
    assert_eq!(n.poll_icmp_errors(5000, 4).unwrap().expired, 1);
    assert_eq!(n.take_deferred_error(id), Ok(Completion::Expired));
    for k in 0..QUEUE_DEPTH {
        let f = n.take_transmit(i, &mut credit()).unwrap();
        assert_eq!(wire::word(f.as_bytes(), 24), k as u16);
    }
}
#[test]
fn arp_probes_use_original_neighbor_deadline_and_complete_with_timeout() {
    let (mut n, i) = ethernet();
    let id = deferred(&mut n, i, &incoming(1, 2, 8), 0);
    for (now, probes) in [(0, 1), (1000, 2), (2000, 3)] {
        if now != 0 {
            assert_eq!(n.poll_icmp_errors(now, 4).unwrap().attempted, 1);
        }
        assert_eq!(
            pending_at(&n, id),
            (
                ErrorWait::Neighbor {
                    next_hop: ip(1),
                    probes_sent: probes
                },
                now + 1000,
                5000
            )
        );
        assert_eq!(
            wire::word(n.take_transmit(i, &mut credit()).unwrap().as_bytes(), 12),
            0x806
        );
        assert_eq!(n.poll_icmp_errors(now, 4).unwrap().attempted, 0);
    }
    assert_eq!(n.poll_icmp_errors(3000, 4).unwrap().completed, 1);
    assert_eq!(
        n.take_deferred_error(id),
        Ok(Completion::Failed(Error::NeighborTimeout))
    );
    assert_eq!(n.icmp_stats().deferred_failed, 1);
}
#[test]
fn route_removed_while_waiting_is_rechecked_before_any_retry_arp() {
    let (mut n, i) = ethernet();
    let route = Route {
        interface: i,
        network: Ipv4([11, 0, 0, 0]),
        prefix: 8,
        gateway: Some(ip(1)),
        metric: 0,
    };
    n.add_route(route).unwrap();
    let p = wire::wrap_ethernet(
        udp_frame(Ipv4([11, 0, 0, 1]), ip(2), 1000, 9, b"route-owned"),
        mac(1),
        mac(2),
    );
    let id = deferred(&mut n, i, &p, 0);
    drain(&mut n, i);
    n.remove_route(route).unwrap();
    assert_eq!(n.poll_icmp_errors(1000, 1).unwrap().completed, 1);
    assert_eq!(
        n.take_deferred_error(id),
        Ok(Completion::Failed(Error::NoRoute))
    );
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
}
#[test]
fn full_neighbor_table_waits_then_recovers_without_extending_error_deadline() {
    let (mut n, i) = ethernet();
    for v in 3..3 + NEIGHBORS as u8 {
        n.send_echo(i, ip(v), 0, 0, b"pending", 0).unwrap();
        drain(&mut n, i);
    }
    let id = deferred(&mut n, i, &incoming(1, 2, 10), 0);
    assert_eq!(pending_at(&n, id), (ErrorWait::NeighborTable, 1, 5000));
    assert_eq!(n.poll_icmp_errors(3000, 1).unwrap().attempted, 1);
    assert_eq!(
        pending_at(&n, id),
        (
            ErrorWait::Neighbor {
                next_hop: ip(1),
                probes_sent: 1
            },
            4000,
            5000
        )
    );
    drain(&mut n, i);
    n.ingest(
        i,
        wire::arp_packet(2, mac(1), ip(1), mac(2), ip(2)).as_bytes(),
        3001,
        &mut credit(),
    )
    .unwrap();
    assert_eq!(n.poll_icmp_errors(3001, 1).unwrap().completed, 1);
    assert_eq!(
        n.take_deferred_error(id),
        Ok(Completion::Queued { bytes: 56 })
    );
}
#[test]
fn clock_reversal_and_overflow_never_create_a_hidden_pending_record() {
    let (mut n, i, p) = loopback();
    fill(&mut n, i, u64::MAX);
    assert_eq!(
        n.ingest(i, p.as_bytes(), u64::MAX, &mut credit()),
        Ok(Receive::ErrorReply {
            reason: Ignore::UnboundPort,
            reply: ErrorReply::Failed(Error::TimeOverflow)
        })
    );
    assert_eq!(
        n.deferred_errors(),
        [DeferredErrorEntry::Vacant; DEFERRED_ERRORS]
    );
    assert_eq!(
        n.poll_icmp_errors(u64::MAX - 1, 4),
        Err(Error::ClockReversed)
    );
    assert_eq!(
        n.poll_icmp_errors(u64::MAX, 4),
        Ok(ErrorPollReport::default())
    );
    for k in 0..QUEUE_DEPTH {
        assert_eq!(
            wire::word(n.take_transmit(i, &mut credit()).unwrap().as_bytes(), 24),
            k as u16
        );
    }
}
#[test]
fn initial_rate_limit_retains_no_payload_or_hidden_ticket() {
    let (mut n, i, p) = loopback();
    for _ in 0..ERROR_BURST {
        n.ingest(i, p.as_bytes(), 0, &mut credit()).unwrap();
        drain(&mut n, i);
    }
    assert_eq!(
        n.ingest(i, p.as_bytes(), 0, &mut credit()),
        Ok(Receive::ErrorReply {
            reason: Ignore::UnboundPort,
            reply: ErrorReply::RateLimited {
                retry_after_ms: 250
            }
        })
    );
    assert_eq!(
        n.deferred_errors(),
        [DeferredErrorEntry::Vacant; DEFERRED_ERRORS]
    );
    assert_eq!(n.poll_icmp_errors(250, 4).unwrap().attempted, 0);
}
#[test]
fn one_work_rotates_past_repeatedly_backpressured_head() {
    let (mut n, i, p) = loopback();
    fill(&mut n, i, 0);
    let ids = core::array::from_fn::<_, DEFERRED_ERRORS, _>(|_| deferred(&mut n, i, &p, 0));
    for (k, id) in ids.into_iter().enumerate() {
        let now = (k as u64 + 1) * 250;
        assert_eq!(n.poll_icmp_errors(now, 1).unwrap().attempted, 1);
        assert_eq!(
            pending_at(&n, id),
            (ErrorWait::TransmitQueue, now + 1, 5000)
        );
    }
}
#[test]
fn receive_credit_failure_cannot_publish_a_deferred_ticket_or_probe() {
    let (mut n, i) = ethernet();
    let p = incoming(1, 2, 9);
    let mut budget = Budget::new(p.as_bytes().len() - 1, 9999, 1);
    let before = budget.remaining();
    assert_eq!(
        n.ingest(i, p.as_bytes(), 0, &mut budget),
        Err(Error::BudgetExhausted)
    );
    assert_eq!(budget.remaining(), before);
    assert_eq!(
        n.deferred_errors(),
        [DeferredErrorEntry::Vacant; DEFERRED_ERRORS]
    );
    assert_eq!(n.icmp_stats().error_attempts, 0);
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
}
#[test]
fn implicit_fragment_expiry_tickets_are_discoverable_even_when_ingress_is_rejected() {
    let (mut n, i) = ethernet();
    let original = udp_frame(ip(1), ip(2), 1000, 9, b"fragment quote");
    let mut first = wire::ipv4(ip(1), ip(2), 17, &original.as_bytes()[20..28]);
    first.bytes[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    fix_ip(&mut first);
    let frame = wire::wrap_ethernet(first, mac(1), mac(2));
    assert!(matches!(
        n.ingest(i, frame.as_bytes(), 0, &mut credit()),
        Ok(Receive::FragmentBuffered(_))
    ));
    assert_eq!(
        n.ingest(i, &[], REASSEMBLY_MS, &mut credit()),
        Err(Error::Packet(PacketError::Truncated))
    );
    let snapshot = n.deferred_errors();
    let DeferredErrorEntry::Occupied {
        id,
        interface,
        status,
    } = snapshot[0]
    else {
        panic!("missing implicit expiry ticket")
    };
    assert_eq!(interface, i);
    assert_eq!(
        status,
        DeferredErrorStatus::Pending {
            reason: ErrorWait::Neighbor {
                next_hop: ip(1),
                probes_sent: 1
            },
            retry_at: REASSEMBLY_MS + ARP_RETRY_MS,
            expires_at: REASSEMBLY_MS + ERROR_DEADLINE_MS,
        }
    );
    assert_eq!(n.reassembly_stats().expired, 1);
    assert_eq!(n.icmp_stats().deferred, 1);
    assert_eq!(n.cancel_deferred_error(id), Ok(Completion::Cancelled));
    assert_eq!(n.take_deferred_error(id), Ok(Completion::Cancelled));
}
