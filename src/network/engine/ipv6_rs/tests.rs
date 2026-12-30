use super::*;
use crate::network::{
    egress::{ControlOrigin, Origin, SelectionError},
    ipv6::{nd::Address6, ra::Route6},
    AddressState6, Endpoint6, Ipv6Config, RecordedTransmit,
};
use core::matches;

fn address(last: u8) -> Ipv6 {
    Ipv6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
fn mac(last: u8) -> Mac {
    Mac([2, 0, 0, 0, 0, last])
}
fn credit() -> Budget {
    Budget::new(100_000, 100_000, 100)
}
fn raw() -> (Network, InterfaceId) {
    let mut n = Network::new().unwrap();
    let i = n
        .add_interface(InterfaceConfig::ethernet(mac(1), Ipv4([10, 0, 0, 1]), 24, 1500).unwrap())
        .unwrap();
    (n, i)
}
fn preferred(n: &mut Network, i: InterfaceId, now: u64) {
    n.poll_ipv6_dad(i, now).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_dad(i, now).unwrap();
    assert_eq!(
        n.poll_ipv6_dad(i, now + 1000).unwrap().state,
        AddressState6::Preferred
    );
}
fn setup(gateway: Option<Ipv6>) -> (Network, InterfaceId) {
    let (mut n, i) = raw();
    n.configure_ipv6(i, Ipv6Config::new(address(1), 64, gateway).unwrap(), 0, 0)
        .unwrap();
    preferred(&mut n, i, 0);
    (n, i)
}
fn enabled() -> (Network, InterfaceId) {
    let (mut n, i) = setup(None);
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    (n, i)
}
fn queue(n: &mut Network, i: InterfaceId, now: u64, accepted: u8) {
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, now),
        Ok(RouterSolicitation6::Queued { accepted })
    );
}
fn advertisement() -> Frame {
    let mut packet = Frame::empty();
    packet.len = 64;
    packet.bytes[0] = 0x60;
    packet.bytes[4..6].copy_from_slice(&24u16.to_be_bytes());
    packet.bytes[6] = 58;
    packet.bytes[7] = 255;
    packet.bytes[8..24]
        .copy_from_slice(&Ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]).0);
    packet.bytes[24..40].copy_from_slice(&Ipv6::ALL_NODES.0);
    packet.bytes[40] = 134;
    packet.bytes[46..48].copy_from_slice(&30u16.to_be_bytes());
    packet.bytes[56] = 1;
    packet.bytes[57] = 1;
    packet.bytes[58..64].copy_from_slice(&mac(2).0);
    let ip = wire6::packet(packet.as_bytes()).unwrap();
    let checksum = wire6::transport_checksum(ip.source, ip.destination, 58, ip.data);
    packet.bytes[42..44].copy_from_slice(&checksum.to_be_bytes());
    wire::wrap_ethernet(packet, mac(2), Ipv6::ALL_NODES.multicast_mac())
}
fn self_data(n: &mut Network, i: InterfaceId, payload: &[u8], now: u64) {
    let socket = match n.sockets.iter().position(|s| {
        s.as_ref()
            .is_some_and(|s| s.family == AddressFamily::Ipv6 && s.interface == i)
    }) {
        Some(slot) => SocketId {
            instance: n.instance,
            slot,
            generation: n.socket_generations[slot],
        },
        None => n.bind_udp6(i, 5000).unwrap(),
    };
    n.send_udp6(
        socket,
        Endpoint6 {
            address: address(1),
            port: 5000,
        },
        payload,
        now,
    )
    .unwrap();
}

#[test]
fn resilient_retries_anchor_after_handoff_saturate_and_never_spend_queued_attempts() {
    use Poll6::{NeedsSample, Progress};
    use RouterSolicitation6::{Queued, Submitted, Waiting};
    let (mut n, i) = enabled();
    assert_eq!(n.poll_ipv6_resilient_rs(i, 1000, None), Ok(NeedsSample));
    let initial = Waiting {
        accepted: 0,
        retry_at: 2000,
    };
    assert_eq!(
        n.poll_ipv6_resilient_rs(i, 1000, Some(u64::MAX)),
        Ok(Progress(initial)),
        "RS_INITIAL_DELAY"
    );
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, 1000),
        Err(Error::TransportInUse)
    );
    let mut deadline = 2000;
    let mut previous = 0;
    for attempt in 0u16..260 {
        let accepted = attempt.min(255) as u8;
        assert_eq!(
            n.poll_ipv6_resilient_rs(i, deadline - 1, None),
            Ok(Progress(Waiting {
                accepted,
                retry_at: deadline
            }))
        );
        assert_eq!(
            n.poll_ipv6_resilient_rs(i, deadline, None),
            Ok(Progress(Queued { accepted }))
        );
        assert_eq!(
            n.transmit_with(i, &mut credit(), |_| TransmitStatus::<()>::Backpressured),
            Ok(TransmitStatus::Backpressured)
        );
        assert_eq!(
            n.poll_ipv6_resilient_rs(i, deadline + 5000, None),
            Ok(Progress(Queued { accepted }))
        );
        let frame = n.take_transmit(i, &mut credit()).unwrap();
        assert_eq!(frame.as_bytes()[54], 133);
        let accepted = accepted.saturating_add(1);
        assert_eq!(
            n.ipv6_router_solicitation(i),
            Ok(Submitted { accepted }),
            "RS_CONTINUE_LOSS"
        );
        let now = deadline + 5010;
        assert_eq!(n.poll_ipv6_resilient_rs(i, now, None), Ok(NeedsSample));
        let delay = if attempt == 0 {
            3600
        } else if attempt == 1 {
            7560
        } else {
            (previous * 2).min(3_600_000u64)
        };
        previous = delay;
        deadline = now + delay;
        let word = match attempt {
            0 => 0,
            1 => u64::MAX,
            _ => 1u64 << 63,
        };
        assert_eq!(
            n.poll_ipv6_resilient_rs(i, now, Some(word)),
            Ok(Progress(Waiting {
                accepted,
                retry_at: deadline
            })),
            "RS_BACKOFF_MRT"
        );
    }
    assert_eq!(rs::interval(previous, 0), 3_240_000);
    assert_eq!(rs::interval(previous, u64::MAX), 3_960_000);
}

#[test]
fn resilient_discard_requeues_without_resampling_and_link_cycle_restarts_after_dad() {
    use Poll6::{NeedsSample, Progress};
    let (mut n, i) = enabled();
    n.poll_ipv6_resilient_rs(i, 1000, Some(0)).unwrap();
    let queued = Progress(RouterSolicitation6::Queued { accepted: 0 });
    assert_eq!(n.poll_ipv6_resilient_rs(i, 1000, None), Ok(queued));
    assert_eq!(
        n.set_filter(i, Policy::new(Action::Allow, Action::Drop)),
        Ok(1)
    );
    assert_eq!(
        n.poll_ipv6_resilient_rs(i, 1001, None),
        Err(Error::Filtered)
    );
    n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
        .unwrap();
    assert_eq!(n.poll_ipv6_resilient_rs(i, 1002, None), Ok(queued));
    n.set_link(i, false).unwrap();
    assert_eq!(
        n.poll_ipv6_resilient_rs(i, 1002, None),
        Err(Error::LinkDown)
    );
    n.set_link(i, true).unwrap();
    assert_eq!(
        n.poll_ipv6_resilient_rs(i, 1002, None),
        Ok(Progress(RouterSolicitation6::AwaitingAddress))
    );
    preferred(&mut n, i, 1002);
    assert_eq!(
        n.poll_ipv6_resilient_rs(i, 2002, None),
        Ok(NeedsSample),
        "RS_NEW_LINK_FRESH_DELAY"
    );
    assert_eq!(
        n.poll_ipv6_resilient_rs(i, u64::MAX, Some(u64::MAX)),
        Ok(Progress(RouterSolicitation6::ClockExhausted {
            accepted: 0
        }))
    );
    assert_eq!(
        n.poll_ipv6_resilient_rs(i, 2001, None),
        Err(Error::ClockReversed)
    );
    assert!(n.egress_candidates(i).unwrap().iter().all(Option::is_none));
}

#[test]
fn explicit_policy_and_preferred_address_are_required_before_any_rs() {
    let (mut n, i) = raw();
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, 0),
        Err(Error::InvalidConfig)
    );
    n.configure_ipv6(i, Ipv6Config::new(address(1), 64, None).unwrap(), 0, 0)
        .unwrap();
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, 0),
        Ok(RouterSolicitation6::Disabled)
    );
    n.set_ipv6_router_discovery(i, true, 0).unwrap();
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, 0),
        Ok(RouterSolicitation6::AwaitingAddress)
    );
    assert!(
        n.egress_candidates(i).unwrap().iter().all(Option::is_none),
        "tentative address must not emit RS"
    );
    preferred(&mut n, i, 0);
    queue(&mut n, i, 1000, 0);
}

#[test]
fn rs_wire_has_exact_multicast_source_slla_hop_and_independent_checksum() {
    let (mut n, i) = enabled();
    queue(&mut n, i, 1000, 0);
    let frame = n.take_transmit(i, &mut credit()).unwrap();
    let bytes = frame.as_bytes();
    assert_eq!(bytes.len(), 70);
    assert_eq!(
        &bytes[..6],
        &[0x33, 0x33, 0, 0, 0, 2],
        "RS Ethernet destination"
    );
    assert_eq!(&bytes[6..14], &[2, 0, 0, 0, 0, 1, 0x86, 0xdd]);
    assert_eq!(
        &bytes[14..22],
        &[0x60, 0, 0, 0, 0, 16, 58, 255],
        "RS header and hop limit"
    );
    assert_eq!(&bytes[22..38], &address(1).0, "RS Preferred static source");
    assert_eq!(&bytes[38..54], &rs::ALL_ROUTERS.0);
    assert_eq!(&bytes[54..56], &[133, 0], "RS type and code");
    assert_eq!(
        &bytes[58..70],
        &[0, 0, 0, 0, 1, 1, 2, 0, 0, 0, 0, 1],
        "RS reserved bytes and SLLA"
    );
    let mut sum = 16u32 + 58;
    for pair in bytes[22..54]
        .chunks_exact(2)
        .chain(bytes[54..70].chunks_exact(2))
    {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    while sum > 65535 {
        sum = (sum & 65535) + (sum >> 16);
    }
    assert_eq!(
        sum, 65535,
        "RS independently verified pseudoheader checksum"
    );
}

#[test]
fn backpressure_rejection_and_original_budget_never_advance_rs() {
    let (mut n, i) = enabled();
    queue(&mut n, i, 1000, 0);
    let candidate = n.egress_candidates(i).unwrap()[0].unwrap();
    assert_eq!(
        candidate.egress.origin,
        Origin::Control(ControlOrigin::Icmp6 { kind: 133 })
    );
    let mut b = credit();
    let before = b.remaining();
    assert_eq!(
        n.transmit_with(i, &mut b, |_| TransmitStatus::<()>::Backpressured),
        Ok(TransmitStatus::Backpressured)
    );
    assert_eq!(
        n.transmit_with(i, &mut b, |_| TransmitStatus::Rejected(7u8)),
        Ok(TransmitStatus::Rejected(7))
    );
    assert_eq!(b.remaining(), before);
    let mut small = Budget::new(1000, 69, 1);
    assert_eq!(
        n.transmit_with::<()>(i, &mut small, |_| panic!(
            "RS budget failure must precede backend"
        )),
        Err(Error::BudgetExhausted)
    );
    for _ in 0..4 {
        assert_eq!(n.peek_egress(i, &b).unwrap(), candidate.egress);
        assert_eq!(n.egress_candidates(i).unwrap()[0], Some(candidate));
        assert_eq!(
            n.ipv6_router_solicitation(i),
            Ok(RouterSolicitation6::Queued { accepted: 0 }),
            "unaccepted RS must not advance"
        );
    }
    assert_eq!(
        n.transmit_with(i, &mut b, |_| TransmitStatus::<()>::Accepted),
        Ok(TransmitStatus::Accepted)
    );
    assert_eq!(
        n.ipv6_router_solicitation(i),
        Ok(RouterSolicitation6::Submitted { accepted: 1 }),
        "only committed RS advances accepted count"
    );
    assert_eq!(b.remaining().transmit_bytes, before.transmit_bytes - 70);
    assert_eq!(b.remaining().packets, before.packets - 1);
}

#[test]
fn full_original_queue_retains_four_packets_and_no_rs_attempt() {
    let (mut n, i) = enabled();
    for _ in 0..QUEUE_DEPTH {
        self_data(&mut n, i, b"original", 1000);
    }
    let before = n.egress_candidates(i).unwrap();
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, 1000),
        Err(Error::TransmitFull)
    );
    assert_eq!(
        n.egress_candidates(i).unwrap(),
        before,
        "RS queue-full must preserve original FIFO"
    );
    assert_eq!(
        n.ipv6_router_solicitation(i),
        Ok(RouterSolicitation6::Ready { accepted: 0 })
    );
    n.take_transmit(i, &mut credit()).unwrap();
    queue(&mut n, i, 1000, 0);
    let after = n.egress_candidates(i).unwrap();
    assert_eq!(after[..3], before[1..]);
    assert_eq!(
        after[3].unwrap().egress.origin,
        Origin::Control(ControlOrigin::Icmp6 { kind: 133 })
    );
}

#[test]
fn retries_anchor_after_acceptance_and_stop_after_exactly_three_handoffs() {
    let (mut n, i) = enabled();
    queue(&mut n, i, 1000, 0);
    assert!(matches!(
        n.transmit_recorded_with(i, &mut credit(), 9000, |_| TransmitStatus::<()>::Accepted),
        Ok(RecordedTransmit::Accepted(_))
    ));
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, 10000),
        Ok(RouterSolicitation6::Waiting {
            accepted: 1,
            retry_at: 14000
        }),
        "RS interval starts after actual handoff"
    );
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, 13999),
        Ok(RouterSolicitation6::Waiting {
            accepted: 1,
            retry_at: 14000
        })
    );
    assert!(
        n.egress_candidates(i).unwrap().iter().all(Option::is_none),
        "RS cannot retry before interval"
    );
    queue(&mut n, i, 14000, 1);
    n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, 14000),
        Ok(RouterSolicitation6::Waiting {
            accepted: 2,
            retry_at: 18000
        })
    );
    queue(&mut n, i, 18000, 2);
    n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, u64::MAX),
        Ok(RouterSolicitation6::Exhausted { accepted: 3 }),
        "RS must stop after three accepted packets"
    );
    assert!(n.egress_candidates(i).unwrap().iter().all(Option::is_none));
}

#[test]
fn filter_revocation_restores_unsent_rs_without_spending_previous_attempts() {
    let (mut n, i) = enabled();
    queue(&mut n, i, 1000, 0);
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_router_solicitation(i, 1000).unwrap();
    queue(&mut n, i, 5000, 1);
    let old = n.egress_candidates(i).unwrap()[0].unwrap();
    assert_eq!(
        n.set_filter(i, Policy::new(Action::Allow, Action::Drop)),
        Ok(1)
    );
    assert_eq!(
        n.ipv6_router_solicitation(i),
        Ok(RouterSolicitation6::Ready { accepted: 1 }),
        "filter-discarded RS remains retryable without false acceptance"
    );
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, 5000),
        Err(Error::Filtered)
    );
    assert_eq!(
        n.ipv6_router_solicitation(i),
        Ok(RouterSolicitation6::Ready { accepted: 1 })
    );
    n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
        .unwrap();
    queue(&mut n, i, 5000, 1);
    assert_eq!(
        n.transmit_candidate_recorded_with::<()>(old, &mut credit(), 5000, |_, _| panic!(
            "discarded RS candidate cannot reach backend"
        )),
        Err(SelectionError::StaleCandidate)
    );
    n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        n.ipv6_router_solicitation(i),
        Ok(RouterSolicitation6::Submitted { accepted: 2 })
    );
}

#[test]
fn accepted_ra_cancels_only_rs_and_preserves_original_data_fifo_and_tickets() {
    let (mut n, i) = enabled();
    queue(&mut n, i, 1000, 0);
    self_data(&mut n, i, b"survivor", 1000);
    let socket = n.bind_udp(i, 4000).unwrap();
    n.send_udp(
        socket,
        Endpoint {
            address: Ipv4([10, 0, 0, 1]),
            port: 4000,
        },
        b"ipv4",
        1000,
    )
    .unwrap();
    let before = n.egress_candidates(i).unwrap();
    let packet = advertisement();
    assert_eq!(
        n.ingest(i, packet.as_bytes(), 1000, &mut credit()),
        Ok(Receive::RouterAdvertisement)
    );
    assert_eq!(
        n.egress_candidates(i).unwrap(),
        [before[1], before[2], None, None],
        "valid RA must remove queued RS while preserving data FIFO and identity"
    );
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, 9000),
        Ok(RouterSolicitation6::RouterReceived { accepted: 0 })
    );
    assert_eq!(
        n.transmit_candidate_recorded_with::<()>(
            before[0].unwrap(),
            &mut credit(),
            9000,
            |_, _| panic!("RA-cancelled RS cannot reach backend")
        ),
        Err(SelectionError::StaleCandidate)
    );
    assert!(matches!(
        n.transmit_candidate_recorded_with(before[1].unwrap(), &mut credit(), 9000, |_, bytes| {
            assert!(bytes.ends_with(b"survivor"));
            TransmitStatus::<()>::Accepted
        }),
        Ok(RecordedTransmit::Accepted(_))
    ));
}

#[test]
fn malformed_or_filtered_ra_does_not_cancel_solicitation() {
    let (mut n, i) = enabled();
    queue(&mut n, i, 1000, 0);
    let before = n.egress_candidates(i).unwrap();
    let mut malformed = advertisement();
    malformed.bytes[21] = 64;
    assert!(n
        .ingest(i, malformed.as_bytes(), 1000, &mut credit())
        .is_err());
    assert_eq!(
        n.ipv6_router_solicitation(i),
        Ok(RouterSolicitation6::Queued { accepted: 0 })
    );
    n.set_filter(i, Policy::new(Action::Drop, Action::Allow))
        .unwrap();
    assert_eq!(
        n.ingest(i, advertisement().as_bytes(), 1000, &mut credit()),
        Ok(Receive::Ignored(Ignore::Filtered))
    );
    assert_eq!(
        n.egress_candidates(i).unwrap(),
        before,
        "rejected RA cannot cancel queued RS"
    );
    n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
        .unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        n.ipv6_router_solicitation(i),
        Ok(RouterSolicitation6::Submitted { accepted: 1 })
    );
}

#[test]
fn disable_link_cycle_and_recreated_address_cancel_old_rs_without_resurrection() {
    let (mut n, i) = enabled();
    queue(&mut n, i, 1000, 0);
    assert_eq!(
        n.set_ipv6_router_discovery(i, false, 1000),
        Ok(1),
        "disable removes the old RS"
    );
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, 1000),
        Ok(RouterSolicitation6::Disabled)
    );
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    queue(&mut n, i, 1000, 0);
    let old = n.egress_candidates(i).unwrap()[0].unwrap();
    n.set_link(i, false).unwrap();
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, 1000),
        Err(Error::LinkDown)
    );
    n.set_link(i, true).unwrap();
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, 1000),
        Ok(RouterSolicitation6::AwaitingAddress)
    );
    preferred(&mut n, i, 1000);
    queue(&mut n, i, 2000, 0);
    assert_eq!(
        n.transmit_candidate_recorded_with::<()>(old, &mut credit(), 2000, |_, _| panic!(
            "link-cancelled RS cannot reach backend"
        )),
        Err(SelectionError::StaleCandidate)
    );
    n.remove_interface(i).unwrap();
    let j = n
        .add_interface(InterfaceConfig::ethernet(mac(1), Ipv4([10, 0, 0, 1]), 24, 1500).unwrap())
        .unwrap();
    n.configure_ipv6(j, Ipv6Config::new(address(9), 64, None).unwrap(), 2000, 0)
        .unwrap();
    preferred(&mut n, j, 2000);
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, 3000),
        Err(Error::StaleInterface)
    );
    assert_eq!(
        n.poll_ipv6_router_solicitation(j, 3000),
        Ok(RouterSolicitation6::Disabled)
    );
    n.set_ipv6_router_discovery(j, true, 3000).unwrap();
    queue(&mut n, j, 3000, 0);
    let frame = n.take_transmit(j, &mut credit()).unwrap();
    assert_eq!(&frame.as_bytes()[22..38], &address(9).0);
}

#[test]
fn static_default_gateway_suppresses_rs_and_retains_route_precedence() {
    let (mut n, i) = setup(Some(address(2)));
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, 1000),
        Ok(RouterSolicitation6::StaticGateway),
        "static gateway must not solicit replacement policy"
    );
    assert!(n.egress_candidates(i).unwrap().iter().all(Option::is_none));
    let destination = Ipv6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 8]);
    assert_eq!(
        n.ipv6_route(i, destination),
        Ok(Route6::StaticGateway {
            next_hop: address(2)
        })
    );
    n.ingest(i, advertisement().as_bytes(), 1000, &mut credit())
        .unwrap();
    assert_eq!(
        n.ipv6_route(i, destination),
        Ok(Route6::StaticGateway {
            next_hop: address(2)
        })
    );
}

#[test]
fn final_backend_and_direct_commit_recheck_original_rs_source() {
    let (mut n, i) = enabled();
    queue(&mut n, i, 1000, 0);
    // Fault injection of a future in-place address transition. Today's public
    // replacement removes/recreates the entire interface and all its packets.
    n.interface_mut(i.slot).ipv6 = Some(Address6 {
        config: Ipv6Config::new(address(9), 64, None).unwrap(),
        state: AddressState6::Preferred,
    });
    let mut b = credit();
    let before = b.remaining();
    assert_eq!(
        n.transmit_with::<()>(i, &mut b, |_| panic!(
            "stale RS source must not reach backend"
        )),
        Err(Error::NoRoute)
    );
    assert_eq!(
        n.commit_transmit_at(i, 0, &mut b).err(),
        Some(Error::NoRoute),
        "direct commit must revalidate RS source"
    );
    assert_eq!(b.remaining(), before);
    assert_eq!(
        n.ipv6_router_solicitation(i),
        Ok(RouterSolicitation6::Queued { accepted: 0 })
    );
}

#[test]
fn backwards_and_exhausted_clocks_preserve_queue_and_explicit_rs_state() {
    let (mut n, i) = enabled();
    queue(&mut n, i, 1000, 0);
    let before = n.egress_candidates(i).unwrap();
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, 999),
        Err(Error::ClockReversed)
    );
    assert_eq!(n.egress_candidates(i).unwrap(), before);
    n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, u64::MAX),
        Ok(RouterSolicitation6::ClockExhausted { accepted: 1 }),
        "RS clock overflow is explicit and cannot wrap into an immediate retry"
    );
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, u64::MAX),
        Ok(RouterSolicitation6::ClockExhausted { accepted: 1 })
    );
    assert!(n.egress_candidates(i).unwrap().iter().all(Option::is_none));
}
