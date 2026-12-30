use super::*;
use crate::network::{AddressState6, Budget, Endpoint6, Ipv4, Ipv6Config, Matcher, Rule};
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
fn timers() -> Timers {
    Timers::new(30_000, 1000).unwrap()
}
fn setup() -> (Network, InterfaceId, SocketId) {
    let mut n = Network::new().unwrap();
    let i = n
        .add_interface(InterfaceConfig::ethernet(mac(1), Ipv4([10, 0, 0, 1]), 24, 1500).unwrap())
        .unwrap();
    n.configure_ipv6(i, Ipv6Config::new(address(1), 64, None).unwrap(), 0, 0)
        .unwrap();
    n.set_ipv6_neighbor_detection(i, Mode::Detect(timers()), 0)
        .unwrap();
    n.poll_ipv6_dad(i, 0).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_dad(i, 0).unwrap();
    assert_eq!(
        n.poll_ipv6_dad(i, 1000).unwrap().state,
        AddressState6::Preferred
    );
    let socket = n.bind_udp6(i, 5000).unwrap();
    (n, i, socket)
}
fn send(n: &mut Network, socket: SocketId, now: u64) -> Result<SendOutcome<Ipv6>, Error> {
    n.send_udp6(
        socket,
        Endpoint6 {
            address: address(2),
            port: 6000,
        },
        b"nud-data",
        now,
    )
}
fn na(
    n: &mut Network,
    i: InterfaceId,
    now: u64,
    peer_mac: Mac,
    flags: u8,
    option: bool,
) -> Result<Receive, Error> {
    na_target(n, i, now, address(2), peer_mac, flags, option)
}
#[allow(clippy::too_many_arguments)]
fn na_target(
    n: &mut Network,
    i: InterfaceId,
    now: u64,
    target: Ipv6,
    peer_mac: Mac,
    flags: u8,
    option: bool,
) -> Result<Receive, Error> {
    let mut packet = nd::advertisement(target, address(1), peer_mac, flags & 0x40 != 0);
    packet.bytes[44] = flags;
    if !option {
        packet.len = 64;
        packet.bytes[4..6].copy_from_slice(&24u16.to_be_bytes());
    }
    packet.bytes[42..44].fill(0);
    let ip = wire6::packet(packet.as_bytes()).unwrap();
    let check = wire6::transport_checksum(ip.source, ip.destination, 58, ip.data);
    packet.bytes[42..44].copy_from_slice(&check.to_be_bytes());
    n.ingest(
        i,
        wire::wrap_ethernet(packet, peer_mac, mac(1)).as_bytes(),
        now,
        &mut credit(),
    )
}
fn resolved() -> (Network, InterfaceId, SocketId) {
    let (mut n, i, s) = setup();
    assert_eq!(
        send(&mut n, s, 1000),
        Ok(SendOutcome::Resolving {
            next_hop: address(2),
            retry_at: 2000,
            probes_sent: 0
        })
    );
    n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        na(&mut n, i, 1000, mac(2), 0x60, true),
        Ok(Receive::NeighborLearned)
    );
    (n, i, s)
}
fn snapshot(n: &Network, i: InterfaceId) -> NeighborSnapshot6 {
    n.ipv6_neighbor(i, address(2)).unwrap()
}
fn solicitation(
    n: &mut Network,
    i: InterfaceId,
    from: Ipv6,
    sender: Mac,
    now: u64,
) -> Result<Receive, Error> {
    let packet = nd::unicast_solicitation(from, address(1), sender);
    let frame = wire::wrap_ethernet(packet, sender, mac(1));
    n.ingest(i, frame.as_bytes(), now, &mut credit())
}

#[test]
fn detect_ns_learns_stale_cancels_resolution_and_preserves_same_mac_probe() {
    let (mut n, i, s) = setup();
    send(&mut n, s, 1000).unwrap();
    assert_eq!(
        solicitation(&mut n, i, address(2), mac(2), 1001),
        Ok(Receive::ReplyQueued)
    );
    assert_eq!(snapshot(&n, i), cached(State::Stale, false), "ND_NS_STALE");
    let na_frame = n.take_transmit(i, &mut credit()).unwrap();
    let eth = wire::ethernet(na_frame.as_bytes()).unwrap();
    assert_eq!(wire6::packet(eth.data).unwrap().data[0], 136);
    assert_eq!(n.stats(i).unwrap().tx_discarded, 1);
    assert_eq!(
        na(&mut n, i, 1002, mac(2), 0x60, true),
        Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor))
    );
    assert!(matches!(
        send(&mut n, s, 1003),
        Ok(SendOutcome::Queued { .. })
    ));
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_neighbors(i, 6003).unwrap();
    let prior = snapshot(&n, i);
    solicitation(&mut n, i, address(2), mac(2), 6004).unwrap();
    assert_eq!(snapshot(&n, i), prior, "ND_NS_SAME_MAC");
    let ns_frame = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        super::super::ipv6_nd::solicitation_target(ns_frame.as_bytes()),
        Some((address(1), address(2)))
    );
    n.take_transmit(i, &mut credit()).unwrap();
    na(&mut n, i, 6005, mac(2), 0xe0, true).unwrap();
    assert_eq!(
        snapshot(&n, i),
        cached(State::Reachable { until: 36005 }, true)
    );
    send(&mut n, s, 6005).unwrap();
    solicitation(&mut n, i, address(2), mac(7), 6006).unwrap();
    assert_eq!(
        snapshot(&n, i),
        NeighborSnapshot6::Cached {
            mac: mac(7),
            state: State::Stale,
            router: true
        },
        "ND_NS_PRESERVE_ROUTER"
    );
    assert_eq!(n.stats(i).unwrap().tx_discarded, 2, "ND_NS_PURGE");
    let reply = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        wire::ethernet(reply.as_bytes()).unwrap().destination,
        mac(7)
    );
}

#[test]
fn passive_capacity_reserves_demand_and_reclaims_only_for_outbound_resolution() {
    let (mut n, i, s) = setup();
    for last in 2..=10 {
        assert_eq!(
            solicitation(&mut n, i, address(last), mac(last), 1000),
            Ok(Receive::ReplyQueued)
        );
        n.take_transmit(i, &mut credit()).unwrap();
    }
    assert_eq!(n.stats(i).unwrap().nd_learning_full, 1, "ND_FULL_COUNT");
    assert_eq!(
        n.ipv6_neighbor(i, address(10)),
        Ok(NeighborSnapshot6::Absent)
    );
    let peer = Ipv4([10, 0, 0, 11]);
    let arp = wire::arp_packet(1, mac(11), peer, Mac::BROADCAST, Ipv4([10, 0, 0, 1]));
    assert_eq!(
        n.ingest(i, arp.as_bytes(), 1000, &mut credit()),
        Err(Error::NeighborFull),
        "ND_NO_PASSIVE_EVICTION"
    );
    assert!(matches!(
        send(&mut n, s, 1000),
        Ok(SendOutcome::Queued { .. })
    ));
    let udp = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(wire::ethernet(udp.as_bytes()).unwrap().destination, mac(2));
    let four = n.bind_udp(i, 7000).unwrap();
    assert!(
        matches!(
            n.send_udp(
                four,
                Endpoint {
                    address: peer,
                    port: 8000
                },
                b"arp",
                1000
            ),
            Ok(SendOutcome::Resolving { .. })
        ),
        "ND_RECLAIM_V4"
    );
    n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        n.ipv6_neighbor(i, address(3)),
        Ok(NeighborSnapshot6::Absent)
    );
    assert!(
        matches!(
            n.send_udp6(
                s,
                Endpoint6 {
                    address: address(10),
                    port: 6000
                },
                b"v6",
                1000
            ),
            Ok(SendOutcome::Resolving { .. })
        ),
        "ND_RECLAIM_V6"
    );
    assert_eq!(
        n.ipv6_neighbor(i, address(4)),
        Ok(NeighborSnapshot6::Absent)
    );
    n.interface_mut(i.slot).stats.nd_learning_full = u64::MAX;
    solicitation(&mut n, i, address(12), mac(12), 1000).unwrap();
    assert_eq!(n.stats(i).unwrap().nd_learning_full, u64::MAX);
    assert_eq!(
        snapshot(&n, i),
        cached(State::Delay { until: 6000 }, false),
        "ND_KEEP_DEMAND"
    );
    assert!(n
        .interface(i.slot)
        .neighbors
        .iter()
        .flatten()
        .any(|v| v.address == peer));
    assert_eq!(
        n.ipv6_neighbor(i, address(10)),
        Ok(NeighborSnapshot6::Incomplete(ResolutionStatus::Queued {
            accepted: 0
        }))
    );
}

#[test]
fn ns_requires_valid_admitted_option_and_real_local_target() {
    let (mut n, i, _) = setup();
    let packet = nd::unicast_solicitation(address(2), address(1), mac(2));
    let frame = wire::wrap_ethernet(packet.clone(), mac(2), mac(1));
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 1000, &mut Budget::new(0, 0, 0)),
        Err(Error::BudgetExhausted)
    );
    n.set_filter(i, Policy::new(Action::Drop, Action::Allow))
        .unwrap();
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 1000, &mut credit()),
        Ok(Receive::Ignored(Ignore::Filtered))
    );
    n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
        .unwrap();
    let wrong = nd::unicast_solicitation(address(2), address(3), mac(2));
    assert_eq!(
        n.ingest(
            i,
            wire::wrap_ethernet(wrong, mac(2), mac(1)).as_bytes(),
            1000,
            &mut credit()
        ),
        Ok(Receive::Ignored(Ignore::NotForUs))
    );
    let mut corrupt = packet.clone();
    corrupt.bytes[42] ^= 1;
    let mut duplicate = packet.clone();
    duplicate.bytes.copy_within(64..72, 72);
    duplicate.len = 80;
    let fix = |p: &mut Frame| {
        p.bytes[4..6].copy_from_slice(&((p.len - 40) as u16).to_be_bytes());
        p.bytes[42..44].fill(0);
        let ip = wire6::packet(p.as_bytes()).unwrap();
        let sum = wire6::transport_checksum(ip.source, ip.destination, 58, ip.data);
        p.bytes[42..44].copy_from_slice(&sum.to_be_bytes());
    };
    fix(&mut duplicate);
    for (bad, sender, reason) in [
        (duplicate, mac(2), PacketError::Options),
        (corrupt, mac(2), PacketError::Checksum),
        (packet.clone(), mac(3), PacketError::Source),
    ] {
        assert_eq!(
            n.ingest(
                i,
                wire::wrap_ethernet(bad, sender, mac(1)).as_bytes(),
                1000,
                &mut credit()
            ),
            Err(reason.into())
        );
    }
    let mut bare = packet;
    bare.len = 64;
    fix(&mut bare);
    assert_eq!(
        n.ingest(
            i,
            wire::wrap_ethernet(bare, mac(2), mac(1)).as_bytes(),
            1000,
            &mut credit()
        ),
        Ok(Receive::ReplyQueued)
    );
    let dad = nd::solicitation(Ipv6::UNSPECIFIED, address(1), mac(2));
    assert_eq!(
        n.ingest(
            i,
            wire::wrap_ethernet(dad, mac(2), address(1).solicited_node().multicast_mac())
                .as_bytes(),
            1000,
            &mut credit()
        ),
        Ok(Receive::ReplyQueued)
    );
    assert!(
        n.interface(i.slot).neighbors.iter().all(Option::is_none),
        "ND_NO_IMPLICIT_MAC"
    );
    n.set_link(i, false).unwrap();
    n.set_link(i, true).unwrap();
    assert_eq!(
        solicitation(&mut n, i, address(2), mac(2), 1000),
        Ok(Receive::Ignored(Ignore::TentativeAddress))
    );
    assert_eq!(snapshot(&n, i), NeighborSnapshot6::Absent);
}

#[test]
fn admitted_ns_learning_is_independent_of_reply_and_failed_sends_do_not_pin() {
    let (mut n, i, s) = setup();
    n.set_filter(i, Policy::new(Action::Allow, Action::Drop))
        .unwrap();
    assert_eq!(
        solicitation(&mut n, i, address(2), mac(2), 1000),
        Err(Error::Filtered)
    );
    assert_eq!(
        snapshot(&n, i),
        cached(State::Stale, false),
        "ND_RX_INDEPENDENT"
    );
    assert_eq!(send(&mut n, s, 1000), Err(Error::Filtered));
    n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
        .unwrap();
    while !n.interface(i.slot).transmit.full() {
        solicitation(&mut n, i, address(2), mac(2), 1000).unwrap();
    }
    assert_eq!(send(&mut n, s, 1000), Err(Error::TransmitFull));
    assert_eq!(
        solicitation(&mut n, i, address(3), mac(3), 1000),
        Err(Error::TransmitFull)
    );
    assert_eq!(
        n.ipv6_neighbor(i, address(3)),
        Ok(NeighborSnapshot6::Cached {
            mac: mac(3),
            state: State::Stale,
            router: false
        })
    );
    assert_eq!(snapshot(&n, i), cached(State::Stale, false));
    assert!(
        n.interface(i.slot)
            .neighbors
            .iter()
            .flatten()
            .all(|entry| matches!(
                entry.state,
                NeighborState::Nud6 {
                    usage: NeighborUse6::Passive,
                    ..
                }
            )),
        "ND_NO_FAILED_PIN"
    );
    n.set_link(i, false).unwrap();
    n.set_link(i, true).unwrap();
    assert_eq!(snapshot(&n, i), NeighborSnapshot6::Absent);
}

fn cached(state: State, router: bool) -> NeighborSnapshot6 {
    NeighborSnapshot6::Cached {
        mac: mac(2),
        state,
        router,
    }
}

fn managed_sample(base: u32, word: u64, now: u64) -> Timers {
    use crate::network::ipv6::nud::{Parameters, SampleResult};
    match Parameters::new(base, 1000)
        .unwrap()
        .sample(word, now)
        .unwrap()
    {
        SampleResult::Sampled(timers) => timers,
        SampleResult::Retry => panic!("fixture word rejected"),
    }
}

#[test]
fn managed_refresh_preserves_live_confirmation_fifo_and_accepted_probes() {
    let (mut n, i, s) = setup();
    let first = managed_sample(30_000, u64::MAX, 1000);
    n.set_ipv6_neighbor_detection(i, Mode::Detect(first), 1000)
        .unwrap();
    send(&mut n, s, 1000).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    na(&mut n, i, 1000, mac(2), 0x60, true).unwrap();
    let before = snapshot(&n, i);
    send(&mut n, s, 1000).unwrap();
    let stats = n.stats(i).unwrap();
    let second = managed_sample(30_000, u64::MAX - 100, 1100);
    n.refresh_ipv6_neighbor_timers(i, first, second, 1100)
        .unwrap();
    assert_eq!(
        snapshot(&n, i),
        before,
        "resampling is not neighbor confirmation"
    );
    assert_eq!(n.stats(i).unwrap(), stats);
    let frame = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        wire6::packet(wire::ethernet(frame.as_bytes()).unwrap().data)
            .unwrap()
            .protocol,
        17
    );
    let third = managed_sample(30_000, u64::MAX - 200, 1200);
    assert_eq!(
        n.refresh_ipv6_neighbor_timers(i, first, third, 1200),
        Err(Error::StaleNeighborTimers)
    );
    assert_eq!(
        n.refresh_ipv6_neighbor_timers(i, second, managed_sample(40_000, u64::MAX, 1200), 1200),
        Err(Error::StaleNeighborTimers)
    );
    assert_eq!(
        n.refresh_ipv6_neighbor_timers(i, second, third, 1201),
        Err(Error::StaleNeighborTimers)
    );
    assert_eq!(n.ipv6_neighbor_timers(i), Ok(Mode::Detect(second)));
    let expiry = 1000 + first.reachable_ms();
    n.poll_ipv6_neighbors(i, expiry).unwrap();
    assert_eq!(snapshot(&n, i), cached(State::Stale, false));
    send(&mut n, s, expiry).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_neighbors(i, expiry + 5000).unwrap();
    let queued = snapshot(&n, i);
    let fourth = managed_sample(30_000, u64::MAX, expiry + 5000);
    n.refresh_ipv6_neighbor_timers(i, second, fourth, expiry + 5000)
        .unwrap();
    assert_eq!(snapshot(&n, i), queued);
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_neighbors(i, expiry + 5000).unwrap();
    let accepted = snapshot(&n, i);
    n.refresh_ipv6_neighbor_timers(
        i,
        fourth,
        managed_sample(30_000, u64::MAX, expiry + 5001),
        expiry + 5001,
    )
    .unwrap();
    assert_eq!(
        snapshot(&n, i),
        accepted,
        "resampling cannot reset accepted count or retry deadline"
    );
}

#[test]
fn expired_sample_refuses_solicited_confirmation_but_allows_unsolicited_stale() {
    use crate::network::ipv6::nud::RESAMPLE_MS;
    let (mut n, i, s) = setup();
    let t = managed_sample(30_000, u64::MAX, 1000);
    n.set_ipv6_neighbor_detection(i, Mode::Detect(t), 1000)
        .unwrap();
    send(&mut n, s, 1000).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    let before = snapshot(&n, i);
    assert_eq!(
        na(&mut n, i, 1000 + RESAMPLE_MS, mac(2), 0x60, true),
        Err(Error::NeighborTimersExpired)
    );
    assert_eq!(snapshot(&n, i), before);
    assert_eq!(
        na(&mut n, i, 1000 + RESAMPLE_MS, mac(2), 0x20, true),
        Ok(Receive::NeighborLearned)
    );
    assert_eq!(snapshot(&n, i), cached(State::Stale, false));
    assert!(matches!(
        send(&mut n, s, 1000 + RESAMPLE_MS),
        Ok(SendOutcome::Queued { .. })
    ));
    assert_eq!(
        snapshot(&n, i),
        cached(
            State::Delay {
                until: 6000 + RESAMPLE_MS
            },
            false
        )
    );
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_neighbors(i, 6000 + RESAMPLE_MS).unwrap();
    let frame = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        wire::ethernet(frame.as_bytes()).unwrap().destination,
        mac(2)
    );
    assert_eq!(
        wire6::packet(wire::ethernet(frame.as_bytes()).unwrap().data)
            .unwrap()
            .destination,
        address(2)
    );
}

#[test]
fn managed_configuration_and_refresh_reject_future_fixture_link_and_identity() {
    let (mut n, i, _) = setup();
    let t = managed_sample(30_000, u64::MAX, 1001);
    assert_eq!(
        n.set_ipv6_neighbor_detection(i, Mode::Detect(t), 1000),
        Err(Error::ClockReversed)
    );
    assert_eq!(
        n.refresh_ipv6_neighbor_timers(i, timers(), t, 1001),
        Err(Error::InvalidConfig)
    );
    n.set_ipv6_neighbor_detection(i, Mode::Detect(t), 1001)
        .unwrap();
    n.set_link(i, false).unwrap();
    assert_eq!(
        n.refresh_ipv6_neighbor_timers(i, t, t, 1001),
        Err(Error::LinkDown)
    );
    n.remove_interface(i).unwrap();
    assert_eq!(n.ipv6_neighbor_timers(i), Err(Error::StaleInterface));
    assert_eq!(
        n.refresh_ipv6_neighbor_timers(i, t, t, 1001),
        Err(Error::StaleInterface)
    );
}

#[test]
fn original_multicast_resolution_needs_real_acceptance_and_survives_queue_age() {
    let (mut n, i, s) = setup();
    send(&mut n, s, 1000).unwrap();
    assert_eq!(
        snapshot(&n, i),
        NeighborSnapshot6::Incomplete(ResolutionStatus::Queued { accepted: 0 })
    );
    let before = n.stats(i).unwrap();
    assert_eq!(
        n.transmit_with::<()>(i, &mut credit(), |_| TransmitStatus::Backpressured),
        Ok(TransmitStatus::Backpressured)
    );
    let mut none = Budget::new(0, 0, 0);
    assert_eq!(
        n.take_transmit(i, &mut none).err(),
        Some(Error::BudgetExhausted)
    );
    assert_eq!(
        na(&mut n, i, 1000, mac(2), 0x60, true),
        Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor))
    );
    n.poll_ipv6_neighbors(i, 90_000).unwrap();
    assert_eq!(
        snapshot(&n, i),
        NeighborSnapshot6::Incomplete(ResolutionStatus::Queued { accepted: 0 })
    );
    assert_eq!(n.stats(i).unwrap().tx_frames, before.tx_frames);
    let frame = n.take_transmit(i, &mut credit()).unwrap();
    let eth = wire::ethernet(frame.as_bytes()).unwrap();
    let ip = wire6::packet(eth.data).unwrap();
    assert_eq!(ip.destination, address(2).solicited_node());
    assert_eq!(eth.destination, address(2).solicited_node().multicast_mac());
    assert_eq!(
        snapshot(&n, i),
        NeighborSnapshot6::Incomplete(ResolutionStatus::Submitted { accepted: 1 })
    );
    n.poll_ipv6_neighbors(i, 90_000).unwrap();
    assert_eq!(
        snapshot(&n, i),
        NeighborSnapshot6::Incomplete(ResolutionStatus::Waiting {
            accepted: 1,
            retry_at: 91_000
        })
    );
    assert_eq!(
        na(&mut n, i, 90_001, mac(2), 0x60, true),
        Ok(Receive::NeighborLearned)
    );
}

#[test]
fn reachable_stale_delay_unicast_probe_and_traffic_share_original_cache() {
    let (mut n, i, s) = resolved();
    n.poll_ipv6_neighbors(i, 31_000).unwrap();
    assert_eq!(snapshot(&n, i), cached(State::Stale, false));
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    assert!(matches!(
        send(&mut n, s, 40_000),
        Ok(SendOutcome::Queued { .. })
    ));
    assert_eq!(
        snapshot(&n, i),
        cached(State::Delay { until: 45_000 }, false)
    );
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_neighbors(i, 44_999).unwrap();
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    n.poll_ipv6_neighbors(i, 45_000).unwrap();
    assert_eq!(
        snapshot(&n, i),
        cached(
            State::Probe {
                accepted: 0,
                phase: ProbePhase::Queued
            },
            false
        )
    );
    let frame = n.take_transmit(i, &mut credit()).unwrap();
    let eth = wire::ethernet(frame.as_bytes()).unwrap();
    let ip = wire6::packet(eth.data).unwrap();
    assert_eq!(eth.destination, mac(2));
    assert_eq!(ip.destination, address(2));
    assert_eq!(ip.hop_limit, 255);
    assert_eq!(ip.data[0], 135);
    assert_eq!(
        wire6::transport_checksum(ip.source, ip.destination, 58, ip.data),
        0
    );
    assert!(matches!(
        send(&mut n, s, 45_000),
        Ok(SendOutcome::Queued { .. })
    ));
    n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        na(&mut n, i, 45_001, mac(2), 0x60, true),
        Ok(Receive::NeighborLearned)
    );
    assert_eq!(
        snapshot(&n, i),
        cached(State::Reachable { until: 75_001 }, false)
    );
}

#[test]
fn three_accepted_unicast_probes_finish_last_wait_without_new_application_send() {
    let (mut n, i, s) = resolved();
    send(&mut n, s, 31_000).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    for round in 0..3 {
        let now = 36_000 + round * 1000;
        n.poll_ipv6_neighbors(i, now).unwrap();
        n.take_transmit(i, &mut credit()).unwrap();
        n.poll_ipv6_neighbors(i, now).unwrap();
        n.poll_ipv6_neighbors(i, now + 999).unwrap();
        assert_eq!(
            snapshot(&n, i),
            cached(
                State::Probe {
                    accepted: round as u8 + 1,
                    phase: ProbePhase::Waiting {
                        retry_at: now + 1000
                    }
                },
                false
            )
        );
    }
    let report = n.poll_ipv6_neighbors(i, 39_000).unwrap();
    assert_eq!(
        report,
        NeighborMaintenance6::Detect(NeighborPoll6 {
            queued: 0,
            deferred: 0,
            failed: 1
        })
    );
    assert_eq!(snapshot(&n, i), NeighborSnapshot6::Absent);
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    assert_eq!(
        send(&mut n, s, 39_000),
        Ok(SendOutcome::Resolving {
            next_hop: address(2),
            retry_at: 40_000,
            probes_sent: 0
        })
    );
}

#[test]
fn solicited_confirmation_purges_old_queued_ns_but_unsolicited_same_mac_does_not() {
    let (mut n, i, s) = resolved();
    send(&mut n, s, 31_000).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_neighbors(i, 36_000).unwrap();
    let pending = cached(
        State::Probe {
            accepted: 0,
            phase: ProbePhase::Queued,
        },
        false,
    );
    assert_eq!(snapshot(&n, i), pending);
    assert_eq!(
        na(&mut n, i, 36_000, mac(2), 0x20, true),
        Ok(Receive::NeighborLearned)
    );
    assert_eq!(snapshot(&n, i), pending);
    assert_eq!(
        na(&mut n, i, 36_001, mac(2), 0x60, false),
        Ok(Receive::NeighborLearned)
    );
    assert_eq!(
        snapshot(&n, i),
        cached(State::Reachable { until: 66_001 }, false)
    );
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
}

#[test]
fn override_clear_preserves_old_mac_and_unsolicited_override_is_only_stale() {
    let (mut n, i, s) = resolved();
    assert_eq!(
        na(&mut n, i, 1001, mac(3), 0x40, true),
        Ok(Receive::NeighborLearned)
    );
    assert_eq!(snapshot(&n, i), cached(State::Stale, false));
    send(&mut n, s, 1002).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        na(&mut n, i, 1003, mac(3), 0x40, true),
        Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor))
    );
    assert_eq!(snapshot(&n, i), cached(State::Delay { until: 6002 }, false));
    assert_eq!(
        na(&mut n, i, 1004, mac(3), 0x20, true),
        Ok(Receive::NeighborLearned)
    );
    assert_eq!(
        snapshot(&n, i),
        NeighborSnapshot6::Cached {
            mac: mac(3),
            state: State::Stale,
            router: false
        }
    );
}

#[test]
fn changed_mac_invalidates_old_queued_data_before_original_backend_or_budget() {
    let (mut n, i, s) = resolved();
    send(&mut n, s, 1001).unwrap();
    let before = n.stats(i).unwrap();
    assert_eq!(
        na(&mut n, i, 1002, mac(3), 0x60, true),
        Ok(Receive::NeighborLearned)
    );
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    assert_eq!(n.stats(i).unwrap().tx_frames, before.tx_frames);
    assert_eq!(n.stats(i).unwrap().tx_discarded, before.tx_discarded + 1);
    send(&mut n, s, 1003).unwrap();
    let frame = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        wire::ethernet(frame.as_bytes()).unwrap().destination,
        mac(3)
    );
}

#[test]
fn mode_change_clock_reversal_and_old_interface_never_bypass_original_identity() {
    let (mut n, i, s) = resolved();
    assert_eq!(
        n.set_ipv6_neighbor_detection(i, Mode::ResolutionOnly, 1001),
        Err(Error::TransportInUse)
    );
    let original = snapshot(&n, i);
    assert_eq!(n.poll_ipv6_neighbors(i, 999), Err(Error::ClockReversed));
    assert_eq!(snapshot(&n, i), original);
    n.set_link(i, false).unwrap();
    assert_eq!(n.poll_ipv6_neighbors(i, 2000), Err(Error::LinkDown));
    n.set_link(i, true).unwrap();
    assert_eq!(snapshot(&n, i), NeighborSnapshot6::Absent);
    assert_eq!(send(&mut n, s, 2000), Err(Error::AddressTentative));
    n.remove_interface(i).unwrap();
    assert_eq!(n.ipv6_neighbor(i, address(2)), Err(Error::StaleInterface));
}

#[test]
fn full_original_fifo_does_not_install_a_new_incomplete_entry() {
    let (mut n, i, s) = setup();
    for _ in 0..QUEUE_DEPTH {
        n.send_udp6(
            s,
            Endpoint6 {
                address: address(1),
                port: 6000,
            },
            b"keep-fifo",
            1000,
        )
        .unwrap();
    }
    assert_eq!(send(&mut n, s, 1000), Err(Error::TransmitFull));
    assert_eq!(
        snapshot(&n, i),
        NeighborSnapshot6::Absent,
        "failed enqueue must not allocate a new incomplete neighbor"
    );
    for _ in 0..QUEUE_DEPTH {
        let frame = n.take_transmit(i, &mut credit()).unwrap();
        assert_eq!(
            wire::ethernet(frame.as_bytes()).unwrap().destination,
            mac(1)
        );
    }
}

#[test]
fn three_multicast_acceptances_finish_last_wait_and_release_original_slot() {
    let (mut n, i, s) = setup();
    send(&mut n, s, 1000).unwrap();
    for round in 0..3 {
        let now = 1000 + round * 1000;
        if round != 0 {
            n.poll_ipv6_neighbors(i, now).unwrap();
        }
        let frame = n.take_transmit(i, &mut credit()).unwrap();
        assert_eq!(
            wire6::packet(wire::ethernet(frame.as_bytes()).unwrap().data)
                .unwrap()
                .destination,
            address(2).solicited_node()
        );
        n.poll_ipv6_neighbors(i, now).unwrap();
        n.poll_ipv6_neighbors(i, now + 999).unwrap();
        assert_eq!(
            snapshot(&n, i),
            NeighborSnapshot6::Incomplete(ResolutionStatus::Waiting {
                accepted: round as u8 + 1,
                retry_at: now + 1000
            })
        );
    }
    n.poll_ipv6_neighbors(i, 4000).unwrap();
    assert_eq!(snapshot(&n, i), NeighborSnapshot6::Absent);
    send(&mut n, s, 4000).unwrap();
    assert_eq!(
        snapshot(&n, i),
        NeighborSnapshot6::Incomplete(ResolutionStatus::Queued { accepted: 0 })
    );
}

#[test]
fn filter_purge_retains_actual_accepted_count_for_initial_and_unicast_probes() {
    for unicast in [false, true] {
        let (mut n, i, s) = if unicast { resolved() } else { setup() };
        let now = if unicast {
            send(&mut n, s, 31_000).unwrap();
            n.take_transmit(i, &mut credit()).unwrap();
            n.poll_ipv6_neighbors(i, 36_000).unwrap();
            36_000
        } else {
            send(&mut n, s, 1000).unwrap();
            1000
        };
        n.take_transmit(i, &mut credit()).unwrap();
        n.poll_ipv6_neighbors(i, now).unwrap();
        n.poll_ipv6_neighbors(i, now + 1000).unwrap();
        let mut policy = Policy::new(Action::Allow, Action::Allow);
        policy
            .push(Rule {
                direction: Direction::Egress,
                matcher: Matcher::Ipv6 {
                    source: None,
                    destination: None,
                    protocol: Some(58),
                    source_port: None,
                    destination_port: None,
                },
                action: Action::Drop,
            })
            .unwrap();
        assert_eq!(n.set_filter(i, policy), Ok(1));
        let expected = if unicast {
            cached(
                State::Probe {
                    accepted: 1,
                    phase: ProbePhase::Ready,
                },
                false,
            )
        } else {
            NeighborSnapshot6::Incomplete(ResolutionStatus::Ready { accepted: 1 })
        };
        assert_eq!(snapshot(&n, i), expected);
        assert_eq!(
            n.poll_ipv6_neighbors(i, now + 90_000).unwrap(),
            NeighborMaintenance6::Detect(NeighborPoll6 {
                queued: 0,
                deferred: 1,
                failed: 0
            })
        );
        assert_eq!(snapshot(&n, i), expected);
        n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
            .unwrap();
        n.poll_ipv6_neighbors(i, now + 90_000).unwrap();
        n.take_transmit(i, &mut credit()).unwrap();
        let expected = if unicast {
            cached(
                State::Probe {
                    accepted: 2,
                    phase: ProbePhase::Submitted,
                },
                false,
            )
        } else {
            NeighborSnapshot6::Incomplete(ResolutionStatus::Submitted { accepted: 2 })
        };
        assert_eq!(snapshot(&n, i), expected);
    }
}

#[test]
fn nud_and_ipv4_use_one_bounded_eight_slot_cache_without_hidden_eviction() {
    let (mut n, i, s) = setup();
    let four = n.bind_udp(i, 7000).unwrap();
    n.send_udp(
        four,
        Endpoint {
            address: Ipv4([10, 0, 0, 2]),
            port: 8000,
        },
        b"arp",
        1000,
    )
    .unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    for last in 2..=8 {
        n.send_udp6(
            s,
            Endpoint6 {
                address: address(last),
                port: 6000,
            },
            b"shared",
            1000,
        )
        .unwrap();
        n.take_transmit(i, &mut credit()).unwrap();
    }
    assert_eq!(
        n.interface(i.slot).neighbors.iter().flatten().count(),
        NEIGHBORS
    );
    assert_eq!(
        n.send_udp6(
            s,
            Endpoint6 {
                address: address(9),
                port: 6000
            },
            b"full",
            1000
        ),
        Err(Error::NeighborFull)
    );
    assert_eq!(
        n.ipv6_neighbor(i, address(9)),
        Ok(NeighborSnapshot6::Absent)
    );
    assert_eq!(
        snapshot(&n, i),
        NeighborSnapshot6::Incomplete(ResolutionStatus::Submitted { accepted: 1 })
    );
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
}

#[test]
fn overflow_cannot_publish_initial_or_retry_ns_before_returning_an_error() {
    for existing in [false, true] {
        let (mut n, i, s) = setup();
        if existing {
            send(&mut n, s, 1000).unwrap();
            n.take_transmit(i, &mut credit()).unwrap();
            n.poll_ipv6_neighbors(i, 1000).unwrap();
        }
        let before = snapshot(&n, i);
        assert_eq!(send(&mut n, s, u64::MAX - 999), Err(Error::TimeOverflow));
        assert_eq!(
            snapshot(&n, i),
            before,
            "time overflow must not partly commit a resolution retry"
        );
        assert_eq!(
            n.take_transmit(i, &mut credit()).err(),
            Some(Error::WouldBlock)
        );
    }
}

fn router(last: u8) -> Ipv6 {
    Ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
fn offlink() -> Endpoint6 {
    Endpoint6 {
        address: Ipv6([0x20, 1, 0xd, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]),
        port: 6000,
    }
}
fn learn_router(n: &mut Network, i: InterfaceId, last: u8) {
    // These two tests specifically require address resolution. Advertise a
    // router without SLLA, so it supplies a route but no usable MAC.
    let mut frame = Frame::empty();
    frame.len = 56;
    frame.bytes[0] = 0x60;
    frame.bytes[4..6].copy_from_slice(&16u16.to_be_bytes());
    frame.bytes[6] = 58;
    frame.bytes[7] = 255;
    frame.bytes[8..24].copy_from_slice(&router(last).0);
    frame.bytes[24..40].copy_from_slice(&Ipv6::ALL_NODES.0);
    frame.bytes[40] = 134;
    frame.bytes[46..48].copy_from_slice(&300u16.to_be_bytes());
    let ip = wire6::packet(frame.as_bytes()).unwrap();
    let sum = wire6::transport_checksum(ip.source, ip.destination, 58, ip.data);
    frame.bytes[42..44].copy_from_slice(&sum.to_be_bytes());
    assert_eq!(
        n.ingest(
            i,
            wire::wrap_ethernet(frame, mac(last), Ipv6::ALL_NODES.multicast_mac()).as_bytes(),
            1000,
            &mut credit()
        ),
        Ok(Receive::RouterAdvertisement)
    );
}

#[test]
fn router_flag_withdrawal_reselects_real_ra_route_and_purges_old_mac_data() {
    use crate::network::ipv6::ra::Route6;
    let (mut n, i, s) = setup();
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    learn_router(&mut n, i, 2);
    learn_router(&mut n, i, 3);
    assert_eq!(
        n.ipv6_route(i, offlink().address),
        Ok(Route6::LearnedRouter {
            next_hop: router(2)
        })
    );
    assert!(
        matches!(n.send_udp6(s, offlink(), b"resolve-router", 1000), Ok(SendOutcome::Resolving { next_hop, .. }) if next_hop == router(2))
    );
    n.take_transmit(i, &mut credit()).unwrap();
    na_target(&mut n, i, 1000, router(2), mac(2), 0xe0, true).unwrap();
    n.send_udp6(s, offlink(), b"old-route-data", 1000).unwrap();
    // Override-clear with a changed MAC must retain router identity too.
    na_target(&mut n, i, 1001, router(2), mac(4), 0x40, true).unwrap();
    assert_eq!(
        n.ipv6_route(i, offlink().address),
        Ok(Route6::LearnedRouter {
            next_hop: router(2)
        })
    );
    let before = n.stats(i).unwrap();
    na_target(&mut n, i, 1002, router(2), mac(2), 0x60, false).unwrap();
    assert_eq!(
        n.ipv6_route(i, offlink().address),
        Ok(Route6::LearnedRouter {
            next_hop: router(3)
        })
    );
    assert_eq!(n.stats(i).unwrap().tx_discarded, before.tx_discarded + 1);
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    assert!(
        matches!(n.send_udp6(s, offlink(), b"replacement-route", 1002), Ok(SendOutcome::Resolving { next_hop, .. }) if next_hop == router(3))
    );
    let frame = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        wire6::packet(wire::ethernet(frame.as_bytes()).unwrap().data)
            .unwrap()
            .destination,
        router(3).solicited_node()
    );
}

#[test]
fn failed_initial_router_resolution_removes_only_that_learned_default() {
    use crate::network::ipv6::ra::Route6;
    let (mut n, i, s) = setup();
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    learn_router(&mut n, i, 2);
    learn_router(&mut n, i, 3);
    n.send_udp6(s, offlink(), b"unanswered", 1000).unwrap();
    for now in [1000, 2000, 3000] {
        n.poll_ipv6_neighbors(i, now).unwrap();
        n.take_transmit(i, &mut credit()).unwrap();
        n.poll_ipv6_neighbors(i, now).unwrap();
    }
    n.poll_ipv6_neighbors(i, 3999).unwrap();
    assert_eq!(
        n.ipv6_route(i, offlink().address),
        Ok(Route6::LearnedRouter {
            next_hop: router(2)
        })
    );
    n.poll_ipv6_neighbors(i, 4000).unwrap();
    assert_eq!(
        n.ipv6_route(i, offlink().address),
        Ok(Route6::LearnedRouter {
            next_hop: router(3)
        })
    );
    assert_eq!(n.ipv6_neighbor(i, router(2)), Ok(NeighborSnapshot6::Absent));
}

#[test]
fn incomplete_requires_option_and_published_ns_and_unknown_na_never_allocates() {
    let (mut n, i, s) = setup();
    assert_eq!(
        na(&mut n, i, 1000, mac(2), 0x60, true),
        Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor))
    );
    assert_eq!(snapshot(&n, i), NeighborSnapshot6::Absent);
    send(&mut n, s, 1000).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    let original = snapshot(&n, i);
    assert_eq!(
        na(&mut n, i, 1000, mac(2), 0x60, false),
        Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor))
    );
    assert_eq!(snapshot(&n, i), original);
    assert_eq!(
        na(&mut n, i, 1000, mac(2), 0x20, true),
        Ok(Receive::NeighborLearned)
    );
    assert_eq!(snapshot(&n, i), cached(State::Stale, false));
}
