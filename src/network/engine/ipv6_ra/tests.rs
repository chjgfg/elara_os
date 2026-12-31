use super::*;
use crate::network::{
    egress::SelectionError,
    ipv6::{
        nd,
        ra::{Lifetime6, RA_PREFIXES, RA_ROUTERS},
    },
    Endpoint6, Ipv6Config,
};
use core::matches;

fn address(subnet: u8, last: u8) -> Ipv6 {
    Ipv6([
        0x20, 1, 0xd, 0xb8, 0, 0, 0, subnet, 0, 0, 0, 0, 0, 0, 0, last,
    ])
}
fn router(last: u8) -> Ipv6 {
    Ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
fn mac(last: u8) -> Mac {
    Mac([2, 0, 0, 0, 0, last])
}
fn credit() -> Budget {
    Budget::new(100_000, 100_000, 100)
}
fn setup(gateway: Option<Ipv6>) -> (Network, InterfaceId, SocketId) {
    let mut n = Network::new().unwrap();
    let i = n
        .add_interface(InterfaceConfig::ethernet(mac(1), Ipv4([10, 0, 0, 1]), 24, 1500).unwrap())
        .unwrap();
    n.configure_ipv6(
        i,
        Ipv6Config::new(address(0, 1), 64, gateway).unwrap(),
        0,
        0,
    )
    .unwrap();
    n.poll_ipv6_dad(i, 0).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_dad(i, 0).unwrap();
    assert_eq!(
        n.poll_ipv6_dad(i, 1000).unwrap().state,
        crate::network::AddressState6::Preferred
    );
    let socket = n.bind_udp6(i, 5000).unwrap();
    (n, i, socket)
}
fn checksum(frame: &mut Frame) {
    frame.bytes[42..44].fill(0);
    let ip = wire6::packet(frame.as_bytes()).unwrap();
    let sum = wire6::transport_checksum(ip.source, ip.destination, 58, ip.data);
    frame.bytes[42..44].copy_from_slice(&sum.to_be_bytes());
}
fn advertisement(last: u8, lifetime: u16) -> Frame {
    let mut frame = Frame::empty();
    frame.len = 64;
    frame.bytes[0] = 0x60;
    frame.bytes[4..6].copy_from_slice(&24u16.to_be_bytes());
    frame.bytes[6] = 58;
    frame.bytes[7] = 255;
    frame.bytes[8..24].copy_from_slice(&router(last).0);
    frame.bytes[24..40].copy_from_slice(&Ipv6::ALL_NODES.0);
    frame.bytes[40] = 134;
    frame.bytes[46..48].copy_from_slice(&lifetime.to_be_bytes());
    frame.bytes[56] = 1;
    frame.bytes[57] = 1;
    frame.bytes[58..64].copy_from_slice(&mac(last).0);
    checksum(&mut frame);
    frame
}
fn prefix(frame: &mut Frame, subnet: u8, lifetime: u32, on_link: bool) {
    let at = frame.len;
    frame.len += 32;
    frame.bytes[4..6].copy_from_slice(&((frame.len - 40) as u16).to_be_bytes());
    frame.bytes[at] = 3;
    frame.bytes[at + 1] = 4;
    frame.bytes[at + 2] = 64;
    frame.bytes[at + 3] = if on_link { 0x80 } else { 0 };
    frame.bytes[at + 4..at + 8].copy_from_slice(&lifetime.to_be_bytes());
    frame.bytes[at + 16..at + 32].copy_from_slice(&address(subnet, 7).0);
    checksum(frame);
}
fn deliver(
    n: &mut Network,
    i: InterfaceId,
    packet: Frame,
    last: u8,
    now: u64,
) -> Result<Receive, Error> {
    let frame = wire::wrap_ethernet(packet, mac(last), Ipv6::ALL_NODES.multicast_mac());
    n.ingest(i, frame.as_bytes(), now, &mut credit())
}
fn learn(n: &mut Network, i: InterfaceId, last: u8, lifetime: u16, now: u64) {
    assert_eq!(
        deliver(n, i, advertisement(last, lifetime), last, now),
        Ok(Receive::RouterAdvertisement)
    );
}

#[test]
fn managed_withdrawal_retires_only_unsubmitted_dad_without_reordering_ipv4() {
    use crate::network::AddressState6;
    let mut n = Network::new().unwrap();
    let local = Ipv4([10, 0, 0, 1]);
    let i = n
        .add_interface(InterfaceConfig::ethernet(mac(1), local, 24, 1500).unwrap())
        .unwrap();
    let ipv4 = n.bind_udp(i, 4000).unwrap();
    let dst = Endpoint {
        address: local,
        port: 4000,
    };
    n.configure_ipv6(i, Ipv6Config::new(router(1), 64, None).unwrap(), 0, 0)
        .unwrap();
    n.send_udp(ipv4, dst, b"before", 0).unwrap();
    assert_eq!(
        n.poll_ipv6_dad(i, 0).unwrap().state,
        AddressState6::ProbeQueued
    );
    n.send_udp(ipv4, dst, b"after", 0).unwrap();
    let [Some(before), Some(dad), Some(after), None] = n.egress_candidates(i).unwrap() else {
        panic!("expected DAD between two live IPv4 frames");
    };
    n.withdraw_ipv6_autoconfiguration(i).unwrap();
    assert_eq!(
        n.egress_candidates(i).unwrap(),
        [Some(before), Some(after), None, None],
        "IPV6_MANAGER_DAD_FIFO"
    );
    assert_eq!(n.stats(i).unwrap().tx_discarded, 1);
    assert_eq!(
        n.transmit_candidate_recorded_with::<()>(dad, &mut credit(), 0, |_, _| panic!(
            "retired DAD reached NIC"
        )),
        Err(SelectionError::StaleCandidate)
    );
    assert_eq!(
        n.ipv6_address(i).unwrap().state,
        AddressState6::ProbeNeeded { not_before: 0 }
    );
    n.take_transmit(i, &mut credit()).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_dad(i, 0).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    n.withdraw_ipv6_autoconfiguration(i).unwrap();
    assert_eq!(
        n.ipv6_address(i).unwrap().state,
        AddressState6::ProbeSubmitted
    );
    assert_eq!(
        n.poll_ipv6_dad(i, 20).unwrap().state,
        AddressState6::Waiting { until: 1020 }
    );
}

#[test]
fn resilient_discovery_rearms_only_after_last_router_expires_or_withdraws() {
    use crate::network::ipv6::rs::{
        Poll6::{NeedsSample, Progress},
        RouterSolicitation6::{Queued, RouterReceived, Waiting},
    };
    for withdrawal in [false, true] {
        let (mut n, i, _) = setup(None);
        n.set_ipv6_router_discovery(i, true, 1000).unwrap();
        n.poll_ipv6_resilient_rs(i, 1000, Some(0)).unwrap();
        assert_eq!(
            n.poll_ipv6_resilient_rs(i, 1000, None),
            Ok(Progress(Queued { accepted: 0 }))
        );
        learn(&mut n, i, 2, 1, 1000);
        learn(&mut n, i, 3, if withdrawal { 10 } else { 2 }, 1000);
        assert!(n.egress_candidates(i).unwrap().iter().all(Option::is_none));
        assert_eq!(
            n.poll_ipv6_resilient_rs(i, 2999, None),
            Ok(Progress(RouterReceived { accepted: 0 }))
        );
        assert_eq!(
            n.ipv6_route(i, address(8, 3)),
            Ok(Route6::LearnedRouter {
                next_hop: router(3)
            })
        );
        if withdrawal {
            learn(&mut n, i, 3, 0, 3000);
        }
        assert_eq!(
            n.poll_ipv6_resilient_rs(i, 3000, None),
            Ok(NeedsSample),
            "RS_LOST_LAST_ROUTER"
        );
        assert_eq!(n.ipv6_route(i, address(8, 3)), Ok(Route6::Unavailable));
        assert_eq!(
            n.poll_ipv6_resilient_rs(i, 3000, Some(0)),
            Ok(Progress(Waiting {
                accepted: 0,
                retry_at: 6600
            })),
            "RS_CHURN_GUARD"
        );
        learn(&mut n, i, 2, 0, 6599);
        assert_eq!(
            n.poll_ipv6_resilient_rs(i, 6600, None),
            Ok(Progress(Queued { accepted: 0 }))
        );
    }
}

#[test]
fn zero_lifetime_ra_cannot_cancel_queued_or_waiting_router_solicitation() {
    use crate::network::ipv6::rs::RouterSolicitation6::{Queued, Waiting};
    let (mut n, i, _) = setup(None);
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, 1000),
        Ok(Queued { accepted: 0 })
    );
    let ticket = n.egress_candidates(i).unwrap()[0].unwrap();
    let mut ra = advertisement(2, 0);
    prefix(&mut ra, 7, 10, true);
    assert_eq!(
        deliver(&mut n, i, ra, 2, 1001),
        Ok(Receive::RouterAdvertisement)
    );
    assert!(matches!(
        n.ipv6_route(i, address(7, 3)),
        Ok(Route6::LearnedOnLink { .. })
    ));
    assert_eq!(n.ipv6_route(i, address(8, 3)), Ok(Route6::Unavailable));
    assert_eq!(
        n.egress_candidates(i).unwrap()[0],
        Some(ticket),
        "RS_ZERO_KEEP_TICKET"
    );
    n.take_transmit(i, &mut credit()).unwrap();
    let wait = Waiting {
        accepted: 1,
        retry_at: 5002,
    };
    assert_eq!(n.poll_ipv6_router_solicitation(i, 1002), Ok(wait));
    learn(&mut n, i, 2, 0, 5001);
    assert_eq!(
        n.ipv6_router_solicitation(i),
        Ok(wait),
        "RS_ZERO_KEEP_DEADLINE"
    );
    assert_eq!(
        n.poll_ipv6_router_solicitation(i, 5002),
        Ok(Queued { accepted: 1 })
    );
}

#[test]
fn detect_ra_slla_routes_first_udp_as_stale_and_retires_old_mac() {
    use crate::network::ipv6::nud::{Mode, State, Timers};
    use crate::network::NeighborSnapshot6::Cached;
    let (mut n, i, s) = setup(None);
    n.set_ipv6_neighbor_detection(i, Mode::Detect(Timers::new(30_000, 1000).unwrap()), 1000)
        .unwrap();
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    learn(&mut n, i, 2, 300, 1000);
    let cached = |last, state| {
        Ok(Cached {
            mac: mac(last),
            state,
            router: true,
        })
    };
    assert_eq!(
        n.ipv6_neighbor(i, router(2)),
        cached(2, State::Stale),
        "ND_RA_STALE"
    );
    assert!(matches!(
        n.send_udp6(s, endpoint(), b"first", 1000),
        Ok(SendOutcome::Queued { .. })
    ));
    let packet = n.take_transmit(i, &mut credit()).unwrap();
    let eth = wire::ethernet(packet.as_bytes()).unwrap();
    assert_eq!(eth.destination, mac(2));
    assert_eq!(wire6::packet(eth.data).unwrap().protocol, 17);
    learn(&mut n, i, 2, 300, 1010);
    assert_eq!(
        n.ipv6_neighbor(i, router(2)),
        cached(2, State::Delay { until: 6000 }),
        "ND_RA_SAME_MAC"
    );
    n.send_udp6(s, endpoint(), b"old", 1020).unwrap();
    n.poll_ipv6_neighbors(i, 6000).unwrap();
    let before = n.stats(i).unwrap().tx_discarded;
    let mut changed = advertisement(2, 300);
    changed.bytes[58..64].copy_from_slice(&mac(7).0);
    checksum(&mut changed);
    assert!(deliver(&mut n, i, changed.clone(), 2, 6001).is_err());
    assert_eq!(n.stats(i).unwrap().tx_discarded, before);
    deliver(&mut n, i, changed, 7, 6002).unwrap();
    assert_eq!(n.ipv6_neighbor(i, router(2)), cached(7, State::Stale));
    assert_eq!(n.stats(i).unwrap().tx_discarded, before + 2, "ND_RA_PURGE");
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
    n.send_udp6(s, endpoint(), b"fresh", 6002).unwrap();
    let packet = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        wire::ethernet(packet.as_bytes()).unwrap().destination,
        mac(7)
    );
}

#[test]
fn bare_ra_changes_only_router_identity_even_on_withdrawal_or_pending_resolution() {
    use crate::network::ipv6::nud::{Mode, State, Timers};
    use crate::network::NeighborSnapshot6::{Absent, Cached};
    let (mut n, i, s) = setup(None);
    n.set_ipv6_neighbor_detection(i, Mode::Detect(Timers::new(30_000, 1000).unwrap()), 1000)
        .unwrap();
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    let bare = |n: &mut Network, lifetime, now| {
        let mut p = advertisement(2, lifetime);
        p.len = 56;
        p.bytes[4..6].copy_from_slice(&16u16.to_be_bytes());
        checksum(&mut p);
        assert_eq!(deliver(n, i, p, 2, now), Ok(Receive::RouterAdvertisement));
    };
    bare(&mut n, 0, 1000);
    assert_eq!(n.ipv6_neighbor(i, router(2)), Ok(Absent), "ND_RA_NO_MAC");
    let target = Endpoint6 {
        address: router(2),
        port: 6000,
    };
    n.send_udp6(s, target, b"pending", 1000).unwrap();
    let before = n.ipv6_neighbor(i, router(2));
    bare(&mut n, 300, 1001);
    assert_eq!(n.ipv6_neighbor(i, router(2)), before);
    let ns = nd::unicast_solicitation(router(2), address(0, 1), mac(2));
    let frame = wire::wrap_ethernet(ns, mac(2), mac(1));
    n.ingest(i, frame.as_bytes(), 1002, &mut credit()).unwrap();
    assert_eq!(
        n.ipv6_neighbor(i, router(2)),
        Ok(Cached {
            mac: mac(2),
            state: State::Stale,
            router: true
        }),
        "ND_ROUTER_PENDING"
    );
    n.take_transmit(i, &mut credit()).unwrap();
    n.send_udp6(s, target, b"first", 1003).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_neighbors(i, 6003).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    let host = nd::advertisement(router(2), address(0, 1), mac(2), true);
    n.ingest(
        i,
        wire::wrap_ethernet(host, mac(2), mac(1)).as_bytes(),
        6004,
        &mut credit(),
    )
    .unwrap();
    let reachable = |router| {
        Ok(Cached {
            mac: mac(2),
            state: State::Reachable { until: 36004 },
            router,
        })
    };
    assert_eq!(n.ipv6_neighbor(i, router(2)), reachable(false));
    bare(&mut n, 300, 6005);
    assert_eq!(
        n.ipv6_route(i, endpoint().address),
        Ok(Route6::LearnedRouter {
            next_hop: router(2)
        })
    );
    bare(&mut n, 0, 6006);
    assert_eq!(n.ipv6_route(i, endpoint().address), Ok(Route6::Unavailable));
    n.ingest(i, frame.as_bytes(), 6007, &mut credit()).unwrap();
    assert_eq!(
        n.ipv6_neighbor(i, router(2)),
        reachable(true),
        "ND_ROUTER_WITHDRAWAL"
    );
}

#[test]
fn validated_ra_updates_managed_timers_atomically_without_confirming_neighbors() {
    use crate::network::ipv6::nud::{Mode, Parameters, SampleResult, SamplingStatus};
    let (mut n, i, _) = setup(None);
    let SampleResult::Sampled(initial) = Parameters::new(30_000, 1000)
        .unwrap()
        .sample(u64::MAX, 1000)
        .unwrap()
    else {
        panic!("accepted fixture word")
    };
    n.set_ipv6_neighbor_detection(i, Mode::Detect(initial), 1000)
        .unwrap();
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    let mut packet = advertisement(2, 100);
    packet.bytes[48..52].copy_from_slice(&40_000u32.to_be_bytes());
    packet.bytes[52..56].copy_from_slice(&2000u32.to_be_bytes());
    checksum(&mut packet);
    deliver(&mut n, i, packet, 2, 1000).unwrap();
    let Mode::Detect(pending) = n.ipv6_neighbor_timers(i).unwrap() else {
        panic!("managed mode must survive RA")
    };
    assert_eq!(
        pending.sampling_status(1000),
        Ok(SamplingStatus::Required {
            parameters: Parameters::new(40_000, 2000).unwrap()
        })
    );
    assert_eq!(pending.retransmit_ms(), 2000);
    assert_eq!(
        n.ipv6_neighbor(i, router(2)),
        Ok(crate::network::NeighborSnapshot6::Cached {
            mac: mac(2),
            state: crate::network::ipv6::nud::State::Stale,
            router: true,
        })
    );
    let route = n.ipv6_router_discovery(i).unwrap();
    let mut invalid = advertisement(3, 200);
    invalid.bytes[48..52].copy_from_slice(&3_600_001u32.to_be_bytes());
    checksum(&mut invalid);
    assert_eq!(
        deliver(&mut n, i, invalid, 3, 1001),
        Err(Error::InvalidConfig)
    );
    assert_eq!(
        n.ipv6_router_discovery(i).unwrap(),
        route,
        "invalid timer cannot half-install an RA route"
    );
    assert_eq!(n.ipv6_neighbor_timers(i), Ok(Mode::Detect(pending)));
    let SampleResult::Sampled(fresh) = Parameters::new(40_000, 2000)
        .unwrap()
        .sample(u64::MAX, 1002)
        .unwrap()
    else {
        panic!("accepted fixture word")
    };
    assert_eq!(
        n.refresh_ipv6_neighbor_timers(i, initial, fresh, 1002),
        Err(Error::StaleNeighborTimers)
    );
    n.refresh_ipv6_neighbor_timers(i, pending, fresh, 1002)
        .unwrap();
    deliver(&mut n, i, advertisement(2, 100), 2, 1002).unwrap();
    assert_eq!(
        n.ipv6_neighbor_timers(i),
        Ok(Mode::Detect(fresh)),
        "unspecified fields preserve sampled timer and refresh deadline"
    );
    let before = n.ipv6_router_discovery(i).unwrap();
    let mut corrupt = advertisement(3, 200);
    corrupt.bytes[48..52].copy_from_slice(&50_000u32.to_be_bytes());
    assert!(deliver(&mut n, i, corrupt, 3, 1003).is_err());
    assert_eq!(
        n.ipv6_neighbor_timers(i),
        Ok(Mode::Detect(fresh)),
        "checksum gate precedes all parameter updates"
    );
    assert_eq!(n.ipv6_router_discovery(i).unwrap(), before);
}
fn endpoint() -> Endpoint6 {
    Endpoint6 {
        address: address(9, 2),
        port: 6000,
    }
}
fn resolve(n: &mut Network, i: InterfaceId, socket: SocketId, now: u64) {
    assert!(
        matches!(n.send_udp6(socket, endpoint(), b"resolve", now).unwrap(), SendOutcome::Resolving { next_hop, .. } if next_hop == router(2))
    );
    let frame = n.take_transmit(i, &mut credit()).unwrap();
    let eth = wire::ethernet(frame.as_bytes()).unwrap();
    let ip = wire6::packet(eth.data).unwrap();
    assert_eq!(eth.destination, router(2).solicited_node().multicast_mac());
    assert!(
        matches!(nd::parse(&ip, mac(1)).unwrap(), nd::Message::Solicitation { target, .. } if target == router(2))
    );
    let reply = nd::advertisement(router(2), address(0, 1), mac(2), true);
    let frame = wire::wrap_ethernet(reply, mac(2), mac(1));
    assert_eq!(
        n.ingest(i, frame.as_bytes(), now, &mut credit()),
        Ok(Receive::NeighborLearned)
    );
}
fn queued(lifetime: u16) -> (Network, InterfaceId, SocketId) {
    let (mut n, i, socket) = setup(None);
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    learn(&mut n, i, 2, lifetime, 1000);
    resolve(&mut n, i, socket, 1000);
    n.send_udp6(socket, endpoint(), b"payload", 1000).unwrap();
    (n, i, socket)
}

#[test]
fn opt_in_ra_routes_real_udp6_through_published_ns_na_without_trusting_slla() {
    let (mut n, i, socket) = setup(None);
    assert_eq!(n.ipv6_router_discovery(i), Ok(RouterDiscovery6::Disabled));
    assert!(deliver(&mut n, i, advertisement(2, 30), 2, 1000).is_err());
    assert_eq!(
        n.send_udp6(socket, endpoint(), b"none", 1000),
        Err(Error::NoRoute)
    );
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    learn(&mut n, i, 2, 30, 1000);
    assert_eq!(
        n.ipv6_route(i, endpoint().address),
        Ok(Route6::LearnedRouter {
            next_hop: router(2)
        })
    );
    assert!(
        n.interface(i.slot).neighbors.iter().all(Option::is_none),
        "RA SLLA never becomes reachable neighbor evidence"
    );
    resolve(&mut n, i, socket, 1000);
    assert!(matches!(
        n.send_udp6(socket, endpoint(), b"real payload", 1000),
        Ok(SendOutcome::Queued { .. })
    ));
    let frame = n.take_transmit(i, &mut credit()).unwrap();
    let eth = wire::ethernet(frame.as_bytes()).unwrap();
    let ip = wire6::packet(eth.data).unwrap();
    assert_eq!((eth.source, eth.destination), (mac(1), mac(2)));
    assert_eq!(
        (ip.source, ip.destination),
        (address(0, 1), endpoint().address)
    );
    assert_eq!(wire6::udp(&ip).unwrap().data, b"real payload");
    assert_eq!(n.ipv6_address(i).unwrap().address, address(0, 1));
}

#[test]
fn learned_prefix_router_lifetimes_are_independent_and_static_policy_wins() {
    let (mut n, i, _) = setup(Some(router(8)));
    let original = n.ipv6_address(i).unwrap();
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    let mut packet = advertisement(2, 1);
    prefix(&mut packet, 9, 10, true);
    deliver(&mut n, i, packet, 2, 1000).unwrap();
    assert_eq!(
        n.ipv6_route(i, address(0, 3)),
        Ok(Route6::StaticOnLink {
            next_hop: address(0, 3)
        })
    );
    assert_eq!(
        n.ipv6_route(i, endpoint().address),
        Ok(Route6::StaticGateway {
            next_hop: router(8)
        })
    );
    assert_eq!(n.ipv6_address(i).unwrap(), original);
    let (mut n, i, _) = setup(None);
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    let mut packet = advertisement(2, 0);
    prefix(&mut packet, 9, u32::MAX, true);
    deliver(&mut n, i, packet, 2, 1000).unwrap();
    let mut clear_flag = advertisement(2, 0);
    prefix(&mut clear_flag, 9, 0, false);
    deliver(&mut n, i, clear_flag, 2, 1000).unwrap();
    assert_eq!(
        n.ipv6_route(i, endpoint().address),
        Ok(Route6::LearnedOnLink {
            next_hop: endpoint().address
        })
    );
    assert!(
        matches!(n.ipv6_router_discovery(i).unwrap(), RouterDiscovery6::Enabled { prefixes, .. } if prefixes[0].is_some_and(|p| p.lifetime == Lifetime6::Infinite))
    );
    let mut withdraw = advertisement(2, 50);
    prefix(&mut withdraw, 9, 0, true);
    deliver(&mut n, i, withdraw, 2, 1000).unwrap();
    assert_eq!(
        n.ipv6_route(i, endpoint().address),
        Ok(Route6::LearnedRouter {
            next_hop: router(2)
        })
    );
    learn(&mut n, i, 2, 0, 1000);
    assert_eq!(
        n.ipv6_route(i, endpoint().address),
        Ok(Route6::Unavailable),
        "zero lifetime removes the selected learned router"
    );
    let mut pio = advertisement(2, 0);
    prefix(&mut pio, 9, 1, true);
    deliver(&mut n, i, pio, 2, 1000).unwrap();
    n.poll_ipv6_router_discovery(i, 2000).unwrap();
    assert_eq!(n.ipv6_route(i, endpoint().address), Ok(Route6::Unavailable));
}

#[test]
fn exact_expiry_stops_backend_and_direct_commit_without_spending_budget() {
    let (mut n, i, _) = queued(1);
    let c = n.egress_candidates(i).unwrap()[0].unwrap();
    let mut b = credit();
    let remaining = b.remaining();
    let stats = n.stats(i).unwrap();
    assert_eq!(
        n.transmit_candidate_recorded_with::<()>(c, &mut b, 2000, |_, _| panic!(
            "expired RA route cannot reach backend"
        )),
        Err(SelectionError::Network(Error::NoRoute))
    );
    assert_eq!(n.take_transmit(i, &mut b).err(), Some(Error::NoRoute));
    assert_eq!(b.remaining(), remaining);
    assert_eq!(n.stats(i).unwrap(), stats);
    assert_eq!(
        n.egress_candidates(i).unwrap()[0],
        Some(c),
        "expiry must not move a selected queue position"
    );
    assert_eq!(n.poll_ipv6_router_discovery(i, 2000), Ok(1));
    assert_eq!(n.take_transmit(i, &mut b).err(), Some(Error::WouldBlock));

    // A route may remain valid while ND legitimately relearns a changed MAC.
    // Its previously queued bytes must not continue using the old MAC.
    let (mut n, i, socket) = queued(120);
    assert!(matches!(
        n.send_udp6(socket, endpoint(), b"retry", 61_000),
        Ok(SendOutcome::Resolving { .. })
    ));
    let solicitation = n.egress_candidates(i).unwrap()[1].unwrap();
    assert!(matches!(
        n.transmit_candidate_recorded_with(solicitation, &mut credit(), 61_000, |_, _| {
            TransmitStatus::<()>::Accepted
        }),
        Ok(crate::network::RecordedTransmit::Accepted(_))
    ));
    let reply = wire::wrap_ethernet(
        nd::advertisement(router(2), address(0, 1), mac(3), true),
        mac(3),
        mac(1),
    );
    assert_eq!(
        n.ingest(i, reply.as_bytes(), 61_000, &mut credit()),
        Ok(Receive::NeighborLearned)
    );
    let mut b = credit();
    let remaining = b.remaining();
    assert_eq!(
        n.transmit_recorded_with::<()>(i, &mut b, 61_000, |_| panic!(
            "changed neighbor MAC cannot reach backend"
        )),
        Err(Error::NoRoute)
    );
    assert_eq!(b.remaining(), remaining);
    assert_eq!(n.poll_ipv6_router_discovery(i, 61_000), Ok(1));
}

#[test]
fn withdrawal_purges_only_invalid_data_and_preserves_ipv4_nd_and_survivor_fifo() {
    let (mut n, i, socket) = queued(30);
    let old = n.egress_candidates(i).unwrap()[0].unwrap();
    n.send_udp6(
        socket,
        Endpoint6 {
            address: address(0, 1),
            port: 5000,
        },
        b"survivor",
        1000,
    )
    .unwrap();
    let static_data = n.egress_candidates(i).unwrap()[1].unwrap();
    n.enqueue(
        i.slot,
        wire::wrap_ethernet(
            nd::solicitation(address(0, 1), router(7), mac(1)),
            mac(1),
            router(7).solicited_node().multicast_mac(),
        ),
    )
    .unwrap();
    let control = n.egress_candidates(i).unwrap()[2].unwrap();
    let socket4 = n.bind_udp(i, 4000).unwrap();
    n.send_udp(
        socket4,
        Endpoint {
            address: Ipv4([10, 0, 0, 1]),
            port: 4000,
        },
        b"v4",
        1000,
    )
    .unwrap();
    let ipv4 = n.egress_candidates(i).unwrap()[3].unwrap();
    learn(&mut n, i, 2, 0, 1000);
    let remaining = n.egress_candidates(i).unwrap();
    assert_eq!(
        remaining,
        [Some(static_data), Some(control), Some(ipv4), None]
    );
    assert_eq!(n.stats(i).unwrap().tx_discarded, 1);
    assert_eq!(
        n.transmit_candidate_recorded_with::<()>(old, &mut credit(), 1000, |_, _| panic!(
            "withdrawn candidate cannot reach backend"
        )),
        Err(SelectionError::StaleCandidate)
    );
    assert!(matches!(
        n.transmit_candidate_recorded_with(static_data, &mut credit(), 1000, |_, bytes| {
            assert!(bytes.ends_with(b"survivor"));
            TransmitStatus::<()>::Accepted
        }),
        Ok(crate::network::RecordedTransmit::Accepted(_))
    ));
}

#[test]
fn disable_link_cycle_and_scoped_handles_do_not_resurrect_old_learned_routes() {
    let (mut n, i, _) = queued(30);
    assert_eq!(n.set_ipv6_router_discovery(i, false, 1000), Ok(1));
    assert_eq!(n.ipv6_router_discovery(i), Ok(RouterDiscovery6::Disabled));
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    assert_eq!(n.ipv6_route(i, endpoint().address), Ok(Route6::Unavailable));
    learn(&mut n, i, 2, 30, 1000);
    n.set_link(i, false).unwrap();
    assert_eq!(n.poll_ipv6_router_discovery(i, 1000), Err(Error::LinkDown));
    n.set_link(i, true).unwrap();
    assert_eq!(n.ipv6_route(i, endpoint().address), Ok(Route6::Unavailable));
    let (mut foreign, _, _) = setup(None);
    assert_eq!(
        foreign.set_ipv6_router_discovery(i, true, 1000),
        Err(Error::StaleInterface)
    );
    n.remove_interface(i).unwrap();
    assert_eq!(n.ipv6_router_discovery(i), Err(Error::StaleInterface));
    assert_eq!(
        n.set_ipv6_router_discovery(i, false, 1000),
        Err(Error::StaleInterface)
    );
}

#[test]
fn malformed_ra_source_hop_code_checksum_options_and_slla_leave_routes_unchanged() {
    let (mut n, i, _) = setup(None);
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    learn(&mut n, i, 2, 30, 1000);
    let state = n.ipv6_router_discovery(i).unwrap();
    for case in 0..12 {
        let mut packet = advertisement(3, 50);
        match case {
            0 => packet.bytes[8..24].copy_from_slice(&address(0, 3).0),
            1 => packet.bytes[7] = 64,
            2 => packet.bytes[41] = 1,
            3 => packet.bytes[42] ^= 1,
            4 => packet.bytes[57] = 0,
            5 => packet.bytes[57] = 2,
            6 => packet.bytes[63] = 9,
            7 => {
                packet.len += 8;
                packet.bytes[4..6].copy_from_slice(&32u16.to_be_bytes());
                packet.bytes[64..72].copy_from_slice(&[1, 1, 2, 0, 0, 0, 0, 3]);
            }
            8 => {
                prefix(&mut packet, 9, 10, true);
                packet.bytes[66] = 129;
            }
            9 => {
                prefix(&mut packet, 9, 10, true);
                packet.bytes[65] = 3;
            }
            10 => {
                packet.len += 1;
                packet.bytes[4..6].copy_from_slice(&25u16.to_be_bytes());
            }
            11 => {
                packet.bytes[56] = 5;
                packet.bytes[57] = 1;
                packet.len += 8;
                packet.bytes[4..6].copy_from_slice(&32u16.to_be_bytes());
                packet.bytes[64] = 5;
                packet.bytes[65] = 2;
            }
            _ => unreachable!(),
        }
        if case != 3 {
            checksum(&mut packet);
        }
        assert!(
            deliver(&mut n, i, packet, 3, 1000).is_err(),
            "malformed RA must fail before learning, case {case}"
        );
        assert_eq!(n.ipv6_router_discovery(i).unwrap(), state);
    }
}

#[test]
fn capacity_and_time_overflow_fail_atomically_without_overwriting_live_routes() {
    let (mut n, i, _) = setup(None);
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    for last in 2..2 + RA_ROUTERS as u8 {
        learn(&mut n, i, last, 30, 1000);
    }
    let full = n.ipv6_router_discovery(i).unwrap();
    assert_eq!(
        deliver(&mut n, i, advertisement(4, 50), 4, 1000),
        Err(Error::RouteFull)
    );
    assert_eq!(n.ipv6_router_discovery(i).unwrap(), full);
    let mut packet = advertisement(2, 50);
    for subnet in 1..=RA_PREFIXES as u8 {
        prefix(&mut packet, subnet, 30, true);
    }
    deliver(&mut n, i, packet, 2, 1000).unwrap();
    let full = n.ipv6_router_discovery(i).unwrap();
    let mut overflow = advertisement(2, 200);
    prefix(&mut overflow, 9, 30, true);
    assert_eq!(deliver(&mut n, i, overflow, 2, 1000), Err(Error::RouteFull));
    assert_eq!(n.ipv6_router_discovery(i).unwrap(), full);
    let (mut n, i, _) = setup(None);
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    let mut overflow = advertisement(2, 1);
    prefix(&mut overflow, 9, 10, true);
    assert_eq!(
        deliver(&mut n, i, overflow, 2, u64::MAX - 1500),
        Err(Error::TimeOverflow)
    );
    assert!(
        matches!(n.ipv6_router_discovery(i).unwrap(), RouterDiscovery6::Enabled { routers, prefixes } if routers.iter().all(Option::is_none) && prefixes.iter().all(Option::is_none))
    );
}

#[test]
fn original_filter_budget_clock_destination_and_endpoint_gates_still_apply() {
    let (mut n, i, _) = setup(None);
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    let packet = wire::wrap_ethernet(
        advertisement(2, 30),
        mac(2),
        Ipv6::ALL_NODES.multicast_mac(),
    );
    let mut b = Budget::new(packet.len - 1, 1000, 10);
    let before = b.remaining();
    assert_eq!(
        n.ingest(i, packet.as_bytes(), 1000, &mut b),
        Err(Error::BudgetExhausted)
    );
    assert_eq!(b.remaining(), before);
    let mut bad = packet.clone();
    bad.bytes[21] = 64;
    let mut b = credit();
    let before = b.remaining();
    assert!(n.ingest(i, bad.as_bytes(), 1000, &mut b).is_err());
    assert_eq!(b.remaining().receive_bytes, before.receive_bytes - bad.len);
    assert_eq!(b.remaining().packets, before.packets - 1);
    n.set_filter(i, Policy::new(Action::Drop, Action::Allow))
        .unwrap();
    assert_eq!(
        n.ingest(i, packet.as_bytes(), 1000, &mut credit()),
        Ok(Receive::Ignored(Ignore::Filtered))
    );
    assert_eq!(n.ipv6_route(i, endpoint().address), Ok(Route6::Unavailable));
    assert_eq!(
        n.poll_ipv6_router_discovery(i, 999),
        Err(Error::ClockReversed)
    );
    assert_eq!(
        n.ipv6_route(i, Ipv6::ALL_NODES),
        Err(Error::InvalidEndpoint)
    );
    n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
        .unwrap();
    let mut wrong = advertisement(2, 30);
    wrong.bytes[24..40].copy_from_slice(&address(0, 9).0);
    checksum(&mut wrong);
    let wrong = wire::wrap_ethernet(wrong, mac(2), mac(1));
    assert_eq!(
        n.ingest(i, wrong.as_bytes(), 1000, &mut credit()),
        Ok(Receive::Ignored(Ignore::NotForUs))
    );
    assert_eq!(n.ipv6_route(i, endpoint().address), Ok(Route6::Unavailable));
}
