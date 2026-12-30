use super::tests::{
    advertise, candidate, credit, deliver, global, local, mac, policy, primary_ready, ra, ready,
    setup,
};
use super::*;
use crate::network::{
    egress::SelectionError,
    ipv6::addressing::{AddressId6, AddressSlot6, SourcePolicy6, IPV6_ADDRESSES},
    Endpoint, Endpoint6, Ipv6Config, RecordedTransmit, TransmitStatus,
};
use core::matches;

fn activated() -> (Network, InterfaceId, AddressId6) {
    let (mut n, i) = setup();
    advertise(&mut n, i, 1, 20, 10, 1000);
    ready(&mut n, i, 1000);
    let address = candidate(&n, i).id;
    n.activate_ipv6_slaac(i, address, 2000).unwrap();
    (n, i, address)
}

#[test]
fn prefix_expiry_with_live_router_rearms_only_after_activated_valid_lifetime() {
    use crate::network::ipv6::rs::{
        Poll6::{NeedsSample, Progress},
        RouterSolicitation6::*,
    };
    let (mut n, i, old) = activated();
    use crate::network::ipv6::ra::{LearnedRouter6, Lifetime6, RouterDiscovery6};
    // L and A expire together here. Neither is the router lifetime.
    let routers = RouterDiscovery6::Enabled {
        routers: [
            Some(LearnedRouter6 {
                address: local(2),
                lifetime: Lifetime6::Until(301_000),
            }),
            None,
        ],
        prefixes: [None; 4],
    };
    for now in [11_000, 20_999] {
        assert_eq!(
            n.poll_ipv6_resilient_rs(i, now, None),
            Ok(Progress(RouterReceived { accepted: 0 }))
        );
    }
    for now in [21_000, 21_010] {
        assert_eq!(
            n.poll_ipv6_resilient_rs(i, now, None),
            Ok(NeedsSample),
            "PREFIX_REFRESH_DUE"
        );
        assert_eq!(n.ipv6_router_discovery(i).unwrap(), routers);
        assert!(n.egress_candidates(i).unwrap()[0].is_none());
    }
    let waiting = Progress(Waiting {
        accepted: 0,
        retry_at: 24_610,
    });
    assert_eq!(n.poll_ipv6_resilient_rs(i, 21_010, Some(0)), Ok(waiting));
    assert_eq!(n.poll_ipv6_resilient_rs(i, 24_609, None), Ok(waiting));
    assert_eq!(
        n.poll_ipv6_resilient_rs(i, 24_610, None),
        Ok(Progress(Queued { accepted: 0 }))
    );
    assert_eq!(n.ipv6_router_discovery(i).unwrap(), routers);
    n.take_transmit(i, &mut credit()).unwrap();
    advertise(&mut n, i, 1, 30, 20, 24_620);
    assert_eq!(
        n.poll_ipv6_resilient_rs(i, 24_620, None),
        Ok(Progress(RouterReceived { accepted: 1 }))
    );
    let fresh = candidate(&n, i).id;
    assert_eq!(fresh.address(), old.address());
    assert_ne!(fresh, old);
    assert_eq!(
        n.activate_ipv6_slaac(i, fresh, 24_620),
        Err(Error::AddressTentative)
    );
    ready(&mut n, i, 24_620);
    assert_eq!(n.activate_ipv6_slaac(i, old, 25_620), Err(Error::NoRoute));
    n.activate_ipv6_slaac(i, fresh, 25_620).unwrap();
    assert_eq!(n.select_ipv6_source(i, global(2, 18)), Ok(fresh));
}

#[test]
fn prefix_recovery_ignores_inactive_epochs_and_policy_changes_cancel_unsent_rs() {
    use crate::network::ipv6::rs::{Poll6::Progress, RouterSolicitation6::*};
    let (mut n, i) = setup();
    advertise(&mut n, i, 1, 20, 10, 1000);
    ready(&mut n, i, 1000);
    assert_eq!(
        n.poll_ipv6_resilient_rs(i, 21_000, None),
        Ok(Progress(RouterReceived { accepted: 0 })),
        "PREFIX_NO_PASSIVE_RECOVERY"
    );
    for replaced in [false, true] {
        let (mut n, i, _) = activated();
        n.poll_ipv6_resilient_rs(i, 21_000, Some(0)).unwrap();
        assert_eq!(
            n.poll_ipv6_resilient_rs(i, 24_600, None),
            Ok(Progress(Queued { accepted: 0 }))
        );
        let ticket = n.egress_candidates(i).unwrap()[0].unwrap();
        if replaced {
            advertise(&mut n, i, 2, 30, 20, 24_600);
            assert_eq!(candidate(&n, i).prefix, global(2, 0));
        } else {
            n.set_ipv6_slaac(i, SlaacPolicy6::Disabled, 24_600).unwrap();
            n.set_ipv6_slaac(i, policy(), 24_600).unwrap();
        }
        assert!(
            !n.egress_candidates(i).unwrap().contains(&Some(ticket)),
            "PREFIX_REVOKE_QUEUE"
        );
        assert_eq!(
            n.poll_ipv6_resilient_rs(i, 24_601, None),
            Ok(Progress(RouterReceived { accepted: 0 }))
        );
    }
}

#[test]
fn prefix_router_only_ra_preserves_unsent_request_but_stops_after_delivery() {
    use crate::network::ipv6::rs::{Poll6::Progress, RouterSolicitation6::*};
    let (mut n, i, _) = activated();
    n.poll_ipv6_resilient_rs(i, 21_000, Some(0)).unwrap();
    n.poll_ipv6_resilient_rs(i, 24_600, None).unwrap();
    let ticket = n.egress_candidates(i).unwrap()[0].unwrap();
    // L without A supplies a route, not a new autonomous epoch.
    for now in [24_601, 24_602] {
        assert_eq!(
            deliver(&mut n, i, ra(2, 0x80, 64, 30, 20), mac(2), now),
            Ok(Receive::RouterAdvertisement)
        );
        assert_eq!(
            n.egress_candidates(i).unwrap()[0],
            Some(ticket),
            "PREFIX_UNSENT_RA"
        );
    }
    n.take_transmit(i, &mut credit()).unwrap();
    deliver(&mut n, i, ra(2, 0x80, 64, 30, 20), mac(2), 24_603).unwrap();
    assert_eq!(
        n.poll_ipv6_resilient_rs(i, 50_000, None),
        Ok(Progress(RouterReceived { accepted: 1 })),
        "PREFIX_STOP_ON_REPLY"
    );
    assert_eq!(n.select_ipv6_source(i, global(2, 18)), Err(Error::NoRoute));
}

#[test]
fn prefix_loss_is_bounded_by_handoffs_unless_last_default_is_lost() {
    use crate::network::ipv6::rs::{
        Poll6::{NeedsSample, Progress},
        RouterSolicitation6::*,
    };
    for lose_router in [false, true] {
        let (mut n, i, _) = activated();
        let mut now = 21_000;
        for (accepted, delta) in [(0, 3600), (1, 6840), (2, 12996)] {
            assert_eq!(n.poll_ipv6_resilient_rs(i, now, None), Ok(NeedsSample));
            assert_eq!(
                n.poll_ipv6_resilient_rs(i, now, Some(0)),
                Ok(Progress(Waiting {
                    accepted,
                    retry_at: now + delta
                }))
            );
            now += delta;
            let queued = Ok(Progress(Queued { accepted }));
            assert_eq!(n.poll_ipv6_resilient_rs(i, now, None), queued);
            assert_eq!(
                n.transmit_with::<()>(i, &mut credit(), |_| TransmitStatus::Backpressured),
                Ok(TransmitStatus::Backpressured)
            );
            assert_eq!(
                n.set_filter(i, Policy::new(Action::Allow, Action::Drop)),
                Ok(1)
            );
            n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
                .unwrap();
            assert_eq!(n.poll_ipv6_resilient_rs(i, now, None), queued);
            if lose_router && accepted == 1 {
                now = 301_000;
                assert_eq!(n.poll_ipv6_resilient_rs(i, now, None), queued);
            }
            n.take_transmit(i, &mut credit()).unwrap();
        }
        if lose_router {
            assert_eq!(
                n.poll_ipv6_resilient_rs(i, now, None),
                Ok(NeedsSample),
                "PREFIX_ROUTE_PRIORITY"
            );
            assert_eq!(
                n.poll_ipv6_resilient_rs(i, now, Some(0)),
                Ok(Progress(Waiting {
                    accepted: 3,
                    retry_at: now + 24693
                }))
            );
        } else {
            for time in [now, 300_999] {
                assert_eq!(
                    n.poll_ipv6_resilient_rs(i, time, None),
                    Ok(Progress(RouterReceived { accepted: 3 })),
                    "PREFIX_CAP"
                );
            }
            assert_eq!(n.poll_ipv6_resilient_rs(i, 301_000, None), Ok(NeedsSample));
        }
    }
}

#[test]
fn autonomous_echo_reply_preview_and_ingest_share_the_active_address() {
    use crate::network::{ingress::Echo6Preview, ipv6::echo};
    let (mut n, i, id) = activated();
    let peer = global(2, 18);
    let reply = echo::packet(peer, id.address(), echo::Kind::Reply, 7, 8, b"slaac").unwrap();
    let frame = wire::wrap_ethernet(reply, mac(2), mac(1));
    let preview = n.preview_echo6_ingress(i, frame.as_bytes()).unwrap();
    let Echo6Preview::Candidate(rx) = preview else {
        panic!("SLAAC_ECHO_RX_BINDING {preview:?}");
    };
    let binding = rx.binding();
    assert_eq!(binding.local(), id.address());
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 2000, &mut credit()),
        Ok(Receive::EchoReply)
    );
    assert_eq!(
        n.peek_echo6(n.echo6_binding(i).unwrap()),
        Err(Error::WouldBlock)
    );
    let mut payload = [0; 5];
    assert_eq!(
        n.receive_echo6(binding, &mut payload).unwrap().identifier,
        7
    );
    assert_eq!(&payload, b"slaac");
}

#[test]
fn autonomous_echo_deprecation_expiry_and_equal_bytes_never_revive_old_handles() {
    use crate::network::{egress::Origin, ipv6::echo};
    let (mut n, i, id) = activated();
    let peer = global(2, 18);
    let old = n.echo6_binding_for(i, peer).unwrap();
    let control = n.echo6_binding_for(i, local(2)).unwrap();
    assert_eq!(old.address_id(), id);
    assert_eq!(control.local(), local(1));
    n.poll_ipv6_slaac(i, 11_000).unwrap();
    assert_eq!(n.echo6_binding_for(i, peer), Err(Error::NoRoute));
    assert!(matches!(
        n.send_echo6(old, id.address(), 7, 8, b"old", 11_000),
        Ok(SendOutcome::Queued { .. })
    ));
    assert!(
        matches!(n.peek_egress(i, &credit()).unwrap().origin, Origin::Echo6 { binding, .. } if binding == old)
    );
    let ticket = n.egress_candidates(i).unwrap()[0].unwrap();
    for (target, seq) in [(local(1), 1), (id.address(), 2), (local(1), 3)] {
        let reply = echo::packet(peer, target, echo::Kind::Reply, 7, seq, b"old").unwrap();
        assert_eq!(
            deliver(&mut n, i, reply, mac(2), 11_000),
            Ok(Receive::EchoReply)
        );
    }
    assert_eq!(n.peek_echo6(old).unwrap().sequence, 2);
    n.poll_ipv6_slaac(i, 21_000).unwrap();
    assert_eq!(
        n.interface(i.slot).echoes6.len(),
        2,
        "SLAAC_PURGE_EXPIRED_RX"
    );
    assert_eq!(n.receive_echo6(control, &mut [0; 3]).unwrap().sequence, 1);
    assert_eq!(n.receive_echo6(control, &mut [0; 3]).unwrap().sequence, 3);
    assert_eq!(n.validate_echo6_binding(old), Err(Error::StaleTransport));
    advertise(&mut n, i, 1, 20, 10, 21_000);
    assert_eq!(n.echo6_binding_for(i, peer), Err(Error::NoRoute));
    ready(&mut n, i, 21_000);
    n.activate_ipv6_slaac(i, candidate(&n, i).id, 22_000)
        .unwrap();
    let fresh = n.echo6_binding_for(i, peer).unwrap();
    assert_eq!((fresh.epoch(), fresh.local()), (old.epoch(), old.local()));
    assert_ne!(fresh.address_id(), old.address_id());
    assert_eq!(
        n.validate_echo6_binding(old),
        Err(Error::StaleTransport),
        "SLAAC_ECHO_EXACT_EPOCH"
    );
    assert_eq!(n.peek_echo6(fresh), Err(Error::WouldBlock));
    n.send_echo6(fresh, fresh.local(), 7, 8, b"fresh", 22_000)
        .unwrap();
    n.purge_echo6(old, 7).unwrap();
    assert_eq!(
        n.transmit_candidate_recorded_with::<()>(ticket, &mut credit(), 22_000, |_, _| panic!(
            "expired ticket"
        )),
        Err(SelectionError::StaleCandidate)
    );
    assert!(n
        .take_transmit(i, &mut credit())
        .unwrap()
        .as_bytes()
        .ends_with(b"fresh"));
}

fn target(address: Ipv6) -> Endpoint6 {
    Endpoint6 {
        address,
        port: 5000,
    }
}
fn self_queue(n: &mut Network, i: InterfaceId, address: AddressId6) -> SocketId {
    let socket = n.bind_udp6_address(i, address, 5000).unwrap();
    assert!(matches!(
        n.send_udp6(socket, target(address.address()), b"autonomous", n.now),
        Ok(SendOutcome::Queued { .. })
    ));
    socket
}
struct Node {
    n: Network,
    i: InterfaceId,
    address: AddressId6,
    udp: SocketId,
    original: SocketId,
}
impl Node {
    fn new(last: u8) -> Self {
        let mut n = Network::new().unwrap();
        let i = n
            .add_interface(
                InterfaceConfig::ethernet(mac(last), Ipv4([10, 0, 0, last]), 24, 1500).unwrap(),
            )
            .unwrap();
        n.configure_ipv6(i, Ipv6Config::new(local(last), 64, None).unwrap(), 0, 0)
            .unwrap();
        primary_ready(&mut n, i, 0);
        n.set_ipv6_router_discovery(i, true, 1000).unwrap();
        n.set_ipv6_slaac(
            i,
            SlaacPolicy6::CandidateOnly {
                identifier: [0, 0, 0, 0, 0, 0, 0, 16 + last],
                initial_delay_ms: 0,
            },
            1000,
        )
        .unwrap();
        let p = ra(1, 0xc0, 64, 20, 10);
        let p = wire::wrap_ethernet(p, mac(2), Ipv6::ALL_NODES.multicast_mac());
        assert_eq!(
            n.ingest(i, p.as_bytes(), 1000, &mut credit()),
            Ok(Receive::RouterAdvertisement)
        );
        ready(&mut n, i, 1000);
        let address = candidate(&n, i).id;
        n.activate_ipv6_slaac(i, address, 2000).unwrap();
        let udp = n.bind_udp6_address(i, address, 5000).unwrap();
        let original = n.bind_udp6(i, 5000).unwrap();
        Self {
            n,
            i,
            address,
            udp,
            original,
        }
    }
    fn send(&mut self, peer: &mut Self, payload: &[u8], now: u64) {
        let to = target(peer.address.address());
        let mut outcome = self.n.send_udp6(self.udp, to, payload, now).unwrap();
        if matches!(outcome, SendOutcome::Resolving { .. }) {
            let ns = self.n.take_transmit(self.i, &mut credit()).unwrap();
            let ethernet = wire::ethernet(ns.as_bytes()).unwrap();
            let ip = wire6::packet(ethernet.data).unwrap();
            assert_eq!(
                ip.source,
                self.address.address(),
                "neighbor discovery uses the bound global source"
            );
            assert_eq!(
                peer.n.ingest(peer.i, ns.as_bytes(), now, &mut credit()),
                Ok(Receive::ReplyQueued),
                "active autonomous target answers real NS"
            );
            let na = peer.n.take_transmit(peer.i, &mut credit()).unwrap();
            assert_eq!(
                self.n.ingest(self.i, na.as_bytes(), now, &mut credit()),
                Ok(Receive::NeighborLearned),
                "real solicited NA to the autonomous source resolves the original neighbor slot"
            );
            outcome = self.n.send_udp6(self.udp, to, payload, now).unwrap();
        }
        assert!(matches!(outcome, SendOutcome::Queued { .. }));
        let packet = self.n.take_transmit(self.i, &mut credit()).unwrap();
        let ip = wire6::packet(wire::ethernet(packet.as_bytes()).unwrap().data).unwrap();
        assert_eq!(ip.source, self.address.address());
        assert_eq!(ip.destination, peer.address.address());
        assert_eq!(
            peer.n.ingest(peer.i, packet.as_bytes(), now, &mut credit()),
            Ok(Receive::Udp)
        );
        let mut bytes = [0; 64];
        let received = peer.n.receive_udp6(peer.udp, &mut bytes).unwrap();
        assert_eq!(received.source, target(self.address.address()));
        assert_eq!(
            &bytes[..received.bytes],
            payload,
            "actual UDP payload reaches the address-bound original socket queue"
        );
        assert_eq!(
            peer.n.peek_udp6(peer.original),
            Err(Error::WouldBlock),
            "the same port on the static address cannot receive autonomous traffic"
        );
    }
}

#[test]
fn activation_requires_exact_preferred_candidate_and_does_not_switch_old_static_sockets() {
    let (mut n, i) = setup();
    let old = n.bind_udp6(i, 5000).unwrap();
    advertise(&mut n, i, 1, 20, 10, 1000);
    let id = candidate(&n, i).id;
    assert_eq!(
        n.activate_ipv6_slaac(i, id, 1000),
        Err(Error::AddressTentative),
        "tentative candidate cannot be activated"
    );
    assert_eq!(n.bind_udp6_address(i, id, 5000), Err(Error::NoRoute));
    ready(&mut n, i, 1000);
    assert_eq!(n.ipv6_source_policy(i), Ok(SourcePolicy6::StaticOnly));
    assert_eq!(
        n.select_ipv6_source(i, global(1, 18)),
        Err(Error::NoRoute),
        "completed DAD does not silently activate data"
    );
    assert_eq!(n.bind_udp6_address(i, id, 5000), Err(Error::NoRoute));
    let static_id = n.ipv6_address_table(i).unwrap()[0].unwrap().id;
    assert_eq!(
        n.activate_ipv6_slaac(i, static_id, 2000),
        Err(Error::NoRoute)
    );
    for wrong in [
        AddressId6 {
            generation: id.generation() + 1,
            ..id
        },
        AddressId6 {
            address: global(1, 99),
            ..id
        },
    ] {
        assert_eq!(
            n.activate_ipv6_slaac(i, wrong, 2000),
            Err(Error::NoRoute),
            "activation validates the whole address identity"
        );
    }
    n.activate_ipv6_slaac(i, id, 2000).unwrap();
    assert_eq!(
        n.ipv6_source_policy(i),
        Ok(SourcePolicy6::StaticThenAutonomous)
    );
    assert_eq!(
        n.udp_endpoint6(old).unwrap().address,
        local(1),
        "activation preserves every existing static binding"
    );
    assert_eq!(n.select_ipv6_source(i, local(2)), Ok(static_id));
    assert_eq!(
        n.select_ipv6_source(i, global(1, 18)),
        Ok(id),
        "global source selection uses the explicitly activated preferred epoch"
    );
    let table = n.ipv6_address_table(i).unwrap();
    assert_eq!(table.len(), IPV6_ADDRESSES);
    assert_eq!(table.iter().flatten().count(), 2);
    assert_eq!(table[0].unwrap().id.slot(), AddressSlot6::Static);
    assert_eq!(table[1].unwrap().id, id);
    assert!(table[1].unwrap().active);
    assert!(n.bind_udp6_address(i, id, 5000).is_ok());
    let mut other = Node::new(3);
    assert_eq!(
        other.n.activate_ipv6_slaac(other.i, id, 2000),
        Err(Error::NoRoute),
        "another Network cannot authorize this address"
    );
    assert_eq!(
        other.n.bind_udp6_address(other.i, id, 5001),
        Err(Error::NoRoute)
    );
}

#[test]
fn detect_mode_preserves_bound_autonomous_source_on_original_ns_na_udp_path() {
    use crate::network::ipv6::nud::{Mode, Timers};
    let mut a = Node::new(1);
    let mut b = Node::new(3);
    for node in [&mut a, &mut b] {
        node.n
            .set_ipv6_neighbor_detection(
                node.i,
                Mode::Detect(Timers::new(30_000, 1000).unwrap()),
                2000,
            )
            .unwrap();
    }
    a.send(&mut b, b"NUD-A\0\xff", 2000);
    b.send(&mut a, b"NUD-B\0\xfe", 2000);
}

#[test]
fn detect_initial_retries_keep_deprecated_binding_and_expired_epoch_never_reaches_backend() {
    use crate::network::ipv6::nud::{Mode, Timers};
    let (mut n, i, id) = activated();
    n.set_ipv6_neighbor_detection(i, Mode::Detect(Timers::new(30_000, 1000).unwrap()), 2000)
        .unwrap();
    let socket = n.bind_udp6_address(i, id, 5000).unwrap();
    let to = target(global(1, 18));
    n.send_udp6(socket, to, b"initial", 2000).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_neighbors(i, 2000).unwrap();
    // Preferred expired at 11000, but the original established binding and
    // its retry source remain valid until 21000. No new user binding is made.
    n.poll_ipv6_neighbors(i, 11_000).unwrap();
    let ns = n.transmit_head(i, &credit()).unwrap();
    let ip = wire6::packet(wire::ethernet(ns.as_bytes()).unwrap().data).unwrap();
    assert_eq!(ip.source, id.address());
    let ticket = n.egress_candidates(i).unwrap()[0].unwrap();
    let mut budget = credit();
    let remaining = budget.remaining();
    assert_eq!(
        n.transmit_candidate_recorded_with::<()>(ticket, &mut budget, 21_000, |_, _| {
            panic!("expired original NUD source must not reach backend")
        }),
        Err(SelectionError::Network(Error::NoRoute))
    );
    assert_eq!(
        n.commit_transmit_at(i, 0, &mut budget).err(),
        Some(Error::NoRoute)
    );
    assert_eq!(budget.remaining(), remaining);
    assert_eq!(
        n.poll_ipv6_neighbors(i, 21_000).unwrap(),
        crate::network::NeighborMaintenance6::Detect(crate::network::NeighborPoll6 {
            queued: 0,
            deferred: 0,
            failed: 1,
        })
    );
    assert_eq!(
        n.ipv6_neighbor(i, to.address),
        Ok(crate::network::NeighborSnapshot6::Absent)
    );
    assert_eq!(
        n.take_transmit(i, &mut credit()).err(),
        Some(Error::WouldBlock)
    );
}

#[test]
fn detect_cached_unicast_probe_uses_live_deprecated_global_source_not_link_local() {
    use crate::network::ipv6::nud::{Mode, State, Timers};
    let mut a = Node::new(1);
    let mut b = Node::new(3);
    for node in [&mut a, &mut b] {
        advertise(&mut node.n, node.i, 1, 120, 1, 2000);
        node.n
            .set_ipv6_neighbor_detection(
                node.i,
                Mode::Detect(Timers::new(30_000, 1000).unwrap()),
                2000,
            )
            .unwrap();
    }
    a.send(&mut b, b"resolve", 2000);
    a.n.poll_ipv6_neighbors(a.i, 32_000).unwrap();
    a.send(&mut b, b"stale-data", 32_000);
    a.n.poll_ipv6_neighbors(a.i, 37_000).unwrap();
    let ns = a.n.take_transmit(a.i, &mut credit()).unwrap();
    let ethernet = wire::ethernet(ns.as_bytes()).unwrap();
    let ip = wire6::packet(ethernet.data).unwrap();
    assert_eq!(ethernet.destination, mac(3));
    assert_eq!(ip.source, a.address.address());
    assert_eq!(ip.destination, b.address.address());
    assert_eq!(
        b.n.ingest(b.i, ns.as_bytes(), 37_000, &mut credit()),
        Ok(Receive::ReplyQueued)
    );
    let na = b.n.take_transmit(b.i, &mut credit()).unwrap();
    assert_eq!(
        a.n.ingest(a.i, na.as_bytes(), 37_000, &mut credit()),
        Ok(Receive::NeighborLearned)
    );
    assert!(matches!(
        a.n.ipv6_neighbor(a.i, b.address.address()).unwrap(),
        crate::network::NeighborSnapshot6::Cached {
            state: State::Reachable { until: 67_000 },
            ..
        }
    ));
}

#[test]
fn detect_retired_epoch_and_same_bytes_recreation_cannot_reuse_old_probe_or_na() {
    use crate::network::ipv6::nud::{Mode, Timers};
    let (mut n, i, id) = activated();
    n.set_ipv6_neighbor_detection(i, Mode::Detect(Timers::new(30_000, 1000).unwrap()), 2000)
        .unwrap();
    let socket = n.bind_udp6_address(i, id, 5000).unwrap();
    let to = target(global(1, 18));
    n.send_udp6(socket, to, b"old", 2000).unwrap();
    let ticket = n.egress_candidates(i).unwrap()[0].unwrap();
    assert_eq!(n.deactivate_ipv6_slaac(i, 2000), Ok(1));
    n.poll_ipv6_neighbors(i, 2000).unwrap();
    advertise(&mut n, i, 1, 20, 10, 2000);
    ready(&mut n, i, 2000);
    let fresh = candidate(&n, i).id;
    assert_eq!(id.address(), fresh.address());
    assert_ne!(id.generation(), fresh.generation());
    n.activate_ipv6_slaac(i, fresh, 3000).unwrap();
    let old_na = nd::advertisement(to.address, fresh.address(), mac(3), true);
    assert_eq!(
        deliver(&mut n, i, old_na.clone(), mac(3), 3000),
        Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor))
    );
    let socket = n.bind_udp6_address(i, fresh, 5000).unwrap();
    assert!(matches!(
        n.send_udp6(socket, to, b"new", 3000),
        Ok(SendOutcome::Resolving { probes_sent: 0, .. })
    ));
    assert_eq!(
        n.transmit_candidate_recorded_with::<()>(ticket, &mut credit(), 3000, |_, _| {
            panic!("old address epoch must not submit a replacement NS")
        }),
        Err(SelectionError::StaleCandidate)
    );
    assert_eq!(
        deliver(&mut n, i, old_na.clone(), mac(3), 3000),
        Ok(Receive::Ignored(Ignore::UnsolicitedNeighbor))
    );
    n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        deliver(&mut n, i, old_na, mac(3), 3000),
        Ok(Receive::NeighborLearned)
    );
}

#[test]
fn detect_final_probe_gate_checks_original_source_epoch_even_when_wire_address_is_live() {
    use crate::network::ipv6::nud::{Mode, Timers};
    let (mut n, i, id) = activated();
    n.set_ipv6_neighbor_detection(i, Mode::Detect(Timers::new(30_000, 1000).unwrap()), 2000)
        .unwrap();
    let socket = n.bind_udp6_address(i, id, 5000).unwrap();
    n.send_udp6(socket, target(global(1, 18)), b"epoch", 2000)
        .unwrap();
    let packet = n.transmit_head(i, &credit()).unwrap();
    assert!(n.validate_address_transmit6(i.slot, &packet).is_ok());
    // Fault injection isolates the NUD epoch gate from the generic source
    // byte/lifetime gate: the wire still carries the real live address.
    let neighbor = n
        .interface_mut(i.slot)
        .neighbors
        .iter_mut()
        .flatten()
        .next()
        .unwrap();
    let NeighborState::Incomplete6 { source, .. } = &mut neighbor.state else {
        panic!("actual original incomplete entry required");
    };
    source.generation += 1;
    assert!(n.validate_address_transmit6(i.slot, &packet).is_ok());
    let mut budget = credit();
    let remaining = budget.remaining();
    assert_eq!(
        n.transmit_with::<()>(i, &mut budget, |_| { panic!("NUD_SOURCE_EPOCH_REQUIRED") }),
        Err(Error::NoRoute)
    );
    assert_eq!(
        n.commit_transmit_at(i, 0, &mut budget).err(),
        Some(Error::NoRoute)
    );
    assert_eq!(budget.remaining(), remaining);
}

#[test]
fn detect_source_retirement_is_not_evidence_that_a_learned_router_is_unreachable() {
    use crate::network::ipv6::nud::{Mode, Timers};
    let (mut n, i, id) = activated();
    n.set_ipv6_neighbor_detection(i, Mode::Detect(Timers::new(30_000, 1000).unwrap()), 2000)
        .unwrap();
    let socket = n.bind_udp6_address(i, id, 5000).unwrap();
    assert!(
        matches!(n.send_udp6(socket, target(global(2, 18)), b"router", 2000),
        Ok(SendOutcome::Resolving { next_hop, .. }) if next_hop == local(2))
    );
    assert!(n
        .interface(i.slot)
        .router_discovery
        .is_router(local(2), 2000));
    n.poll_ipv6_neighbors(i, 21_000).unwrap();
    assert!(
        n.interface(i.slot)
            .router_discovery
            .is_router(local(2), 21_000),
        "local source retirement is not neighbor unreachability"
    );
    assert_eq!(
        n.ipv6_neighbor(i, local(2)),
        Ok(crate::network::NeighborSnapshot6::Absent)
    );
    let socket = n.bind_udp6(i, 5000).unwrap();
    assert!(matches!(
        n.send_udp6(socket, target(local(2)), b"static-control", 21_000),
        Ok(SendOutcome::Resolving { probes_sent: 0, .. })
    ));
    let ns = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        wire6::packet(wire::ethernet(ns.as_bytes()).unwrap().data)
            .unwrap()
            .source,
        local(1)
    );
}

#[test]
fn two_original_stacks_exchange_real_ns_na_and_bidirectional_binary_udp_on_slaac_addresses() {
    let mut a = Node::new(1);
    let mut b = Node::new(3);
    a.send(&mut b, b"A\0IPv6\xff", 2000);
    b.send(&mut a, b"B\0reply\xfe", 2000);
    assert_eq!(a.n.udp_endpoint6(a.original).unwrap().address, local(1));
    assert_eq!(b.n.udp_endpoint6(b.original).unwrap().address, local(3));
}

#[test]
fn identical_udp_ports_are_scoped_to_address_and_close_preserves_the_other_source() {
    let (mut n, i, id) = activated();
    let static_socket = n.bind_udp6(i, 5000).unwrap();
    let autonomous = self_queue(&mut n, i, id);
    n.send_udp6(static_socket, target(local(1)), b"static", 2000)
        .unwrap();
    let original = n.egress_candidates(i).unwrap();
    assert_eq!(n.bind_udp6_address(i, id, 5000), Err(Error::AddressInUse));
    n.close_udp(autonomous).unwrap();
    assert_eq!(
        n.egress_candidates(i).unwrap()[0],
        original[1],
        "closing one same-port socket removes only its own source bytes"
    );
    let packet = n.take_transmit(i, &mut credit()).unwrap();
    assert!(packet.as_bytes().ends_with(b"static"));
    assert_eq!(
        n.ingest(i, packet.as_bytes(), 2000, &mut credit()),
        Ok(Receive::Udp)
    );
    assert_eq!(n.peek_udp6(static_socket).unwrap().bytes, 6);
    assert_eq!(n.udp_endpoint6(autonomous), Err(Error::StaleSocket));
}

#[test]
fn preferred_expiry_blocks_new_source_selection_but_valid_old_binding_still_transfers_udp() {
    let (mut n, i, id) = activated();
    let old = n.bind_udp6_address(i, id, 5000).unwrap();
    n.poll_ipv6_slaac(i, 11_000).unwrap();
    assert!(matches!(
        n.ipv6_slaac(i).unwrap().state,
        SlaacState6::CandidateDeprecated(_)
    ));
    assert_eq!(
        n.select_ipv6_source(i, global(1, 18)),
        Err(Error::NoRoute),
        "deprecated source cannot seed a new connection"
    );
    assert_eq!(
        n.bind_udp6_address(i, id, 5001),
        Err(Error::NoRoute),
        "deprecated source cannot create a new binding"
    );
    assert_eq!(n.activate_ipv6_slaac(i, id, 11_000), Err(Error::NoRoute));
    assert!(
        matches!(
            n.send_udp6(old, target(id.address()), b"still valid", 11_000),
            Ok(SendOutcome::Queued { .. })
        ),
        "deprecated valid binding must keep working"
    );
    let packet = n.take_transmit(i, &mut credit()).unwrap();
    assert_eq!(
        n.ingest(i, packet.as_bytes(), 11_000, &mut credit()),
        Ok(Receive::Udp)
    );
    let mut bytes = [0; 32];
    let info = n.receive_udp6(old, &mut bytes).unwrap();
    assert_eq!(&bytes[..info.bytes], b"still valid");
    n.poll_ipv6_slaac(i, 21_000).unwrap();
    assert_eq!(
        n.udp_endpoint6(old),
        Err(Error::StaleSocket),
        "valid expiry retires the original socket capability"
    );
}

#[test]
fn public_expiry_purges_only_autonomous_bindings_and_preserves_ipv4_static_fifo_and_tickets() {
    let (mut n, i, id) = activated();
    let old = self_queue(&mut n, i, id);
    let original = n.bind_udp6(i, 5000).unwrap();
    n.send_udp6(original, target(local(1)), b"static survivor", 2000)
        .unwrap();
    let v4 = n.bind_udp(i, 5000).unwrap();
    n.send_udp(
        v4,
        Endpoint {
            address: Ipv4([10, 0, 0, 1]),
            port: 5000,
        },
        b"ipv4 survivor",
        2000,
    )
    .unwrap();
    let before = n.egress_candidates(i).unwrap();
    assert_eq!(before.iter().flatten().count(), 3);
    n.poll_ipv6_slaac(i, 21_000).unwrap();
    assert_eq!(
        n.egress_candidates(i).unwrap(),
        [before[1], before[2], None, None],
        "address retirement preserves unrelated FIFO and exact TX identities"
    );
    assert_eq!(n.udp_endpoint6(old), Err(Error::StaleSocket));
    assert_eq!(n.peek_udp6(old), Err(Error::StaleSocket));
    assert_eq!(n.receive_udp6(old, &mut [0; 32]), Err(Error::StaleSocket));
    assert_eq!(n.stats(i).unwrap().tx_discarded, 1);
    assert!(n.udp_endpoint(v4).is_ok());
    assert_eq!(
        n.transmit_candidate_recorded_with::<()>(
            before[0].unwrap(),
            &mut credit(),
            21_000,
            |_, _| panic!("expired address ticket cannot reach backend")
        ),
        Err(SelectionError::StaleCandidate)
    );
}

#[test]
fn deactivation_and_same_address_recreation_cannot_resurrect_old_socket_or_frame() {
    let (mut n, i, id) = activated();
    let old = self_queue(&mut n, i, id);
    let packet = n.egress_candidates(i).unwrap()[0].unwrap();
    assert_eq!(n.deactivate_ipv6_slaac(i, 2000), Ok(1));
    assert_eq!(n.udp_endpoint6(old), Err(Error::StaleSocket));
    advertise(&mut n, i, 1, 20, 10, 2000);
    let next = candidate(&n, i).id;
    assert_eq!(next.address(), id.address());
    assert!(next.generation() > id.generation());
    assert_eq!(n.activate_ipv6_slaac(i, id, 2000), Err(Error::NoRoute));
    ready(&mut n, i, 2000);
    assert_eq!(
        n.select_ipv6_source(i, global(1, 18)),
        Err(Error::NoRoute),
        "new epoch never inherits old activation"
    );
    n.activate_ipv6_slaac(i, next, 3000).unwrap();
    assert_eq!(
        n.bind_udp6_address(i, id, 5000),
        Err(Error::NoRoute),
        "old address identity cannot bind equal bytes again"
    );
    let fresh = n.bind_udp6_address(i, next, 5000).unwrap();
    assert_ne!(fresh, old);
    assert_eq!(
        n.send_udp6(old, target(next.address()), b"stale", 3000),
        Err(Error::StaleSocket)
    );
    assert_eq!(
        n.transmit_candidate_recorded_with::<()>(packet, &mut credit(), 3000, |_, _| panic!(
            "same bytes cannot revive an old frame"
        )),
        Err(SelectionError::StaleCandidate)
    );
    n.send_udp6(fresh, target(next.address()), b"fresh", 3000)
        .unwrap();
    let packet = n.take_transmit(i, &mut credit()).unwrap();
    assert!(packet.as_bytes().ends_with(b"fresh"));
    assert_eq!(n.egress_candidates(i).unwrap(), [None; 4]);
}

#[test]
fn final_handoff_and_direct_commit_validate_expiry_independently_of_maintenance() {
    let (mut n, i, id) = activated();
    self_queue(&mut n, i, id);
    let before = n.egress_candidates(i).unwrap();
    // Internal fault injection bypasses every public maintenance path solely
    // to prove that the final TX authority independently rejects expired data.
    n.now = 21_000;
    let mut budget = credit();
    let remaining = budget.remaining();
    assert_eq!(
        n.transmit_with::<()>(i, &mut budget, |_| panic!(
            "expired source must fail before backend"
        )),
        Err(Error::NoRoute),
        "final handoff checks source validity without a maintenance purge"
    );
    assert_eq!(
        n.commit_transmit_at(i, 0, &mut budget).err(),
        Some(Error::NoRoute),
        "direct commit checks source validity without a maintenance purge"
    );
    assert_eq!(budget.remaining(), remaining);
    assert_eq!(n.egress_candidates(i).unwrap(), before);
}

#[test]
fn disabling_ra_or_acquisition_revokes_active_address_but_not_static_socket() {
    for acquisition in [false, true] {
        let (mut n, i, id) = activated();
        let old = self_queue(&mut n, i, id);
        let original = n.bind_udp6(i, 5000).unwrap();
        if acquisition {
            n.set_ipv6_slaac(i, SlaacPolicy6::Disabled, 2000).unwrap();
        } else {
            assert_eq!(n.set_ipv6_router_discovery(i, false, 2000), Ok(1));
        }
        assert_eq!(n.udp_endpoint6(old), Err(Error::StaleSocket));
        assert_eq!(n.egress_candidates(i).unwrap(), [None; 4]);
        assert_eq!(n.udp_endpoint6(original).unwrap().address, local(1));
        assert_eq!(n.ipv6_source_policy(i), Ok(SourcePolicy6::StaticOnly));
    }
}

#[test]
fn active_address_still_uses_original_filter_budget_and_backend_acceptance() {
    let (mut n, i, id) = activated();
    let old = self_queue(&mut n, i, id);
    let before = n.egress_candidates(i).unwrap();
    let mut zero = Budget::new(0, 0, 0);
    assert_eq!(
        n.transmit_with::<()>(i, &mut zero, |_| panic!(
            "budget denial cannot call backend"
        )),
        Err(Error::BudgetExhausted)
    );
    assert_eq!(n.egress_candidates(i).unwrap(), before);
    let mut budget = credit();
    let remaining = budget.remaining();
    assert_eq!(
        n.transmit_with::<()>(i, &mut budget, |_| TransmitStatus::Backpressured),
        Ok(TransmitStatus::Backpressured)
    );
    assert_eq!(budget.remaining(), remaining);
    assert_eq!(n.egress_candidates(i).unwrap(), before);
    assert_eq!(
        n.transmit_with(i, &mut budget, |_| TransmitStatus::Rejected("wire")),
        Ok(TransmitStatus::Rejected("wire"))
    );
    assert_eq!(n.egress_candidates(i).unwrap(), before);
    n.set_filter(i, Policy::new(Action::Allow, Action::Drop))
        .unwrap();
    assert_eq!(
        n.egress_candidates(i).unwrap(),
        [None; 4],
        "original filter revocation purges active-source data"
    );
    assert_eq!(
        n.send_udp6(old, target(id.address()), b"blocked", 2000),
        Err(Error::Filtered)
    );
    n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
        .unwrap();
    n.send_udp6(old, target(id.address()), b"accepted", 2000)
        .unwrap();
    let result = n.transmit_recorded_with::<()>(i, &mut budget, 2000, |bytes| {
        assert!(bytes.ends_with(b"accepted"));
        TransmitStatus::Accepted
    });
    assert!(matches!(result, Ok(RecordedTransmit::Accepted(_))));
    assert_ne!(budget.remaining(), remaining);
    assert_eq!(n.egress_candidates(i).unwrap(), [None; 4]);
}

#[test]
fn expired_pending_neighbor_probe_is_discarded_through_original_hook_and_can_retry() {
    let (mut n, i, id) = activated();
    let socket = n.bind_udp6_address(i, id, 5000).unwrap();
    let to = target(local(2));
    assert!(matches!(
        n.send_udp6(socket, to, b"not retained", 2000),
        Ok(SendOutcome::Resolving { .. })
    ));
    assert!(n
        .interface(i.slot)
        .neighbors
        .iter()
        .flatten()
        .any(|n| n.queued));
    n.deactivate_ipv6_slaac(i, 2000).unwrap();
    assert!(
        !n.interface(i.slot)
            .neighbors
            .iter()
            .flatten()
            .any(|n| n.queued),
        "retiring autonomous NS invokes the original neighbor discard hook"
    );
    let original = n.bind_udp6(i, 5000).unwrap();
    assert!(matches!(
        n.send_udp6(original, to, b"retry", 2000),
        Ok(SendOutcome::Resolving { .. })
    ));
    let ns = n.take_transmit(i, &mut credit()).unwrap();
    let ip = wire6::packet(wire::ethernet(ns.as_bytes()).unwrap().data).unwrap();
    assert_eq!(ip.source, local(1));
}

#[test]
fn candidate_data_spoofing_and_inactive_destination_do_not_enter_original_udp_queues() {
    let (mut n, i) = setup();
    advertise(&mut n, i, 1, 20, 10, 1000);
    ready(&mut n, i, 1000);
    let id = candidate(&n, i).id;
    let original = n.bind_udp6(i, 5000).unwrap();
    let p = wire6::udp_packet(target(global(1, 18)), target(id.address()), b"inactive").unwrap();
    assert_eq!(
        deliver(&mut n, i, p, mac(3), 2000),
        Ok(Receive::Ignored(Ignore::TentativeAddress)),
        "DAD alone cannot receive autonomous data"
    );
    n.activate_ipv6_slaac(i, id, 2000).unwrap();
    let socket = n.bind_udp6_address(i, id, 5000).unwrap();
    let p = wire6::udp_packet(target(id.address()), target(local(1)), b"spoof").unwrap();
    assert_eq!(
        deliver(&mut n, i, p, mac(3), 2000),
        Err(PacketError::Source.into()),
        "another MAC cannot claim either local source address"
    );
    assert_eq!(n.peek_udp6(socket), Err(Error::WouldBlock));
    assert_eq!(n.peek_udp6(original), Err(Error::WouldBlock));
}

#[test]
fn acquisition_refresh_keeps_binding_identity_and_new_iid_requires_new_activation() {
    let (mut n, i, id) = activated();
    let socket = n.bind_udp6_address(i, id, 5000).unwrap();
    advertise(&mut n, i, 1, 25, 15, 2000);
    assert_eq!(candidate(&n, i).id, id);
    assert!(n.udp_endpoint6(socket).is_ok());
    let next_policy = SlaacPolicy6::CandidateOnly {
        identifier: [0, 0, 0, 0, 0, 0, 0, 18],
        initial_delay_ms: 0,
    };
    n.set_ipv6_slaac(i, next_policy, 2000).unwrap();
    assert_eq!(n.udp_endpoint6(socket), Err(Error::StaleSocket));
    advertise(&mut n, i, 1, 25, 15, 2000);
    ready(&mut n, i, 2000);
    let next = candidate(&n, i).id;
    assert_ne!(next, id);
    assert_eq!(next.address(), global(1, 18));
    assert_eq!(n.bind_udp6_address(i, next, 5000), Err(Error::NoRoute));
    n.activate_ipv6_slaac(i, next, 3000).unwrap();
    assert!(n.bind_udp6_address(i, next, 5000).is_ok());
    assert_eq!(
        policy(),
        SlaacPolicy6::CandidateOnly {
            identifier: [0, 0, 0, 0, 0, 0, 0, 17],
            initial_delay_ms: 0
        }
    );
}

#[test]
fn clock_advance_between_exact_selection_and_handoff_cannot_send_a_different_survivor() {
    let (mut n, i, id) = activated();
    self_queue(&mut n, i, id);
    let original = n.bind_udp6(i, 5000).unwrap();
    n.send_udp6(original, target(local(1)), b"selected", 2000)
        .unwrap();
    n.send_udp6(original, target(local(1)), b"later", 2000)
        .unwrap();
    let before = n.egress_candidates(i).unwrap();
    let selected = before[1].unwrap();
    let result = n.transmit_candidate_recorded_with::<()>(
        selected,
        &mut credit(),
        21_000,
        |origin, bytes| {
            assert_eq!(origin, selected.egress);
            assert!(
                bytes.ends_with(b"selected"),
                "a clock advance cannot shift an exact TX selection onto another packet"
            );
            TransmitStatus::Accepted
        },
    );
    assert!(matches!(result, Ok(RecordedTransmit::Accepted(_))));
    let remaining = n.egress_candidates(i).unwrap();
    assert!(remaining[0].unwrap().same_datagram(before[0].unwrap()));
    assert_eq!(remaining[1], before[2]);
    n.poll_ipv6_slaac(i, 21_000).unwrap();
    assert_eq!(
        n.egress_candidates(i).unwrap(),
        [before[2], None, None, None]
    );
}

#[test]
fn autonomous_only_pio_uses_learned_router_and_never_becomes_an_implicit_on_link_prefix() {
    let (mut n, i) = setup();
    deliver(&mut n, i, ra(1, 0x40, 64, 20, 10), mac(2), 1000).unwrap();
    ready(&mut n, i, 1000);
    let id = candidate(&n, i).id;
    n.activate_ipv6_slaac(i, id, 2000).unwrap();
    let socket = n.bind_udp6_address(i, id, 5000).unwrap();
    let destination = target(global(1, 18));
    assert_eq!(
        n.ipv6_route(i, destination.address),
        Ok(crate::network::ipv6::ra::Route6::LearnedRouter { next_hop: local(2) }),
        "the A bit alone cannot create an on-link route"
    );
    assert!(
        matches!(n.send_udp6(socket,destination,b"through router",2000),Ok(SendOutcome::Resolving{next_hop,..}) if next_hop==local(2))
    );
    let ns = n.take_transmit(i, &mut credit()).unwrap();
    let ip = wire6::packet(wire::ethernet(ns.as_bytes()).unwrap().data).unwrap();
    assert_eq!(ip.source, id.address());
    assert!(
        matches!(nd::parse(&ip,mac(1)).unwrap(),Message::Solicitation{target,..} if target==local(2))
    );
    let na = nd::advertisement(local(2), id.address(), mac(2), true);
    assert_eq!(
        deliver(&mut n, i, na, mac(2), 2000),
        Ok(Receive::NeighborLearned)
    );
    assert!(matches!(
        n.send_udp6(socket, destination, b"through router", 2000),
        Ok(SendOutcome::Queued { .. })
    ));
    let before = n.egress_candidates(i).unwrap()[0].unwrap();
    n.transmit_candidate_recorded_with::<()>(before, &mut credit(), 2000, |_, frame| {
        let ethernet = wire::ethernet(frame).unwrap();
        assert_eq!(ethernet.destination, mac(2));
        let ip = wire6::packet(ethernet.data).unwrap();
        assert_eq!(ip.source, id.address());
        assert_eq!(ip.destination, destination.address);
        assert!(frame.ends_with(b"through router"));
        TransmitStatus::Accepted
    })
    .unwrap();
}

#[test]
fn configured_global_source_wins_and_activation_does_not_rewrite_its_cidr() {
    let mut n = Network::new().unwrap();
    let i = n
        .add_interface(InterfaceConfig::ethernet(mac(1), Ipv4([10, 0, 0, 1]), 24, 1500).unwrap())
        .unwrap();
    let config = Ipv6Config::new(global(9, 1), 64, None).unwrap();
    n.configure_ipv6(i, config, 0, 0).unwrap();
    primary_ready(&mut n, i, 0);
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    n.set_ipv6_slaac(i, policy(), 1000).unwrap();
    advertise(&mut n, i, 1, 20, 10, 1000);
    ready(&mut n, i, 1000);
    let candidate = candidate(&n, i).id;
    n.activate_ipv6_slaac(i, candidate, 2000).unwrap();
    let table = n.ipv6_address_table(i).unwrap();
    let selected = n.select_ipv6_source(i, global(1, 18)).unwrap();
    assert_eq!(
        selected,
        table[0].unwrap().id,
        "configured global source has deterministic precedence"
    );
    assert_ne!(selected, candidate);
    assert_eq!(
        n.interface(i.slot).ipv6.unwrap().config,
        config,
        "activation never replaces the original static CIDR"
    );
}

#[test]
fn link_cycle_retires_active_epoch_and_control_dad_cannot_restore_its_permission() {
    let (mut n, i, id) = activated();
    let old = self_queue(&mut n, i, id);
    let original = n.bind_udp6(i, 5000).unwrap();
    n.set_link(i, false).unwrap();
    assert_eq!(n.udp_endpoint6(old), Err(Error::StaleSocket));
    n.set_link(i, true).unwrap();
    primary_ready(&mut n, i, 2000);
    assert_eq!(n.udp_endpoint6(old), Err(Error::StaleSocket));
    assert_eq!(n.udp_endpoint6(original).unwrap().address, local(1));
    assert_eq!(n.select_ipv6_source(i, global(1, 18)), Err(Error::NoRoute));
    advertise(&mut n, i, 1, 20, 10, 3000);
    ready(&mut n, i, 3000);
    let next = candidate(&n, i).id;
    assert_eq!(next.address(), id.address());
    assert!(next.generation() > id.generation());
    assert_eq!(
        n.bind_udp6_address(i, next, 5000),
        Err(Error::NoRoute),
        "link recovery does not reactivate autonomous data"
    );
    assert_eq!(n.activate_ipv6_slaac(i, id, 4000), Err(Error::NoRoute));
    n.activate_ipv6_slaac(i, next, 4000).unwrap();
    assert!(n.bind_udp6_address(i, next, 5000).is_ok());
}

#[test]
fn same_port_receive_demultiplexes_both_live_addresses_by_actual_destination() {
    let (mut n, i, id) = activated();
    let original = n.bind_udp6(i, 5000).unwrap();
    let autonomous = n.bind_udp6_address(i, id, 5000).unwrap();
    let packets = [
        (
            target(global(1, 18)),
            target(id.address()),
            b"autonomous".as_slice(),
        ),
        (target(local(3)), target(local(1)), b"static".as_slice()),
    ];
    for (source, to, bytes) in packets {
        let p = wire6::udp_packet(source, to, bytes).unwrap();
        assert_eq!(deliver(&mut n, i, p, mac(3), 2000), Ok(Receive::Udp));
    }
    for (socket, source, bytes) in [
        (autonomous, target(global(1, 18)), b"autonomous".as_slice()),
        (original, target(local(3)), b"static".as_slice()),
    ] {
        let mut data = [0; 32];
        let received = n.receive_udp6(socket, &mut data);
        assert_eq!(
            received.as_ref().map(|received| received.source),
            Ok(source),
            "same-port receive must match the actual local destination"
        );
        let received = received.unwrap();
        assert_eq!(
            received.source, source,
            "same-port receive must match the actual local destination"
        );
        assert_eq!(&data[..received.bytes], bytes);
        assert_eq!(n.peek_udp6(socket), Err(Error::WouldBlock));
    }
}
