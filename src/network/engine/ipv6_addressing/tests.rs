use super::*;
use crate::network::{
    egress::SelectionError,
    ipv6::{addressing::*, ra::Lifetime6},
    AddressState6, Endpoint6, Ipv6Config,
};
use core::matches;

pub(super) fn mac(last: u8) -> Mac {
    Mac([2, 0, 0, 0, 0, last])
}
pub(super) fn local(last: u8) -> Ipv6 {
    Ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
pub(super) fn global(prefix: u8, last: u8) -> Ipv6 {
    Ipv6([
        0x20, 1, 0xd, 0xb8, 0, prefix, 0, 0, 0, 0, 0, 0, 0, 0, 0, last,
    ])
}
pub(super) fn credit() -> Budget {
    Budget::new(100_000, 100_000, 100)
}
pub(super) fn policy() -> SlaacPolicy6 {
    SlaacPolicy6::CandidateOnly {
        identifier: [0, 0, 0, 0, 0, 0, 0, 17],
        initial_delay_ms: 0,
    }
}
pub(super) fn raw() -> (Network, InterfaceId) {
    let mut n = Network::new().unwrap();
    let i = n
        .add_interface(InterfaceConfig::ethernet(mac(1), Ipv4([10, 0, 0, 1]), 24, 1500).unwrap())
        .unwrap();
    n.configure_ipv6(i, Ipv6Config::new(local(1), 64, None).unwrap(), 0, 0)
        .unwrap();
    (n, i)
}
pub(super) fn primary_ready(n: &mut Network, i: InterfaceId, now: u64) {
    n.poll_ipv6_dad(i, now).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_dad(i, now).unwrap();
    assert_eq!(
        n.poll_ipv6_dad(i, now + 1000).unwrap().state,
        AddressState6::Preferred
    );
}
pub(super) fn setup() -> (Network, InterfaceId) {
    let (mut n, i) = raw();
    primary_ready(&mut n, i, 0);
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    n.set_ipv6_slaac(i, policy(), 1000).unwrap();
    (n, i)
}
fn recalculate(packet: &mut Frame) {
    packet.bytes[42..44].fill(0);
    let ip = wire6::packet(packet.as_bytes()).unwrap();
    let checksum = wire6::transport_checksum(ip.source, ip.destination, 58, ip.data);
    packet.bytes[42..44].copy_from_slice(&checksum.to_be_bytes());
}
pub(super) fn ra(prefix: u8, flags: u8, length: u8, valid: u32, preferred: u32) -> Frame {
    let mut p = Frame::empty();
    p.len = 96;
    p.bytes[0] = 0x60;
    p.bytes[4..6].copy_from_slice(&56u16.to_be_bytes());
    p.bytes[6] = 58;
    p.bytes[7] = 255;
    p.bytes[8..24].copy_from_slice(&local(2).0);
    p.bytes[24..40].copy_from_slice(&Ipv6::ALL_NODES.0);
    p.bytes[40] = 134;
    p.bytes[46..48].copy_from_slice(&300u16.to_be_bytes());
    p.bytes[56] = 3;
    p.bytes[57] = 4;
    p.bytes[58] = length;
    p.bytes[59] = flags;
    p.bytes[60..64].copy_from_slice(&valid.to_be_bytes());
    p.bytes[64..68].copy_from_slice(&preferred.to_be_bytes());
    p.bytes[72..88].copy_from_slice(&global(prefix, 0).0);
    p.bytes[88] = 1;
    p.bytes[89] = 1;
    p.bytes[90..96].copy_from_slice(&mac(2).0);
    recalculate(&mut p);
    p
}
pub(super) fn deliver(
    n: &mut Network,
    i: InterfaceId,
    packet: Frame,
    source: Mac,
    now: u64,
) -> Result<Receive, Error> {
    let destination = wire6::packet(packet.as_bytes()).unwrap().destination;
    let destination = if destination.0[0] == 0xff {
        destination.multicast_mac()
    } else {
        mac(1)
    };
    n.ingest(
        i,
        wire::wrap_ethernet(packet, source, destination).as_bytes(),
        now,
        &mut credit(),
    )
}
pub(super) fn advertise(
    n: &mut Network,
    i: InterfaceId,
    prefix: u8,
    valid: u32,
    preferred: u32,
    now: u64,
) {
    assert_eq!(
        deliver(n, i, ra(prefix, 0xc0, 64, valid, preferred), mac(2), now),
        Ok(Receive::RouterAdvertisement)
    );
}
pub(super) fn candidate(n: &Network, i: InterfaceId) -> SlaacCandidate6 {
    match n.ipv6_slaac(i).unwrap().state {
        SlaacState6::Tentative { candidate, .. }
        | SlaacState6::CandidatePreferred(candidate)
        | SlaacState6::CandidateDeprecated(candidate)
        | SlaacState6::Duplicate(candidate)
        | SlaacState6::ClockExhausted(candidate) => candidate,
        state => panic!("expected actual SLAAC candidate, got {state:?}"),
    }
}
fn dad(n: &Network, i: InterfaceId) -> AddressState6 {
    match n.ipv6_slaac(i).unwrap().state {
        SlaacState6::Tentative { dad, .. } => dad,
        SlaacState6::CandidatePreferred(_) | SlaacState6::CandidateDeprecated(_) => {
            AddressState6::Preferred
        }
        SlaacState6::Duplicate(_) => AddressState6::Duplicate,
        SlaacState6::ClockExhausted(_) => AddressState6::ClockExhausted,
        state => panic!("candidate has no DAD state: {state:?}"),
    }
}
fn queue(n: &mut Network, i: InterfaceId, now: u64) {
    n.poll_ipv6_slaac(i, now).unwrap();
    assert_eq!(
        dad(n, i),
        AddressState6::ProbeQueued,
        "candidate must enter the original queued DAD state"
    );
}
pub(super) fn ready(n: &mut Network, i: InterfaceId, now: u64) {
    queue(n, i, now);
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_slaac(i, now).unwrap();
    n.poll_ipv6_slaac(i, now + 1000).unwrap();
    assert_eq!(
        dad(n, i),
        AddressState6::Preferred,
        "only accepted original DAD and its wait can validate a candidate"
    );
}
fn original(n: &mut Network, i: InterfaceId, now: u64) -> SocketId {
    let socket = n.bind_udp6(i, 5000).unwrap();
    n.send_udp6(
        socket,
        Endpoint6 {
            address: local(1),
            port: 5000,
        },
        b"original",
        now,
    )
    .unwrap();
    socket
}

#[test]
fn explicit_policy_valid_identifier_and_original_preferred_control_are_required() {
    let (mut n, i) = raw();
    assert_eq!(n.set_ipv6_slaac(i, policy(), 0), Err(Error::InvalidConfig));
    n.set_ipv6_router_discovery(i, true, 0).unwrap();
    assert_eq!(
        n.set_ipv6_slaac(i, policy(), 0),
        Err(Error::AddressTentative)
    );
    primary_ready(&mut n, i, 0);
    for invalid in [
        SlaacPolicy6::CandidateOnly {
            identifier: [0; 8],
            initial_delay_ms: 0,
        },
        SlaacPolicy6::CandidateOnly {
            identifier: [1; 8],
            initial_delay_ms: 1001,
        },
    ] {
        assert_eq!(
            n.set_ipv6_slaac(i, invalid, 1000),
            Err(Error::InvalidConfig)
        );
    }
    advertise(&mut n, i, 1, 20, 10, 1000);
    assert!(
        matches!(n.interface(i.slot).addressing.slot, Slot::Empty),
        "disabled SLAAC must not hide a reserved autonomous candidate"
    );
    assert_eq!(
        n.ipv6_slaac(i).unwrap().state,
        SlaacState6::Disabled,
        "RA alone cannot enable autonomous assignment"
    );
    assert!(n.egress_candidates(i).unwrap().iter().all(Option::is_none));
    n.set_ipv6_slaac(i, policy(), 1000).unwrap();
    assert_eq!(n.ipv6_slaac(i).unwrap().state, SlaacState6::AwaitingPrefix);
    advertise(&mut n, i, 1, 20, 10, 1000);
    assert_eq!(candidate(&n, i).id.address(), global(1, 17));
}

#[test]
fn actual_ra_candidate_ns_accepted_dad_wait_reaches_preferred_without_data_activation() {
    let (mut n, i) = setup();
    advertise(&mut n, i, 1, 20, 10, 1000);
    let c = candidate(&n, i);
    assert_eq!(c.id.interface(), i);
    assert_eq!(c.id.slot(), AddressSlot6::Autonomous);
    assert_eq!(c.id.generation(), 1);
    assert_eq!(dad(&n, i), AddressState6::ProbeNeeded { not_before: 1000 });
    queue(&mut n, i, 1000);
    let packet = n.take_transmit(i, &mut credit()).unwrap();
    let ethernet = wire::ethernet(packet.as_bytes()).unwrap();
    let ip = wire6::packet(ethernet.data).unwrap();
    assert_eq!(
        ip.source,
        Ipv6::UNSPECIFIED,
        "SLAAC DAD never claims the tentative source"
    );
    assert_eq!(ip.destination, global(1, 17).solicited_node());
    assert_eq!(ip.hop_limit, 255);
    assert_eq!(ethernet.destination, ip.destination.multicast_mac());
    assert_eq!(&ip.data[8..24], &global(1, 17).0);
    assert_eq!(ip.data.len(), 24, "unspecified DAD must not carry SLLA");
    assert_eq!(
        wire6::transport_checksum(ip.source, ip.destination, 58, ip.data),
        0
    );
    assert_eq!(
        dad(&n, i),
        AddressState6::ProbeSubmitted,
        "original Accepted commit owns candidate DAD"
    );
    n.poll_ipv6_slaac(i, 5000).unwrap();
    assert_eq!(dad(&n, i), AddressState6::Waiting { until: 6000 });
    n.poll_ipv6_slaac(i, 5999).unwrap();
    assert_eq!(dad(&n, i), AddressState6::Waiting { until: 6000 });
    n.poll_ipv6_slaac(i, 6000).unwrap();
    assert!(matches!(
        n.ipv6_slaac(i).unwrap().state,
        SlaacState6::CandidatePreferred(_)
    ));
    let socket = n.bind_udp6(i, 7000).unwrap();
    assert_eq!(
        n.udp_endpoint6(socket).unwrap().address,
        local(1),
        "candidate-only policy cannot replace the configured static data source"
    );
    assert_eq!(
        n.send_udp6(
            socket,
            Endpoint6 {
                address: global(1, 18),
                port: 7000
            },
            b"not activated",
            6000
        ),
        Err(Error::NoRoute)
    );
}

#[test]
fn autonomous_flag_prefix_length_lifetimes_and_global_prefix_are_real_gates() {
    let (mut n, i) = setup();
    for packet in [
        ra(1, 0x80, 64, 20, 10),
        ra(1, 0xc0, 63, 20, 10),
        ra(1, 0xc0, 65, 20, 10),
        ra(1, 0xc0, 64, 10, 11),
        ra(1, 0xc0, 64, 0, 0),
    ] {
        deliver(&mut n, i, packet, mac(2), 1000).unwrap();
        assert_eq!(
            n.ipv6_slaac(i).unwrap().state,
            SlaacState6::AwaitingPrefix,
            "unusable PIO must not reserve a candidate"
        );
    }
    for prefix in [local(0), Ipv6::ALL_NODES, Ipv6::UNSPECIFIED] {
        let mut packet = ra(1, 0x40, 64, 20, 10);
        packet.bytes[72..88].copy_from_slice(&prefix.0);
        recalculate(&mut packet);
        deliver(&mut n, i, packet, mac(2), 1000).unwrap();
        assert_eq!(n.ipv6_slaac(i).unwrap().state, SlaacState6::AwaitingPrefix);
    }
    deliver(&mut n, i, ra(1, 0x40, 64, 20, 10), mac(2), 1000).unwrap();
    assert_eq!(
        candidate(&n, i).id.address(),
        global(1, 17),
        "A must work independently from the on-link L bit"
    );
}

#[test]
fn malformed_filtered_or_unaccepted_ra_never_reserves_candidate_or_probe() {
    let (mut n, i) = setup();
    let before = n.ipv6_router_discovery(i).unwrap();
    for offset in [7usize, 40, 42, 57] {
        let mut p = ra(1, 0xc0, 64, 20, 10);
        p.bytes[offset] ^= 1;
        assert!(deliver(&mut n, i, p, mac(2), 1000).is_err());
        assert_eq!(n.ipv6_slaac(i).unwrap().state, SlaacState6::AwaitingPrefix);
        assert_eq!(n.ipv6_router_discovery(i).unwrap(), before);
    }
    n.set_filter(i, Policy::new(Action::Drop, Action::Allow))
        .unwrap();
    assert_eq!(
        deliver(&mut n, i, ra(1, 0xc0, 64, 20, 10), mac(2), 1000),
        Ok(Receive::Ignored(Ignore::Filtered))
    );
    assert_eq!(n.ipv6_slaac(i).unwrap().state, SlaacState6::AwaitingPrefix);
    assert!(n.egress_candidates(i).unwrap().iter().all(Option::is_none));
}

#[test]
fn backpressure_budget_rejection_and_queued_peeks_cannot_advance_candidate_dad() {
    let (mut n, i) = setup();
    advertise(&mut n, i, 1, 20, 10, 1000);
    queue(&mut n, i, 1000);
    let c = n.egress_candidates(i).unwrap()[0].unwrap();
    let mut budget = credit();
    let before = budget.remaining();
    assert_eq!(
        n.transmit_with(i, &mut budget, |_| TransmitStatus::<()>::Backpressured),
        Ok(TransmitStatus::Backpressured)
    );
    assert_eq!(
        n.transmit_with(i, &mut budget, |_| TransmitStatus::Rejected(9)),
        Ok(TransmitStatus::Rejected(9))
    );
    assert_eq!(
        n.transmit_with::<()>(i, &mut Budget::new(1000, 77, 1), |_| panic!(
            "candidate DAD budget failure precedes the backend"
        )),
        Err(Error::BudgetExhausted)
    );
    for _ in 0..4 {
        assert_eq!(n.egress_candidates(i).unwrap()[0], Some(c));
        assert_eq!(n.peek_egress(i, &budget).unwrap(), c.egress);
        n.poll_ipv6_slaac(i, 5000).unwrap();
        assert_eq!(
            dad(&n, i),
            AddressState6::ProbeQueued,
            "candidate cannot start DAD waiting before Accepted"
        );
    }
    assert_eq!(budget.remaining(), before);
    n.transmit_with(i, &mut budget, |_| TransmitStatus::<()>::Accepted)
        .unwrap();
    assert_eq!(dad(&n, i), AddressState6::ProbeSubmitted);
}

#[test]
fn full_original_queue_and_filter_revocation_preserve_old_fifo_and_retryable_dad() {
    let (mut n, i) = setup();
    advertise(&mut n, i, 1, 20, 10, 1000);
    let socket = original(&mut n, i, 1000);
    for _ in 1..QUEUE_DEPTH {
        n.send_udp6(
            socket,
            Endpoint6 {
                address: local(1),
                port: 5000,
            },
            b"original",
            1000,
        )
        .unwrap();
    }
    let before = n.egress_candidates(i).unwrap();
    assert_eq!(n.poll_ipv6_slaac(i, 1000), Err(Error::TransmitFull));
    assert_eq!(n.egress_candidates(i).unwrap(), before);
    assert_eq!(dad(&n, i), AddressState6::ProbeNeeded { not_before: 1000 });
    for _ in 0..QUEUE_DEPTH {
        n.take_transmit(i, &mut credit()).unwrap();
    }
    queue(&mut n, i, 1000);
    let old = n.egress_candidates(i).unwrap()[0].unwrap();
    n.set_filter(i, Policy::new(Action::Allow, Action::Drop))
        .unwrap();
    assert_eq!(
        dad(&n, i),
        AddressState6::ProbeNeeded { not_before: 0 },
        "the original filter-discard hook restores candidate DAD"
    );
    assert_eq!(n.poll_ipv6_slaac(i, 1000), Err(Error::Filtered));
    n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
        .unwrap();
    queue(&mut n, i, 1000);
    assert_eq!(
        n.transmit_candidate_recorded_with::<()>(old, &mut credit(), 1000, |_, _| panic!(
            "discarded candidate ticket cannot transmit"
        )),
        Err(SelectionError::StaleCandidate)
    );
}

#[test]
fn actual_ns_and_na_conflicts_retire_only_candidate_probe_and_leave_static_address_usable() {
    for advertisement in [false, true] {
        let (mut n, i) = setup();
        advertise(&mut n, i, 1, 20, 10, 1000);
        queue(&mut n, i, 1000);
        original(&mut n, i, 1000);
        let before = n.egress_candidates(i).unwrap();
        let packet = if advertisement {
            nd::advertisement(global(1, 17), Ipv6::ALL_NODES, mac(3), false)
        } else {
            nd::solicitation(Ipv6::UNSPECIFIED, global(1, 17), mac(3))
        };
        assert_eq!(
            deliver(&mut n, i, packet, mac(3), 1000),
            Ok(Receive::DuplicateAddress),
            "real ND conflict must reach candidate DAD"
        );
        assert!(matches!(
            n.ipv6_slaac(i).unwrap().state,
            SlaacState6::Duplicate(_)
        ));
        assert_eq!(n.ipv6_address(i).unwrap().state, AddressState6::Preferred);
        assert_eq!(
            n.egress_candidates(i).unwrap(),
            [before[1], None, None, None]
        );
        let survivor = n.take_transmit(i, &mut credit()).unwrap();
        assert!(survivor.as_bytes().ends_with(b"original"));
    }
}

#[test]
fn refresh_preserves_generation_and_dad_while_other_prefix_has_explicit_capacity_outcome() {
    let (mut n, i) = setup();
    advertise(&mut n, i, 1, 20, 10, 1000);
    queue(&mut n, i, 1000);
    let id = candidate(&n, i).id;
    let queued = n.egress_candidates(i).unwrap();
    advertise(&mut n, i, 2, 30, 20, 2000);
    assert_eq!(
        n.ipv6_slaac(i).unwrap().update,
        SlaacUpdate6::AtCapacity,
        "one candidate slot must not silently replace a live prefix"
    );
    assert_eq!(candidate(&n, i).id, id);
    assert_eq!(n.egress_candidates(i).unwrap(), queued);
    advertise(&mut n, i, 1, 40, 30, 2000);
    let c = candidate(&n, i);
    assert_eq!(c.id, id);
    assert_eq!(c.valid, Lifetime6::Until(42000));
    assert_eq!(c.preferred, Lifetime6::Until(32000));
    assert_eq!(dad(&n, i), AddressState6::ProbeQueued);
    assert_eq!(
        n.egress_candidates(i).unwrap(),
        queued,
        "lifetime refresh cannot restart or clone the original DAD probe"
    );
}

#[test]
fn preferred_and_valid_deadlines_deprecate_then_expire_without_implicit_extension() {
    let (mut n, i) = setup();
    advertise(&mut n, i, 1, 5, 2, 1000);
    ready(&mut n, i, 1000);
    let id = candidate(&n, i).id;
    n.poll_ipv6_slaac(i, 2999).unwrap();
    assert!(matches!(
        n.ipv6_slaac(i).unwrap().state,
        SlaacState6::CandidatePreferred(_)
    ));
    n.poll_ipv6_slaac(i, 3000).unwrap();
    assert!(
        matches!(
            n.ipv6_slaac(i).unwrap().state,
            SlaacState6::CandidateDeprecated(_)
        ),
        "preferred expiry is distinct from valid expiry"
    );
    n.poll_ipv6_slaac(i, 5999).unwrap();
    assert!(matches!(
        n.ipv6_slaac(i).unwrap().state,
        SlaacState6::CandidateDeprecated(_)
    ));
    assert_eq!(
        n.poll_ipv6_slaac(i, 6000).unwrap().state,
        SlaacState6::Retired {
            id,
            reason: SlaacRetirement6::ValidLifetimeExpired
        }
    );
    assert_eq!(n.ipv6_address(i).unwrap().state, AddressState6::Preferred);
}

#[test]
fn tentative_withdrawal_and_expiry_purge_old_probe_without_reusing_its_identity() {
    let (mut n, i) = setup();
    advertise(&mut n, i, 1, 1, 1, 1000);
    queue(&mut n, i, 1000);
    let old_id = candidate(&n, i).id;
    let old = n.egress_candidates(i).unwrap()[0].unwrap();
    original(&mut n, i, 1000);
    n.poll_ipv6_slaac(i, 2000).unwrap();
    assert_eq!(
        n.ipv6_slaac(i).unwrap().state,
        SlaacState6::Retired {
            id: old_id,
            reason: SlaacRetirement6::ValidLifetimeExpired
        }
    );
    n.take_transmit(i, &mut credit()).unwrap();
    advertise(&mut n, i, 1, 20, 10, 2000);
    let id = candidate(&n, i).id;
    assert_eq!(id.address(), old_id.address());
    assert!(
        id.generation() > old_id.generation(),
        "same literal address must obtain a fresh candidate epoch"
    );
    queue(&mut n, i, 2000);
    assert_eq!(
        n.transmit_candidate_recorded_with::<()>(old, &mut credit(), 2000, |_, _| panic!(
            "expired candidate cannot publish"
        )),
        Err(SelectionError::StaleCandidate)
    );
    advertise(&mut n, i, 1, 0, 0, 2000);
    assert_eq!(
        n.ipv6_slaac(i).unwrap().state,
        SlaacState6::Retired {
            id,
            reason: SlaacRetirement6::AdvertisedWithdrawal
        }
    );
    assert!(
        n.egress_candidates(i).unwrap().iter().all(Option::is_none),
        "withdrawn tentative candidate must lose its original probe"
    );
}

#[test]
fn unauthenticated_valid_lifetime_reduction_uses_the_two_hour_guard_and_keeps_preferred_separate() {
    let (mut n, i) = setup();
    advertise(&mut n, i, 1, 10000, 9000, 1000);
    ready(&mut n, i, 1000);
    let id = candidate(&n, i).id;
    advertise(&mut n, i, 1, 1, 0, 2000);
    let c = candidate(&n, i);
    assert_eq!(c.id, id);
    assert_eq!(
        c.valid,
        Lifetime6::Until(7_202_000),
        "unauthenticated RA cannot erase more than the two-hour validity guard"
    );
    assert_eq!(c.preferred, Lifetime6::Until(2000));
    assert!(matches!(
        n.ipv6_slaac(i).unwrap().state,
        SlaacState6::CandidateDeprecated(_)
    ));
    assert_eq!(
        n.ipv6_slaac(i).unwrap().update,
        SlaacUpdate6::Refreshed(ValidLifetimeUpdate6::TwoHourGuard)
    );
    advertise(&mut n, i, 1, 0, 0, 3000);
    assert_eq!(
        candidate(&n, i).valid,
        c.valid,
        "short remaining validity must not be extended or erased by withdrawal"
    );
    assert_eq!(
        n.ipv6_slaac(i).unwrap().update,
        SlaacUpdate6::Refreshed(ValidLifetimeUpdate6::RetainedShortRemainder)
    );
    advertise(&mut n, i, 1, 8000, 7000, 4000);
    assert_eq!(candidate(&n, i).valid, Lifetime6::Until(8_004_000));
}

#[test]
fn disabled_policy_router_discovery_and_link_cycle_cannot_resurrect_old_candidate() {
    let (mut n, i) = setup();
    advertise(&mut n, i, 1, 20, 10, 1000);
    queue(&mut n, i, 1000);
    let first = candidate(&n, i).id;
    n.set_ipv6_slaac(i, SlaacPolicy6::Disabled, 1000).unwrap();
    assert_eq!(n.ipv6_slaac(i).unwrap().state, SlaacState6::Disabled);
    assert!(n.egress_candidates(i).unwrap().iter().all(Option::is_none));
    n.set_ipv6_slaac(i, policy(), 1000).unwrap();
    advertise(&mut n, i, 1, 20, 10, 1000);
    queue(&mut n, i, 1000);
    assert!(candidate(&n, i).id.generation() > first.generation());
    n.set_ipv6_router_discovery(i, false, 1000).unwrap();
    assert_eq!(
        n.ipv6_slaac(i).unwrap().state,
        SlaacState6::AwaitingRouterDiscovery
    );
    assert!(
        n.egress_candidates(i).unwrap().iter().all(Option::is_none),
        "RA disable must purge autonomous DAD too"
    );
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    advertise(&mut n, i, 1, 20, 10, 1000);
    queue(&mut n, i, 1000);
    let previous = candidate(&n, i).id;
    n.set_link(i, false).unwrap();
    assert_eq!(n.poll_ipv6_slaac(i, 1000), Err(Error::LinkDown));
    n.set_link(i, true).unwrap();
    assert_eq!(
        n.ipv6_slaac(i).unwrap().state,
        SlaacState6::AwaitingControlAddress
    );
    primary_ready(&mut n, i, 1000);
    advertise(&mut n, i, 1, 20, 10, 2000);
    assert!(candidate(&n, i).id.generation() > previous.generation());
    n.remove_interface(i).unwrap();
    assert_eq!(n.ipv6_slaac(i), Err(Error::StaleInterface));
}

#[test]
fn final_backend_and_direct_commit_reject_expired_candidate_without_poll_or_budget_charge() {
    let (mut n, i) = setup();
    advertise(&mut n, i, 1, 1, 1, 1000);
    queue(&mut n, i, 1000);
    n.poll_ipv6_router_discovery(i, 2000).unwrap();
    // The earlier public maintenance proves purge. Advancing only the internal
    // clock directly here leaves a later probe queued to isolate the final gates.
    // time() also retires capabilities, so it would hide a broken final lifetime gate.
    advertise(&mut n, i, 1, 1, 1, 2000);
    queue(&mut n, i, 2000);
    n.now = 3000;
    let before = n.egress_candidates(i).unwrap();
    let mut budget = credit();
    let remaining = budget.remaining();
    assert_eq!(
        n.transmit_with::<()>(i, &mut budget, |_| panic!(
            "expired candidate DAD must fail before backend"
        )),
        Err(Error::NoRoute)
    );
    assert_eq!(
        n.commit_transmit_at(i, 0, &mut budget).err(),
        Some(Error::NoRoute),
        "direct commit must validate autonomous candidate lifetime"
    );
    assert_eq!(budget.remaining(), remaining);
    assert_eq!(n.egress_candidates(i).unwrap(), before);
}

#[test]
fn clocks_identity_exhaustion_and_cross_interface_collisions_fail_before_partial_ra_update() {
    let (mut n, i) = setup();
    let routes = n.ipv6_router_discovery(i).unwrap();
    n.interface_mut(i.slot).addressing.generation = u64::MAX;
    assert_eq!(
        deliver(&mut n, i, ra(1, 0xc0, 64, 20, 10), mac(2), 1000),
        Err(Error::IdentityExhausted)
    );
    assert_eq!(n.ipv6_router_discovery(i).unwrap(), routes);
    assert_eq!(n.ipv6_slaac(i).unwrap().state, SlaacState6::AwaitingPrefix);
    n.interface_mut(i.slot).addressing.generation = 0;
    assert_eq!(
        deliver(&mut n, i, ra(1, 0xc0, 64, 20, 10), mac(2), u64::MAX - 10),
        Err(Error::TimeOverflow)
    );
    assert_eq!(n.ipv6_router_discovery(i).unwrap(), routes);
    let (mut n, i) = setup();
    advertise(&mut n, i, 1, 20, 10, 1000);
    let old = n.ipv6_slaac(i).unwrap();
    assert_eq!(n.poll_ipv6_slaac(i, 999), Err(Error::ClockReversed));
    assert_eq!(n.ipv6_slaac(i).unwrap(), old);
    let j = n
        .add_interface(InterfaceConfig::ethernet(mac(3), Ipv4([10, 0, 0, 3]), 24, 1500).unwrap())
        .unwrap();
    assert_eq!(
        n.configure_ipv6(
            j,
            Ipv6Config::new(global(1, 17), 64, None).unwrap(),
            1000,
            0
        ),
        Err(Error::AddressInUse),
        "static configuration cannot alias an existing candidate"
    );
    n.configure_ipv6(
        j,
        Ipv6Config::new(global(2, 17), 64, None).unwrap(),
        1000,
        0,
    )
    .unwrap();
    n.set_ipv6_slaac(i, SlaacPolicy6::Disabled, 1000).unwrap();
    n.set_ipv6_slaac(i, policy(), 1000).unwrap();
    let routes = n.ipv6_router_discovery(i).unwrap();
    assert_eq!(
        deliver(&mut n, i, ra(2, 0xc0, 64, 20, 10), mac(2), 1000),
        Err(Error::AddressInUse)
    );
    assert_eq!(
        n.ipv6_router_discovery(i).unwrap(),
        routes,
        "candidate collision must leave router and prefix tables atomic"
    );
}

#[test]
fn supplied_jitter_infinite_lifetimes_and_dad_clock_overflow_stay_explicit() {
    let (mut n, i) = setup();
    n.set_ipv6_slaac(
        i,
        SlaacPolicy6::CandidateOnly {
            identifier: [0, 0, 0, 0, 0, 0, 0, 17],
            initial_delay_ms: 1000,
        },
        1000,
    )
    .unwrap();
    advertise(&mut n, i, 1, u32::MAX, u32::MAX, 1000);
    assert_eq!(candidate(&n, i).valid, Lifetime6::Infinite);
    assert_eq!(candidate(&n, i).preferred, Lifetime6::Infinite);
    n.poll_ipv6_slaac(i, 1999).unwrap();
    assert_eq!(dad(&n, i), AddressState6::ProbeNeeded { not_before: 2000 });
    queue(&mut n, i, 2000);
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_slaac(i, u64::MAX).unwrap();
    assert!(
        matches!(
            n.ipv6_slaac(i).unwrap().state,
            SlaacState6::ClockExhausted(_)
        ),
        "DAD overflow cannot wrap into Preferred"
    );
    assert_eq!(n.ipv6_address(i).unwrap().state, AddressState6::Preferred);
}
