extern crate std;
use super::*;
use crate::network::{wire as netwire, *};
use core::matches;
use std::{boxed::Box, vec, vec::Vec};

const MAC: Mac = Mac([2, 0, 0, 0, 0, 42]);
const SERVER_MAC: Mac = Mac([2, 0, 0, 0, 0, 1]);
const ADDRESS: Ipv4 = Ipv4([10, 0, 0, 42]);
const SERVER: Ipv4 = Ipv4([10, 0, 0, 1]);
const XID: u32 = 0x0102_0304;
fn credit() -> Budget {
    Budget::new(1_000_000, 1_000_000, 1000)
}
fn config() -> Config {
    Config {
        retry_ms: 1000,
        max_attempts: 2,
        ..Config::bounded(XID)
    }
}
fn new() -> (Box<Network>, InterfaceId) {
    with_config(config())
}
fn with_config(config: Config) -> (Box<Network>, InterfaceId) {
    // The fixture passes one owner through new/bound/bound_with. Returning the
    // 170 KiB inline Network at each layer exhausts the default debug-test
    // stack before real UDP traffic starts; keep this host-only owner on heap.
    let mut n = Box::new(Network::new().unwrap());
    let id = n
        .add_interface(InterfaceConfig::ethernet_unconfigured(MAC, MTU).unwrap())
        .unwrap();
    n.start_dhcp(id, config, 0).unwrap();
    (n, id)
}
fn state(n: &Network, id: InterfaceId) -> State {
    match n.dhcp_status(id).unwrap() {
        Status::Active(s) => s,
        Status::Disabled => panic!("DHCP disabled"),
    }
}
fn option(bytes: &mut Vec<u8>, code: u8, value: &[u8]) {
    bytes.extend_from_slice(&[code, value.len() as u8]);
    bytes.extend_from_slice(value);
}
fn reply(message: u8, xid: u32) -> Frame {
    let mut b = vec![0; 240];
    b[..4].copy_from_slice(&[2, 1, 6, 0]);
    b[4..8].copy_from_slice(&xid.to_be_bytes());
    if message != 6 {
        b[16..20].copy_from_slice(&ADDRESS.0);
    }
    b[28..34].copy_from_slice(&MAC.0);
    b[236..240].copy_from_slice(&[99, 130, 83, 99]);
    option(&mut b, 53, &[message]);
    option(&mut b, 54, &SERVER.0);
    if message != 6 {
        option(&mut b, 1, &[255, 255, 255, 0]);
        option(&mut b, 3, &SERVER.0);
        option(&mut b, 6, &[10, 0, 0, 53, 10, 0, 0, 54]);
        option(&mut b, 51, &40u32.to_be_bytes());
        option(&mut b, 58, &20u32.to_be_bytes());
        option(&mut b, 59, &35u32.to_be_bytes());
    }
    b.push(255);
    b.resize(300, 0);
    from_payload(&b)
}
fn from_payload(data: &[u8]) -> Frame {
    let udp = netwire::udp_packet(SERVER, BROADCAST, SERVER_PORT, CLIENT_PORT, data);
    netwire::wrap_ethernet(
        netwire::ipv4(SERVER, BROADCAST, 17, udp.as_bytes()),
        SERVER_MAC,
        Mac::BROADCAST,
    )
}
fn mutate(frame: &Frame, change: impl FnOnce(&mut Vec<u8>)) -> Frame {
    let eth = netwire::ethernet(frame.as_bytes()).unwrap();
    let ip = netwire::ip(eth.data).unwrap();
    let mut data = netwire::udp(&ip).unwrap().data.to_vec();
    change(&mut data);
    from_payload(&data)
}
fn edit_option(bytes: &mut [u8], code: u8, value: &[u8]) {
    let mut at = 240;
    loop {
        let option = bytes[at];
        let len = bytes[at + 1] as usize;
        assert_ne!(option, 255, "expected existing DHCP option");
        if option == code {
            assert_eq!(len, value.len());
            bytes[at + 2..at + 2 + len].copy_from_slice(value);
            return;
        }
        at += len + 2;
    }
}
fn from_server(frame: &Frame, server: Ipv4) -> Frame {
    let eth = netwire::ethernet(frame.as_bytes()).unwrap();
    let ip = netwire::ip(eth.data).unwrap();
    let mut data = netwire::udp(&ip).unwrap().data.to_vec();
    edit_option(&mut data, 54, &server.0);
    let udp = netwire::udp_packet(server, BROADCAST, SERVER_PORT, CLIENT_PORT, &data);
    netwire::wrap_ethernet(
        netwire::ipv4(server, BROADCAST, 17, udp.as_bytes()),
        SERVER_MAC,
        Mac::BROADCAST,
    )
}
fn receive(n: &mut Network, id: InterfaceId, frame: &Frame, now: u64) -> Result<Receive, Error> {
    n.ingest(id, frame.as_bytes(), now, &mut credit())
}
fn take(n: &mut Network, id: InterfaceId) -> Frame {
    n.take_transmit(id, &mut credit()).unwrap()
}
fn requesting(n: &mut Network, id: InterfaceId) {
    assert_eq!(
        n.poll_dhcp(id, 0).unwrap(),
        Progress::Queued {
            phase: Phase::Selecting
        }
    );
    let discover = take(n, id);
    let eth = netwire::ethernet(discover.as_bytes()).unwrap();
    assert_eq!(eth.destination, Mac::BROADCAST);
    let ip = netwire::ip(eth.data).unwrap();
    assert_eq!((ip.source, ip.destination), (ZERO, BROADCAST));
    let udp = netwire::udp(&ip).unwrap();
    assert_eq!((udp.source, udp.destination), (CLIENT_PORT, SERVER_PORT));
    assert_eq!(udp.data[240..243], [53, 1, 1]);
    assert_eq!(
        receive(n, id, &reply(2, XID), 1),
        Ok(Receive::Dhcp(Event::OfferAccepted))
    );
    assert_eq!(
        n.poll_dhcp(id, 1).unwrap(),
        Progress::Queued {
            phase: Phase::Requesting
        }
    );
    let request = take(n, id);
    let eth = netwire::ethernet(request.as_bytes()).unwrap();
    assert_eq!(
        netwire::udp(&netwire::ip(eth.data).unwrap()).unwrap().data[240..243],
        [53, 1, 3]
    );
}
fn probing(n: &mut Network, id: InterfaceId) {
    requesting(n, id);
    assert_eq!(
        receive(n, id, &reply(5, XID), 2),
        Ok(Receive::Dhcp(Event::LeaseAcknowledged))
    );
    assert_eq!(
        n.poll_dhcp(id, 2).unwrap(),
        Progress::Queued {
            phase: Phase::Probing
        }
    );
    assert_eq!(n.config(id).unwrap().address(), ZERO);
}
fn bound() -> (Box<Network>, InterfaceId, Lease) {
    bound_with(config())
}
fn bound_with(config: Config) -> (Box<Network>, InterfaceId, Lease) {
    let (mut n, id) = with_config(config);
    probing(&mut n, id);
    let probe = take(&mut n, id);
    let eth = netwire::ethernet(probe.as_bytes()).unwrap();
    let arp = netwire::arp(eth.data).unwrap();
    assert_eq!((arp.sender_ip, arp.target_ip), (ZERO, ADDRESS));
    assert_eq!(
        n.poll_dhcp(id, 3).unwrap(),
        Progress::Waiting {
            phase: Phase::Probing,
            until: 1003
        }
    );
    let lease = match n.poll_dhcp(id, 1003).unwrap() {
        Progress::Bound(l) => l,
        v => panic!("{v:?}"),
    };
    assert_eq!(n.config(id).unwrap().address(), ADDRESS);
    (n, id, lease)
}
fn learn_server(n: &mut Network, id: InterfaceId, now: u64) {
    let packet = netwire::arp_packet(2, SERVER_MAC, SERVER, MAC, ADDRESS);
    assert_eq!(receive(n, id, &packet, now), Ok(Receive::NeighborLearned));
}

#[test]
fn dhcp_ack_installs_configured_metric_in_the_default_route() {
    let (n, id, _) = bound_with(Config {
        route_metric: 321,
        ..config()
    });
    assert_eq!(
        n.interface_route(id, 0),
        Ok(Some(Route {
            interface: id,
            network: ZERO,
            prefix: 0,
            gateway: Some(SERVER),
            metric: 321,
        }))
    );
    assert_eq!(n.interface_route(id, 1), Ok(None));
}

#[test]
fn dhcp_exchange_applies_address_route_and_real_udp() {
    let (mut n, id, lease) = bound();
    assert_eq!(
        lease.dns,
        [Some(Ipv4([10, 0, 0, 53])), Some(Ipv4([10, 0, 0, 54]))]
    );
    let socket = n.bind_udp(id, 7777).unwrap();
    let peer = Endpoint {
        address: SERVER,
        port: 9000,
    };
    assert!(matches!(
        n.send_udp(socket, peer, b"dhcp-wire", 1003),
        Ok(SendOutcome::Resolving {
            next_hop: SERVER,
            ..
        })
    ));
    let mut server = Network::new().unwrap();
    let server_if = server
        .add_interface(InterfaceConfig::ethernet(SERVER_MAC, SERVER, 24, MTU).unwrap())
        .unwrap();
    let server_socket = server.bind_udp(server_if, 9000).unwrap();
    let arp = take(&mut n, id);
    assert_eq!(
        receive(&mut server, server_if, &arp, 1003),
        Ok(Receive::ReplyQueued)
    );
    let arp_reply = take(&mut server, server_if);
    assert_eq!(
        receive(&mut n, id, &arp_reply, 1003),
        Ok(Receive::NeighborLearned)
    );
    assert!(matches!(
        n.send_udp(socket, peer, b"dhcp-wire", 1004),
        Ok(SendOutcome::Queued { .. })
    ));
    let data = take(&mut n, id);
    assert_eq!(
        receive(&mut server, server_if, &data, 1004),
        Ok(Receive::Udp)
    );
    let mut output = [0u8; 32];
    let received = server.receive_udp(server_socket, &mut output).unwrap();
    assert_eq!(&output[..received.bytes], b"dhcp-wire");
    // An off-subnet private destination resolves through the installed router.
    let remote = Endpoint {
        address: Ipv4([10, 99, 0, 7]),
        port: 9000,
    };
    assert!(matches!(
        n.send_udp(socket, remote, b"route", 1005),
        Ok(SendOutcome::Queued { .. })
    ));
    let data = take(&mut n, id);
    let eth = netwire::ethernet(data.as_bytes()).unwrap();
    assert_eq!(eth.destination, SERVER_MAC);
    assert_eq!(netwire::ip(eth.data).unwrap().destination, remote.address);
}

#[test]
fn saved_address_is_only_a_discover_hint_until_new_ack_and_probe() {
    let mut n = Network::new().unwrap();
    let id = n
        .add_interface(InterfaceConfig::ethernet_unconfigured(MAC, MTU).unwrap())
        .unwrap();
    let preferred = Ipv4([10, 0, 0, 99]);
    n.start_dhcp_preferred(id, config(), preferred, 0).unwrap();
    assert_eq!(n.config(id).unwrap().address(), ZERO);
    assert!(state(&n, id).lease.is_none());
    n.poll_dhcp(id, 0).unwrap();
    let discover = take(&mut n, id);
    let eth = netwire::ethernet(discover.as_bytes()).unwrap();
    let ip = netwire::ip(eth.data).unwrap();
    assert_eq!((ip.source, ip.destination), (ZERO, BROADCAST));
    let udp = netwire::udp(&ip).unwrap();
    assert_eq!(&udp.data[240..249], &[53, 1, 1, 50, 4, 10, 0, 0, 99]);
    assert_eq!(n.config(id).unwrap().address(), ZERO);
    assert_eq!(
        receive(&mut n, id, &reply(5, XID), 1),
        Err(Error::Packet(PacketError::Dhcp))
    );
    // A different server-selected address supersedes the untrusted hint.
    receive(&mut n, id, &reply(2, XID), 2).unwrap();
    n.poll_dhcp(id, 2).unwrap();
    take(&mut n, id);
    receive(&mut n, id, &reply(5, XID), 3).unwrap();
    assert_eq!(n.config(id).unwrap().address(), ZERO);
    assert_eq!(state(&n, id).phase, Phase::Probing);
    n.poll_dhcp(id, 3).unwrap();
    let probe = take(&mut n, id);
    let arp = netwire::arp(netwire::ethernet(probe.as_bytes()).unwrap().data).unwrap();
    assert_eq!(arp.target_ip, ADDRESS);
    n.poll_dhcp(id, 4).unwrap();
    assert_eq!(n.config(id).unwrap().address(), ZERO);
    assert!(matches!(n.poll_dhcp(id, 1004).unwrap(), Progress::Bound(_)));
    assert_eq!(n.config(id).unwrap().address(), ADDRESS);
}

#[test]
fn invalid_saved_address_cannot_start_or_mutate_dhcp() {
    let mut n = Network::new().unwrap();
    let id = n
        .add_interface(InterfaceConfig::ethernet_unconfigured(MAC, MTU).unwrap())
        .unwrap();
    for address in [ZERO, Ipv4([127, 0, 0, 1]), BROADCAST, Ipv4([224, 0, 0, 1])] {
        assert_eq!(
            n.start_dhcp_preferred(id, config(), address, 0),
            Err(Error::InvalidConfig)
        );
        assert_eq!(n.dhcp_status(id), Ok(Status::Disabled));
        assert_eq!(n.config(id).unwrap().address(), ZERO);
    }
}

#[test]
fn link_down_revokes_the_applied_lease_and_restarts_dhcp_after_link_up() {
    let (mut n, id, _) = bound();
    let old_transaction = state(&n, id).transaction_id;
    n.set_link(id, false).unwrap();
    assert!(!n.interface_snapshot(id).unwrap().up);
    assert_eq!(n.config(id).unwrap().address(), ZERO);
    let lost = state(&n, id);
    assert_eq!(lost.last_loss, Some(Loss::LinkDown));
    assert!(lost.lease.is_none());
    assert_eq!(lost.transaction_id, old_transaction);

    n.set_link(id, true).unwrap();
    let retry = state(&n, id).next_at;
    assert!(matches!(
        n.poll_dhcp(id, retry).unwrap(),
        Progress::Queued {
            phase: Phase::Selecting
        }
    ));
    assert!(state(&n, id).transaction_id > old_transaction);
    let discover = take(&mut n, id);
    let discover =
        netwire::udp(&netwire::ip(netwire::ethernet(discover.as_bytes()).unwrap().data).unwrap())
            .unwrap()
            .data
            .to_vec();
    assert_eq!(discover[240..243], [53, 1, 1]);
}

#[test]
fn dhcp_bootstrap_does_not_enable_general_broadcast_or_zero_source() {
    let (mut n, id) = new();
    let socket = n.bind_udp(id, 7777).unwrap();
    assert_eq!(
        n.send_udp(
            socket,
            Endpoint {
                address: SERVER,
                port: 9000
            },
            b"blocked",
            0
        ),
        Err(Error::NoRoute)
    );
    assert_eq!(n.bind_udp(id, CLIENT_PORT), Err(Error::AddressInUse));
    let udp = netwire::udp_packet(SERVER, BROADCAST, 9000, 7777, b"broadcast");
    let frame = netwire::wrap_ethernet(
        netwire::ipv4(SERVER, BROADCAST, 17, udp.as_bytes()),
        SERVER_MAC,
        Mac::BROADCAST,
    );
    assert_eq!(
        receive(&mut n, id, &frame, 0),
        Ok(Receive::Ignored(Ignore::NotForUs))
    );
    let arp = netwire::arp_packet(1, SERVER_MAC, SERVER, Mac([0; 6]), ZERO);
    assert_eq!(
        receive(&mut n, id, &arp, 0),
        Ok(Receive::Ignored(Ignore::NotForUs))
    );
    assert!(matches!(
        n.take_transmit(id, &mut credit()),
        Err(Error::WouldBlock)
    ));
}

#[test]
fn dhcp_offer_and_ack_require_actual_backend_commit() {
    let (mut n, id) = new();
    n.poll_dhcp(id, 0).unwrap();
    assert_eq!(
        receive(&mut n, id, &reply(2, XID), 1),
        Err(Error::Packet(PacketError::Dhcp))
    );
    let before = credit().remaining();
    let mut budget = credit();
    assert_eq!(
        n.transmit_recorded_with(id, &mut budget, 2, |_| TransmitStatus::<()>::Backpressured),
        Ok(RecordedTransmit::Backpressured)
    );
    assert_eq!(budget.remaining(), before);
    assert_eq!(state(&n, id).transmissions, 0);
    assert_eq!(
        receive(&mut n, id, &reply(2, XID), 2),
        Err(Error::Packet(PacketError::Dhcp))
    );
    take(&mut n, id);
    receive(&mut n, id, &reply(2, XID), 3).unwrap();
    n.poll_dhcp(id, 3).unwrap();
    assert_eq!(
        receive(&mut n, id, &reply(5, XID), 4),
        Err(Error::Packet(PacketError::Dhcp))
    );
}

#[test]
fn dhcp_probe_wait_starts_only_after_backend_acceptance_and_next_clock() {
    let (mut n, id) = new();
    probing(&mut n, id);
    assert_eq!(
        n.poll_dhcp(id, 20_000).unwrap(),
        Progress::AwaitingBackend {
            phase: Phase::Probing
        }
    );
    assert_eq!(n.config(id).unwrap().address(), ZERO);
    assert_eq!(
        n.transmit_recorded_with(id, &mut credit(), 20_001, |_| {
            TransmitStatus::Rejected("busy")
        }),
        Ok(RecordedTransmit::Rejected("busy"))
    );
    assert_eq!(state(&n, id).transmissions, 0);
    take(&mut n, id);
    assert_eq!(
        n.poll_dhcp(id, 21_000).unwrap(),
        Progress::Waiting {
            phase: Phase::Probing,
            until: 22_000
        }
    );
    assert_eq!(
        n.poll_dhcp(id, 21_999).unwrap(),
        Progress::Waiting {
            phase: Phase::Probing,
            until: 22_000
        }
    );
    assert!(matches!(n.poll_dhcp(id, 22_000), Ok(Progress::Bound(_))));
}

#[test]
fn dhcp_invalid_identity_server_and_options_do_not_change_state() {
    let (mut n, id) = new();
    n.poll_dhcp(id, 0).unwrap();
    take(&mut n, id);
    let good = reply(2, XID);
    let invalid = [
        reply(2, XID + 1),
        mutate(&good, |b| b[28] ^= 2),
        mutate(&good, |b| b[24] = 10),
        mutate(&good, |b| b[247] = 11),
        mutate(&good, |b| b[236] = 0),
        mutate(&good, |b| b[2] = 7),
        mutate(&good, |b| {
            b[240] = 52;
            b[241] = 1;
        }),
        mutate(&good, |b| {
            b[240] = 53;
            b[241] = 250;
        }),
    ];
    for bad in invalid {
        assert!(receive(&mut n, id, &bad, 1).is_err());
        assert_eq!(state(&n, id).phase, Phase::Selecting);
    }
    receive(&mut n, id, &good, 1).unwrap();
    n.poll_dhcp(id, 1).unwrap();
    take(&mut n, id);
    let ack = reply(5, XID);
    let bad_mask = mutate(&ack, |b| {
        let p = b.windows(2).position(|p| p == [1, 4]).unwrap();
        b[p + 3] = 0;
        b[p + 4] = 255;
    });
    assert_eq!(
        receive(&mut n, id, &bad_mask, 2),
        Err(Error::Packet(PacketError::Dhcp))
    );
    assert_eq!(state(&n, id).phase, Phase::Requesting);
}

#[test]
fn dhcp_ingress_and_egress_filter_and_budget_are_authoritative() {
    let (mut n, id) = new();
    n.set_filter(id, Policy::new(Action::Allow, Action::Drop))
        .unwrap();
    assert_eq!(n.poll_dhcp(id, 0), Err(Error::Filtered));
    assert_eq!(state(&n, id).transmissions, 0);
    n.set_filter(id, Policy::new(Action::Allow, Action::Allow))
        .unwrap();
    n.poll_dhcp(id, 0).unwrap();
    take(&mut n, id);
    let frame = reply(2, XID);
    let mut empty = Budget::new(0, 0, 0);
    assert_eq!(
        n.ingest(id, frame.as_bytes(), 1, &mut empty),
        Err(Error::BudgetExhausted)
    );
    n.set_filter(id, Policy::new(Action::Drop, Action::Allow))
        .unwrap();
    let mut budget = credit();
    let before = budget.remaining();
    assert_eq!(
        n.ingest(id, frame.as_bytes(), 1, &mut budget),
        Ok(Receive::Ignored(Ignore::Filtered))
    );
    assert_eq!(
        before.receive_bytes - budget.remaining().receive_bytes,
        frame.as_bytes().len()
    );
    assert_eq!(state(&n, id).phase, Phase::Selecting);
}

#[test]
fn dhcp_filter_purge_retries_probe_instead_of_assuming_it_was_sent() {
    let (mut n, id) = new();
    probing(&mut n, id);
    assert_eq!(
        n.set_filter(id, Policy::new(Action::Allow, Action::Drop))
            .unwrap(),
        1
    );
    assert_eq!(n.poll_dhcp(id, 2000), Err(Error::Filtered));
    assert_eq!(n.config(id).unwrap().address(), ZERO);
    n.set_filter(id, Policy::new(Action::Allow, Action::Allow))
        .unwrap();
    assert_eq!(
        n.poll_dhcp(id, 2000),
        Ok(Progress::Queued {
            phase: Phase::Probing
        })
    );
    take(&mut n, id);
    n.poll_dhcp(id, 2001).unwrap();
    assert!(matches!(n.poll_dhcp(id, 3001), Ok(Progress::Bound(_))));
}

#[test]
fn dhcp_arp_conflict_declines_and_never_applies_candidate() {
    let (mut n, id) = new();
    probing(&mut n, id);
    let conflict = netwire::arp_packet(1, SERVER_MAC, ZERO, Mac([0; 6]), ADDRESS);
    assert_eq!(
        receive(&mut n, id, &conflict, 3),
        Ok(Receive::Dhcp(Event::AddressConflict))
    );
    assert_eq!(
        n.poll_dhcp(id, 3),
        Ok(Progress::Queued {
            phase: Phase::Declining
        })
    );
    let decline = take(&mut n, id);
    let eth = netwire::ethernet(decline.as_bytes()).unwrap();
    assert_eq!(eth.protocol, 0x0800);
    let ip = netwire::ip(eth.data).unwrap();
    let udp = netwire::udp(&ip).unwrap();
    assert_eq!(udp.data[240..243], [53, 1, 4]);
    assert_eq!(n.config(id).unwrap().address(), ZERO);
    assert_eq!(
        n.poll_dhcp(id, 4),
        Ok(Progress::Waiting {
            phase: Phase::Backoff,
            until: 10_004
        })
    );
    assert_eq!(
        n.poll_dhcp(id, 10_004),
        Ok(Progress::Queued {
            phase: Phase::Selecting
        })
    );
    assert_eq!(state(&n, id).transaction_id, XID + 1);
}

#[test]
fn dhcp_route_capacity_blocks_atomic_application_until_capacity_returns() {
    let (mut n, id) = new();
    probing(&mut n, id);
    take(&mut n, id);
    n.poll_dhcp(id, 3).unwrap();
    let route = |metric| Route {
        interface: id,
        network: ZERO,
        prefix: 0,
        gateway: None,
        metric,
    };
    for metric in 0..ROUTES as u16 {
        n.add_route(route(metric)).unwrap();
    }
    assert_eq!(
        n.poll_dhcp(id, 1003),
        Ok(Progress::ApplyBlocked(Error::RouteFull))
    );
    assert_eq!(n.config(id).unwrap().address(), ZERO);
    assert!(state(&n, id).lease.is_none());
    n.remove_route(route(0)).unwrap();
    assert!(matches!(n.poll_dhcp(id, 1004), Ok(Progress::Bound(_))));
}

#[test]
fn dhcp_active_tcp_blocks_address_change_without_destroying_transport() {
    let (mut n, id) = new();
    probing(&mut n, id);
    take(&mut n, id);
    n.poll_dhcp(id, 3).unwrap();
    let transport = n.tcp_open(id, 3).unwrap();
    assert_eq!(
        n.poll_dhcp(id, 1003),
        Ok(Progress::ApplyBlocked(Error::TransportInUse))
    );
    assert_eq!(n.tcp_config(transport).unwrap().address(), ZERO);
    n.tcp_close(transport).unwrap();
    assert!(matches!(n.poll_dhcp(id, 1004), Ok(Progress::Bound(_))));
}

#[test]
fn dhcp_t1_renews_same_address_without_revoking_udp_capability() {
    let (mut n, id, lease) = bound();
    let socket = n.bind_udp(id, 7777).unwrap();
    assert!(matches!(
        n.poll_dhcp(id, lease.renew_at),
        Ok(Progress::Resolving {
            next_hop: SERVER,
            ..
        })
    ));
    take(&mut n, id);
    learn_server(&mut n, id, lease.renew_at + 1);
    assert_eq!(
        n.poll_dhcp(id, lease.renew_at + 1),
        Ok(Progress::Queued {
            phase: Phase::Renewing
        })
    );
    let request = take(&mut n, id);
    let eth = netwire::ethernet(request.as_bytes()).unwrap();
    let ip = netwire::ip(eth.data).unwrap();
    assert_eq!((ip.source, ip.destination), (ADDRESS, SERVER));
    let xid = state(&n, id).transaction_id;
    assert_ne!(xid, XID);
    assert_eq!(
        receive(&mut n, id, &reply(5, xid), lease.renew_at + 2),
        Ok(Receive::Dhcp(Event::Renewed))
    );
    assert_eq!(n.udp_endpoint(socket).unwrap().address, ADDRESS);
    assert!(state(&n, id).lease.unwrap().expires_at > lease.expires_at);
}

#[test]
fn dhcp_t2_purges_unsent_unicast_and_broadcasts_rebinding_request() {
    let (mut n, id, lease) = bound();
    n.poll_dhcp(id, lease.renew_at).unwrap();
    take(&mut n, id);
    learn_server(&mut n, id, lease.renew_at + 1);
    n.poll_dhcp(id, lease.renew_at + 1).unwrap();
    assert_eq!(
        n.poll_dhcp(id, lease.rebind_at),
        Ok(Progress::Queued {
            phase: Phase::Rebinding
        })
    );
    let frame = take(&mut n, id);
    let eth = netwire::ethernet(frame.as_bytes()).unwrap();
    assert_eq!(eth.destination, Mac::BROADCAST);
    let ip = netwire::ip(eth.data).unwrap();
    assert_eq!((ip.source, ip.destination), (ADDRESS, BROADCAST));
    assert!(matches!(
        n.take_transmit(id, &mut credit()),
        Err(Error::WouldBlock)
    ));
}

#[test]
fn dhcp_nak_revokes_address_route_old_handles_and_pending_frames() {
    let (mut n, id, lease) = bound();
    let socket = n.bind_udp(id, 7777).unwrap();
    n.poll_dhcp(id, lease.rebind_at).unwrap(); // enter renew first; next call transitions T2
    n.poll_dhcp(id, lease.rebind_at).unwrap();
    take(&mut n, id);
    let xid = state(&n, id).transaction_id;
    assert_eq!(
        receive(&mut n, id, &reply(6, xid), lease.rebind_at + 1),
        Ok(Receive::Dhcp(Event::LeaseLost(
            Loss::NegativeAcknowledgement
        )))
    );
    assert_eq!(n.config(id).unwrap().address(), ZERO);
    assert_eq!(n.udp_endpoint(socket), Err(Error::StaleSocket));
    assert!(matches!(
        n.take_transmit(id, &mut credit()),
        Err(Error::WouldBlock)
    ));
}

#[test]
fn dhcp_expiry_via_regular_time_gate_preserves_ipv6_identity_queue_and_socket() {
    let (mut n, id, lease) = bound();
    let ipv6 = Ipv6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 42]);
    n.configure_ipv6(id, Ipv6Config::new(ipv6, 64, None).unwrap(), 1003, 0)
        .unwrap();
    n.poll_ipv6_dad(id, 1003).unwrap();
    take(&mut n, id);
    n.poll_ipv6_dad(id, 1004).unwrap();
    n.poll_ipv6_dad(id, 2004).unwrap();
    let socket6 = n.bind_udp6(id, 7777).unwrap();
    let socket4 = n.bind_udp(id, 7777).unwrap();
    n.send_udp6(
        socket6,
        Endpoint6 {
            address: ipv6,
            port: 7777,
        },
        b"keep-v6",
        lease.expires_at - 1,
    )
    .unwrap();
    n.expire_fragments(lease.expires_at).unwrap();
    assert_eq!(n.config(id).unwrap().address(), ZERO);
    assert_eq!(n.udp_endpoint(socket4), Err(Error::StaleSocket));
    assert_eq!(n.udp_endpoint6(socket6).unwrap().address, ipv6);
    assert_eq!(n.ipv6_address(id).unwrap().state, AddressState6::Preferred);
    let frame = take(&mut n, id);
    assert_eq!(
        netwire::ethernet(frame.as_bytes()).unwrap().protocol,
        0x86dd
    );
    assert_eq!(
        receive(&mut n, id, &frame, lease.expires_at),
        Ok(Receive::Udp)
    );
    let mut data = [0; 32];
    let got = n.receive_udp6(socket6, &mut data).unwrap();
    assert_eq!(&data[..got.bytes], b"keep-v6");
    assert_eq!(state(&n, id).last_loss, Some(Loss::Expired));
}

#[test]
fn dhcp_stop_preserves_manual_route_and_disables_owned_address() {
    let (mut n, id, _) = bound();
    let manual = Route {
        interface: id,
        network: Ipv4([10, 99, 0, 0]),
        prefix: 16,
        gateway: Some(SERVER),
        metric: 50,
    };
    n.add_route(manual).unwrap();
    n.stop_dhcp(id, 1004).unwrap();
    assert_eq!(n.dhcp_status(id), Ok(Status::Disabled));
    assert_eq!(n.config(id).unwrap().address(), ZERO);
    assert_eq!(n.remove_route(manual), Ok(()));
    assert!(n.bind_udp(id, CLIENT_PORT).is_ok());
}

#[test]
fn dhcp_bounded_attempts_and_checked_identity_do_not_spin_or_wrap() {
    let (mut n, id) = new();
    n.poll_dhcp(id, 0).unwrap();
    take(&mut n, id);
    n.poll_dhcp(id, 1).unwrap();
    assert_eq!(
        n.poll_dhcp(id, 1001),
        Ok(Progress::Queued {
            phase: Phase::Selecting
        })
    );
    take(&mut n, id);
    n.poll_dhcp(id, 1002).unwrap();
    assert_eq!(
        n.poll_dhcp(id, 2002),
        Ok(Progress::Failed(Failure::AttemptsExhausted))
    );
    assert!(matches!(
        n.take_transmit(id, &mut credit()),
        Err(Error::WouldBlock)
    ));
    assert_eq!(n.poll_dhcp(id, 2001), Err(Error::ClockReversed));
    let mut client = Client::new(config(), 0).unwrap();
    client.state.transaction_id = u32::MAX;
    client.restart(0);
    assert_eq!(client.state.failure, Some(Failure::IdentityExhausted));
    assert_eq!(client.state.transaction_id, u32::MAX);
}

#[test]
fn dhcp_two_unconfigured_interfaces_still_reject_duplicate_mac() {
    let (mut n, _) = new();
    let other = Mac([2, 0, 0, 0, 0, 43]);
    assert!(n
        .add_interface(InterfaceConfig::ethernet_unconfigured(other, MTU).unwrap())
        .is_ok());
    assert_eq!(
        n.add_interface(InterfaceConfig::ethernet_unconfigured(MAC, MTU).unwrap()),
        Err(Error::AddressInUse)
    );
    assert_eq!(
        InterfaceConfig::ethernet_unconfigured(other, 575),
        Err(Error::InvalidConfig)
    );
}

#[test]
fn dhcp_withdrawal_revokes_deferred_icmp_with_accurate_reason() {
    let (mut n, id, _) = bound();
    let udp = netwire::udp_packet(SERVER, ADDRESS, 9000, 9999, b"closed-port");
    let frame = netwire::wrap_ethernet(
        netwire::ipv4(SERVER, ADDRESS, 17, udp.as_bytes()),
        SERVER_MAC,
        MAC,
    );
    let ticket = match receive(&mut n, id, &frame, 1004).unwrap() {
        Receive::ErrorReply {
            reply: ErrorReply::Deferred { id, .. },
            ..
        } => id,
        other => panic!("expected original deferred ICMP path: {other:?}"),
    };
    n.stop_dhcp(id, 1005).unwrap();
    assert_eq!(
        n.take_deferred_error(ticket),
        Ok(DeferredErrorCompletion::Revoked(
            ErrorRevocation::Ipv4Reconfigured
        ))
    );
}

#[test]
fn dhcp_removing_owned_route_does_not_steal_later_identical_manual_route() {
    let (mut n, id, _) = bound();
    let route = Route {
        interface: id,
        network: ZERO,
        prefix: 0,
        gateway: Some(SERVER),
        metric: config().route_metric,
    };
    n.remove_route(route).unwrap();
    n.add_route(route).unwrap();
    n.stop_dhcp(id, 1004).unwrap();
    assert_eq!(n.remove_route(route), Ok(()));
}

#[test]
fn dhcp_same_address_renewal_is_allowed_with_active_transport() {
    let (mut n, id, lease) = bound();
    let transport = n.tcp_open(id, 1003).unwrap();
    n.poll_dhcp(id, lease.renew_at).unwrap();
    take(&mut n, id);
    learn_server(&mut n, id, lease.renew_at + 1);
    n.poll_dhcp(id, lease.renew_at + 1).unwrap();
    take(&mut n, id);
    let xid = state(&n, id).transaction_id;
    assert_eq!(
        receive(&mut n, id, &reply(5, xid), lease.renew_at + 2),
        Ok(Receive::Dhcp(Event::Renewed))
    );
    assert_eq!(n.tcp_config(transport).unwrap().address(), ADDRESS);
}

#[test]
fn dhcp_ack_rejects_wrong_selected_server_and_malformed_lease_without_mutation() {
    let (mut n, id) = new();
    requesting(&mut n, id);
    let good = reply(5, XID);
    let invalid = [
        from_server(&good, Ipv4([10, 0, 0, 2])),
        mutate(&good, |b| edit_option(b, 51, &u32::MAX.to_be_bytes())),
        mutate(&good, |b| edit_option(b, 51, &0u32.to_be_bytes())),
        mutate(&good, |b| edit_option(b, 58, &36u32.to_be_bytes())),
        mutate(&good, |b| edit_option(b, 59, &40u32.to_be_bytes())),
        mutate(&good, |b| edit_option(b, 3, &[10, 1, 0, 1])),
        mutate(&good, |b| edit_option(b, 6, &[0, 0, 0, 0, 10, 0, 0, 54])),
        mutate(&good, |b| {
            b[289..293].copy_from_slice(&[53, 1, 5, 255]);
        }),
    ];
    let before = state(&n, id);
    for frame in invalid {
        assert_eq!(
            receive(&mut n, id, &frame, 2),
            Err(Error::Packet(PacketError::Dhcp))
        );
        assert_eq!(state(&n, id), before);
        assert_eq!(n.config(id).unwrap().address(), ZERO);
    }
}

#[test]
fn dhcp_rebinding_accepts_new_valid_server_and_exposes_its_lease() {
    let (mut n, id, lease) = bound();
    assert_eq!(
        n.poll_dhcp(id, lease.rebind_at),
        Ok(Progress::Queued {
            phase: Phase::Rebinding
        })
    );
    take(&mut n, id);
    let xid = state(&n, id).transaction_id;
    let new_server = Ipv4([10, 0, 0, 2]);
    let ack = from_server(&reply(5, xid), new_server);
    assert_eq!(
        receive(&mut n, id, &ack, lease.rebind_at + 1),
        Ok(Receive::Dhcp(Event::Renewed))
    );
    assert_eq!(state(&n, id).lease.unwrap().server, new_server);
}

#[test]
fn dhcp_checked_lease_deadline_overflow_leaves_address_disabled() {
    let (mut n, id) = new();
    requesting(&mut n, id);
    assert_eq!(
        receive(&mut n, id, &reply(5, XID), u64::MAX - 1000),
        Err(Error::TimeOverflow)
    );
    assert_eq!(n.config(id).unwrap().address(), ZERO);
    assert_eq!(state(&n, id).phase, Phase::Requesting);
}

#[test]
fn dhcp_applyblocked_conflict_must_not_bind_duplicate_address() {
    let (mut n, id) = new();
    probing(&mut n, id);
    take(&mut n, id);
    n.poll_dhcp(id, 3).unwrap();
    let route = |metric| Route {
        interface: id,
        network: ZERO,
        prefix: 0,
        gateway: None,
        metric,
    };
    for metric in 0..ROUTES as u16 {
        n.add_route(route(metric)).unwrap();
    }
    assert_eq!(
        n.poll_dhcp(id, 1003),
        Ok(Progress::ApplyBlocked(Error::RouteFull))
    );
    let conflict = netwire::arp_packet(1, SERVER_MAC, ZERO, Mac([0; 6]), ADDRESS);
    assert_eq!(
        receive(&mut n, id, &conflict, 1004),
        Ok(Receive::Dhcp(Event::AddressConflict))
    );
    n.remove_route(route(0)).unwrap();
    n.poll_dhcp(id, 1005).unwrap();
    assert_eq!(n.config(id).unwrap().address(), ZERO);
}

#[test]
fn dhcp_transport_blocked_candidate_conflict_survives_transport_release() {
    let (mut n, id) = new();
    probing(&mut n, id);
    take(&mut n, id);
    n.poll_dhcp(id, 3).unwrap();
    let transport = n.tcp_open(id, 3).unwrap();
    assert_eq!(
        n.poll_dhcp(id, 1003),
        Ok(Progress::ApplyBlocked(Error::TransportInUse))
    );
    // An address claim is a conflict too, independently of a competing probe.
    let conflict = netwire::arp_packet(2, SERVER_MAC, ADDRESS, MAC, ADDRESS);
    assert_eq!(
        receive(&mut n, id, &conflict, 1004),
        Ok(Receive::Dhcp(Event::AddressConflict))
    );
    assert_eq!(n.tcp_config(transport).unwrap().address(), ZERO);
    n.tcp_close(transport).unwrap();
    assert_eq!(
        n.poll_dhcp(id, 1005),
        Ok(Progress::Queued {
            phase: Phase::Declining
        })
    );
    assert_eq!(n.config(id).unwrap().address(), ZERO);
    assert_eq!(state(&n, id).last_loss, Some(Loss::AddressConflict));
}

#[test]
fn dhcp_blocked_conflict_preserves_original_ingress_filter_and_budget() {
    let (mut n, id) = new();
    probing(&mut n, id);
    take(&mut n, id);
    n.poll_dhcp(id, 3).unwrap();
    let transport = n.tcp_open(id, 3).unwrap();
    assert_eq!(
        n.poll_dhcp(id, 1003),
        Ok(Progress::ApplyBlocked(Error::TransportInUse))
    );
    let conflict = netwire::arp_packet(1, SERVER_MAC, ZERO, Mac([0; 6]), ADDRESS);
    n.set_filter(id, Policy::new(Action::Drop, Action::Allow))
        .unwrap();
    assert_eq!(
        receive(&mut n, id, &conflict, 1004),
        Ok(Receive::Ignored(Ignore::Filtered))
    );
    assert_eq!(state(&n, id).phase, Phase::ApplyBlocked);
    n.set_filter(id, Policy::new(Action::Allow, Action::Allow))
        .unwrap();
    assert_eq!(
        n.ingest(id, conflict.as_bytes(), 1005, &mut Budget::new(0, 0, 0)),
        Err(Error::BudgetExhausted)
    );
    assert_eq!(state(&n, id).phase, Phase::ApplyBlocked);
    let own_probe = netwire::arp_packet(1, MAC, ZERO, Mac([0; 6]), ADDRESS);
    assert_eq!(
        receive(&mut n, id, &own_probe, 1006),
        Ok(Receive::Ignored(Ignore::NotForUs))
    );
    assert_eq!(state(&n, id).phase, Phase::ApplyBlocked);
    assert_eq!(
        receive(&mut n, id, &conflict, 1007),
        Ok(Receive::Dhcp(Event::AddressConflict))
    );
    assert_eq!(n.tcp_config(transport).unwrap().address(), ZERO);
}

#[test]
fn dhcp_blocked_probe_proof_is_invalidated_by_link_down() {
    for route_blocked in [true, false] {
        let (mut n, id) = new();
        probing(&mut n, id);
        take(&mut n, id);
        n.poll_dhcp(id, 3).unwrap();
        let route = |metric| Route {
            interface: id,
            network: ZERO,
            prefix: 0,
            gateway: None,
            metric,
        };
        let transport = if route_blocked {
            for metric in 0..ROUTES as u16 {
                n.add_route(route(metric)).unwrap();
            }
            None
        } else {
            Some(n.tcp_open(id, 3).unwrap())
        };
        assert_eq!(
            n.poll_dhcp(id, 1003),
            Ok(Progress::ApplyBlocked(if route_blocked {
                Error::RouteFull
            } else {
                Error::TransportInUse
            }))
        );
        n.set_link(id, false).unwrap();
        assert_eq!(state(&n, id).phase, Phase::Probing);
        if let Some(transport) = transport {
            n.tcp_close(transport).unwrap();
        } else {
            n.remove_route(route(0)).unwrap();
        }
        n.set_link(id, true).unwrap();
        assert_eq!(
            n.poll_dhcp(id, 1004),
            Ok(Progress::Queued {
                phase: Phase::Probing
            })
        );
        assert_eq!(
            n.poll_dhcp(id, 2004),
            Ok(Progress::AwaitingBackend {
                phase: Phase::Probing
            })
        );
        assert_eq!(n.config(id).unwrap().address(), ZERO);
        take(&mut n, id);
        assert_eq!(
            n.poll_dhcp(id, 2005),
            Ok(Progress::Waiting {
                phase: Phase::Probing,
                until: 3005
            })
        );
        assert_eq!(n.config(id).unwrap().address(), ZERO);
        assert!(matches!(n.poll_dhcp(id, 3005), Ok(Progress::Bound(_))));
    }
}

#[test]
fn dhcp_same_configuration_blocked_renewal_does_not_monitor_new_address_conflicts() {
    let (mut n, id, lease) = bound();
    let socket = n.bind_udp(id, 7777).unwrap();
    let transport = n.tcp_open(id, 1003).unwrap();
    let owned = Route {
        interface: id,
        network: ZERO,
        prefix: 0,
        gateway: Some(SERVER),
        metric: config().route_metric,
    };
    n.remove_route(owned).unwrap();
    let route = |metric| Route {
        interface: id,
        network: ZERO,
        prefix: 0,
        gateway: None,
        metric,
    };
    for metric in 0..ROUTES as u16 {
        n.add_route(route(metric)).unwrap();
    }
    n.poll_dhcp(id, lease.renew_at).unwrap();
    take(&mut n, id);
    learn_server(&mut n, id, lease.renew_at + 1);
    n.poll_dhcp(id, lease.renew_at + 1).unwrap();
    take(&mut n, id);
    let xid = state(&n, id).transaction_id;
    assert_eq!(
        receive(&mut n, id, &reply(5, xid), lease.renew_at + 2),
        Ok(Receive::Dhcp(Event::LeaseAcknowledged))
    );
    assert_eq!(
        n.poll_dhcp(id, lease.renew_at + 2),
        Ok(Progress::ApplyBlocked(Error::RouteFull))
    );
    let probe = netwire::arp_packet(1, SERVER_MAC, ZERO, Mac([0; 6]), ADDRESS);
    // Existing-address defense is outside this bounded candidate probe; do not
    // incorrectly DECLINE a same-configuration renewal because it was blocked.
    assert_eq!(
        receive(&mut n, id, &probe, lease.renew_at + 3),
        Err(Error::Packet(PacketError::Source))
    );
    assert_eq!(state(&n, id).phase, Phase::ApplyBlocked);
    assert_eq!(state(&n, id).last_loss, None);
    n.remove_route(route(0)).unwrap();
    assert!(matches!(
        n.poll_dhcp(id, lease.renew_at + 4),
        Ok(Progress::Bound(_))
    ));
    assert_eq!(n.udp_endpoint(socket).unwrap().address, ADDRESS);
    assert_eq!(n.tcp_config(transport).unwrap().address(), ADDRESS);
}
