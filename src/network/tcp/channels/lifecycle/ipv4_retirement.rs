//! Real wire TCP/DHCP regression: ordinary calls must observe forced IPv4 loss.
use super::*;
#[path = "ipv4_retirement/manual_config/mod.rs"]
mod manual_config;
use crate::network::{
    tcp::channels::{BindingState, Release},
    AddressState6, Endpoint6,
};

fn ipv6(last: u8) -> Ipv6 {
    Ipv6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
fn configure6(network: &mut Network, interface: InterfaceId, last: u8) {
    network
        .configure_ipv6(
            interface,
            Ipv6Config::new(ipv6(last), 64, None).unwrap(),
            1003,
            0,
        )
        .unwrap();
    network.poll_ipv6_dad(interface, 1003).unwrap();
    network.take_transmit(interface, &mut credit()).unwrap();
    network.poll_ipv6_dad(interface, 1003).unwrap();
    assert_eq!(
        network.poll_ipv6_dad(interface, 2003).unwrap().state,
        AddressState6::Preferred
    );
}
fn pair(test: impl FnOnce(&mut Node<'_>, &mut Node<'_>, dhcp::Lease) + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let (mut network, interface) = started();
            let applied = lease(&mut network, interface);
            configure6(&mut network, interface, 1);
            let mut storage = [SocketStorage::EMPTY; 4];
            let (mut rx, mut tx) = ([[0; 128]; 4], [[0; 128]; 4]);
            let mut buffers = paired_buffers(&mut rx, &mut tx);
            let pool = Pool::open(
                &mut network,
                interface,
                &mut storage,
                &mut buffers,
                2003,
                42,
                600_000,
            )
            .unwrap();
            let mut a = Node {
                network,
                interface,
                pool,
            };
            let mut network = Network::new().unwrap();
            let interface = network
                .add_interface(
                    InterfaceConfig::ethernet(
                        Mac([2, 0, 0, 0, 0, 2]),
                        Ipv4([10, 0, 0, 2]),
                        24,
                        1500,
                    )
                    .unwrap(),
                )
                .unwrap();
            configure6(&mut network, interface, 2);
            let mut storage = [SocketStorage::EMPTY; 4];
            let (mut rx, mut tx) = ([[0; 128]; 4], [[0; 128]; 4]);
            let mut buffers = paired_buffers(&mut rx, &mut tx);
            let pool = Pool::open(
                &mut network,
                interface,
                &mut storage,
                &mut buffers,
                2003,
                43,
                600_000,
            )
            .unwrap();
            let mut b = Node {
                network,
                interface,
                pool,
            };
            test(&mut a, &mut b, applied);
        })
        .unwrap()
        .join()
        .unwrap();
}
fn handshake(a: &mut Node<'_>, b: &mut Node<'_>, client: Channel, server: Channel, now: &mut u64) {
    for _ in 0..100 {
        exchange(a, b, *now);
        *now += 10;
        if a.pool.state(&a.network, client) == Ok(State::Established)
            && b.pool.state(&b.network, server) == Ok(State::Established)
        {
            return;
        }
    }
    panic!("actual dual-family wire handshake required");
}
fn binary(
    a: &mut Node<'_>,
    b: &mut Node<'_>,
    from: Channel,
    to: Channel,
    payload: &[u8],
    now: &mut u64,
) {
    assert_eq!(a.pool.send(&a.network, from, payload), Ok(payload.len()));
    let mut out = [0; 128];
    for _ in 0..100 {
        exchange(a, b, *now);
        *now += 10;
        match b.pool.receive(&b.network, to, &mut out).unwrap() {
            Read::Bytes(count) => {
                assert_eq!(&out[..count], payload);
                return;
            }
            Read::WouldBlock => {}
            Read::EndOfStream => panic!("live sibling unexpectedly reached EOF"),
        }
    }
    panic!("actual binary stream data required");
}
fn loss(a: &mut Node<'_>, applied: dhcp::Lease, reason: dhcp::Loss) -> u64 {
    match reason {
        dhcp::Loss::Expired => {
            a.network.expire_fragments(applied.expires_at).unwrap();
            applied.expires_at
        }
        dhcp::Loss::Stopped => {
            a.network.stop_dhcp(a.interface, 3003).unwrap();
            3003
        }
        dhcp::Loss::NegativeAcknowledgement => {
            let t = applied.renew_at;
            assert!(matches!(
                a.network.poll_dhcp(a.interface, t).unwrap(),
                Progress::Resolving { .. }
            ));
            a.network.take_transmit(a.interface, &mut credit()).unwrap();
            let arp = wire::arp_packet(2, SERVER_MAC, SERVER, MAC, applied.address);
            a.network
                .ingest(a.interface, arp.as_bytes(), t + 1, &mut credit())
                .unwrap();
            assert_eq!(
                a.network.poll_dhcp(a.interface, t + 1),
                Ok(Progress::Queued {
                    phase: Phase::Renewing
                })
            );
            a.network.take_transmit(a.interface, &mut credit()).unwrap();
            let Status::Active(state) = a.network.dhcp_status(a.interface).unwrap() else {
                panic!("DHCP remains active");
            };
            assert_eq!(
                a.network.ingest(
                    a.interface,
                    reply(6, state.transaction_id, Ipv4([0; 4])).as_bytes(),
                    t + 2,
                    &mut credit()
                ),
                Ok(Receive::Dhcp(Event::LeaseLost(reason)))
            );
            t + 2
        }
        _ => panic!("unsupported fixture loss"),
    }
}
fn candidate(a: &mut Node<'_>, after: u64, address: Ipv4) -> u64 {
    let start = match a.network.dhcp_status(a.interface).unwrap() {
        Status::Disabled => {
            let start = after + 10;
            a.network
                .start_dhcp(a.interface, Config::bounded(0x10203040), start)
                .unwrap();
            start
        }
        Status::Active(state) => state.next_at.max(after + 10),
    };
    assert_eq!(
        a.network.poll_dhcp(a.interface, start),
        Ok(Progress::Queued {
            phase: Phase::Selecting
        })
    );
    a.network.take_transmit(a.interface, &mut credit()).unwrap();
    let Status::Active(state) = a.network.dhcp_status(a.interface).unwrap() else {
        panic!("active discovery");
    };
    for (message, now, event) in [
        (2, start + 1, Event::OfferAccepted),
        (5, start + 2, Event::LeaseAcknowledged),
    ] {
        assert_eq!(
            a.network.ingest(
                a.interface,
                reply(message, state.transaction_id, address).as_bytes(),
                now,
                &mut credit()
            ),
            Ok(Receive::Dhcp(event))
        );
        a.network.poll_dhcp(a.interface, now).unwrap();
        a.network.take_transmit(a.interface, &mut credit()).unwrap();
    }
    a.network.poll_dhcp(a.interface, start + 3).unwrap();
    start + 1003
}
fn recovery(reason: dhcp::Loss, replacement: Ipv4) {
    pair(move |a, b, applied| {
        let server = b.pool.listen(&b.network, 80).unwrap();
        let client = a.pool.connect(&a.network, 53001, peer()).unwrap();
        let server6 = b.pool.listen6(&b.network, 81).unwrap();
        let client6 = a
            .pool
            .connect6(
                &a.network,
                53002,
                Endpoint6 {
                    address: ipv6(2),
                    port: 81,
                },
            )
            .unwrap();
        let mut now = 2003;
        handshake(a, b, client, server, &mut now);
        handshake(a, b, client6, server6, &mut now);
        let original_lease = a.pool.transport.lease;
        binary(a, b, client6, server6, b"before-loss\0\xff", &mut now);
        // Buffered and locally staged old IPv4 output must not survive loss.
        assert_eq!(a.pool.send(&a.network, client, b"stale-buffer"), Ok(12));
        assert!(a
            .pool
            .transport
            .outgoing
            .push(ip_tcp(
                Endpoint {
                    address: applied.address,
                    port: 53001
                },
                peer()
            ))
            .is_ok());
        let lost_at = loss(a, applied, reason);
        assert_eq!(
            a.pool.send(&a.network, client, b"old"),
            Err(Failure::StaleSocket)
        );
        assert_eq!(
            a.pool.receive(&a.network, client, &mut [0; 8]),
            Err(Failure::StaleSocket)
        );
        assert_eq!(
            a.pool.close_write(&a.network, client),
            Err(Failure::StaleSocket)
        );
        assert!(matches!(
            a.pool.channel_binding_state(&a.network, client),
            Ok(BindingState::Ipv4Revoked(_))
        ));
        assert_eq!(
            a.pool.channel_binding_state(&a.network, client6),
            Ok(BindingState::Usable)
        );
        assert!(
            a.pool.transport.retired4(&a.network).is_err(),
            "live old IPv4 cannot manufacture retirement proof"
        );
        now = candidate(a, lost_at, replacement);
        assert_eq!(
            a.network.poll_dhcp(a.interface, now),
            Ok(Progress::ApplyBlocked(Error::TransportInUse)),
            "DHCP candidate remains blocked until real family retirement"
        );
        let before = a.pool.stats();
        for _ in 0..3 {
            assert!(
                a.pool.poll(&mut a.network, now, 0).is_ok(),
                "forced IPv4 descriptor retirement must complete during zero-work polling"
            );
        }
        assert_eq!(
            a.pool.stats(),
            before,
            "poll must retain original channel ownership"
        );
        assert!(a
            .pool
            .transport
            .outgoing
            .iter()
            .all(|frame| frame.as_bytes()[0] >> 4 == 6));
        assert!(
            matches!(a.network.poll_dhcp(a.interface, now),
                Ok(Progress::Bound(lease)) if lease.address == replacement),
            "retired IPv4 family must allow applied DHCP configuration"
        );
        assert_eq!(
            a.network.config(a.interface).unwrap().address(),
            replacement
        );
        assert_eq!(
            a.pool.transport.lease, original_lease,
            "IPv6 must retain its original shared transport epoch"
        );
        assert_eq!(
            a.pool.send(&a.network, client, b"same-address-old"),
            Err(Failure::StaleSocket),
            "same-address reacquisition cannot resurrect old TCP"
        );
        assert_eq!(
            a.pool.channel_binding_state(&a.network, client6),
            Ok(BindingState::Usable)
        );
        binary(a, b, client6, server6, b"after-loss\0\xfe", &mut now);
        binary(b, a, server6, client6, b"sibling-reply\0\xfd", &mut now);
        a.pool
            .release(&mut a.network, client, Remove::AbortUnconfirmed)
            .unwrap();
        b.pool
            .release(&mut b.network, server, Remove::AbortUnconfirmed)
            .unwrap();
        let fresh_server = b.pool.listen(&b.network, 82).unwrap();
        let fresh_client = a
            .pool
            .connect(&a.network, 53003, Endpoint { port: 82, ..peer() })
            .unwrap();
        assert_ne!(fresh_client, client);
        assert_eq!(
            a.pool.send(&a.network, client, b"old-generation"),
            Err(Failure::StaleSocket)
        );
        handshake(a, b, fresh_client, fresh_server, &mut now);
        assert!(
            matches!(b.pool.peer(&b.network, fresh_server), Ok(Accept::Connected(remote)) if remote.address == replacement)
        );
        binary(
            a,
            b,
            fresh_client,
            fresh_server,
            b"new-tcp4\0\xff",
            &mut now,
        );
        binary(
            b,
            a,
            fresh_server,
            fresh_client,
            b"new-reply\0\x80",
            &mut now,
        );
    });
}
#[test]
fn expiry_same_address_recovers_on_original_pool_without_resurrecting_old_tcp_or_revoking_ipv6() {
    recovery(dhcp::Loss::Expired, Ipv4([10, 0, 0, 1]));
}
#[test]
fn nak_same_address_recovers_on_original_pool_without_resurrecting_old_tcp_or_revoking_ipv6() {
    recovery(dhcp::Loss::NegativeAcknowledgement, Ipv4([10, 0, 0, 1]));
}
#[test]
fn stop_same_address_recovers_on_original_pool_without_resurrecting_old_tcp_or_revoking_ipv6() {
    recovery(dhcp::Loss::Stopped, Ipv4([10, 0, 0, 1]));
}
#[test]
fn expiry_new_address_recovers_on_original_pool_with_live_ipv6_sibling() {
    recovery(dhcp::Loss::Expired, Ipv4([10, 0, 0, 7]));
}
#[test]
fn loss_retires_listener_backlog_but_holds_accepted_buffers_until_explicit_release() {
    pair(|a, b, _| {
        let listener = a.pool.bind_listener(&mut a.network, 80, 2).unwrap();
        let clients = [54000, 54001].map(|local_port| {
            b.pool
                .connect(
                    &b.network,
                    local_port,
                    Endpoint {
                        address: Ipv4([10, 0, 0, 1]),
                        port: 80,
                    },
                )
                .unwrap()
        });
        let server6 = b.pool.listen6(&b.network, 81).unwrap();
        let client6 = a
            .pool
            .connect6(
                &a.network,
                53002,
                Endpoint6 {
                    address: ipv6(2),
                    port: 81,
                },
            )
            .unwrap();
        let mut now = 2003;
        for _ in 0..100 {
            exchange(a, b, now);
            now += 10;
            if a.pool.listener_stats(&a.network, listener).unwrap().ready == 2
                && a.pool.state(&a.network, client6) == Ok(State::Established)
            {
                break;
            }
        }
        assert_eq!(
            a.pool.listener_stats(&a.network, listener).unwrap().ready,
            2
        );
        let accepted = a.pool.accept(&a.network, listener).unwrap().channel;
        a.pool.poll(&mut a.network, now, 4).unwrap();
        assert_eq!(a.pool.stats().active, 4);
        assert_eq!(
            a.pool.listener_stats(&a.network, listener).unwrap().pending,
            2
        );
        a.network.stop_dhcp(a.interface, 3003).unwrap();
        assert!(matches!(
            a.pool.listener_binding_state(&a.network, listener),
            Ok(BindingState::Ipv4Revoked(_))
        ));
        assert_eq!(
            a.pool.accept(&a.network, listener),
            Err(Failure::StaleSocket)
        );
        assert!(
            a.pool.poll(&mut a.network, 3003, 0).is_ok(),
            "forced IPv4 listener retirement must complete during zero-work polling"
        );
        assert_eq!(
            (a.pool.stats().active, a.pool.stats().free),
            (2, 2),
            "only accepted IPv4 and live IPv6 retain buffers"
        );
        assert_eq!(
            a.pool.listener_binding_state(&a.network, listener),
            Err(Failure::StaleSocket)
        );
        assert_eq!(
            a.pool.send(&a.network, accepted, b"retired"),
            Err(Failure::StaleSocket)
        );
        now = candidate(a, 3003, Ipv4([10, 0, 0, 1]));
        assert!(matches!(
            a.network.poll_dhcp(a.interface, now),
            Ok(Progress::Bound(_))
        ));
        assert_eq!(
            a.pool.stats().free,
            2,
            "DHCP application never consumes accepted references"
        );
        binary(a, b, client6, server6, b"listener-survivor\0\xff", &mut now);
        assert_eq!(
            a.pool
                .release(&mut a.network, accepted, Remove::AbortUnconfirmed),
            Ok(Release::Reusable)
        );
        assert_eq!(a.pool.stats().free, 3);
        assert_eq!(
            a.pool
                .release(&mut a.network, accepted, Remove::AbortUnconfirmed),
            Err(Failure::StaleSocket)
        );
        let fresh = a.pool.bind_listener(&mut a.network, 83, 1).unwrap();
        assert_ne!(fresh, listener);
        assert_eq!(
            a.pool.accept(&a.network, listener),
            Err(Failure::StaleSocket)
        );
        a.pool.close_listener(&mut a.network, fresh).unwrap();
        for old in clients {
            b.pool
                .release(&mut b.network, old, Remove::AbortUnconfirmed)
                .unwrap();
        }
    });
}
#[test]
fn ipv4_revocation_does_not_swallow_foreign_identity_or_link_errors() {
    pair(|a, _, _| {
        let channel = a.pool.listen(&a.network, 80).unwrap();
        let listener = a.pool.bind_listener(&mut a.network, 81, 1).unwrap();
        let foreign = Network::new().unwrap();
        assert_eq!(
            a.pool.channel_binding_state(&foreign, channel),
            Err(Failure::Core(Error::StaleInterface))
        );
        assert_eq!(
            a.pool.listener_binding_state(&foreign, listener),
            Err(Failure::Core(Error::StaleInterface))
        );
        a.network.set_link(a.interface, false).unwrap();
        assert_eq!(
            a.pool.channel_binding_state(&a.network, channel),
            Err(Failure::Core(Error::LinkDown))
        );
        assert_eq!(
            a.pool.listener_binding_state(&a.network, listener),
            Err(Failure::Core(Error::LinkDown))
        );
        assert_eq!(
            a.pool.poll(&mut a.network, 2003, 0),
            Err(Failure::Core(Error::LinkDown))
        );
        assert_eq!(
            a.pool.stats().active,
            2,
            "an error must not be misclassified as normal retirement"
        );
    });
}

#[test]
fn expired_ipv4_rejects_old_stream_send_before_transport_poll() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let (mut network, interface) = started();
            let applied = lease(&mut network, interface);
            let mut storage = [SocketStorage::EMPTY; 2];
            let (mut rx, mut tx) = ([[0; 128]; 2], [[0; 128]; 2]);
            let mut buffers = paired_buffers(&mut rx, &mut tx);
            let pool = Pool::open(
                &mut network,
                interface,
                &mut storage,
                &mut buffers,
                1003,
                42,
                600_000,
            )
            .unwrap();
            let mut a = Node {
                network,
                interface,
                pool,
            };
            let mut bs = [SocketStorage::EMPTY; 2];
            let (mut br, mut bt) = ([[0; 128]; 2], [[0; 128]; 2]);
            let mut bb = paired_buffers(&mut br, &mut bt);
            let mut b = numbered_node(2, &mut bs, &mut bb);
            let server = b.pool.listen(&b.network, 80).unwrap();
            let client = a.pool.connect(&a.network, 53001, peer()).unwrap();
            let mut now = 1003;
            for _ in 0..100 {
                exchange(&mut a, &mut b, now);
                now += 10;
                if a.pool.state(&a.network, client) == Ok(State::Established)
                    && b.pool.state(&b.network, server) == Ok(State::Established)
                {
                    break;
                }
            }
            assert_eq!(a.pool.state(&a.network, client), Ok(State::Established));
            assert_eq!(b.pool.state(&b.network, server), Ok(State::Established));
            a.network.expire_fragments(applied.expires_at).unwrap();
            assert_eq!(a.network.config(interface).unwrap().address(), Ipv4([0; 4]));
            assert_eq!(
                a.pool.send(&a.network, client, b"after-loss"),
                Err(Failure::StaleSocket),
                "forced IPv4 loss must reject ordinary old TCP before any transport poll"
            );
            assert_eq!(
                a.pool.transport.retire_invalid_ipv4(&mut a.network),
                Ok(1),
                "forced IPv4 descriptor retirement must precede protocol timers"
            );
            assert!(matches!(
                a.pool.transport.entries[client.0.slot].unwrap().owned,
                crate::network::tcp::Owned::Closed
            ));
            assert!(a.pool.transport.retired[client.0.slot].is_some());
        })
        .unwrap()
        .join()
        .unwrap();
}
