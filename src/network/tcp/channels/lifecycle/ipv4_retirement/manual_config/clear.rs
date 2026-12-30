//! Clear must retain family retirement until fresh DHCP actually commits.
use super::*;
use core::{assert, assert_eq, matches};

#[test]
fn manual_config_clear_retains_original_retirement_through_fresh_dora_and_tcp() {
    pair(|a, b, _| {
        let mut routes = [None; ROUTES];
        routes[0] = Some(ManualRoute {
            network: Ipv4([0; 4]),
            prefix: 0,
            gateway: Some(SERVER),
            metric: 17,
        });
        let config = ManualNetworkConfig {
            address: Ipv4([10, 0, 0, 7]),
            prefix: 24,
            dns: [Some(SERVER), None],
            routes,
        };
        let mut now = 2003;
        assert_eq!(
            a.network.apply_manual_config(a.interface, config, now),
            Ok(ManualConfigProgress::RetiringTcp)
        );
        a.pool.poll(&mut a.network, now, 0).unwrap();
        assert_eq!(
            a.network.apply_manual_config(a.interface, config, now),
            Ok(ManualConfigProgress::Applied)
        );
        a.pool.poll(&mut a.network, now, 0).unwrap();
        let original_lease = a.pool.transport.lease;
        let original_stats = a.pool.stats();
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
        handshake(a, b, client, server, &mut now);
        handshake(a, b, client6, server6, &mut now);
        binary(a, b, client, server, b"manual-before-clear", &mut now);
        assert_eq!(
            a.network.clear_manual_config(a.interface, now),
            Ok(ManualConfigProgress::RetiringTcp)
        );
        a.pool.poll(&mut a.network, now, 0).unwrap();
        assert_eq!(
            a.network.clear_manual_config(a.interface, now),
            Ok(ManualConfigProgress::Applied)
        );
        assert!(
            a.pool.transport.retired4(&a.network).is_ok(),
            "Clear must retain original IPv4 retirement proof until DHCP commits"
        );
        assert_eq!(
            a.network.config(a.interface).unwrap().address(),
            Ipv4([0; 4])
        );
        assert_eq!(a.network.dhcp_status(a.interface), Ok(Status::Disabled));
        assert_eq!(
            a.pool.send(&a.network, client, b"stale"),
            Err(Failure::StaleSocket)
        );
        a.network
            .start_dhcp(a.interface, Config::bounded(0x01020304), now)
            .unwrap();
        // The owning fixture sends DISCOVER/OFFER/REQUEST/ACK and the original
        // zero-source ARP, waits its full 1000ms and requires actual Bound.
        let recovered = acquire(&mut a.network, a.interface, now, 0x01020304);
        now += 1003;
        assert_eq!(recovered.address, Ipv4([10, 0, 0, 1]));
        a.pool.poll(&mut a.network, now, 0).unwrap();
        assert_eq!(
            a.pool.transport.lease, original_lease,
            "same pool epoch and buffers"
        );
        assert_eq!(a.pool.stats().buffer_bytes, original_stats.buffer_bytes);
        binary(
            a,
            b,
            client6,
            server6,
            b"ipv6-through-clear-and-dhcp",
            &mut now,
        );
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
        handshake(a, b, fresh_client, fresh_server, &mut now);
        assert!(matches!(b.pool.peer(&b.network, fresh_server),
            Ok(Accept::Connected(remote)) if remote.address == recovered.address));
        binary(
            a,
            b,
            fresh_client,
            fresh_server,
            b"tcp-after-clear-dora",
            &mut now,
        );
        binary(
            b,
            a,
            fresh_server,
            fresh_client,
            b"reply-on-original-pool",
            &mut now,
        );
    });
}
