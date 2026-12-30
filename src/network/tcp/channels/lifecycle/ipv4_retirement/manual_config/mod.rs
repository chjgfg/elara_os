//! Manual changes consume the same IPv4 retirement proof as DHCP recovery.
use super::*;
use crate::network::{ManualConfigProgress, ManualNetworkConfig, ManualRoute, ROUTES};
mod clear;

fn reconfigure(replacement: Ipv4) {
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
        binary(a, b, client, server, b"before-manual-change", &mut now);
        let listener = a.pool.bind_listener(&mut a.network, 84, 1).unwrap();
        let original_lease = a.pool.transport.lease;
        assert!(a
            .pool
            .transport
            .outgoing
            .push(ip_tcp(
                Endpoint {
                    address: applied.address,
                    port: 53001
                },
                peer(),
            ))
            .is_ok());
        let mut routes = [None; ROUTES];
        routes[0] = Some(ManualRoute {
            network: Ipv4([0; 4]),
            prefix: 0,
            gateway: Some(SERVER),
            metric: 17,
        });
        let config = ManualNetworkConfig {
            address: replacement,
            prefix: 24,
            dns: [Some(SERVER), None],
            routes,
        };

        assert_eq!(
            a.network.apply_manual_config(a.interface, config, now),
            Ok(ManualConfigProgress::RetiringTcp)
        );
        assert_eq!(
            a.network.config(a.interface).unwrap().address(),
            Ipv4([0; 4])
        );
        assert_eq!(a.network.manual_configuration(a.interface), Ok(None));
        assert_eq!(a.network.dhcp_status(a.interface), Ok(Status::Disabled));
        assert_eq!(a.network.interface_route(a.interface, 0), Ok(None));
        assert_eq!(
            a.pool.send(&a.network, client, b"old"),
            Err(Failure::StaleSocket)
        );
        assert!(matches!(
            a.pool.listener_binding_state(&a.network, listener),
            Ok(BindingState::Ipv4Revoked(_))
        ));
        assert!(a.pool.transport.retired4(&a.network).is_err());
        assert_eq!(
            a.network.apply_manual_config(a.interface, config, now),
            Ok(ManualConfigProgress::RetiringTcp)
        );

        a.pool.poll(&mut a.network, now, 0).unwrap();
        assert!(a
            .pool
            .transport
            .outgoing
            .iter()
            .all(|frame| frame.as_bytes()[0] >> 4 == 6));
        assert_eq!(
            a.pool.accept(&a.network, listener),
            Err(Failure::StaleSocket)
        );
        assert_eq!(
            a.network.apply_manual_config(a.interface, config, now),
            Ok(ManualConfigProgress::Applied)
        );
        assert_eq!(
            a.network.manual_configuration(a.interface),
            Ok(Some(config))
        );
        assert_eq!(a.pool.transport.lease, original_lease);
        assert_eq!(
            a.pool.send(&a.network, client, b"same-address-old"),
            Err(Failure::StaleSocket)
        );
        binary(
            a,
            b,
            client6,
            server6,
            b"ipv6-after-manual-change",
            &mut now,
        );
        binary(b, a, server6, client6, b"ipv6-reply", &mut now);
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
            Ok(Accept::Connected(remote)) if remote.address == replacement));
        binary(
            a,
            b,
            fresh_client,
            fresh_server,
            b"new-manual-tcp4",
            &mut now,
        );
        binary(
            b,
            a,
            fresh_server,
            fresh_client,
            b"new-manual-reply",
            &mut now,
        );
    });
}

#[test]
fn same_address_manual_change_retires_old_tcp_and_listener_without_losing_ipv6() {
    reconfigure(Ipv4([10, 0, 0, 1]));
}

#[test]
fn new_address_manual_change_reuses_the_original_tcp_pool_and_ipv6_connection() {
    reconfigure(Ipv4([10, 0, 0, 7]));
}
