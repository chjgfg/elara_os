//! Real Service reference ownership and DNS revocation during TCP4 recovery.
use super::*;
use crate::network::tcp::{channels::Buffers, SocketStorage};
use crate::network::{ManualConfigProgress, ManualNetworkConfig, ROUTES};
use crate::user_runtime::{SocketServices, TcpListen, TcpOpen};
use core::{assert, assert_eq, assert_ne, matches};

fn exercise(expired: bool, manual: bool) {
    on_stack(move || {
        let mut storage = [SocketStorage::EMPTY; 4];
        let (mut rx, mut tx) = ([[0; 128]; 4], [[0; 128]; 4]);
        let mut buffers = core::array::from_fn::<_, 4, _>(|_| None);
        for (slot, (rx, tx)) in buffers.iter_mut().zip(rx.iter_mut().zip(tx.iter_mut())) {
            *slot = Some(Buffers::new(rx, tx).unwrap());
        }
        let mut network = Network::new().unwrap();
        let id = network
            .add_interface(InterfaceConfig::ethernet_unconfigured(MAC, 1500).unwrap())
            .unwrap();
        let mut service = Service::new(network).unwrap();
        let mut runtime = runtime(1_000_000);
        let boot = spawn(&mut runtime, 1_000_000);
        let old_dns = bound(&mut service, &mut runtime, boot, id);
        let pool = Pool::open(
            &mut service.network,
            id,
            &mut storage,
            &mut buffers,
            1003,
            42,
            600_000,
        )
        .unwrap();
        service.attach_tcp_pool(id, pool).unwrap();
        service
            .authorize(
                &mut runtime,
                boot.pid,
                Policy::tcp(id, [1, 65535], Ipv4([0; 4]), 0, [1, 65535], [true; 2]).unwrap(),
            )
            .unwrap();
        let old = service
            .open_tcp(
                boot.pid,
                TcpOpen {
                    local_port: 80,
                    peer: None,
                    read: true,
                    write: true,
                },
            )
            .unwrap();
        service.retain(old).unwrap();
        service.retain(old).unwrap();
        let listener = service
            .open_listener(
                boot.pid,
                TcpListen {
                    local_port: 81,
                    backlog: 2,
                    read: true,
                    write: true,
                },
            )
            .unwrap();
        service.retain(listener).unwrap();
        let before = service.stats();
        assert_eq!((before.sockets, before.references), (2, 5));
        let requested = ManualNetworkConfig {
            address: old_dns.source().address(),
            prefix: 24,
            dns: [Some(Ipv4([10, 0, 0, 55])), None],
            routes: [None; ROUTES],
        };
        let after = if manual {
            assert_eq!(
                service.apply_manual_config(id, requested, 1004),
                Ok(ManualConfigProgress::RetiringTcp)
            );
            assert!(matches!(
                service.dns_snapshot(id),
                DnsSnapshot::Unavailable(_)
            ));
            assert_eq!(service.network.config(id).unwrap().address(), Ipv4([0; 4]));
            assert_eq!(
                service.apply_manual_config(id, requested, 1004),
                Ok(ManualConfigProgress::RetiringTcp)
            );
            1004
        } else if expired {
            service.advance(old_dns.lease().expires_at).unwrap();
            old_dns.lease().expires_at
        } else {
            service.stop_dhcp(id, 1004).unwrap();
            1004
        };
        assert!(!matches!(
            service.validate_dns(old_dns),
            DnsValidation::Current
        ));
        for work in [0, 0, 4, 0] {
            assert_eq!(
                service.poll_tcp(work),
                Ok(()),
                "typed IPv4 retirement must not abort the shared Service"
            );
            assert_eq!(
                service.stats().references,
                5,
                "retirement never consumes user references"
            );
            assert_eq!(service.send(old, b"retired"), Err(Errno::BadHandle));
            assert_eq!(service.receive(old, &mut [0; 8]), Err(Errno::BadHandle));
            assert_eq!(service.accept(listener, true, true), Err(Errno::BadHandle));
        }
        let pool_at = service.tcp_pool_index(id).unwrap();
        assert_eq!(
            service.tcp_pools[pool_at].as_ref().unwrap().1.stats().free,
            3,
            "unaccepted backlog is reclaimed, old stream remains owned"
        );
        if manual {
            assert_eq!(
                service.apply_manual_config(id, requested, after + 1),
                Ok(ManualConfigProgress::Applied)
            );
            assert!(matches!(
                ready(&mut service, id).source(),
                DnsSource::Manual { .. }
            ));
        } else {
            let start = match service.dhcp_status(id).unwrap() {
                Status::Disabled => {
                    let start = after + 10;
                    service
                        .start_dhcp(id, Config::bounded(XID + 10), start)
                        .unwrap();
                    start
                }
                Status::Active(state) => state.next_at.max(after + 10),
            };
            service.poll_dhcp(id, start).unwrap();
            transmit(&mut service, &mut runtime, boot, id);
            let Status::Active(state) = service.dhcp_status(id).unwrap() else {
                panic!("restarted DHCP");
            };
            for (message, now) in [(2, start + 1), (5, start + 2)] {
                ingest(
                    &mut service,
                    &mut runtime,
                    boot,
                    id,
                    now,
                    (message, state.transaction_id, 53),
                );
                service.poll_dhcp(id, now).unwrap();
                transmit(&mut service, &mut runtime, boot, id);
            }
            service.poll_dhcp(id, start + 3).unwrap();
            assert!(
                matches!(service.poll_dhcp(id, start + 1003), Ok(Progress::Bound(_))),
                "retired original pool permits DHCP reapplication"
            );
        }
        let new_dns = ready(&mut service, id);
        assert_eq!(new_dns.source().address(), old_dns.source().address());
        assert_ne!(new_dns, old_dns);
        assert_eq!(
            service.validate_dns(old_dns),
            DnsValidation::Stale,
            "same-address recovery never restores old DNS identity"
        );
        assert_eq!(service.validate_dns(new_dns), DnsValidation::Current);
        assert_eq!(service.send(old, b"cannot-revive"), Err(Errno::BadHandle));
        let fresh = service
            .open_tcp(
                boot.pid,
                TcpOpen {
                    local_port: 82,
                    peer: None,
                    read: true,
                    write: true,
                },
            )
            .unwrap();
        assert_ne!(old, fresh);
        assert_eq!(
            service.retire(old),
            Ok(Retirement::Retained { references: 2 })
        );
        assert_eq!(
            service.retire(old),
            Ok(Retirement::Retained { references: 1 })
        );
        assert_eq!(
            service.tcp_pools[pool_at].as_ref().unwrap().1.stats().free,
            2
        );
        assert_eq!(service.retire(old), Ok(Retirement::Closed));
        assert_eq!(service.retire(old), Err(Errno::BadHandle));
        assert_eq!(
            service.retire(listener),
            Ok(Retirement::Retained { references: 1 })
        );
        assert_eq!(service.retire(listener), Ok(Retirement::AlreadyRemoved));
        service.retire(fresh).unwrap();
        assert_eq!(
            (service.stats().sockets, service.stats().references),
            (0, 0)
        );
        assert_eq!(
            service.tcp_pools[pool_at].as_ref().unwrap().1.stats().free,
            4
        );
    });
}
#[test]
fn ipv4_expiry_retirement_preserves_references_and_revokes_dns_across_same_address_recovery() {
    exercise(true, false);
}
#[test]
fn ipv4_stop_retirement_preserves_references_and_revokes_dns_across_same_address_recovery() {
    exercise(false, false);
}
#[test]
fn manual_config_service_waits_for_original_pool_then_publishes_manual_dns() {
    exercise(false, true);
}
