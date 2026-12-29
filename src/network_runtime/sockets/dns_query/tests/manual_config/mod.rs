//! Manual configuration uses the original query grant, DNS ticket and UDP gate.
use super::*;
use crate::network::{ManualConfigProgress, ManualNetworkConfig, ROUTES};
use core::{assert, assert_eq, assert_ne, matches};

fn config(dns: u8) -> ManualNetworkConfig {
    ManualNetworkConfig {
        address: Ipv4([10, 0, 0, 42]),
        prefix: 24,
        dns: [Some(Ipv4([10, 0, 0, dns])), None],
        routes: [None; ROUTES],
    }
}

#[test]
fn manual_config_failure_does_not_advance_service_or_expire_applied_dhcp() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        let old = bound(&mut service, &mut runtime, boot, id);
        let now = service.now_ms;
        let mut invalid = config(53);
        invalid.prefix = 33;
        assert_eq!(
            service.apply_manual_config(id, invalid, old.lease().expires_at),
            Err(Error::InvalidConfig)
        );
        assert_eq!(
            service.now_ms, now,
            "invalid manual request must not advance Service clock"
        );
        assert_eq!(service.validate_dns(old), DnsValidation::Current);
        assert!(matches!(service.dhcp_status(id), Ok(Status::Active(_))));
    });
}

#[test]
fn manual_config_dns_projection_has_explicit_source_without_fake_lease_or_new_grants() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        assert_eq!(
            service.apply_manual_config(id, config(53), 7),
            Ok(ManualConfigProgress::Applied)
        );
        assert!(matches!(
            ready(&mut service, id).source(),
            DnsSource::Manual { .. }
        ));
        let mut output = [0xa5; DNS_CONFIG_BYTES];
        let request = DnsQuery {
            interface_index: 1,
            expected: DnsExpectation::Any,
        };
        assert_eq!(
            service.query_dns(boot.pid, request, &mut output),
            Err(Errno::Permission)
        );
        assert_eq!(output, [0xa5; DNS_CONFIG_BYTES]);
        service
            .authorize_query(&mut runtime, boot.pid, [id])
            .unwrap();
        let bytes = query(&mut service, boot.pid, id, DnsExpectation::Any);
        assert_eq!(word_at(&bytes, 56), DnsQueryState::Ready as u64);
        assert_eq!(
            &bytes[80..96],
            &[10, 0, 0, 53, 0, 0, 0, 0, 10, 0, 0, 42, 24, 1, 1, 0]
        );
        assert_eq!(
            &bytes[96..],
            &[0; 32],
            "manual configuration has no lease deadlines"
        );
        let ticket = identity(&bytes);
        assert_eq!(
            service.open_udp_dns(boot.pid, dns_open(ticket, 0)),
            Err(DnsBindingOpenError::Errno(Errno::Permission))
        );
        service.advance(100_000).unwrap();
        assert_eq!(
            identity(&query(&mut service, boot.pid, id, DnsExpectation::Any)),
            ticket
        );
        assert_eq!(
            service.start_dhcp(id, Config::bounded(XID), 100_000),
            Err(Error::InvalidConfig)
        );
        assert_eq!(service.dhcp_status(id), Ok(Status::Disabled));
    });
}

#[test]
fn manual_config_replacement_revokes_dns_udp_and_same_address_echo_without_consuming_references() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        service.apply_manual_config(id, config(53), 0).unwrap();
        service
            .authorize_query(&mut runtime, boot.pid, [id])
            .unwrap();
        service
            .authorize_policies(
                &mut runtime,
                boot.pid,
                PolicySet::pair(
                    dns_policy(id),
                    Policy::echo(id, Ipv4([10, 0, 0, 0]), 24, [true; 2]).unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
        let old = ready(&mut service, id);
        let old_ticket = ticket(old, id);
        let udp = service
            .open_udp_dns(boot.pid, dns_open(old_ticket, 0))
            .unwrap();
        service.retain(udp).unwrap();
        let echo = service
            .open_echo_description(
                boot.pid,
                crate::user_runtime::EchoOpen {
                    peer: crate::user_runtime::SocketAddress {
                        ipv4: [10, 0, 0, 1],
                        port: 0,
                    },
                    read: true,
                    write: true,
                },
            )
            .unwrap();
        let before = service.stats().references;
        assert_eq!(
            service.apply_manual_config(id, config(55), 1),
            Ok(ManualConfigProgress::Applied)
        );
        assert!(
            service
                .descriptions
                .iter()
                .flatten()
                .any(|d| d.id == udp && matches!(d.dns_binding, DnsBinding::Revoked { .. })),
            "manual commit immediately retires DNS UDP without lazy API access"
        );
        assert!(
            service.echoes.iter().flatten().any(|d| d.id == echo
                && matches!(d.state, super::super::super::echo::State::Revoked { .. })),
            "same-address manual commit immediately retires Echo by configuration generation"
        );
        assert_eq!(service.validate_dns(old), DnsValidation::Stale);
        assert_eq!(service.send(udp, b"old query"), Err(Errno::Stale));
        assert_eq!(service.send(echo, &[0, 0, 1, 0]), Err(Errno::Stale));
        assert_eq!(service.stats().references, before);
        let status = service.dns_binding_status(boot.pid, udp).unwrap();
        assert_eq!(status.retirement, DnsBindingRetirement::Closed);
        assert_eq!(status.reason, DnsBindingReason::Stale);
        let current = ready(&mut service, id);
        assert_ne!(current, old);
        let stale = query(
            &mut service,
            boot.pid,
            id,
            DnsExpectation::Exact(old_ticket),
        );
        assert_eq!(word_at(&stale, 56), DnsQueryState::Stale as u64);
        no_config(&stale);
        service.apply_manual_config(id, config(55), 2).unwrap();
        assert_eq!(
            ready(&mut service, id),
            current,
            "identical apply is idempotent"
        );
        service.clear_manual_config(id, 3).unwrap();
        let unavailable = query(&mut service, boot.pid, id, DnsExpectation::Any);
        assert_eq!(word_at(&unavailable, 56), DnsQueryState::Unavailable as u64);
        no_config(&unavailable);
        service.apply_manual_config(id, config(55), 4).unwrap();
        assert_ne!(
            ready(&mut service, id),
            current,
            "clear/reapply cannot revive a ticket"
        );
    });
}

#[test]
fn manual_config_route_only_change_invalidates_dns_identity_and_no_servers_never_falls_back() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        service.apply_manual_config(id, config(53), 0).unwrap();
        service
            .authorize_query(&mut runtime, boot.pid, [id])
            .unwrap();
        let old = ready(&mut service, id);
        let mut routed = config(53);
        routed.routes[0] = Some(crate::network::ManualRoute {
            network: Ipv4([0; 4]),
            prefix: 0,
            gateway: Some(Ipv4([10, 0, 0, 1])),
            metric: 7,
        });
        service.apply_manual_config(id, routed, 1).unwrap();
        let changed = ready(&mut service, id);
        assert_ne!(
            changed, old,
            "route-only commit must invalidate the old DNS identity"
        );
        assert_eq!(service.validate_dns(old), DnsValidation::Stale);
        routed.dns = [None; 2];
        service.apply_manual_config(id, routed, 2).unwrap();
        let unavailable = query(&mut service, boot.pid, id, DnsExpectation::Any);
        assert_eq!(word_at(&unavailable, 56), DnsQueryState::Unavailable as u64);
        assert_eq!(word_at(&unavailable, 64), 2);
        no_config(&unavailable);
        assert!(service.network.manual_configuration(id).unwrap().is_some());
        assert_eq!(service.dhcp_status(id), Ok(Status::Disabled));
    });
}
