//! The diagnostic path must never observe/revoke applied-DNS publications.
use super::*;
use crate::network_runtime::sockets::dns_binding::Binding;
use crate::user_runtime::sockets::DIAGNOSTIC_BYTES;
use core::{assert, assert_eq, matches};

#[test]
fn diagnostic_omits_link_retired_udp_without_reconciling_its_description() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        let publication = bound(&mut service, &mut runtime, boot, id);
        service
            .authorize(&mut runtime, boot.pid, dns_policy(id))
            .unwrap();
        service
            .authorize_query(&mut runtime, boot.pid, [id])
            .unwrap();
        service
            .authorize_diagnostic(&mut runtime, boot.pid, [id])
            .unwrap();
        let object = service
            .open_udp_dns(boot.pid, dns_open(ticket(publication, id), 0))
            .unwrap();
        let at = service.index(object).unwrap();
        let socket = service.descriptions[at].unwrap().socket;
        service.network.set_link(id, false).unwrap();
        assert!(matches!(
            service.descriptions[at].unwrap().dns_binding,
            Binding::Applied(_)
        ));
        let before = service.stats();
        let io_before = runtime.io_totals();
        let core_before = service.network.stats(id).unwrap();
        for _ in 0..16 {
            let mut output = [0xa5; DIAGNOSTIC_BYTES];
            service.diagnostic_sockets(boot.pid, &mut output).unwrap();
            assert_eq!(word_at(&output, 16), 0);
            assert!(matches!(
                service.descriptions[at].unwrap().dns_binding,
                Binding::Applied(_)
            ));
            assert_eq!(
                service.network.udp_snapshot4(socket),
                Err(crate::network::Error::StaleSocket)
            );
        }
        assert_eq!(service.stats(), before);
        assert_eq!(runtime.io_totals(), io_before);
        assert_eq!(service.network.stats(id).unwrap(), core_before);
        let status = service.dns_binding_status(boot.pid, object).unwrap();
        assert_eq!(status.retirement, DnsBindingRetirement::Closed);
        assert!(matches!(
            service.descriptions[at].unwrap().dns_binding,
            Binding::Revoked { .. }
        ));
        let mut output = [0xa5; DIAGNOSTIC_BYTES];
        service.diagnostic_sockets(boot.pid, &mut output).unwrap();
        assert_eq!(
            word_at(&output, 16),
            0,
            "already revoked backend is explicitly excluded"
        );
        assert!(output[64..].iter().all(|byte| *byte == 0));
        assert_eq!(service.stats().references, before.references);
    });
}

#[test]
fn diagnostic_does_not_reconcile_revoked_tcp_or_consume_original_description() {
    use crate::network::tcp::{
        channels::{Buffers, Pool},
        SocketStorage,
    };
    use crate::network_runtime::sockets::retirement;
    use crate::user_runtime::TcpOpen;
    on_stack(|| {
        let mut storage = [SocketStorage::EMPTY];
        let (mut rx, mut tx) = ([0; 128], [0; 128]);
        let mut buffers = [Some(Buffers::new(&mut rx, &mut tx).unwrap())];
        let mut network = Network::new().unwrap();
        let id = network
            .add_interface(InterfaceConfig::ethernet_unconfigured(MAC, 1500).unwrap())
            .unwrap();
        let mut service = Service::new(network).unwrap();
        let mut runtime = runtime(1_000_000);
        let boot = spawn(&mut runtime, 1_000_000);
        bound(&mut service, &mut runtime, boot, id);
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
                Policy::tcp(id, [54000, 54000], Ipv4([0; 4]), 0, [80, 80], [true; 2]).unwrap(),
            )
            .unwrap();
        service
            .authorize_diagnostic(&mut runtime, boot.pid, [id])
            .unwrap();
        let object = service
            .open_tcp(
                boot.pid,
                TcpOpen {
                    local_port: 54000,
                    peer: Some(crate::user_runtime::SocketAddress {
                        ipv4: [10, 0, 2, 2],
                        port: 80,
                    }),
                    read: true,
                    write: true,
                },
            )
            .unwrap();
        let at = service
            .tcp_descriptions
            .iter()
            .position(|d| d.is_some_and(|d| d.id == object))
            .unwrap();
        service.retain(object).unwrap();
        let mut output = [0xa5; DIAGNOSTIC_BYTES];
        service.diagnostic_sockets(boot.pid, &mut output).unwrap();
        assert_eq!(word_at(&output, 16), 1);
        service.stop_dhcp(id, 1004).unwrap();
        assert_eq!(
            service.tcp_descriptions[at].unwrap().backend,
            retirement::Backend::Live
        );
        let before = service.stats();
        let io_before = runtime.io_totals();
        let now_before = service.now_ms;
        let core_before = service.network.stats(id).unwrap();
        for _ in 0..16 {
            output.fill(0xa5);
            assert_eq!(
                service.diagnostic_sockets(boot.pid, &mut output),
                Err(Errno::BadHandle)
            );
            assert_eq!(output, [0xa5; DIAGNOSTIC_BYTES]);
            assert_eq!(
                service.tcp_descriptions[at].unwrap().backend,
                retirement::Backend::Live
            );
        }
        assert_eq!(service.stats(), before);
        assert_eq!(runtime.io_totals(), io_before);
        assert_eq!(service.now_ms, now_before);
        assert_eq!(service.network.stats(id).unwrap(), core_before);
        service.poll_tcp(0).unwrap();
        assert!(matches!(
            service.tcp_descriptions[at].unwrap().backend,
            retirement::Backend::Ipv4Retired { .. }
        ));
        service.diagnostic_sockets(boot.pid, &mut output).unwrap();
        assert_eq!(
            word_at(&output, 16),
            0,
            "explicit polling latches retirement; diagnostics do not"
        );
        assert_eq!(service.stats().references, before.references);
    });
}
