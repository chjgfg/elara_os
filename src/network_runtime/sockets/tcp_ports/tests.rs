use super::*;
use crate::network_runtime::sockets::PolicySet;
use crate::user_runtime::{TcpBoundedError, TcpBoundedOpen, TcpPorts};
use core::assert_eq;

fn fixture(
    run: impl FnOnce(&mut Service<'_>, &mut TestRuntime, InterfaceId, Pid, Pid) + Send + 'static,
) {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || super::listener_tests::with_service(run))
        .unwrap()
        .join()
        .unwrap();
}
fn request(first: u16, last: u16) -> TcpBoundedOpen {
    TcpBoundedOpen {
        ports: TcpPorts::new(first, last).unwrap(),
        peer: SocketAddress {
            ipv4: Ipv4::LOOPBACK.0,
            port: 80,
        },
        read: true,
        write: true,
    }
}
fn grant(
    service: &mut Service<'_>,
    runtime: &mut TestRuntime,
    pid: Pid,
    interface: InterfaceId,
    ports: [u16; 2],
) {
    service
        .authorize(
            runtime,
            pid,
            Policy::tcp(interface, ports, Ipv4::LOOPBACK, 32, [80, 80], [true, true]).unwrap(),
        )
        .unwrap();
}

#[test]
fn bounded_tcp_service_reuses_buffers_not_ports_and_reports_exhaustion_distinctly() {
    fixture(|service, runtime, interface, _, client| {
        grant(service, runtime, client, interface, [54000, 54002]);
        let stats = service.stats();
        for port in 54000..=54002 {
            assert_eq!(
                service.preflight_tcp_bounded(client, request(54000, 54002)),
                Ok(())
            );
            assert_eq!(service.stats(), stats);
            let object = service
                .open_tcp_bounded(client, request(54000, 54002))
                .unwrap();
            assert_eq!(
                service.preflight_tcp_bounded(client, request(port, port)),
                Err(TcpBoundedError::Exhausted)
            );
            assert_eq!(service.retire(object), Ok(Retirement::Closed));
            assert_eq!(service.stats(), stats);
        }
        assert_eq!(
            service.open_tcp_bounded(client, request(54000, 54002)),
            Err(TcpBoundedError::Exhausted)
        );
        assert_eq!(
            service.open_tcp(
                client,
                TcpOpen {
                    local_port: 54000,
                    peer: Some(request(54000, 54000).peer),
                    read: true,
                    write: true
                }
            ),
            Err(Errno::Invalid)
        );
        assert_eq!(service.stats(), stats);
    });
}

#[test]
fn bounded_tcp_service_never_broadens_local_peer_direction_or_process_grants() {
    fixture(|service, runtime, interface, stranger, client| {
        grant(service, runtime, client, interface, [54000, 54002]);
        let stats = service.stats();
        for candidate in [
            request(53999, 54001),
            request(54001, 54003),
            TcpBoundedOpen {
                peer: SocketAddress {
                    port: 81,
                    ..request(54000, 54000).peer
                },
                ..request(54000, 54000)
            },
            TcpBoundedOpen {
                peer: SocketAddress {
                    ipv4: [127, 0, 0, 2],
                    port: 80,
                },
                ..request(54000, 54000)
            },
        ] {
            assert_eq!(
                service.open_tcp_bounded(client, candidate),
                Err(TcpBoundedError::Errno(Errno::Permission)),
                "bounded TCP must reject tuples outside the original complete grant"
            );
        }
        assert_eq!(
            service.open_tcp_bounded(stranger, request(54000, 54002)),
            Err(TcpBoundedError::Errno(Errno::Permission))
        );
        assert_eq!(service.stats(), stats);
        assert_eq!(
            service.preflight_tcp_bounded(client, request(54000, 54002)),
            Ok(())
        );
        // A different process with a read-only grant cannot request write.
        service
            .authorize(
                runtime,
                stranger,
                Policy::tcp(
                    interface,
                    [54010, 54012],
                    Ipv4::LOOPBACK,
                    32,
                    [80, 80],
                    [true, false],
                )
                .unwrap(),
            )
            .unwrap();
        assert_eq!(
            service.open_tcp_bounded(stranger, request(54010, 54012)),
            Err(TcpBoundedError::Errno(Errno::Permission))
        );
    });
}

#[test]
fn bounded_tcp_narrow_policy_exhausts_without_escaping_to_adjacent_ports() {
    fixture(|service, runtime, interface, _, client| {
        grant(service, runtime, client, interface, [54000, 54000]);
        let object = service
            .open_tcp_bounded(client, request(54000, 54000))
            .unwrap();
        service.close(object);
        assert_eq!(
            service.open_tcp_bounded(client, request(54000, 54000)),
            Err(TcpBoundedError::Exhausted)
        );
        assert_eq!(
            service.open_tcp_bounded(client, request(54000, 54001)),
            Err(TcpBoundedError::Errno(Errno::Permission))
        );
        assert_eq!(
            service.open_tcp_bounded(client, request(54001, 54001)),
            Err(TcpBoundedError::Errno(Errno::Permission))
        );
        assert_eq!(service.stats().sockets, 0);
    });
}

#[test]
fn exact_tcp_443_grant_coexists_with_http_without_widening_either_port() {
    fixture(|service, runtime, interface, stranger, client| {
        let udp = Policy::udp(
            interface,
            [53000; 2],
            Ipv4::LOOPBACK,
            32,
            [53; 2],
            [true; 2],
        )
        .unwrap();
        let http = Policy::tcp(
            interface,
            [54000, 54015],
            Ipv4::LOOPBACK,
            32,
            [80; 2],
            [true; 2],
        )
        .unwrap();
        let https =
            Policy::tcp_443(interface, [54000, 54015], Ipv4::LOOPBACK, 32, [true; 2]).unwrap();
        service
            .authorize_policies(
                runtime,
                client,
                PolicySet::triple(udp, http, https).unwrap(),
            )
            .unwrap();

        assert_eq!(
            service.preflight_tcp_bounded(client, request(54000, 54001)),
            Ok(())
        );
        let port443 = TcpBoundedOpen {
            peer: SocketAddress {
                port: 443,
                ..request(54000, 54001).peer
            },
            ..request(54000, 54001)
        };
        assert_eq!(service.preflight_tcp_bounded(client, port443), Ok(()));
        let stream443 = service
            .open_tcp(
                client,
                TcpOpen {
                    local_port: 54002,
                    peer: Some(port443.peer),
                    read: true,
                    write: true,
                },
            )
            .unwrap();
        service.close(stream443);
        for port in [81, 442, 444] {
            let denied = TcpBoundedOpen {
                peer: SocketAddress {
                    port,
                    ..request(54000, 54001).peer
                },
                ..request(54000, 54001)
            };
            assert_eq!(
                service.preflight_tcp_bounded(client, denied),
                Err(TcpBoundedError::Errno(Errno::Permission)),
                "port {port} must not inherit either exact grant"
            );
        }

        service
            .authorize(
                runtime,
                stranger,
                Policy::tcp(
                    interface,
                    [54000, 54015],
                    Ipv4::LOOPBACK,
                    32,
                    [80, 443],
                    [true; 2],
                )
                .unwrap(),
            )
            .unwrap();
        assert_eq!(
            service.preflight_tcp_bounded(stranger, port443),
            Err(TcpBoundedError::Errno(Errno::Permission)),
            "an HTTP-only process cannot open TCP 443"
        );
        assert_eq!(
            service.open_tcp(
                stranger,
                TcpOpen {
                    local_port: 54002,
                    peer: Some(port443.peer),
                    read: true,
                    write: true,
                },
            ),
            Err(Errno::Permission),
            "a broad ordinary TCP interval cannot substitute for the explicit HTTPS grant"
        );
    });
}

#[test]
fn bounded_tcp_service_final_revalidation_rejects_revoked_process_without_consuming_port() {
    fixture(|service, runtime, interface, _, client| {
        grant(service, runtime, client, interface, [54000, 54002]);
        assert_eq!(
            service.preflight_tcp_bounded(client, request(54000, 54002)),
            Ok(())
        );
        service.forget(client);
        let before = service.stats();
        assert_eq!(
            service.open_tcp_bounded(client, request(54000, 54002)),
            Err(TcpBoundedError::Errno(Errno::Permission))
        );
        assert_eq!(service.stats(), before);
        grant(service, runtime, client, interface, [54000, 54002]);
        let object = service
            .open_tcp_bounded(client, request(54000, 54000))
            .unwrap();
        assert_eq!(service.stats().references, 1);
        assert_eq!(service.retire(object), Ok(Retirement::Closed));
        assert_eq!(
            service.open_tcp_bounded(client, request(54000, 54000)),
            Err(TcpBoundedError::Exhausted)
        );
    });
}
