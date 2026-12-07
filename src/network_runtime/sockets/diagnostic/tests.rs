use super::super::tcp_lifecycle_fixture::{self as fixture, runtime, spawn};
use super::*;
use crate::network::{
    dhcp::Config,
    tcp::{channels::Buffers, SocketStorage},
    InterfaceConfig, Mac,
};
use crate::user_runtime::{sockets::DhcpAction, SocketAddress};
use core::{assert, assert_eq, assert_ne};

fn on_stack(run: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}
fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}
fn ethernet(network: &mut Network, n: u8) -> InterfaceId {
    network
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 8, 1, 2, 3, n]), Ipv4([10, 11, 0, n]), 24, 1500)
                .unwrap(),
        )
        .unwrap()
}
fn udp_policy(id: InterfaceId) -> Policy {
    Policy::udp(
        id,
        [53000, 53007],
        Ipv4([10, 11, 0, 0]),
        24,
        [53, 53],
        [true; 2],
    )
    .unwrap()
}
fn udp_request(port: u16) -> UdpOpen {
    UdpOpen {
        local_port: port,
        peer: SocketAddress {
            ipv4: [10, 11, 0, 80],
            port: 53,
        },
        read: true,
        write: true,
    }
}
fn tcp_request(port: u16) -> TcpOpen {
    TcpOpen {
        local_port: port,
        peer: Some(SocketAddress {
            ipv4: [10, 11, 0, 80],
            port: 80,
        }),
        read: true,
        write: true,
    }
}
fn tcp_policy(id: InterfaceId) -> Policy {
    Policy::tcp(
        id,
        [54000, 54001],
        Ipv4([10, 11, 0, 0]),
        24,
        [80, 80],
        [true; 2],
    )
    .unwrap()
}
fn snapshot(service: &Service<'_>, pid: Pid) -> [u8; DIAGNOSTIC_BYTES] {
    let mut bytes = [0xa5; DIAGNOSTIC_BYTES];
    service.diagnostic_snapshot(pid, &mut bytes).unwrap();
    bytes
}

#[test]
fn diagnostic_grant_is_independent_of_query_dhcp_and_socket_authority() {
    on_stack(|| {
        let mut runtime = runtime(1_000_000);
        let p = spawn(&mut runtime, 1_000_000);
        let q = spawn(&mut runtime, 1_000_000);
        let mut network = Network::new().unwrap();
        let id = ethernet(&mut network, 1);
        let mut service = Service::new(network).unwrap();
        service
            .authorize_diagnostic(&mut runtime, p.pid, [id])
            .unwrap();
        assert_eq!(
            service.open_udp(p.pid, udp_request(53000)),
            Err(Errno::Permission)
        );
        assert_eq!(
            service.open_tcp(p.pid, tcp_request(54000)),
            Err(Errno::Permission)
        );
        assert_eq!(
            service.query_network(p.pid, &mut [0; 1024]),
            Err(Errno::Permission)
        );
        assert_eq!(
            service.control_dhcp(p.pid, DhcpAction::Start, &mut [0; 256]),
            Err(Errno::Permission)
        );
        let empty = snapshot(&service, p.pid);
        assert_eq!(
            (word(&empty, 0), word(&empty, 8), word(&empty, 16)),
            (1, 1024, 0)
        );
        assert!(empty[64..].iter().all(|v| *v == 0));
        service
            .authorize(&mut runtime, q.pid, udp_policy(id))
            .unwrap();
        service.authorize_query(&mut runtime, q.pid, [id]).unwrap();
        service
            .authorize_dhcp(&mut runtime, q.pid, id, Config::bounded(42))
            .unwrap();
        let mut bytes = [0xa5; 1024];
        assert_eq!(
            service.diagnostic_snapshot(q.pid, &mut bytes),
            Err(Errno::Permission)
        );
        assert_eq!(bytes, [0xa5; 1024]);
        service
            .authorize_diagnostic(&mut runtime, q.pid, [id])
            .unwrap();
        assert_eq!(word(&snapshot(&service, q.pid), 16), 0);
        assert_eq!(
            service.authorize_diagnostic(&mut runtime, p.pid, [id]),
            Err(Errno::Busy)
        );
    });
}

#[test]
fn diagnostic_query_dhcp_and_policies_preserve_every_authorization_order() {
    on_stack(|| {
        for a in 0..4 {
            for b in 0..4 {
                for c in 0..4 {
                    for d in 0..4 {
                        let order = [a, b, c, d];
                        if (0..4).any(|at| order[..at].contains(&order[at])) {
                            continue;
                        }
                        let mut runtime = runtime(1_000_000);
                        let p = spawn(&mut runtime, 1_000_000);
                        let mut network = Network::new().unwrap();
                        let id = ethernet(&mut network, 1);
                        let mut service = Service::new(network).unwrap();
                        for grant in order {
                            match grant {
                                0 => service.authorize_diagnostic(&mut runtime, p.pid, [id]),
                                1 => service.authorize_query(&mut runtime, p.pid, [id]),
                                2 => service.authorize_dhcp(
                                    &mut runtime,
                                    p.pid,
                                    id,
                                    Config::bounded(42),
                                ),
                                3 => service.authorize(&mut runtime, p.pid, udp_policy(id)),
                                _ => unreachable!(),
                            }
                            .unwrap();
                        }
                        assert_eq!(word(&snapshot(&service, p.pid), 16), 0);
                        service.query_network(p.pid, &mut [0; 1024]).unwrap();
                        service
                            .control_dhcp(p.pid, DhcpAction::Status, &mut [0; 256])
                            .unwrap();
                        let object = service.open_udp(p.pid, udp_request(53000)).unwrap();
                        assert_eq!(word(&snapshot(&service, p.pid), 16), 1);
                        service.close(object);
                    }
                }
            }
        }
    });
}

#[test]
fn diagnostic_grant_rejects_empty_duplicate_foreign_stale_and_foreign_runtime_atomically() {
    on_stack(|| {
        let mut runtime = runtime(1_000_000);
        let p = spawn(&mut runtime, 1_000_000);
        let mut network = Network::new().unwrap();
        let a = ethernet(&mut network, 1);
        let stale = ethernet(&mut network, 2);
        network.remove_interface(stale).unwrap();
        let replacement = ethernet(&mut network, 2);
        assert_ne!(stale, replacement);
        let mut other = Network::new().unwrap();
        let foreign = ethernet(&mut other, 1);
        let mut service = Service::new(network).unwrap();
        for ids in [[a, a], [a, stale], [a, foreign]] {
            assert!(service
                .authorize_diagnostic(&mut runtime, p.pid, ids)
                .is_err());
            assert_eq!(service.stats().actors, 0);
        }
        assert_eq!(
            service.authorize_diagnostic(&mut runtime, p.pid, []),
            Err(Errno::Invalid)
        );
        assert_eq!(
            service.authorize_diagnostic(&mut runtime, p.pid, [a; 5]),
            Err(Errno::Invalid)
        );
        let mut foreign_runtime = fixture::runtime(1_000_000);
        assert_eq!(
            service.authorize_diagnostic(&mut foreign_runtime, p.pid, [a]),
            Err(Errno::Permission)
        );
        assert_eq!(service.stats().actors, 0);
        service
            .authorize_diagnostic(&mut runtime, p.pid, [a, replacement])
            .unwrap();
        assert_eq!(word(&snapshot(&service, p.pid), 16), 0);
    });
}

#[test]
fn diagnostic_whole_stale_grant_never_copies_a_valid_first_interface() {
    on_stack(|| {
        let mut runtime = runtime(1_000_000);
        let p = spawn(&mut runtime, 1_000_000);
        let mut network = Network::new().unwrap();
        let a = ethernet(&mut network, 1);
        let b = ethernet(&mut network, 2);
        let mut service = Service::new(network).unwrap();
        service
            .authorize(&mut runtime, p.pid, udp_policy(a))
            .unwrap();
        service.open_udp(p.pid, udp_request(53000)).unwrap();
        service
            .authorize_diagnostic(&mut runtime, p.pid, [a, b])
            .unwrap();
        assert_eq!(word(&snapshot(&service, p.pid), 16), 1);
        service.network.remove_interface(b).unwrap();
        let replacement = ethernet(&mut service.network, 2);
        assert_ne!(b, replacement);
        let mut bytes = [0xa5; 1024];
        assert!(service.diagnostic_snapshot(p.pid, &mut bytes).is_err());
        assert_eq!(bytes, [0xa5; 1024]);
    });
}

#[test]
fn diagnostic_scope_uses_exact_interfaces_for_tcp_and_udp_with_equal_ports() {
    on_stack(|| {
        let mut runtime = runtime(1_000_000);
        let p = spawn(&mut runtime, 1_000_000);
        let q = spawn(&mut runtime, 1_000_000);
        let observer = spawn(&mut runtime, 1_000_000);
        let mut network = Network::new().unwrap();
        let ids = [ethernet(&mut network, 1), ethernet(&mut network, 2)];
        let mut a_storage = [SocketStorage::EMPTY];
        let mut b_storage = [SocketStorage::EMPTY];
        let (mut ar, mut at, mut br, mut bt) = ([0; 128], [0; 128], [0; 128], [0; 128]);
        let mut a_buffers = [Some(Buffers::new(&mut ar, &mut at).unwrap())];
        let mut b_buffers = [Some(Buffers::new(&mut br, &mut bt).unwrap())];
        let a = Pool::open(
            &mut network,
            ids[0],
            &mut a_storage,
            &mut a_buffers,
            0,
            42,
            5000,
        )
        .unwrap();
        let b = Pool::open(
            &mut network,
            ids[1],
            &mut b_storage,
            &mut b_buffers,
            0,
            43,
            5000,
        )
        .unwrap();
        let mut service = Service::with_tcp_pools(network, [(ids[0], a), (ids[1], b)]).unwrap();
        for (pid, id) in [(p.pid, ids[0]), (q.pid, ids[1])] {
            service
                .authorize_policies(
                    &mut runtime,
                    pid,
                    PolicySet::pair(udp_policy(id), tcp_policy(id)).unwrap(),
                )
                .unwrap();
            service.open_udp(pid, udp_request(53000)).unwrap();
            service.open_tcp(pid, tcp_request(54000)).unwrap();
        }
        service
            .authorize_diagnostic(&mut runtime, observer.pid, [ids[1]])
            .unwrap();
        let before = service.stats();
        let io_before = runtime.io_totals();
        let bytes = snapshot(&service, observer.pid);
        assert_eq!(word(&bytes, 16), 2);
        assert_eq!((word(&bytes, 64), word(&bytes, 72)), (1, 1));
        assert_eq!((word(&bytes, 104), word(&bytes, 112)), (2, 3));
        for row in [64, 104] {
            assert_eq!(word(&bytes, row + 16), (ids[1].slot + 1) as u64);
            assert_eq!(&bytes[row + 24..row + 28], &[10, 11, 0, 2]);
            assert_eq!(&bytes[row + 28..row + 32], &[10, 11, 0, 80]);
        }
        assert!(bytes[144..].iter().all(|v| *v == 0));
        for _ in 0..16 {
            assert_eq!(snapshot(&service, observer.pid), bytes);
        }
        assert_eq!(service.stats(), before);
        assert_eq!(runtime.io_totals(), io_before);
        assert_eq!(service.now_ms, 0);
        service
            .poll_tcp_observed(4, |_, report| assert_eq!(report.received, 0))
            .unwrap();
    });
}

#[test]
fn diagnostic_equal_unconfigured_udp_tuples_never_guess_interface_by_ip_or_port() {
    on_stack(|| {
        let mut runtime = runtime(1_000_000);
        let p = spawn(&mut runtime, 1_000_000);
        let q = spawn(&mut runtime, 1_000_000);
        let mut network = Network::new().unwrap();
        let ids = [7, 8].map(|last| {
            network
                .add_interface(
                    InterfaceConfig::ethernet_unconfigured(Mac([2, 8, 1, 2, 3, last]), 1500)
                        .unwrap(),
                )
                .unwrap()
        });
        let mut service = Service::new(network).unwrap();
        for (pid, id) in [(p.pid, ids[0]), (q.pid, ids[1])] {
            service
                .authorize(&mut runtime, pid, udp_policy(id))
                .unwrap();
            service.open_udp(pid, udp_request(53000)).unwrap();
        }
        service
            .authorize_diagnostic(&mut runtime, p.pid, [ids[0]])
            .unwrap();
        service
            .authorize_diagnostic(&mut runtime, q.pid, [ids[1]])
            .unwrap();
        let a = snapshot(&service, p.pid);
        let b = snapshot(&service, q.pid);
        assert_eq!((word(&a, 16), word(&b, 16)), (1, 1));
        assert_eq!(&a[88..100], &b[88..100]);
        assert_eq!(&a[88..92], &[0; 4]);
        assert_eq!(word(&a, 80), (ids[0].slot + 1) as u64);
        assert_eq!(word(&b, 80), (ids[1].slot + 1) as u64);
    });
}

#[test]
fn diagnostic_description_refs_deduplicate_inherit_and_disappear_only_on_last_close() {
    on_stack(|| {
        let mut runtime = runtime(1_000_000);
        let p = spawn(&mut runtime, 1_000_000);
        let child = spawn(&mut runtime, 1_000_000);
        let mut network = Network::new().unwrap();
        let id = ethernet(&mut network, 1);
        let mut service = Service::new(network).unwrap();
        service
            .authorize(&mut runtime, p.pid, udp_policy(id))
            .unwrap();
        service
            .authorize_diagnostic(&mut runtime, p.pid, [id])
            .unwrap();
        let object = service.open_udp(p.pid, udp_request(53000)).unwrap();
        service.retain(object).unwrap();
        service.inherit(p.pid, child.pid).unwrap();
        let before = snapshot(&service, child.pid);
        assert_eq!(word(&before, 16), 1);
        service.forget(p.pid);
        let mut denied = [0xa5; 1024];
        assert_eq!(
            service.diagnostic_snapshot(p.pid, &mut denied),
            Err(Errno::Permission)
        );
        assert_eq!(denied, [0xa5; 1024]);
        service.close(object);
        assert_eq!(snapshot(&service, child.pid), before);
        service.close(object);
        assert_eq!(word(&snapshot(&service, child.pid), 16), 0);
        service.forget(child.pid);
        assert_eq!(
            service.diagnostic_snapshot(child.pid, &mut denied),
            Err(Errno::Permission)
        );
    });
}

#[test]
fn diagnostic_tcp_state_mapping_is_stable_and_never_cast_from_backend_enum() {
    use crate::network::tcp::State;
    for (state, code) in [
        (State::Closed, 1),
        (State::Listen, 2),
        (State::SynSent, 3),
        (State::SynReceived, 4),
        (State::Established, 5),
        (State::FinWait1, 6),
        (State::FinWait2, 7),
        (State::CloseWait, 8),
        (State::Closing, 9),
        (State::LastAck, 10),
        (State::TimeWait, 11),
    ] {
        assert_eq!(state_code(state), code);
    }
}

#[test]
fn diagnostic_unauthorized_stale_udp_never_poisons_table_but_authorized_stale_is_atomic_error() {
    on_stack(|| {
        let mut runtime = runtime(1_000_000);
        let p = spawn(&mut runtime, 1_000_000);
        let q = spawn(&mut runtime, 1_000_000);
        let observer = spawn(&mut runtime, 1_000_000);
        let mut network = Network::new().unwrap();
        let ids = [ethernet(&mut network, 1), ethernet(&mut network, 2)];
        let mut service = Service::new(network).unwrap();
        let mut objects = [0; 2];
        for (at, pid) in [(1, q.pid), (0, p.pid)] {
            service
                .authorize(&mut runtime, pid, udp_policy(ids[at]))
                .unwrap();
            objects[at] = service.open_udp(pid, udp_request(53000)).unwrap();
        }
        service
            .authorize_diagnostic(&mut runtime, observer.pid, [ids[1]])
            .unwrap();
        service
            .authorize_diagnostic(&mut runtime, q.pid, [ids[1], ids[0]])
            .unwrap();
        let before = snapshot(&service, observer.pid);
        assert_eq!(word(&before, 16), 1);
        let stale_at = service.index(objects[0]).unwrap();
        let stale_socket = service.descriptions[stale_at].unwrap().socket;
        service.network.close_udp(stale_socket).unwrap();
        assert_eq!(
            service.network.udp_snapshot4(stale_socket),
            Err(Error::StaleSocket)
        );
        let stats_before = service.stats();
        let io_before = runtime.io_totals();
        for _ in 0..16 {
            assert_eq!(snapshot(&service, observer.pid), before);
        }
        let mut output = [0xa5; DIAGNOSTIC_BYTES];
        assert_eq!(
            service.diagnostic_snapshot(q.pid, &mut output),
            Err(Errno::BadHandle)
        );
        assert_eq!(output, [0xa5; DIAGNOSTIC_BYTES]);
        assert_eq!(service.stats(), stats_before);
        assert_eq!(runtime.io_totals(), io_before);
        assert_eq!(service.descriptions[stale_at].unwrap().socket, stale_socket);
    });
}
