use super::*;
use crate::network::Ipv6;
use crate::user_runtime::{Pid, SocketAddress6, Tcp6Open, TcpListen};

fn listen(rights: [bool; 2]) -> TcpListen {
    TcpListen {
        local_port: 80,
        backlog: 2,
        read: rights[0],
        write: rights[1],
    }
}
fn grant(i: InterfaceId, local: [u16; 2], remote: [u16; 2], rights: [bool; 2]) -> Policy {
    Policy::tcp6(i, local, Ipv6::LOOPBACK, 128, remote, rights).unwrap()
}
fn open_pair(
    s: &mut Service<'_>,
    r: &mut TestRuntime,
    i: InterfaceId,
    server: Pid,
    client: Pid,
    remote: [u16; 2],
) -> (u64, [u64; 2]) {
    s.authorize(r, server, grant(i, [80; 2], remote, [true; 2]))
        .unwrap();
    s.authorize(r, client, grant(i, [53000, 53001], [80; 2], [true; 2]))
        .unwrap();
    let listener = s.open_listener6(server, listen([true; 2])).unwrap();
    assert_eq!(s.accept(listener, true, true), Err(Errno::Invalid));
    let clients = core::array::from_fn(|at| {
        s.open_tcp6(
            client,
            Tcp6Open {
                local_port: 53000 + at as u16,
                peer: Some(SocketAddress6 {
                    ipv6: Ipv6::LOOPBACK.0,
                    port: 80,
                }),
                read: true,
                write: true,
            },
        )
        .unwrap()
    });
    let owner = r.io_owner(server).unwrap();
    for now in (0..100).step_by(10) {
        super::tcp6_tests::relay(s, r, owner, i, now, false);
    }
    (listener, clients)
}

#[test]
fn listener6_requires_own_protocol_grant_without_borrowing_tcp4_or_udp6() {
    for udp in [false, true] {
        super::listener_tests::with_service(|s, r, i, p, _| {
            let policy = if udp {
                Policy::udp6(i, [80; 2], Ipv6::LOOPBACK, 128, [53000, 53001], [true; 2]).unwrap()
            } else {
                Policy::tcp(i, [80; 2], Ipv4::LOOPBACK, 32, [53000, 53001], [true; 2]).unwrap()
            };
            s.authorize(r, p, policy).unwrap();
            assert_eq!(
                s.open_listener6(p, listen([true; 2])),
                Err(Errno::Permission)
            );
            assert_eq!((s.stats().sockets, s.stats().references), (0, 0));
        });
    }
}

#[test]
fn listener6_denied_peer_returns_original_buffer_before_new_full_backlog() {
    super::listener_tests::with_service(|s, r, i, p, q| {
        s.authorize(r, p, grant(i, [80, 81], [53001; 2], [true; 2]))
            .unwrap();
        s.authorize(r, q, grant(i, [53000; 2], [80; 2], [true; 2]))
            .unwrap();
        let listener = s.open_listener6(p, listen([true; 2])).unwrap();
        let client = s
            .open_tcp6(
                q,
                Tcp6Open {
                    local_port: 53000,
                    peer: Some(SocketAddress6 {
                        ipv6: Ipv6::LOOPBACK.0,
                        port: 80,
                    }),
                    read: true,
                    write: true,
                },
            )
            .unwrap();
        let owner = r.io_owner(p).unwrap();
        for now in (0..100).step_by(10) {
            super::tcp6_tests::relay(s, r, owner, i, now, false);
        }
        assert_eq!(s.accept6(listener, true, true), Err(Errno::Permission));
        SocketServices::close(s, listener);
        SocketServices::close(s, client);
        let next = s.open_listener6(
            p,
            TcpListen {
                local_port: 81,
                backlog: 4,
                read: true,
                write: true,
            },
        );
        assert!(next.is_ok());
        assert_eq!(s.retire(next.unwrap()), Ok(Retirement::Closed));
    });
}

#[test]
fn listener6_local_port_and_read_write_grants_fail_before_reserving_buffers() {
    for rights in [[true, false], [false, true]] {
        super::listener_tests::with_service(|s, r, i, p, _| {
            s.authorize(r, p, grant(i, [80; 2], [53000, 53001], rights))
                .unwrap();
            assert_eq!(
                s.open_listener6(p, listen([true; 2])),
                Err(Errno::Permission)
            );
            let mut bad = listen(rights);
            bad.local_port = 81;
            assert_eq!(s.open_listener6(p, bad), Err(Errno::Permission));
            let id = s.open_listener6(p, listen(rights)).unwrap();
            assert_eq!(s.retire(id), Ok(Retirement::Closed));
        });
    }
}

#[test]
fn listener6_wrong_family_never_dequeues_and_streams_outlive_final_listener_reference() {
    super::listener_tests::with_service(|s, r, i, p, q| {
        let (listener, clients) = open_pair(s, r, i, p, q, [53000, 53001]);
        assert_eq!(s.accept(listener, true, true), Err(Errno::Invalid));
        s.retain(listener).unwrap();
        assert_eq!(
            s.retire(listener),
            Ok(Retirement::Retained { references: 1 })
        );
        let one = s.accept6(listener, true, true).unwrap();
        let two = s.accept6(listener, true, true).unwrap();
        assert_eq!([one.peer.port, two.peer.port], [53000, 53001]);
        assert_eq!(one.peer.ipv6, Ipv6::LOOPBACK.0);
        assert_eq!(s.accept6(listener, true, true), Err(Errno::Again));
        assert_eq!(s.retire(listener), Ok(Retirement::Closed));
        assert_eq!(s.accept6(listener, true, true), Err(Errno::BadHandle));
        s.retain(one.object).unwrap();
        assert_eq!(
            s.retire(one.object),
            Ok(Retirement::Retained { references: 1 })
        );
        for (client, bytes) in clients.into_iter().zip([b"a\0b", b"c\0d"]) {
            assert_eq!(s.send(client, bytes), Ok(3));
        }
        let owner = r.io_owner(p).unwrap();
        for now in (100..200).step_by(10) {
            super::tcp6_tests::relay(s, r, owner, i, now, false);
        }
        let mut bytes = [0; 3];
        for (accepted, expected) in [one, two].into_iter().zip([b"a\0b", b"c\0d"]) {
            assert_eq!(s.receive(accepted.object, &mut bytes), Ok(3));
            assert_eq!(&bytes, expected);
        }
        for id in [one.object, two.object, clients[0], clients[1]] {
            SocketServices::close(s, id);
        }
        assert_eq!((s.stats().sockets, s.stats().references), (0, 0));
    });
}

#[test]
fn listener6_peer_rejection_releases_only_denied_flow_and_keeps_accepted_rights() {
    super::listener_tests::with_service(|s, r, i, p, q| {
        let (listener, clients) = open_pair(s, r, i, p, q, [53001; 2]);
        let before = s.stats().sockets;
        assert_eq!(s.accept6(listener, true, true), Err(Errno::Permission));
        assert_eq!(s.stats().sockets, before);
        let one = s.accept6(listener, true, false).unwrap();
        assert_eq!(one.peer.port, 53001);
        assert_eq!(s.send(one.object, b"no"), Err(Errno::Permission));
        assert_eq!(s.close_write(one.object), Err(Errno::Permission));
        assert_eq!(s.quiescence(one.object), Err(Errno::Permission));
        assert_eq!(s.retire(listener), Ok(Retirement::Closed));
        assert_eq!(s.send(clients[1], b"yes"), Ok(3));
        let owner = r.io_owner(p).unwrap();
        for now in (100..200).step_by(10) {
            super::tcp6_tests::relay(s, r, owner, i, now, false);
        }
        let mut bytes = [0; 3];
        assert_eq!(s.receive(one.object, &mut bytes), Ok(3));
        assert_eq!(&bytes, b"yes");
    });
}

#[test]
fn listener6_accept_cannot_expand_listener_rights_before_removing_ready_peer() {
    super::listener_tests::with_service(|s, r, i, p, q| {
        s.authorize(r, p, grant(i, [80; 2], [53000; 2], [true; 2]))
            .unwrap();
        s.authorize(r, q, grant(i, [53000; 2], [80; 2], [true; 2]))
            .unwrap();
        let listener = s.open_listener6(p, listen([true, false])).unwrap();
        let client = s
            .open_tcp6(
                q,
                Tcp6Open {
                    local_port: 53000,
                    peer: Some(SocketAddress6 {
                        ipv6: Ipv6::LOOPBACK.0,
                        port: 80,
                    }),
                    read: true,
                    write: true,
                },
            )
            .unwrap();
        let owner = r.io_owner(p).unwrap();
        for now in (0..100).step_by(10) {
            super::tcp6_tests::relay(s, r, owner, i, now, false);
        }
        assert_eq!(s.accept6(listener, true, true), Err(Errno::Permission));
        assert_eq!(s.accept6(listener, false, false), Err(Errno::Permission));
        let stream = s.accept6(listener, true, false).unwrap();
        assert_eq!(stream.peer.port, 53000);
        for id in [listener, stream.object, client] {
            SocketServices::close(s, id);
        }
        assert_eq!(s.stats().sockets, 0);
    });
}

#[test]
fn listener6_and_ipv4_listeners_share_pool_and_reject_cross_family_accepts() {
    super::listener_tests::with_service(|s, r, i, p, _| {
        s.authorize_policies(
            r,
            p,
            crate::network_runtime::sockets::PolicySet::pair(
                Policy::tcp(i, [80; 2], Ipv4::LOOPBACK, 32, [53000; 2], [true; 2]).unwrap(),
                grant(i, [81; 2], [53001; 2], [true; 2]),
            )
            .unwrap(),
        )
        .unwrap();
        let four = s.open_listener(p, listen([true; 2])).unwrap();
        let mut request = listen([true; 2]);
        request.local_port = 81;
        let six = s.open_listener6(p, request).unwrap();
        assert_eq!(s.accept6(four, true, true), Err(Errno::Invalid));
        assert_eq!(s.accept(six, true, true), Err(Errno::Invalid));
        assert_eq!(s.accept(four, true, true), Err(Errno::Again));
        assert_eq!(s.accept6(six, true, true), Err(Errno::Again));
        assert_eq!(s.retire(four), Ok(Retirement::Closed));
        assert_eq!(s.retire(six), Ok(Retirement::Closed));
        assert_eq!(s.stats().sockets, 0);
    });
}
