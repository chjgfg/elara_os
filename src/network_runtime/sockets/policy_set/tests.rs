use super::*;
use crate::network_runtime::sockets::PolicySet;
use crate::user_runtime::{Pid, TcpListen};
use core::matches;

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
fn grants(i: InterfaceId, local: [u16; 2], peer: [u16; 2]) -> PolicySet {
    PolicySet::pair(
        Policy::udp(
            i,
            [local[0]; 2],
            Ipv4::LOOPBACK,
            32,
            [peer[0]; 2],
            [true; 2],
        )
        .unwrap(),
        Policy::tcp(
            i,
            [local[1]; 2],
            Ipv4::LOOPBACK,
            32,
            [peer[1]; 2],
            [true; 2],
        )
        .unwrap(),
    )
    .unwrap()
}
fn tcp(local_port: u16, peer: Option<SocketAddress>) -> TcpOpen {
    TcpOpen {
        local_port,
        peer,
        read: true,
        write: true,
    }
}
fn relay(s: &mut Service<'_>, r: &mut TestRuntime, owner: IoOwner, i: InterfaceId, now: u64) {
    s.advance(now).unwrap();
    s.poll_tcp(4).unwrap();
    let mut budget = Budget::new(65536, 65536, 64);
    for _ in 0..8 {
        let mut bytes = Vec::new();
        match s.transmit(r, owner, i, &mut budget, |frame| {
            bytes.extend_from_slice(frame);
            TransmitStatus::<()>::Accepted
        }) {
            Ok(Transmit::Accepted { .. }) => {}
            Err(OpenError::Network(Error::WouldBlock)) => break,
            other => panic!("dual transport output: {other:?}"),
        }
        assert!(
            matches!(
                s.ingest(r, owner, i, &bytes, &mut budget),
                Ok(Ingest::Processed {
                    result: Ok(crate::network::Receive::Udp | crate::network::Receive::Tcp),
                    ..
                })
            ),
            "same original core must receive both transports"
        );
    }
}

#[test]
fn one_process_uses_original_udp_then_tcp_and_listener_for_both_grant_orders() {
    for reversed in [false, true] {
        fixture(move |s, r, i, server, client| {
            let udp = Policy::udp(i, [53000; 2], Ipv4::LOOPBACK, 32, [53; 2], [true; 2]).unwrap();
            let stream =
                Policy::tcp(i, [54000; 2], Ipv4::LOOPBACK, 32, [80; 2], [true; 2]).unwrap();
            let pair = if reversed {
                PolicySet::pair(stream, udp)
            } else {
                PolicySet::pair(udp, stream)
            };
            s.authorize_policies(r, client, pair.unwrap()).unwrap();
            s.authorize_policies(r, server, grants(i, [53, 80], [53000, 54000]))
                .unwrap();
            let a = s.open_udp(client, req(53000, 53));
            assert!(
                a.is_ok(),
                "assertion: UDP grant survives the combined policy"
            );
            let a = a.unwrap();
            let b = s.open_udp(server, req(53, 53000)).unwrap();
            let owner = r.io_owner(client).unwrap();
            assert_eq!(s.send(a, b"dns-query"), Ok(9));
            relay(s, r, owner, i, 0);
            let mut bytes = [0; 32];
            assert_eq!(s.receive(b, &mut bytes), Ok(9));
            assert_eq!(&bytes[..9], b"dns-query");
            assert_eq!(s.send(b, b"dns-answer"), Ok(10));
            relay(s, r, owner, i, 10);
            assert_eq!(s.receive(a, &mut bytes), Ok(10));
            assert_eq!(&bytes[..10], b"dns-answer");
            let listener = s
                .open_listener(
                    server,
                    TcpListen {
                        local_port: 80,
                        backlog: 1,
                        read: true,
                        write: true,
                    },
                )
                .unwrap();
            let c = s
                .open_tcp(client, tcp(54000, Some(req(53000, 80).peer)))
                .unwrap();
            for now in (20..120).step_by(10) {
                relay(s, r, owner, i, now);
            }
            let accepted = s.accept(listener, true, true).unwrap();
            assert_eq!(accepted.peer, req(80, 54000).peer);
            assert_eq!(s.send(c, b"http-request"), Ok(12));
            for now in (120..220).step_by(10) {
                relay(s, r, owner, i, now);
            }
            assert_eq!(s.receive(accepted.object, &mut bytes), Ok(12));
            assert_eq!(&bytes[..12], b"http-request");
            assert_eq!(s.send(accepted.object, b"http-response"), Ok(13));
            for now in (220..320).step_by(10) {
                relay(s, r, owner, i, now);
            }
            assert_eq!(s.receive(c, &mut bytes), Ok(13));
            assert_eq!(&bytes[..13], b"http-response");
            for object in [a, b, c, listener, accepted.object] {
                s.close(object);
            }
            s.forget(client);
            s.forget(server);
            let stats = s.stats();
            assert_eq!((stats.actors, stats.sockets, stats.references), (0, 0, 0));
            assert!(r.io_totals().0 > 0 && r.io_totals().1 > 0);
        });
    }
}

#[test]
fn transport_grants_never_mix_ports_prefixes_directions_or_interfaces() {
    fixture(|s, r, i, p, _| {
        let udp = Policy::udp(i, [1000; 2], Ipv4::LOOPBACK, 32, [53; 2], [true, false]).unwrap();
        let stream = Policy::tcp(
            i,
            [2000; 2],
            Ipv4([127, 0, 0, 2]),
            32,
            [80; 2],
            [false, true],
        )
        .unwrap();
        s.authorize_policies(r, p, PolicySet::pair(udp, stream).unwrap())
            .unwrap();
        for mut request in [req(2000, 53), req(1000, 80), req(1000, 53)] {
            request.write = false;
            if request.local_port == 1000 && request.peer.port == 53 {
                request.peer.ipv4 = [127, 0, 0, 2];
            }
            assert_eq!(s.open_udp(p, request), Err(Errno::Permission));
        }
        assert_eq!(s.open_udp(p, req(1000, 53)), Err(Errno::Permission));
        let mut permitted = req(1000, 53);
        permitted.write = false;
        let id = s.open_udp(p, permitted).unwrap();
        assert_eq!(s.send(id, b"denied"), Err(Errno::Permission));
        for (local, port, address) in [
            (1000, 80, [127, 0, 0, 2]),
            (2000, 53, [127, 0, 0, 2]),
            (2000, 80, [127, 0, 0, 1]),
        ] {
            let mut request = tcp(
                local,
                Some(SocketAddress {
                    ipv4: address,
                    port,
                }),
            );
            request.read = false;
            assert_eq!(s.open_tcp(p, request), Err(Errno::Permission));
        }
        assert_eq!(s.open_tcp(p, tcp(2000, None)), Err(Errno::Permission));
        let mut request = tcp(2000, None);
        request.read = false;
        let stream = s.open_tcp(p, request).unwrap();
        assert_eq!(
            s.open_listener(
                p,
                TcpListen {
                    local_port: 2000,
                    backlog: 1,
                    read: true,
                    write: false
                }
            ),
            Err(Errno::Permission)
        );
        s.close(stream);
        s.close(id);
    });
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let mut r = runtime(100_000);
            let p = spawn(&mut r, 100_000).pid;
            let mut n = Network::new().unwrap();
            let a = n.add_interface(InterfaceConfig::loopback()).unwrap();
            let b = n
                .add_interface(
                    InterfaceConfig::ethernet(
                        crate::network::Mac([2, 0, 0, 0, 0, 2]),
                        Ipv4([10, 0, 0, 2]),
                        24,
                        1500,
                    )
                    .unwrap(),
                )
                .unwrap();
            let mut s = Service::new(n).unwrap();
            let udp = Policy::udp(a, [1000; 2], Ipv4::LOOPBACK, 32, [53; 2], [true; 2]).unwrap();
            let stream = Policy::tcp(b, [2000; 2], Ipv4::LOOPBACK, 32, [80; 2], [true; 2]).unwrap();
            s.authorize_policies(&mut r, p, PolicySet::pair(udp, stream).unwrap())
                .unwrap();
            let id = s.open_udp(p, req(1000, 53)).unwrap();
            assert_eq!(s.send(id, b"interface"), Ok(9));
            let owner = r.io_owner(p).unwrap();
            let mut budget = Budget::new(65536, 65536, 64);
            let mut calls = 0;
            assert_eq!(
                s.transmit(&mut r, owner, b, &mut budget, |_| {
                    calls += 1;
                    TransmitStatus::<()>::Accepted
                }),
                Err(OpenError::Network(Error::WouldBlock))
            );
            assert_eq!(calls, 0, "TCP grant must not redirect UDP wire interface");
            assert!(matches!(
                s.transmit(&mut r, owner, a, &mut budget, |_| {
                    TransmitStatus::<()>::Accepted
                }),
                Ok(Transmit::Accepted { .. })
            ));
            assert_eq!(s.open_tcp(p, tcp(2000, None)), Err(Errno::NotImplemented));
            s.close(id);
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn duplicate_grants_are_rejected_and_single_or_existing_domains_cannot_expand() {
    fixture(|s, r, i, p, q| {
        let udp = policy(i, [1000; 2], [true; 2]);
        let stream = Policy::tcp(i, [2000; 2], Ipv4::LOOPBACK, 32, [80; 2], [true; 2]).unwrap();
        assert_eq!(PolicySet::pair(udp, udp), Err(Errno::Invalid));
        assert_eq!(PolicySet::pair(stream, stream), Err(Errno::Invalid));
        let pair = PolicySet::pair(udp, stream).unwrap();
        assert_ne!(pair, PolicySet::single(udp));
        assert_ne!(pair, PolicySet::single(stream));
        s.authorize(r, p, udp).unwrap();
        assert_eq!(s.open_tcp(p, tcp(2000, None)), Err(Errno::Permission));
        assert_eq!(
            s.authorize_policies(r, p, PolicySet::pair(udp, stream).unwrap()),
            Err(Errno::Busy)
        );
        assert_eq!(s.open_tcp(p, tcp(2000, None)), Err(Errno::Permission));
        let id = s.open_udp(p, req(1000, 53)).unwrap();
        s.close(id);
        s.authorize_policies(r, q, PolicySet::single(stream))
            .unwrap();
        assert_eq!(s.open_udp(q, req(1000, 53)), Err(Errno::Permission));
        let listener = s
            .open_listener(
                q,
                TcpListen {
                    local_port: 2000,
                    backlog: 1,
                    read: true,
                    write: true,
                },
            )
            .unwrap();
        s.close(listener);
    });
}

#[test]
fn foreign_second_interface_fails_atomically_without_binding_runtime_provider() {
    fixture(|s, r, i, p, _| {
        let mut foreign = Network::new().unwrap();
        let j = foreign.add_interface(InterfaceConfig::loopback()).unwrap();
        let bad = Policy::tcp(j, [2000; 2], Ipv4::LOOPBACK, 32, [80; 2], [true; 2]).unwrap();
        let udp = policy(i, [1000; 2], [true; 2]);
        for pair in [PolicySet::pair(udp, bad), PolicySet::pair(bad, udp)] {
            assert_eq!(s.authorize_policies(r, p, pair.unwrap()), Err(Errno::Io));
            assert_eq!(s.stats().actors, 0);
            assert_eq!(s.open_udp(p, req(1000, 53)), Err(Errno::Permission));
        }
        let mut other = Service::new(foreign).unwrap();
        other
            .authorize(r, p, policy(j, [1000; 2], [true; 2]))
            .unwrap();
        assert_eq!(s.authorize(r, p, udp), Err(Errno::Permission));
        assert_eq!(s.stats().actors, 0);
        let id = other.open_udp(p, req(1000, 53)).unwrap();
        other.close(id);
    });
}

#[test]
fn full_policy_set_is_inherited_and_forget_preserves_existing_references() {
    fixture(|s, r, i, p, q| {
        let set = grants(i, [1000, 2000], [53, 80]);
        s.authorize_policies(r, p, set).unwrap();
        s.inherit(p, q).unwrap();
        assert_eq!(s.inherit(p, q), Err(Errno::Busy));
        s.forget(p);
        assert_eq!(s.open_udp(p, req(1000, 53)), Err(Errno::Permission));
        assert_eq!(s.open_tcp(p, tcp(2000, None)), Err(Errno::Permission));
        let udp = s.open_udp(q, req(1000, 53));
        let stream = s.open_tcp(q, tcp(2000, None));
        assert!(udp.is_ok(), "assertion: complete UDP grant inheritance");
        assert!(stream.is_ok(), "assertion: complete TCP grant inheritance");
        let udp = udp.unwrap();
        let stream = stream.unwrap();
        s.retain(udp).unwrap();
        s.retain(stream).unwrap();
        s.forget(q);
        assert_eq!(s.open_udp(q, req(1000, 53)), Err(Errno::Permission));
        assert_eq!(s.open_tcp(q, tcp(2000, None)), Err(Errno::Permission));
        assert_eq!(s.retire(udp), Ok(Retirement::Retained { references: 1 }));
        assert_eq!(s.retire(stream), Ok(Retirement::Retained { references: 1 }));
        assert_eq!(s.send(udp, b"retained"), Ok(8));
        assert_eq!(s.receive(stream, &mut [0; 8]), Err(Errno::Again));
        s.close(udp);
        s.close(stream);
        let stats = s.stats();
        assert_eq!((stats.actors, stats.sockets, stats.references), (0, 0, 0));
    });
}

#[test]
fn combined_grants_reject_foreign_runtime_and_exited_process_before_mutation() {
    fixture(|s, r, i, p, q| {
        let set = grants(i, [1000, 2000], [53, 80]);
        let mut foreign = runtime(100_000);
        assert_eq!(
            s.authorize_policies(&mut foreign, p, set),
            Err(Errno::Permission)
        );
        assert_eq!(s.stats().actors, 0);
        r.exit(p, Exit::Code(0)).unwrap();
        assert_eq!(s.authorize_policies(r, p, set), Err(Errno::Permission));
        assert_eq!(s.stats().actors, 0);
        s.authorize_policies(r, q, set).unwrap();
        let a = s.open_udp(q, req(1000, 53)).unwrap();
        let b = s.open_tcp(q, tcp(2000, None)).unwrap();
        s.close(a);
        s.close(b);
    });
}

#[test]
fn authenticated_time_grant_keeps_dns_bounds_and_existing_udp_authority() {
    fixture(|s, r, i, p, q| {
        // Existing explicit UDP authority includes 2002. Introducing a new grant
        // class must not silently revoke an already authorized transport.
        s.authorize(
            r,
            p,
            Policy::udp(i, [55000; 2], Ipv4::LOOPBACK, 32, [2002; 2], [true; 2]).unwrap(),
        )
        .unwrap();
        let old = s.open_udp(p, req(55000, 2002));
        assert!(old.is_ok(), "existing explicit UDP/2002 authority survives");
        s.close(old.unwrap());
        let dns = Policy::udp(i, [53000; 2], Ipv4::LOOPBACK, 32, [53; 2], [true; 2]).unwrap();
        let time = Policy::udp_time(i, [55000; 2], Ipv4::LOOPBACK, 32, [true, false]).unwrap();
        s.authorize_policies(r, q, PolicySet::pair(dns, time).unwrap())
            .unwrap();
        let mut allowed = req(55000, 2002);
        allowed.write = false;
        let opened = s.open_udp(q, allowed);
        assert!(
            opened.is_ok(),
            "dedicated authenticated-time UDP grant must remain usable"
        );
        let id = opened.unwrap();
        assert_eq!(s.send(id, b"not writable"), Err(Errno::Permission));
        s.close(id);
        for request in [
            req(53000, 2002),
            req(55000, 53),
            req(55000, 2001),
            req(55000, 2003),
            req(55000, 2002),
        ] {
            assert_eq!(s.open_udp(q, request), Err(Errno::Permission));
        }
        let mut foreign = allowed;
        foreign.peer.ipv4 = [127, 0, 0, 2];
        assert_eq!(s.open_udp(q, foreign), Err(Errno::Permission));
        let id = s.open_udp(q, req(53000, 53)).unwrap();
        s.close(id);
        s.forget(p);
        s.forget(q);
        assert_eq!(
            (s.stats().actors, s.stats().sockets, s.stats().references),
            (0, 0, 0)
        );
    });
}

#[test]
fn authenticated_time_udp_policy_rejects_dns_and_adjacent_ports() {
    fixture(|s, r, interface, process, _| {
        let time =
            Policy::udp_time(interface, [55000; 2], Ipv4::LOOPBACK, 32, [true, false]).unwrap();
        s.authorize(r, process, time).unwrap();
        let mut allowed = req(55000, 2002);
        allowed.write = false;
        let opened = s.open_udp(process, allowed);
        assert!(opened.is_ok(), "pinned time port remains allowed");
        s.close(opened.unwrap());
        for peer_port in [53, 2001, 2003] {
            let mut request = req(55000, peer_port);
            request.write = false;
            assert_eq!(
                s.open_udp(process, request),
                Err(Errno::Permission),
                "authenticated-time grant must exclude DNS and adjacent UDP ports"
            );
        }
        s.forget(process);
        assert_eq!(
            (s.stats().actors, s.stats().sockets, s.stats().references),
            (0, 0, 0)
        );
    });
}
