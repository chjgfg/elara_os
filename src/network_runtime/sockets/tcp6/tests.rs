use super::*;
#[path = "ethernet_tests.rs"]
mod ethernet_tests;
use crate::network::Ipv6;
use crate::network_runtime::sockets::PolicySet;
use crate::user_runtime::{Pid, SocketAddress6, Tcp6Open};

struct Actual<'s, 'p> {
    service: &'s mut Service<'p>,
    fixture: Vec<u8>,
}
impl DeviceIo for Actual<'_, '_> {
    fn sockets(&mut self) -> Option<&mut dyn SocketServices> {
        Some(self.service)
    }
    fn read(&mut self, object: u64, out: &mut [u8]) -> IoResult {
        assert_eq!(object, u64::MAX);
        assert_eq!(out.len(), self.fixture.len());
        out.copy_from_slice(&self.fixture);
        IoResult::Complete(out.len())
    }
    fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
        IoResult::Failed {
            completed: 0,
            error: Errno::BadHandle,
        }
    }
}
fn put(r: &mut TestRuntime, io: &mut Actual<'_, '_>, fixture: u64, at: u64, bytes: &[u8]) {
    // Trusted test input enters through the original file-read/usercopy API.
    // Every socket operation below uses the actual Service, never a mock.
    io.fixture = bytes.to_vec();
    assert_eq!(
        r.syscall(
            Call {
                number: 0,
                args: [fixture, at, bytes.len() as u64]
            },
            io
        ),
        SysResult::Return(bytes.len() as i64)
    );
}
fn abi(
    r: &mut TestRuntime,
    io: &mut Actual<'_, '_>,
    fixture: u64,
    op: u64,
    words: [u64; 8],
) -> SysResult {
    let mut bytes = [0; 64];
    for (at, word) in words.into_iter().enumerate() {
        bytes[at * 8..at * 8 + 8].copy_from_slice(&word.to_le_bytes());
    }
    put(r, io, fixture, crate::user_runtime::STACK_BASE, &bytes);
    r.syscall(
        Call {
            number: 49,
            args: [op, crate::user_runtime::STACK_BASE, 64],
        },
        io,
    )
}

#[test]
fn tcp6_syscall49_actual_service_partial_stream_eof_dup_and_exit_reclaims_all() {
    use crate::user_runtime::STACK_BASE;
    super::listener_tests::with_service(|s, r, i, p, _| {
        s.authorize(r, p, grant(i, [80, 53000], [80, 53000]))
            .unwrap();
        assert_eq!(r.dispatch().unwrap().unwrap().pid, p);
        let owner = r.io_owner(p).unwrap();
        let fixture = r.grant(p, u64::MAX, true, false).unwrap();
        let mut io = Actual {
            service: s,
            fixture: Vec::new(),
        };
        let passive = abi(r, &mut io, fixture, 0, [7, 80, 0, 0, 3, 0, 0, 0]).abi();
        assert!(passive > 0);
        let passive = passive as u64;
        let active = abi(r, &mut io, fixture, 0, [6, 53000, 0, 1, 3, 0, 80, 0]).abi();
        assert!(active > 0);
        let active = active as u64;
        for now in (0..100).step_by(10) {
            relay(io.service, r, owner, i, now, false);
        }
        let address = STACK_BASE + 256;
        let payload: Vec<u8> = (0..256).map(|n| n as u8 ^ 0x5a).collect();
        put(r, &mut io, fixture, address, &payload);
        assert_eq!(
            abi(
                r,
                &mut io,
                fixture,
                1,
                [active, address, 256, 0, 0, 0, 0, 0]
            ),
            SysResult::Return(128)
        );
        assert_eq!(
            abi(
                r,
                &mut io,
                fixture,
                1,
                [active, address + 128, 128, 0, 0, 0, 0, 0]
            ),
            SysResult::Error(Errno::Again)
        );
        for now in (100..200).step_by(10) {
            relay(io.service, r, owner, i, now, false);
        }
        assert_eq!(
            abi(
                r,
                &mut io,
                fixture,
                2,
                [passive, address, 13, 0, 0, 0, 0, 0]
            ),
            SysResult::Return(13)
        );
        assert_eq!(
            abi(
                r,
                &mut io,
                fixture,
                2,
                [passive, address + 13, 115, 0, 0, 0, 0, 0]
            ),
            SysResult::Return(115)
        );
        let mut out = [0; 128];
        r.read_user(p, address, &mut out).unwrap();
        assert_eq!(out.as_slice(), &payload[..128]);
        assert_eq!(
            abi(
                r,
                &mut io,
                fixture,
                1,
                [active, address + 128, 128, 0, 0, 0, 0, 0]
            ),
            SysResult::Return(128)
        );
        assert_eq!(
            abi(r, &mut io, fixture, 3, [active, 0, 0, 0, 0, 0, 0, 0]),
            SysResult::Return(0)
        );
        for now in (200..300).step_by(10) {
            relay(io.service, r, owner, i, now, false);
        }
        assert_eq!(
            abi(
                r,
                &mut io,
                fixture,
                2,
                [passive, address, 128, 0, 0, 0, 0, 0]
            ),
            SysResult::Return(128)
        );
        r.read_user(p, address, &mut out).unwrap();
        assert_eq!(out.as_slice(), &payload[128..]);
        assert_eq!(
            abi(
                r,
                &mut io,
                fixture,
                2,
                [passive, address, 128, 0, 0, 0, 0, 0]
            ),
            SysResult::Return(0)
        );
        put(r, &mut io, fixture, address, b"reply6");
        assert_eq!(
            abi(r, &mut io, fixture, 1, [passive, address, 6, 0, 0, 0, 0, 0]),
            SysResult::Return(6)
        );
        assert_eq!(
            abi(r, &mut io, fixture, 3, [passive, 0, 0, 0, 0, 0, 0, 0]),
            SysResult::Return(0)
        );
        for now in (300..400).step_by(10) {
            relay(io.service, r, owner, i, now, false);
        }
        assert_eq!(
            abi(r, &mut io, fixture, 2, [active, address, 6, 0, 0, 0, 0, 0]),
            SysResult::Return(6)
        );
        let mut reply = [0; 6];
        r.read_user(p, address, &mut reply).unwrap();
        assert_eq!(&reply, b"reply6");
        assert_eq!(
            abi(r, &mut io, fixture, 2, [active, address, 6, 0, 0, 0, 0, 0]),
            SysResult::Return(0)
        );
        for (handle, state) in [(active, 1), (passive, 2)] {
            assert_eq!(
                abi(r, &mut io, fixture, 5, [handle, 0, 0, 0, 0, 0, 0, 0]),
                SysResult::Return(state)
            );
        }
        let duplicate = r
            .syscall(
                Call {
                    number: 16,
                    args: [active, 0, 0],
                },
                &mut io,
            )
            .abi();
        assert!(duplicate > 0);
        assert_eq!(io.service.stats().references, 3);
        assert_eq!(
            r.syscall(
                Call {
                    number: 8,
                    args: [active, 0, 0]
                },
                &mut io
            ),
            SysResult::Return(0)
        );
        assert_eq!(io.service.stats().references, 2);
        assert_eq!(r.stats().physical.pinned, 0);
        r.exit(p, Exit::Code(0)).unwrap();
        r.dispatch().unwrap();
        r.flush_io(&mut io).unwrap();
        let stats = io.service.stats();
        assert_eq!((stats.actors, stats.sockets, stats.references), (0, 0, 0));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}

#[test]
fn listener6_syscall49_actual_service_accepts_two_streams_and_exit_reclaims_original_pool() {
    use crate::user_runtime::STACK_BASE;
    super::listener_tests::with_service(|s, r, i, p, _| {
        s.authorize(r, p, grant(i, [80, 53001], [80, 53001]))
            .unwrap();
        assert_eq!(r.dispatch().unwrap().unwrap().pid, p);
        let owner = r.io_owner(p).unwrap();
        let fixture = r.grant(p, u64::MAX, true, false).unwrap();
        let mut io = Actual {
            service: s,
            fixture: Vec::new(),
        };
        let listener = abi(r, &mut io, fixture, 0, [8, 80, 0, 0, 3, 0, 2, 0]).abi();
        assert!(listener > 0);
        let listener = listener as u64;
        let clients: [u64; 2] = core::array::from_fn(|at| {
            let result = abi(
                r,
                &mut io,
                fixture,
                0,
                [6, 53000 + at as u64, 0, 1, 3, 0, 80, 0],
            );
            assert!(result.abi() > 0);
            result.abi() as u64
        });
        assert_eq!(
            abi(r, &mut io, fixture, 4, [listener, 0, 3, 0, 0, 0, 0, 0]),
            SysResult::Error(Errno::Invalid)
        );
        for now in (0..100).step_by(10) {
            relay(io.service, r, owner, i, now, false);
        }
        let streams: [u64; 2] = core::array::from_fn(|at| {
            let ptr = STACK_BASE + 256;
            let result = abi(r, &mut io, fixture, 6, [listener, ptr, 3, 0, 0, 0, 0, 0]);
            assert!(result.abi() > 0);
            let mut bytes = [0; 20];
            r.read_user(p, ptr, &mut bytes).unwrap();
            assert_eq!(&bytes[..16], &Ipv6::LOOPBACK.0);
            assert_eq!(
                u16::from_le_bytes([bytes[16], bytes[17]]),
                53000 + at as u16
            );
            assert_eq!(&bytes[18..], &[0, 0]);
            result.abi() as u64
        });
        assert_eq!(io.service.stats().references, 5);
        assert_eq!(
            r.syscall(
                Call {
                    number: 8,
                    args: [listener, 0, 0]
                },
                &mut io
            ),
            SysResult::Return(0)
        );
        for (at, client) in clients.into_iter().enumerate() {
            put(
                r,
                &mut io,
                fixture,
                STACK_BASE + 256,
                &[at as u8, 0, 0xff, 0x5a],
            );
            assert_eq!(
                abi(
                    r,
                    &mut io,
                    fixture,
                    1,
                    [client, STACK_BASE + 256, 4, 0, 0, 0, 0, 0]
                ),
                SysResult::Return(4)
            );
        }
        for now in (100..200).step_by(10) {
            relay(io.service, r, owner, i, now, false);
        }
        for (at, stream) in streams.into_iter().enumerate() {
            assert_eq!(
                abi(
                    r,
                    &mut io,
                    fixture,
                    2,
                    [stream, STACK_BASE + 256, 4, 0, 0, 0, 0, 0]
                ),
                SysResult::Return(4)
            );
            let mut bytes = [0; 4];
            r.read_user(p, STACK_BASE + 256, &mut bytes).unwrap();
            assert_eq!(bytes, [at as u8, 0, 0xff, 0x5a]);
        }
        assert_eq!(r.stats().physical.pinned, 0);
        r.exit(p, Exit::Code(0)).unwrap();
        r.dispatch().unwrap();
        r.flush_io(&mut io).unwrap();
        let stats = io.service.stats();
        assert_eq!((stats.actors, stats.sockets, stats.references), (0, 0, 0));
    });
}

fn request(local_port: u16, peer: Option<u16>) -> Tcp6Open {
    Tcp6Open {
        local_port,
        peer: peer.map(|port| SocketAddress6 {
            ipv6: Ipv6::LOOPBACK.0,
            port,
        }),
        read: true,
        write: true,
    }
}
fn grant(interface: InterfaceId, local: [u16; 2], peer: [u16; 2]) -> Policy {
    Policy::tcp6(interface, local, Ipv6::LOOPBACK, 128, peer, [true; 2]).unwrap()
}
pub(super) fn relay(
    s: &mut Service<'_>,
    r: &mut TestRuntime,
    owner: IoOwner,
    interface: InterfaceId,
    now: u64,
    core_only: bool,
) {
    s.advance(now).unwrap();
    if core_only {
        s.poll_tcp_core_for_test(4).unwrap();
    } else {
        s.poll_tcp(4).unwrap();
    }
    let mut budget = Budget::new(65536, 65536, 64);
    for _ in 0..4 {
        let mut bytes = Vec::new();
        match s.transmit(r, owner, interface, &mut budget, |frame| {
            bytes.extend_from_slice(frame);
            TransmitStatus::<()>::Accepted
        }) {
            Ok(Transmit::Accepted { .. }) => {}
            Err(OpenError::Network(Error::WouldBlock)) => break,
            other => panic!("original TCP6 worker {other:?}"),
        }
        assert_eq!((bytes[0] >> 4, bytes[6]), (6, 6));
        assert!(matches!(
            s.ingest(r, owner, interface, &bytes, &mut budget),
            Ok(Ingest::Processed {
                result: Ok(crate::network::Receive::Tcp),
                ..
            })
        ));
    }
}
fn pair(
    s: &mut Service<'_>,
    r: &mut TestRuntime,
    i: InterfaceId,
    server: Pid,
    client: Pid,
    remote: [u16; 2],
) -> [u64; 2] {
    s.authorize(r, server, grant(i, [80; 2], remote)).unwrap();
    s.authorize(r, client, grant(i, [53000, 53001], [80; 2]))
        .unwrap();
    [
        s.open_tcp6(server, request(80, None)).unwrap(),
        s.open_tcp6(client, request(53000, Some(80))).unwrap(),
    ]
}

#[test]
fn tcp6_policy_validates_canonical_prefix_ports_rights_and_default_deny() {
    let mut r = runtime(100000);
    let p = spawn(&mut r, 100000);
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut s = Service::new(n).unwrap();
    for (local, prefix, peer, rights) in [
        ([0, 1], 128, [80; 2], [true; 2]),
        ([2, 1], 128, [80; 2], [true; 2]),
        ([1000; 2], 129, [80; 2], [true; 2]),
        ([1000; 2], 127, [80; 2], [true; 2]),
        ([1000; 2], 128, [0, 80], [true; 2]),
        ([1000; 2], 128, [81, 80], [true; 2]),
        ([1000; 2], 128, [80; 2], [false; 2]),
    ] {
        assert_eq!(
            Policy::tcp6(i, local, Ipv6::LOOPBACK, prefix, peer, rights),
            Err(Errno::Invalid)
        );
    }
    assert_eq!(
        s.open_tcp6(p.pid, request(1000, Some(80))),
        Err(Errno::Permission)
    );
    s.authorize(&mut r, p.pid, grant(i, [1000; 2], [80; 2]))
        .unwrap();
    for bad in [
        request(999, Some(80)),
        request(1001, Some(80)),
        request(1000, Some(79)),
        request(1000, Some(81)),
    ] {
        assert_eq!(s.open_tcp6(p.pid, bad), Err(Errno::Permission));
    }
    for address in [[0; 16], [0xff; 16], [2; 16]] {
        let mut bad = request(1000, Some(80));
        bad.peer.as_mut().unwrap().ipv6 = address;
        assert_eq!(s.open_tcp6(p.pid, bad), Err(Errno::Permission));
    }
    let mut bad = request(1000, Some(80));
    bad.read = false;
    bad.write = false;
    assert_eq!(s.open_tcp6(p.pid, bad), Err(Errno::Permission));
    assert_eq!(
        s.open_tcp6(p.pid, request(1000, Some(80))),
        Err(Errno::NotImplemented)
    );
    assert_eq!(s.stats().sockets, 0);
}

#[test]
fn tcp6_grants_reject_unicast_prefix_and_direction_violations_independently() {
    let mut r = runtime(100000);
    let p = spawn(&mut r, 100000).pid;
    let q = spawn(&mut r, 100000).pid;
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut s = Service::new(n).unwrap();
    s.authorize(
        &mut r,
        p,
        Policy::tcp6(i, [1000; 2], Ipv6::UNSPECIFIED, 0, [80; 2], [true, false]).unwrap(),
    )
    .unwrap();
    assert_eq!(
        s.open_tcp6(p, request(1000, Some(80))),
        Err(Errno::Permission)
    );
    let mut allowed = request(1000, Some(80));
    allowed.write = false;
    assert_eq!(s.open_tcp6(p, allowed), Err(Errno::NotImplemented));
    for address in [
        Ipv6::UNSPECIFIED.0,
        Ipv6::ALL_NODES.0,
        [0xff; 16],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1],
    ] {
        let mut bad = allowed;
        bad.peer.as_mut().unwrap().ipv6 = address;
        assert_eq!(s.open_tcp6(p, bad), Err(Errno::Permission));
    }
    let prefix = Ipv6([
        0x20, 1, 0xd, 0xb8, 0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    s.authorize(
        &mut r,
        q,
        Policy::tcp6(i, [1000; 2], prefix, 64, [80; 2], [false, true]).unwrap(),
    )
    .unwrap();
    let mut denied = request(1000, Some(80));
    denied.peer.as_mut().unwrap().ipv6 = prefix.0;
    denied.peer.as_mut().unwrap().ipv6[15] = 2;
    assert_eq!(s.open_tcp6(q, denied), Err(Errno::Permission));
    denied.read = false;
    assert_eq!(s.open_tcp6(q, denied), Err(Errno::NotImplemented));
    denied.peer.as_mut().unwrap().ipv6[7] ^= 1;
    assert_eq!(s.open_tcp6(q, denied), Err(Errno::Permission));
    assert_eq!(s.stats().sockets, 0);
}

#[test]
fn tcp6_four_protocol_grants_keep_every_order_and_bound_without_extra_pools() {
    for order in [
        [0, 1, 2, 3],
        [0, 1, 3, 2],
        [0, 2, 1, 3],
        [0, 2, 3, 1],
        [0, 3, 1, 2],
        [0, 3, 2, 1],
        [1, 0, 2, 3],
        [1, 0, 3, 2],
        [1, 2, 0, 3],
        [1, 2, 3, 0],
        [1, 3, 0, 2],
        [1, 3, 2, 0],
        [2, 0, 1, 3],
        [2, 0, 3, 1],
        [2, 1, 0, 3],
        [2, 1, 3, 0],
        [2, 3, 0, 1],
        [2, 3, 1, 0],
        [3, 0, 1, 2],
        [3, 0, 2, 1],
        [3, 1, 0, 2],
        [3, 1, 2, 0],
        [3, 2, 0, 1],
        [3, 2, 1, 0],
    ] {
        super::listener_tests::with_service(|s, r, i, p, _| {
            let policies = [
                Policy::udp(i, [1000; 2], Ipv4::LOOPBACK, 32, [2000; 2], [true; 2]).unwrap(),
                Policy::tcp(i, [1001; 2], Ipv4::LOOPBACK, 32, [2001; 2], [true; 2]).unwrap(),
                Policy::udp6(i, [1002; 2], Ipv6::LOOPBACK, 128, [2002; 2], [true; 2]).unwrap(),
                grant(i, [1003; 2], [2003; 2]),
            ];
            let [a, b, c, d] = order.map(|index| policies[index]);
            for duplicate in [a, b, c] {
                assert_eq!(
                    PolicySet::quadruple(a, b, c, duplicate),
                    Err(Errno::Invalid)
                );
            }
            s.authorize_policies(r, p, PolicySet::quadruple(a, b, c, d).unwrap())
                .unwrap();
            for wrong in [request(1000, Some(2003)), request(1003, Some(2000))] {
                assert_eq!(s.open_tcp6(p, wrong), Err(Errno::Permission));
            }
            let one = s.open_udp(p, req(1000, 2000)).unwrap();
            let two = s
                .open_tcp(
                    p,
                    TcpOpen {
                        local_port: 1001,
                        peer: Some(SocketAddress {
                            ipv4: Ipv4::LOOPBACK.0,
                            port: 2001,
                        }),
                        read: true,
                        write: true,
                    },
                )
                .unwrap();
            let three = s.open_udp6(
                p,
                crate::user_runtime::Udp6Open {
                    local_port: 1002,
                    peer: SocketAddress6 {
                        ipv6: Ipv6::LOOPBACK.0,
                        port: 2002,
                    },
                    read: true,
                    write: true,
                },
            );
            assert!(three.is_ok());
            let three = three.unwrap();
            let four = s.open_tcp6(p, request(1003, Some(2003))).unwrap();
            assert_eq!((s.stats().sockets, s.stats().references), (4, 4));
            for object in [one, two, three, four] {
                SocketServices::close(s, object);
            }
            assert_eq!((s.stats().sockets, s.stats().references), (0, 0));
        });
    }
}

#[test]
fn tcp6_single_grants_never_authorize_another_transport_or_family() {
    super::listener_tests::with_service(|s, r, i, p, q| {
        s.authorize(
            r,
            p,
            Policy::udp6(i, [1000; 2], Ipv6::LOOPBACK, 128, [80; 2], [true; 2]).unwrap(),
        )
        .unwrap();
        assert_eq!(
            s.open_tcp6(p, request(1000, Some(80))),
            Err(Errno::Permission)
        );
        assert_eq!(s.open_tcp6(p, request(1000, None)), Err(Errno::Permission));
        s.authorize(r, q, grant(i, [1000; 2], [80; 2])).unwrap();
        assert_eq!(s.open_udp(q, req(1000, 80)), Err(Errno::Permission));
        assert_eq!(
            s.open_udp6(
                q,
                crate::user_runtime::Udp6Open {
                    local_port: 1000,
                    peer: SocketAddress6 {
                        ipv6: Ipv6::LOOPBACK.0,
                        port: 80
                    },
                    read: true,
                    write: true
                }
            ),
            Err(Errno::Permission)
        );
        assert_eq!(
            s.open_tcp(
                q,
                TcpOpen {
                    local_port: 1000,
                    peer: None,
                    read: true,
                    write: true
                }
            ),
            Err(Errno::Permission)
        );
        let object = s.open_tcp6(q, request(1000, None)).unwrap();
        SocketServices::close(s, object);
    });
}

#[test]
fn tcp6_real_original_service_streams_partial_reads_eof_fin_and_rearm() {
    super::listener_tests::with_service(|s, r, i, server, client| {
        let [passive, active] = pair(s, r, i, server, client, [53000, 53001]);
        assert_eq!(s.send(active, b"wait"), Err(Errno::Again));
        let owner = r.io_owner(client).unwrap();
        for now in (0..100).step_by(10) {
            relay(s, r, owner, i, now, false);
        }
        assert_eq!(s.send(active, b"real TCP6\0stream"), Ok(16));
        s.close_write(active).unwrap();
        assert_eq!(
            s.quiescence(active),
            Ok(crate::user_runtime::TcpQuiescence::Pending)
        );
        for now in (100..200).step_by(10) {
            relay(s, r, owner, i, now, false);
        }
        let mut bytes = [0; 32];
        assert_eq!(s.receive(passive, &mut bytes[..5]), Ok(5));
        assert_eq!(&bytes[..5], b"real ");
        assert_eq!(s.receive(passive, &mut bytes[5..]), Ok(11));
        assert_eq!(&bytes[..16], b"real TCP6\0stream");
        assert_eq!(s.receive(passive, &mut bytes), Ok(0));
        assert_eq!(s.send(passive, b"reply6"), Ok(6));
        s.close_write(passive).unwrap();
        for now in (200..300).step_by(10) {
            relay(s, r, owner, i, now, false);
        }
        assert_eq!(s.receive(active, &mut bytes), Ok(6));
        assert_eq!(&bytes[..6], b"reply6");
        assert_eq!(s.receive(active, &mut bytes), Ok(0));
        assert_eq!(
            s.quiescence(active),
            Ok(crate::user_runtime::TcpQuiescence::FinAcknowledged)
        );
        assert_eq!(
            s.quiescence(passive),
            Ok(crate::user_runtime::TcpQuiescence::ClosedUnconfirmed)
        );
        s.retain(passive).unwrap();
        assert_eq!(
            s.retire(passive),
            Ok(Retirement::Retained { references: 1 })
        );
        SocketServices::close(s, passive);
        SocketServices::close(s, active);
        assert_eq!(s.send(active, b"stale"), Err(Errno::BadHandle));
        assert_eq!(
            s.open_tcp6(client, request(53000, Some(80))),
            Err(Errno::Invalid)
        );
        let next = s.open_tcp6(server, request(80, None)).unwrap();
        assert_ne!(next, passive);
        SocketServices::close(s, next);
        assert_eq!((s.stats().sockets, s.stats().references), (0, 0));
    });
}

fn denied_peer(core_only: bool) {
    super::listener_tests::with_service(|s, r, i, server, client| {
        let [passive, active] = pair(s, r, i, server, client, [53001; 2]);
        s.retain(passive).unwrap();
        let owner = r.io_owner(client).unwrap();
        for now in (0..100).step_by(10) {
            relay(s, r, owner, i, now, core_only);
        }
        if !core_only {
            // Observe background denial before any synchronous operation can
            // perform its own peer check. The old channel must already be free.
            let probe = s.open_tcp6(server, request(80, None));
            assert!(probe.is_ok());
            SocketServices::close(s, probe.unwrap());
        }
        assert_eq!(s.send(passive, b"forbidden"), Err(Errno::Permission));
        assert_eq!(s.receive(passive, &mut [0; 16]), Err(Errno::Permission));
        assert_eq!(s.close_write(passive), Err(Errno::Permission));
        assert_eq!(s.quiescence(passive), Err(Errno::Permission));
        assert_eq!((s.stats().sockets, s.stats().references), (2, 3));
        assert_eq!(
            s.retire(passive),
            Ok(Retirement::Retained { references: 1 })
        );
        SocketServices::close(s, passive);
        SocketServices::close(s, active);
        assert_eq!((s.stats().sockets, s.stats().references), (0, 0));
    });
}
#[test]
fn tcp6_poll_rejects_unauthorized_passive_peer_and_keeps_reference_tombstone() {
    denied_peer(false);
}
#[test]
fn tcp6_synchronous_io_checks_passive_peer_before_background_authorization() {
    denied_peer(true);
}

#[test]
fn tcp6_and_tcp4_exhaust_original_four_channels_without_consuming_failed_open() {
    super::listener_tests::with_service(|s, r, i, p, _| {
        s.authorize_policies(
            r,
            p,
            PolicySet::pair(
                Policy::tcp(i, [1000, 1004], Ipv4::LOOPBACK, 32, [80; 2], [true; 2]).unwrap(),
                grant(i, [1000, 1004], [80; 2]),
            )
            .unwrap(),
        )
        .unwrap();
        let mut objects = [0; 4];
        for (at, object) in objects.iter_mut().enumerate() {
            *object = if at % 2 == 0 {
                s.open_tcp6(p, request(1000 + at as u16, Some(80)))
            } else {
                s.open_tcp(
                    p,
                    TcpOpen {
                        local_port: 1000 + at as u16,
                        peer: Some(SocketAddress {
                            ipv4: Ipv4::LOOPBACK.0,
                            port: 80,
                        }),
                        read: true,
                        write: true,
                    },
                )
            }
            .unwrap();
        }
        assert_eq!(
            s.open_tcp6(p, request(1004, Some(80))),
            Err(Errno::TooManyFiles)
        );
        assert_eq!((s.stats().sockets, s.stats().references), (4, 4));
        SocketServices::close(s, objects[0]);
        let next = s.open_tcp6(p, request(1004, Some(80))).unwrap();
        assert_ne!(next, objects[0]);
        for object in [next, objects[1], objects[2], objects[3]] {
            SocketServices::close(s, object);
        }
        assert_eq!(s.stats().sockets, 0);
    });
}
