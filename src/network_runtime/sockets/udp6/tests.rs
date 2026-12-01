use super::*;
use crate::network::{AddressState6, Ipv6, Ipv6Config, UDP6_BYTES};
use crate::network_runtime::sockets::PolicySet;
use crate::user_runtime::{SocketAddress6, Udp6Open};
use core::matches;

#[test]
fn udp6_syscall49_uses_actual_service_network_bidirectional_datagrams_and_exit_cleanup() {
    use crate::user_runtime::STACK_BASE;
    struct Actual {
        service: Service<'static>,
        fixture: Vec<u8>,
    }
    impl DeviceIo for Actual {
        fn sockets(&mut self) -> Option<&mut dyn SocketServices> {
            Some(&mut self.service)
        }
        fn read(&mut self, object: u64, out: &mut [u8]) -> IoResult {
            // Trusted test input uses the original read/usercopy API because no
            // public raw Runtime-memory writer exists. Network I/O is never mocked.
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
    fn put(r: &mut TestRuntime, io: &mut Actual, fixture: u64, at: u64, bytes: &[u8]) {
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
        io: &mut Actual,
        fixture: u64,
        op: u64,
        words: [u64; 8],
    ) -> SysResult {
        let mut bytes = [0; 64];
        for (at, word) in words.into_iter().enumerate() {
            bytes[at * 8..at * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        put(r, io, fixture, STACK_BASE, &bytes);
        r.syscall(
            Call {
                number: 49,
                args: [op, STACK_BASE, 64],
            },
            io,
        )
    }
    fn wire(r: &mut TestRuntime, io: &mut Actual, owner: IoOwner, i: InterfaceId) {
        let mut frame = Vec::new();
        let mut budget = Budget::new(10_000, 10_000, 4);
        assert!(matches!(
            io.service.transmit(r, owner, i, &mut budget, |bytes| {
                frame.extend_from_slice(bytes);
                TransmitStatus::<()>::Accepted
            }),
            Ok(Transmit::Accepted { .. })
        ));
        assert_eq!((frame[0] >> 4, frame[6]), (6, 17));
        assert!(matches!(
            io.service.ingest(r, owner, i, &frame, &mut budget),
            Ok(Ingest::Processed {
                result: Ok(crate::network::Receive::Udp),
                ..
            })
        ));
    }
    let mut r = runtime(1_000_000);
    let p = spawn(&mut r, 1_000_000);
    r.dispatch().unwrap();
    let owner = r.io_owner(p.pid).unwrap();
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut io = Actual {
        service: Service::new(n).unwrap(),
        fixture: Vec::new(),
    };
    io.service
        .authorize(&mut r, p.pid, grant(i, [1000, 2000]))
        .unwrap();
    let fixture = r.grant(p.pid, u64::MAX, true, false).unwrap();
    let a = abi(&mut r, &mut io, fixture, 0, [5, 1000, 0, 1, 3, 0, 2000, 0]);
    assert!(a.abi() > 0);
    let a = a.abi() as u64;
    let b = abi(&mut r, &mut io, fixture, 0, [5, 2000, 0, 1, 3, 0, 1000, 0]);
    assert!(b.abi() > 0);
    let b = b.abi() as u64;
    assert_eq!(io.service.stats().sockets, 2);
    let ptr = STACK_BASE + 256;
    for (sender, receiver, data) in [
        (a, b, b"syscall IPv6".as_slice()),
        (b, a, b"return path".as_slice()),
        (a, b, b"".as_slice()),
    ] {
        put(&mut r, &mut io, fixture, ptr, data);
        assert_eq!(
            abi(
                &mut r,
                &mut io,
                fixture,
                1,
                [sender, ptr, data.len() as u64, 0, 0, 0, 0, 0]
            ),
            SysResult::Return(data.len() as i64)
        );
        wire(&mut r, &mut io, owner, i);
        if !data.is_empty() {
            assert_eq!(
                abi(
                    &mut r,
                    &mut io,
                    fixture,
                    2,
                    [receiver, ptr, 1, 0, 0, 0, 0, 0]
                ),
                SysResult::Error(Errno::TooBig)
            );
        }
        assert_eq!(
            abi(
                &mut r,
                &mut io,
                fixture,
                2,
                [receiver, ptr, data.len() as u64, 0, 0, 0, 0, 0]
            ),
            SysResult::Return(data.len() as i64)
        );
        let mut out = vec![0; data.len()];
        r.read_user(p.pid, ptr, &mut out).unwrap();
        assert_eq!(out, data);
        assert_eq!(
            abi(
                &mut r,
                &mut io,
                fixture,
                2,
                [receiver, ptr, 0, 0, 0, 0, 0, 0]
            ),
            SysResult::Error(Errno::Again)
        );
        assert_eq!(r.stats().physical.pinned, 0);
    }
    let dup = r
        .syscall(
            Call {
                number: 16,
                args: [a, 0, 0],
            },
            &mut io,
        )
        .abi();
    assert!(dup > 0);
    assert_eq!(io.service.stats().references, 3);
    assert_eq!(
        r.syscall(
            Call {
                number: 8,
                args: [a, 0, 0]
            },
            &mut io
        ),
        SysResult::Return(0)
    );
    assert_eq!(io.service.stats().references, 2);
    r.exit(p.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    r.flush_io(&mut io).unwrap();
    let stats = io.service.stats();
    assert_eq!((stats.actors, stats.sockets, stats.references), (0, 0, 0));
    assert_eq!(r.stats().physical.pinned, 0);
}

fn six(local: u16, peer: u16) -> Udp6Open {
    Udp6Open {
        local_port: local,
        peer: SocketAddress6 {
            ipv6: Ipv6::LOOPBACK.0,
            port: peer,
        },
        read: true,
        write: true,
    }
}
fn grant(i: InterfaceId, local: [u16; 2]) -> Policy {
    Policy::udp6(i, local, Ipv6::LOOPBACK, 128, [1, 65535], [true; 2]).unwrap()
}
fn address(last: u8) -> Ipv6 {
    Ipv6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
fn ethernet(n: &mut Network, last: u8) -> InterfaceId {
    let i = n
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, last]), Ipv4([10, 0, 0, last]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    n.configure_ipv6(i, Ipv6Config::new(address(last), 64, None).unwrap(), 0, 0)
        .unwrap();
    i
}
fn relay(
    s: &mut Service<'_>,
    r: &mut TestRuntime,
    owner: IoOwner,
    from: InterfaceId,
    to: InterfaceId,
) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    let mut b = Budget::new(100_000, 100_000, 32);
    for _ in 0..4 {
        let mut frame = Vec::new();
        match s.transmit(r, owner, from, &mut b, |bytes| {
            frame.extend_from_slice(bytes);
            TransmitStatus::<()>::Accepted
        }) {
            Ok(Transmit::Accepted { .. }) => {}
            Err(OpenError::Network(Error::WouldBlock)) => break,
            other => panic!("UDP6 handoff: {other:?}"),
        }
        assert!(matches!(
            s.ingest(r, owner, to, &frame, &mut b),
            Ok(Ingest::Processed { result: Ok(_), .. })
        ));
        frames.push(frame);
    }
    frames
}
#[test]
fn udp6_policy_rejects_invalid_bounds_and_every_unauthorized_tuple() {
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    for (local, remote, prefix, rights) in [
        ([0, 1], [1, 2], 128, [true; 2]),
        ([2, 1], [1, 2], 128, [true; 2]),
        ([1, 2], [0, 1], 128, [true; 2]),
        ([1, 2], [2, 1], 128, [true; 2]),
        ([1, 2], [1, 2], 129, [true; 2]),
        ([1, 2], [1, 2], 128, [false; 2]),
    ] {
        assert_eq!(
            Policy::udp6(i, local, Ipv6::LOOPBACK, prefix, remote, rights),
            Err(Errno::Invalid)
        );
    }
    assert_eq!(
        Policy::udp6(i, [1000; 2], address(1), 64, [2000; 2], [true; 2]),
        Err(Errno::Invalid)
    );
    let policy = Policy::udp6(i, [1000; 2], Ipv6::LOOPBACK, 128, [2000; 2], [true, false]).unwrap();
    let mut r = runtime(100_000);
    let p = spawn(&mut r, 100_000);
    let q = spawn(&mut r, 100_000);
    let mut s = Service::new(n).unwrap();
    s.authorize(&mut r, p.pid, policy).unwrap();
    let mut valid = six(1000, 2000);
    valid.write = false;
    let id = s.open_udp6(p.pid, valid).unwrap();
    assert_eq!(s.send(id, b"denied"), Err(Errno::Permission));
    s.close(id);
    let mut requests = [valid; 7];
    requests[0].local_port = 999;
    requests[1].peer.port = 2001;
    requests[2].peer.ipv6 = address(2).0;
    requests[3].write = true;
    requests[4].read = false;
    requests[5].peer.ipv6 = Ipv6::UNSPECIFIED.0;
    requests[6].peer.ipv6 = Ipv6::ALL_NODES.0;
    for request in requests {
        assert_eq!(s.open_udp6(p.pid, request), Err(Errno::Permission));
    }
    let broad = Policy::udp6(i, [1000; 2], Ipv6::UNSPECIFIED, 0, [2000; 2], [false, true]).unwrap();
    s.authorize(&mut r, q.pid, broad).unwrap();
    for ip in [
        Ipv6::UNSPECIFIED,
        Ipv6::ALL_NODES,
        Ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 127, 0, 0, 1]),
    ] {
        let mut request = six(1000, 2000);
        request.read = false;
        request.peer.ipv6 = ip.0;
        assert_eq!(s.open_udp6(q.pid, request), Err(Errno::Permission));
    }
    assert_eq!(s.open_udp6(q.pid, six(1000, 2000)), Err(Errno::Permission));
    let mut write_only = six(1000, 2000);
    write_only.read = false;
    let id = s.open_udp6(q.pid, write_only).unwrap();
    assert_eq!(s.receive(id, &mut []), Err(Errno::Permission));
    s.close(id);
}
#[test]
fn udp6_requires_separate_family_grants_and_triples_never_merge_bounds() {
    let mut r = runtime(100_000);
    let p = spawn(&mut r, 100_000);
    let q = spawn(&mut r, 100_000);
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut s = Service::new(n).unwrap();
    let four = policy(i, [1000; 2], [true; 2]);
    let six = grant(i, [2000; 2]);
    let tcp = Policy::tcp(i, [3000; 2], Ipv4::LOOPBACK, 32, [80; 2], [true; 2]).unwrap();
    assert_eq!(
        s.open_udp6(p.pid, self::six(2000, 53)),
        Err(Errno::Permission)
    );
    assert_eq!(PolicySet::triple(four, six, six), Err(Errno::Invalid));
    s.authorize(&mut r, p.pid, four).unwrap();
    assert_eq!(
        s.open_udp6(p.pid, self::six(2000, 53)),
        Err(Errno::Permission)
    );
    let set = PolicySet::triple(six, tcp, four).unwrap();
    s.authorize_policies(&mut r, q.pid, set).unwrap();
    assert_eq!(
        s.open_udp6(q.pid, self::six(1000, 53)),
        Err(Errno::Permission)
    );
    assert_eq!(s.open_udp(q.pid, req(2000, 53)), Err(Errno::Permission));
    let a = s.open_udp6(q.pid, self::six(2000, 53));
    assert!(a.is_ok());
    let a = a.unwrap();
    let b = s.open_udp(q.pid, req(1000, 53)).unwrap();
    assert_eq!(
        s.open_tcp(
            q.pid,
            TcpOpen {
                local_port: 3000,
                peer: Some(req(1, 80).peer),
                read: true,
                write: true
            }
        ),
        Err(Errno::NotImplemented)
    );
    s.close(a);
    s.close(b);
}
#[test]
fn udp6_real_connected_receive_filters_peer_keeps_short_buffer_and_zero_message() {
    let mut r = runtime(1_000_000);
    let p = spawn(&mut r, 1_000_000);
    let owner = r.io_owner(p.pid).unwrap();
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut io = Io(Service::new(n).unwrap());
    io.0.authorize_policies(
        &mut r,
        p.pid,
        PolicySet::pair(grant(i, [1000, 3000]), policy(i, [1000, 3000], [true; 2])).unwrap(),
    )
    .unwrap();
    let a = io.0.open_udp6(p.pid, six(1000, 2000)).unwrap();
    let b = io.0.open_udp6(p.pid, six(2000, 1000)).unwrap();
    let stranger = io.0.open_udp6(p.pid, six(3000, 2000)).unwrap();
    let four = io.0.open_udp(p.pid, req(2000, 1000)).unwrap();
    assert_eq!(io.0.send(stranger, b"foreign"), Ok(7));
    assert_eq!(io.0.send(a, b"valid"), Ok(5));
    assert_eq!(pump(&mut io, &mut r, owner, i).len(), 2);
    assert_eq!(io.0.receive(b, &mut [0; 2]), Err(Errno::TooBig));
    assert_eq!(io.0.stats().filtered_datagrams, 1);
    assert_eq!(io.0.receive(four, &mut [0; 8]), Err(Errno::Again));
    let mut out = [0; 5];
    assert_eq!(io.0.receive(b, &mut out), Ok(5));
    assert_eq!(&out, b"valid");
    assert_eq!(io.0.send(a, &[]), Ok(0));
    assert_eq!(pump(&mut io, &mut r, owner, i).len(), 1);
    assert_eq!(io.0.receive(b, &mut []), Ok(0));
    assert_eq!(io.0.receive(b, &mut []), Err(Errno::Again));
    assert_eq!(io.0.send(a, &[0; UDP6_BYTES + 1]), Err(Errno::TooBig));
    assert_eq!(io.0.send(a, &[7; UDP6_BYTES]), Ok(UDP6_BYTES));
    pump(&mut io, &mut r, owner, i);
    assert_eq!(io.0.receive(b, &mut [0; UDP6_BYTES]), Ok(UDP6_BYTES));
    for id in [a, b, stranger, four] {
        io.0.close(id);
    }
}
#[test]
fn udp6_and_udp4_share_eight_descriptions_and_final_close_releases_exact_family() {
    let mut r = runtime(100_000);
    let p = spawn(&mut r, 100_000);
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut s = Service::new(n).unwrap();
    s.authorize_policies(
        &mut r,
        p.pid,
        PolicySet::pair(grant(i, [1000, 2000]), policy(i, [1000, 2000], [true; 2])).unwrap(),
    )
    .unwrap();
    let mut ids = Vec::new();
    for port in 1000..1004 {
        ids.push(s.open_udp(p.pid, req(port, 2000)).unwrap());
        ids.push(s.open_udp6(p.pid, six(port, 2000)).unwrap());
    }
    assert_eq!(s.stats().sockets, 8);
    assert_eq!(
        s.open_udp6(p.pid, six(1004, 2000)),
        Err(Errno::TooManyFiles)
    );
    assert_eq!(s.open_udp(p.pid, req(1004, 2000)), Err(Errno::TooManyFiles));
    let old = ids.remove(1);
    s.retain(old).unwrap();
    assert_eq!(s.retire(old), Ok(Retirement::Retained { references: 1 }));
    assert_eq!(
        s.open_udp6(p.pid, six(1004, 2000)),
        Err(Errno::TooManyFiles)
    );
    assert_eq!(s.retire(old), Ok(Retirement::Closed));
    let new = s.open_udp6(p.pid, six(1000, 2000)).unwrap();
    assert_ne!(new, old);
    assert_eq!(s.send(old, b"stale"), Err(Errno::BadHandle));
    s.close(new);
    for id in ids {
        s.close(id);
    }
    assert_eq!(s.stats().sockets, 0);
}
#[test]
fn udp6_policy_inherits_without_enlargement_and_foreign_runtime_cannot_authorize() {
    let mut r = runtime(100_000);
    let p = spawn(&mut r, 100_000);
    let q = spawn(&mut r, 100_000);
    let mut foreign = runtime(100_000);
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut s = Service::new(n).unwrap();
    let policy = grant(i, [1000, 1001]);
    assert_eq!(
        s.authorize(&mut foreign, p.pid, policy),
        Err(Errno::Permission)
    );
    s.authorize(&mut r, p.pid, policy).unwrap();
    s.inherit(p.pid, q.pid).unwrap();
    assert_eq!(s.open_udp6(q.pid, six(1002, 2000)), Err(Errno::Permission));
    let id = s.open_udp6(q.pid, six(1001, 2000)).unwrap();
    s.retain(id).unwrap();
    s.forget(p.pid);
    s.forget(q.pid);
    assert_eq!(s.open_udp6(q.pid, six(1000, 2000)), Err(Errno::Permission));
    assert_eq!(s.send(id, b"retained"), Ok(8));
    s.close(id);
    s.close(id);
    assert_eq!(s.stats().references, 0);
}
#[test]
fn udp6_ethernet_dad_and_nd_use_same_worker_time_budget_and_original_network() {
    let mut r = runtime(1_000_000);
    let p = spawn(&mut r, 1_000_000);
    let q = spawn(&mut r, 1_000_000);
    let owner = r.io_owner(p.pid).unwrap();
    let mut n = Network::new().unwrap();
    let a = ethernet(&mut n, 1);
    let b = ethernet(&mut n, 2);
    let mut s = Service::new(n).unwrap();
    let mut first = six(1000, 2000);
    first.peer.ipv6 = address(2).0;
    let mut second = six(2000, 1000);
    second.peer.ipv6 = address(1).0;
    s.authorize(
        &mut r,
        p.pid,
        Policy::udp6(a, [1000; 2], address(2), 128, [2000; 2], [true; 2]).unwrap(),
    )
    .unwrap();
    s.authorize(
        &mut r,
        q.pid,
        Policy::udp6(b, [2000; 2], address(1), 128, [1000; 2], [true; 2]).unwrap(),
    )
    .unwrap();
    let client = s.open_udp6(p.pid, first).unwrap();
    let server = s.open_udp6(q.pid, second).unwrap();
    assert_eq!(s.send(client, b"held"), Err(Errno::Again));
    for i in [a, b] {
        assert_eq!(
            s.poll_ipv6_dad(i).unwrap().state,
            AddressState6::ProbeQueued
        );
    }
    s.advance(10_000).unwrap();
    for i in [a, b] {
        assert_eq!(
            s.poll_ipv6_dad(i).unwrap().state,
            AddressState6::ProbeQueued
        );
    }
    let before = r.io_totals();
    assert_eq!(
        s.transmit(&mut r, owner, a, &mut Budget::new(0, 0, 0), |_| panic!(
            "zero budget reached wire"
        )),
        Err::<Transmit<()>, _>(OpenError::Network(Error::BudgetExhausted))
    );
    assert_eq!(r.io_totals(), before);
    let mut budget = Budget::new(100_000, 100_000, 32);
    assert!(matches!(
        s.transmit(&mut r, owner, a, &mut budget, |_| {
            TransmitStatus::<()>::Backpressured
        }),
        Ok(Transmit::Backpressured { .. })
    ));
    assert_eq!(s.ipv6_address(a).unwrap().state, AddressState6::ProbeQueued);
    for i in [a, b] {
        assert!(matches!(
            s.transmit(&mut r, owner, i, &mut budget, |_| {
                TransmitStatus::<()>::Accepted
            }),
            Ok(Transmit::Accepted { .. })
        ));
        assert_eq!(
            s.poll_ipv6_dad(i).unwrap().state,
            AddressState6::Waiting { until: 11_000 }
        );
    }
    s.advance(10_999).unwrap();
    for i in [a, b] {
        assert!(matches!(
            s.poll_ipv6_dad(i).unwrap().state,
            AddressState6::Waiting { .. }
        ));
    }
    s.advance(11_000).unwrap();
    for i in [a, b] {
        assert_eq!(s.poll_ipv6_dad(i).unwrap().state, AddressState6::Preferred);
    }
    assert_eq!(s.send(client, b"ethernet6"), Err(Errno::Again));
    assert_eq!(relay(&mut s, &mut r, owner, a, b).len(), 1);
    assert_eq!(relay(&mut s, &mut r, owner, b, a).len(), 1);
    assert_eq!(s.send(client, b"ethernet6"), Ok(9));
    let frames = relay(&mut s, &mut r, owner, a, b);
    assert_eq!(frames.len(), 1);
    assert_eq!(&frames[0][12..14], &[0x86, 0xdd]);
    let mut out = [0; 16];
    assert_eq!(s.receive(server, &mut out), Ok(9));
    assert_eq!(&out[..9], b"ethernet6");
    assert_eq!(s.send(server, b"reply6"), Err(Errno::Again));
    relay(&mut s, &mut r, owner, b, a);
    relay(&mut s, &mut r, owner, a, b);
    assert_eq!(s.send(server, b"reply6"), Ok(6));
    relay(&mut s, &mut r, owner, b, a);
    assert_eq!(s.receive(client, &mut out), Ok(6));
    assert_eq!(&out[..6], b"reply6");
    assert!(r.io_totals().0 > 0 && r.io_totals().1 > 0);
    s.close(client);
    s.close(server);
}
#[test]
fn udp6_duplicate_is_unusable_and_service_clock_never_moves_backwards() {
    let mut r = runtime(100_000);
    let p = spawn(&mut r, 100_000);
    let owner = r.io_owner(p.pid).unwrap();
    let mut n = Network::new().unwrap();
    let i = ethernet(&mut n, 1);
    let mut s = Service::new(n).unwrap();
    s.authorize(
        &mut r,
        p.pid,
        Policy::udp6(i, [1000; 2], address(2), 128, [2000; 2], [true; 2]).unwrap(),
    )
    .unwrap();
    let mut request = six(1000, 2000);
    request.peer.ipv6 = address(2).0;
    let id = s.open_udp6(p.pid, request).unwrap();
    s.poll_ipv6_dad(i).unwrap();
    let packet = crate::network::ipv6::nd::solicitation(
        Ipv6::UNSPECIFIED,
        address(1),
        Mac([2, 0, 0, 0, 0, 2]),
    );
    let mut frame = Vec::new();
    frame.extend_from_slice(&address(1).solicited_node().multicast_mac().0);
    frame.extend_from_slice(&[2, 0, 0, 0, 0, 2, 0x86, 0xdd]);
    frame.extend_from_slice(packet.as_bytes());
    assert!(matches!(
        s.ingest(
            &mut r,
            owner,
            i,
            &frame,
            &mut Budget::new(10_000, 10_000, 8)
        ),
        Ok(Ingest::Processed {
            result: Ok(crate::network::Receive::DuplicateAddress),
            ..
        })
    ));
    assert_eq!(s.send(id, b"must fail"), Err(Errno::Io));
    s.advance(100).unwrap();
    assert_eq!(s.poll_ipv6_dad(i).unwrap().state, AddressState6::Duplicate);
    assert_eq!(s.advance(99), Err(Error::ClockReversed));
    assert_eq!(s.receive(id, &mut [0; 8]), Err(Errno::Again));
    s.close(id);
}
