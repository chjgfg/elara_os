use super::*;
#[path = "fair/tests.rs"]
mod fair_tests;
#[path = "listeners/ipv6_tests.rs"]
mod listener6_tests;
#[path = "listeners/tests.rs"]
mod listener_tests;
#[path = "policy_set/tests.rs"]
mod policy_set_tests;
#[path = "tcp6/tests.rs"]
mod tcp6_tests;
#[path = "udp6/tests.rs"]
mod udp6_tests;
#[path = "wire/tests.rs"]
mod wire_tests;
use crate::network::tcp::{
    channels::{Buffers, Pool},
    SocketStorage,
};
use crate::network_runtime::sockets::{Policy, Retirement, Service};
use crate::user_runtime::{Errno, SocketAddress, SocketServices, TcpOpen, UdpOpen};
struct Io(Service<'static>);
impl DeviceIo for Io {
    fn sockets(&mut self) -> Option<&mut dyn SocketServices> {
        Some(&mut self.0)
    }
    fn read(&mut self, _: u64, _: &mut [u8]) -> IoResult {
        IoResult::Failed {
            completed: 0,
            error: Errno::BadHandle,
        }
    }
    fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
        IoResult::Failed {
            completed: 0,
            error: Errno::BadHandle,
        }
    }
}
fn policy(i: InterfaceId, ports: [u16; 2], rights: [bool; 2]) -> Policy {
    Policy::udp(i, ports, Ipv4::LOOPBACK, 32, [1, 65535], rights).unwrap()
}
fn req(local: u16, peer: u16) -> UdpOpen {
    UdpOpen {
        local_port: local,
        peer: SocketAddress {
            ipv4: [127, 0, 0, 1],
            port: peer,
        },
        read: true,
        write: true,
    }
}
fn pump(io: &mut Io, r: &mut TestRuntime, owner: IoOwner, i: InterfaceId) -> Vec<Vec<u8>> {
    let mut result = Vec::new();
    let mut b = Budget::new(10_000, 10_000, 32);
    for _ in 0..4 {
        let mut data = Vec::new();
        match io.0.transmit(r, owner, i, &mut b, |bytes| {
            data.extend_from_slice(bytes);
            TransmitStatus::<()>::Accepted
        }) {
            Ok(Transmit::Accepted { .. }) => {}
            Err(OpenError::Network(Error::WouldBlock)) => break,
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            io.0.ingest(r, owner, i, &data, &mut b),
            Ok(Ingest::Processed {
                result: Ok(crate::network::Receive::Udp),
                ..
            })
        ));
        result.push(data);
    }
    result
}
#[test]
fn udp_domains_are_default_deny_and_enforce_interface_port_prefix_and_direction() {
    let mut r = runtime(100_000);
    let p = spawn(&mut r, 100_000);
    let q = spawn(&mut r, 100_000);
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut s = Service::new(n).unwrap();
    assert_eq!(s.open_udp(p.pid, req(1000, 2000)), Err(Errno::Permission));
    let limited = Policy::udp(
        i,
        [1000, 1000],
        Ipv4::LOOPBACK,
        32,
        [2000, 2000],
        [true, false],
    )
    .unwrap();
    s.authorize(&mut r, p.pid, limited).unwrap();
    assert_eq!(s.authorize(&mut r, p.pid, limited), Err(Errno::Busy));
    let mut wrong_prefix = req(1000, 2000);
    wrong_prefix.peer.ipv4 = [127, 0, 0, 2];
    for mut request in [req(999, 2000), req(1000, 2001), wrong_prefix] {
        request.write = false;
        assert_eq!(s.open_udp(p.pid, request), Err(Errno::Permission));
    }
    assert_eq!(s.open_udp(p.pid, req(1000, 2000)), Err(Errno::Permission));
    let mut permitted = req(1000, 2000);
    permitted.write = false;
    let id = s.open_udp(p.pid, permitted).unwrap();
    assert_eq!(s.send(id, b"denied"), Err(Errno::Permission));
    assert_eq!(s.open_udp(q.pid, permitted), Err(Errno::Permission));
    assert_eq!(s.stats().sockets, 1);
    assert_eq!(s.retire(id), Ok(Retirement::Closed));
    assert_eq!(s.send(id, b"stale"), Err(Errno::BadHandle));
    for peer in [None, Some(permitted.peer)] {
        assert_eq!(
            s.open_tcp(
                p.pid,
                TcpOpen {
                    local_port: 1000,
                    peer,
                    read: true,
                    write: false,
                }
            ),
            Err(Errno::Permission),
            "UDP permission must not authorize TCP connect or listen"
        );
    }
    s.authorize(
        &mut r,
        q.pid,
        Policy::tcp(
            i,
            [1000, 1000],
            Ipv4::LOOPBACK,
            32,
            [2000, 2000],
            [true, false],
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        s.open_udp(q.pid, permitted),
        Err(Errno::Permission),
        "TCP permission must not authorize UDP"
    );
}
#[test]
fn real_core_connected_receive_rejects_foreign_peer_preserves_short_buffer_and_zero_message() {
    let mut r = runtime(100_000);
    let p = spawn(&mut r, 100_000);
    let q = spawn(&mut r, 100_000);
    let v = spawn(&mut r, 100_000);
    let owner = r.io_owner(p.pid).unwrap();
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut io = Io(Service::new(n).unwrap());
    for (pid, ports) in [
        (p.pid, [1000, 1000]),
        (q.pid, [2000, 2000]),
        (v.pid, [3000, 3000]),
    ] {
        io.0.authorize(&mut r, pid, policy(i, ports, [true, true]))
            .unwrap();
    }
    let sender = io.0.open_udp(p.pid, req(1000, 2000)).unwrap();
    let target = io.0.open_udp(q.pid, req(2000, 1000)).unwrap();
    let stranger = io.0.open_udp(v.pid, req(3000, 2000)).unwrap();
    assert_eq!(io.0.send(stranger, b"forbidden"), Ok(9));
    assert_eq!(io.0.send(sender, b"valid"), Ok(5));
    assert_eq!(pump(&mut io, &mut r, owner, i).len(), 2);
    assert_eq!(io.0.receive(target, &mut [0; 2]), Err(Errno::TooBig));
    assert_eq!(io.0.stats().filtered_datagrams, 1);
    let mut data = [0; 5];
    assert_eq!(io.0.receive(target, &mut data), Ok(5));
    assert_eq!(&data, b"valid");
    assert_eq!(io.0.send(sender, b""), Ok(0));
    assert_eq!(pump(&mut io, &mut r, owner, i).len(), 1);
    assert_eq!(io.0.receive(target, &mut []), Ok(0));
    assert_eq!(io.0.receive(target, &mut []), Err(Errno::Again));
    assert!(r.io_totals().0 > 0 && r.io_totals().1 > 0);
}
#[test]
fn last_reference_purges_unsent_udp_before_port_reuse_and_never_reuses_object_identity() {
    let mut r = runtime(100_000);
    let p = spawn(&mut r, 100_000);
    let owner = r.io_owner(p.pid).unwrap();
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut io = Io(Service::new(n).unwrap());
    io.0.authorize(&mut r, p.pid, policy(i, [1000, 2000], [true, true]))
        .unwrap();
    let id = io.0.open_udp(p.pid, req(1000, 2000)).unwrap();
    io.0.retain(id).unwrap();
    assert_eq!(io.0.send(id, b"retire"), Ok(6));
    assert_eq!(io.0.retire(id), Ok(Retirement::Retained { references: 1 }));
    assert_eq!(io.0.retire(id), Ok(Retirement::Closed));
    assert!(pump(&mut io, &mut r, owner, i).is_empty());
    let new = io.0.open_udp(p.pid, req(1000, 2000)).unwrap();
    assert_ne!(new, id);
    assert_eq!(io.0.receive(id, &mut [0; 8]), Err(Errno::BadHandle));
    io.0.close(new);
    io.0.forget(p.pid);
    assert_eq!(io.0.stats().actors, 0);
}
#[test]
fn inherited_policy_is_explicit_and_live_foreign_runtime_cannot_authorize_stale_pid() {
    let mut r = runtime(100_000);
    let p = spawn(&mut r, 100_000);
    let q = spawn(&mut r, 100_000);
    let mut foreign = runtime(100_000);
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut s = Service::new(n).unwrap();
    let policy = policy(i, [1000, 1001], [true, true]);
    assert_eq!(
        s.authorize(&mut foreign, p.pid, policy),
        Err(Errno::Permission)
    );
    s.authorize(&mut r, p.pid, policy).unwrap();
    s.inherit(p.pid, q.pid).unwrap();
    let id = s.open_udp(q.pid, req(1001, 2000)).unwrap();
    s.forget(p.pid);
    assert_eq!(s.open_udp(p.pid, req(1000, 2000)), Err(Errno::Permission));
    assert_eq!(s.send(id, b"child"), Ok(5));
    s.close(id);
    r.exit(p.pid, Exit::Code(0)).unwrap();
    assert_eq!(s.authorize(&mut r, p.pid, policy), Err(Errno::Permission));
}
#[test]
fn root_domain_without_open_is_bound_to_exact_provider_and_forgotten_on_exit() {
    #[inline(never)]
    fn service() -> (Box<Io>, InterfaceId) {
        let mut n = Network::new().unwrap();
        let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
        (Box::new(Io(Service::new(n).unwrap())), i)
    }
    let mut r = runtime(100_000);
    let p = spawn(&mut r, 100_000);
    let q = spawn(&mut r, 100_000);
    let (mut io, i) = service();
    io.0.authorize(&mut r, p.pid, policy(i, [1000, 1000], [true, true]))
        .unwrap();
    let (mut wrong, j) = service();
    assert_eq!(
        wrong
            .0
            .authorize(&mut r, q.pid, policy(j, [1000, 1000], [true, true])),
        Err(Errno::Permission)
    );
    assert_eq!(wrong.0.stats().actors, 0);
    r.exit(p.pid, Exit::Code(0)).unwrap();
    assert_eq!(r.flush_io(&mut *wrong), Err(Errno::Permission));
    assert_eq!(io.0.stats().actors, 1);
    r.flush_io(&mut *io).unwrap();
    assert_eq!((io.0.stats().actors, io.0.stats().sockets), (0, 0));
}

#[test]
fn denied_tcp_channel_keeps_tombstone_until_every_inherited_reference_closes() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            #[inline(never)]
            fn with_pool<'a>(
                mut network: Network,
                interface: InterfaceId,
                storage: &'a mut [SocketStorage<'a>],
                buffers: &mut [Option<Buffers<'a>>],
            ) -> Box<Service<'a>> {
                let pool =
                    Pool::open(&mut network, interface, storage, buffers, 0, 17, 5000).unwrap();
                Box::new(Service::with_tcp_pools(network, [(interface, pool)]).unwrap())
            }
            let mut runtime = runtime(100_000);
            let process = spawn(&mut runtime, 100_000);
            let mut network = Network::new().unwrap();
            let interface = network.add_interface(InterfaceConfig::loopback()).unwrap();
            let mut storage = [SocketStorage::EMPTY];
            let (mut rx, mut tx) = ([0; 64], [0; 64]);
            let mut buffers = [Some(Buffers::new(&mut rx, &mut tx).unwrap())];
            let mut service = with_pool(network, interface, &mut storage, &mut buffers);
            let policy = Policy::tcp(
                interface,
                [1000, 1000],
                Ipv4::LOOPBACK,
                32,
                [80, 80],
                [true, true],
            )
            .unwrap();
            service
                .authorize(&mut runtime, process.pid, policy)
                .unwrap();
            let object = service
                .open_tcp(
                    process.pid,
                    TcpOpen {
                        local_port: 1000,
                        peer: None,
                        read: true,
                        write: true,
                    },
                )
                .unwrap();
            service.retain(object).unwrap();
            service.deny_tcp_for_test(object).unwrap();
            assert_eq!(service.send(object, &[1]), Err(Errno::Permission));
            assert_eq!(service.stats().references, 2);
            assert_eq!(
                service.retire(object),
                Ok(Retirement::Retained { references: 1 })
            );
            SocketServices::close(&mut *service, object);
            assert_eq!(
                (service.stats().sockets, service.stats().references),
                (0, 0)
            );
        })
        .unwrap()
        .join()
        .unwrap();
}
