//! Actual Service/Runtime regression tests for address-epoch retirement.
use super::*;
mod fixture;
mod peer;
use crate::network::{
    ipv6::{addressing::AddressId6, addressing::SlaacPolicy6, wire as wire6},
    tcp::{channels::Buffers, SocketStorage},
    AddressState6, Frame, InterfaceConfig, Ipv6Config, Mac, Receive,
};
use crate::user_runtime::{ExecOutcome, Exit, SocketAddress6, SysResult, TcpListen};
use core::{assert, assert_eq, assert_ne, matches};
use fixture::*;
use std::boxed::Box;

fn local(last: u8) -> Ipv6 {
    Ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
fn global(last: u8) -> Ipv6 {
    Ipv6([0x20, 1, 0xd, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
fn credit() -> Budget {
    Budget::new(1_000_000, 1_000_000, 10000)
}
fn advertise(network: &mut Network, interface: InterfaceId, now: u64) {
    let mut packet = Frame::empty();
    packet.len = 96;
    packet.bytes[0] = 0x60;
    packet.bytes[4..6].copy_from_slice(&56u16.to_be_bytes());
    packet.bytes[6] = 58;
    packet.bytes[7] = 255;
    packet.bytes[8..24].copy_from_slice(&local(99).0);
    packet.bytes[24..40].copy_from_slice(&Ipv6::ALL_NODES.0);
    packet.bytes[40] = 134;
    packet.bytes[46..48].copy_from_slice(&300u16.to_be_bytes());
    packet.bytes[56..60].copy_from_slice(&[3, 4, 64, 0xc0]);
    packet.bytes[60..64].copy_from_slice(&100u32.to_be_bytes());
    packet.bytes[64..68].copy_from_slice(&60u32.to_be_bytes());
    packet.bytes[72..88].copy_from_slice(&global(0).0);
    packet.bytes[88..96].copy_from_slice(&[1, 1, 2, 0, 0, 0, 0, 99]);
    let checksum = wire6::transport_checksum(local(99), Ipv6::ALL_NODES, 58, &packet.bytes[40..96]);
    packet.bytes[42..44].copy_from_slice(&checksum.to_be_bytes());
    let mut ethernet = [0; 110];
    ethernet[..6].copy_from_slice(&Ipv6::ALL_NODES.multicast_mac().0);
    ethernet[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 99]);
    ethernet[12..14].copy_from_slice(&[0x86, 0xdd]);
    ethernet[14..].copy_from_slice(packet.as_bytes());
    assert_eq!(
        network.ingest(interface, &ethernet, now, &mut credit()),
        Ok(Receive::RouterAdvertisement)
    );
}
fn activate(network: &mut Network, interface: InterfaceId, now: u64) -> AddressId6 {
    advertise(network, interface, now);
    network.poll_ipv6_slaac(interface, now).unwrap();
    network.take_transmit(interface, &mut credit()).unwrap();
    network.poll_ipv6_slaac(interface, now).unwrap();
    network.poll_ipv6_slaac(interface, now + 1000).unwrap();
    let info = network.ipv6_address_table(interface).unwrap()[1].unwrap();
    assert_eq!(info.dad, AddressState6::Preferred);
    network
        .activate_ipv6_slaac(interface, info.id, now + 1000)
        .unwrap();
    info.id
}
#[inline(never)]
fn empty_service<'a>(network: Network) -> Box<Service<'a>> {
    Box::new(Service::new(network).unwrap())
}
fn with_service(
    run: impl FnOnce(&mut Service<'_>, &mut TestRuntime, InterfaceId, AddressId6, Pid) + Send + 'static,
) {
    // Two real fixed-size Network instances exceed the default Windows test
    // stack in debug builds. Match the existing dual-Service fixture bound.
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || run_service(run))
        .unwrap()
        .join()
        .unwrap();
}
fn run_service(run: impl FnOnce(&mut Service<'_>, &mut TestRuntime, InterfaceId, AddressId6, Pid)) {
    let mut r = runtime(100_000);
    let pid = spawn(&mut r, 100_000).pid;
    let mut network = Network::new().unwrap();
    let interface = network
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, 1]), Ipv4([10, 0, 0, 1]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    network
        .configure_ipv6(
            interface,
            Ipv6Config::new(local(1), 64, None).unwrap(),
            0,
            0,
        )
        .unwrap();
    network.poll_ipv6_dad(interface, 0).unwrap();
    network.take_transmit(interface, &mut credit()).unwrap();
    network.poll_ipv6_dad(interface, 0).unwrap();
    assert_eq!(
        network.poll_ipv6_dad(interface, 1000).unwrap().state,
        AddressState6::Preferred
    );
    network
        .set_ipv6_router_discovery(interface, true, 1000)
        .unwrap();
    network
        .set_ipv6_slaac(
            interface,
            SlaacPolicy6::CandidateOnly {
                identifier: [0, 0, 0, 0, 0, 0, 0, 17],
                initial_delay_ms: 0,
            },
            1000,
        )
        .unwrap();
    let address = activate(&mut network, interface, 1000);
    let mut storage = [SocketStorage::EMPTY; 4];
    let (mut rx, mut tx) = ([[0; 128]; 4], [[0; 128]; 4]);
    let mut buffers = core::array::from_fn::<_, 4, _>(|_| None);
    for (slot, (rx, tx)) in buffers.iter_mut().zip(rx.iter_mut().zip(tx.iter_mut())) {
        *slot = Some(Buffers::new(rx, tx).unwrap());
    }
    let pool = Pool::open(
        &mut network,
        interface,
        &mut storage,
        &mut buffers,
        2000,
        17,
        5000,
    )
    .unwrap();
    let mut service = empty_service(network);
    service.attach_tcp_pool(interface, pool).unwrap();
    service.advance(2000).unwrap();
    service
        .authorize_policies(
            &mut r,
            pid,
            PolicySet::pair(
                Policy::tcp6(
                    interface,
                    [1, 65535],
                    Ipv6([0; 16]),
                    0,
                    [1, 65535],
                    [true; 2],
                )
                .unwrap(),
                Policy::tcp(
                    interface,
                    [1, 65535],
                    Ipv4([0; 4]),
                    0,
                    [1, 65535],
                    [true; 2],
                )
                .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    run(&mut service, &mut r, interface, address, pid);
}
fn connect(service: &mut Service<'_>, pid: Pid) -> u64 {
    connect_at(service, pid, 53000)
}
fn connect_at(service: &mut Service<'_>, pid: Pid, port: u16) -> u64 {
    service
        .open_tcp6(
            pid,
            Tcp6Open {
                local_port: port,
                peer: Some(SocketAddress6 {
                    ipv6: global(18).0,
                    port: 80,
                }),
                read: true,
                write: true,
            },
        )
        .unwrap()
}

fn stream(service: &Service<'_>, object: u64) -> TcpDescription {
    service.tcp_descriptions[service.tcp_index(object).unwrap()].unwrap()
}
fn pool_stats(
    service: &Service<'_>,
    interface: InterfaceId,
) -> crate::network::tcp::channels::Stats {
    service.tcp_pools[service.tcp_pool_index(interface).unwrap()]
        .as_ref()
        .unwrap()
        .1
        .stats()
}

/// Until the explicit autonomous-listener ABI is connected, the trusted fixture
/// replaces only the real Pool backend of a normally authorized description.
/// It never manufactures a listener identity, user handle or reference count.
fn autonomous_listener(
    service: &mut Service<'_>,
    pid: Pid,
    interface: InterfaceId,
    address: AddressId6,
) -> u64 {
    let object = service
        .open_listener6(
            pid,
            TcpListen {
                local_port: 80,
                backlog: 2,
                read: true,
                write: true,
            },
        )
        .unwrap();
    let at = service
        .listeners
        .iter()
        .position(|item| item.is_some_and(|item| item.id == object))
        .unwrap();
    let old = service.listeners[at].unwrap().listener;
    let pool_at = service.tcp_pool_index(interface).unwrap();
    let pool = &mut service.tcp_pools[pool_at].as_mut().unwrap().1;
    pool.close_listener(&mut service.network, old).unwrap();
    let listener = pool
        .bind_listener6_address(&mut service.network, 81, 2, address)
        .unwrap();
    service.listeners[at].as_mut().unwrap().listener = listener;
    object
}

#[test]
fn revoked_stream_zero_work_poll_keeps_service_alive_and_final_release_exact() {
    with_service(|s, _, interface, _, pid| {
        let object = connect(s, pid);
        s.network.deactivate_ipv6_slaac(interface, 2000).unwrap();
        assert_eq!(
            s.poll_tcp(0),
            Ok(()),
            "revoked stream cannot abort shared service polling"
        );
        assert_eq!(s.stats().references, 1);
        assert_eq!(s.retire(object), Ok(Retirement::Closed));
    });
}

#[test]
fn revoked_listener_last_close_releases_description_after_backend_poll_retirement() {
    with_service(|s, _, interface, address, pid| {
        let object = autonomous_listener(s, pid, interface, address);
        s.network.deactivate_ipv6_slaac(interface, 2000).unwrap();
        s.poll_tcp(0).unwrap();
        assert_eq!(s.stats().references, 1);
        assert_eq!(
            s.retire(object),
            Ok(Retirement::AlreadyRemoved),
            "revoked listener final close must reconcile exact retired backend"
        );
    });
}

#[test]
fn revoked_stream_repeated_zero_work_poll_preserves_exact_references_and_buffers_until_last_close()
{
    with_service(|s, _, interface, address, pid| {
        let object = connect(s, pid);
        let old = stream(s, object).channel;
        s.retain(object).unwrap();
        s.retain(object).unwrap();
        s.network.deactivate_ipv6_slaac(interface, 2000).unwrap();
        for work in [0, 0, 1, 4, 0] {
            assert_eq!(
                s.poll_tcp(work),
                Ok(()),
                "retired stream polling is idempotent"
            );
            assert_eq!(
                stream(s, object).backend,
                retirement::Backend::Retired { address }
            );
            assert_eq!(
                s.stats().references,
                3,
                "poll never consumes user references"
            );
            assert_eq!(
                (
                    pool_stats(s, interface).active,
                    pool_stats(s, interface).free
                ),
                (1, 3),
                "retired buffers remain owned until the final close"
            );
            assert_eq!(s.send(object, b"closed"), Err(Errno::BadHandle));
            assert_eq!(s.receive(object, &mut [0; 1]), Err(Errno::BadHandle));
        }
        assert_eq!(s.retire(object), Ok(Retirement::Retained { references: 2 }));
        assert_eq!(s.retire(object), Ok(Retirement::Retained { references: 1 }));
        assert_eq!(pool_stats(s, interface).free, 3);
        assert_eq!(s.retire(object), Ok(Retirement::Closed));
        assert_eq!(
            (s.stats().references, pool_stats(s, interface).free),
            (0, 4)
        );
        let at = s.tcp_pool_index(interface).unwrap();
        assert_eq!(
            s.tcp_pools[at]
                .as_ref()
                .unwrap()
                .1
                .channel_binding_state(&s.network, old),
            Err(TcpFailure::StaleSocket),
            "released channel never becomes a revocation result"
        );
    });
}

#[test]
fn revoked_listener_retain_repeated_poll_and_last_close_preserve_service_reference_count() {
    with_service(|s, _, interface, address, pid| {
        let object = autonomous_listener(s, pid, interface, address);
        s.retain(object).unwrap();
        s.retain(object).unwrap();
        s.network.deactivate_ipv6_slaac(interface, 2000).unwrap();
        for work in [0, 0, 1, 4, 0] {
            assert_eq!(s.poll_tcp(work), Ok(()));
            assert_eq!(
                (s.stats().sockets, s.stats().references),
                (1, 3),
                "listener retirement cannot consume a retained user handle"
            );
            assert_eq!(
                pool_stats(s, interface).free,
                4,
                "unaccepted reservations are reusable"
            );
            assert_eq!(s.accept6(object, true, true), Err(Errno::BadHandle));
        }
        assert_eq!(s.retire(object), Ok(Retirement::Retained { references: 2 }));
        assert_eq!(s.retire(object), Ok(Retirement::Retained { references: 1 }));
        assert_eq!(s.retire(object), Ok(Retirement::AlreadyRemoved));
        assert_eq!((s.stats().sockets, s.stats().references), (0, 0));
    });
}

#[test]
fn actual_syscall49_dup_fork_and_exit_retire_only_each_owned_reference_after_revocation() {
    with_service(|s, r, interface, _, pid| {
        assert_eq!(r.dispatch().unwrap().unwrap().pid, pid);
        let input = r.grant(pid, u64::MAX, true, false).unwrap();
        let mut io = Actual::new(s);
        let handle = socket(r, &mut io, input, 53000, 0);
        let duplicate = invoke(r, &mut io, 16, [handle, 0, 0]).abi();
        assert!(duplicate > 0);
        assert_eq!(io.service.stats().references, 2);
        let child = r.fork(pid, &mut io).unwrap();
        assert_eq!(
            (io.service.stats().actors, io.service.stats().references),
            (2, 4)
        );
        io.service
            .network
            .deactivate_ipv6_slaac(interface, 2000)
            .unwrap();
        for work in [0, 4, 0] {
            assert_eq!(io.service.poll_tcp(work), Ok(()));
            assert_eq!(io.service.stats().references, 4);
        }
        assert_eq!(
            abi(
                r,
                &mut io,
                input,
                1,
                [
                    handle,
                    crate::user_runtime::STACK_BASE + 256,
                    1,
                    0,
                    0,
                    0,
                    0,
                    0
                ]
            ),
            SysResult::Error(Errno::BadHandle)
        );
        assert_eq!(invoke(r, &mut io, 8, [handle, 0, 0]), SysResult::Return(0));
        assert_eq!(io.service.stats().references, 3);
        r.exit(child.pid, Exit::Code(0)).unwrap();
        r.flush_io(&mut io).unwrap();
        assert_eq!(
            (io.service.stats().actors, io.service.stats().references),
            (1, 1)
        );
        assert_eq!(
            pool_stats(io.service, interface).free,
            3,
            "child exit cannot release parent's buffers"
        );
        assert_eq!(
            invoke(r, &mut io, 8, [duplicate as u64, 0, 0]),
            SysResult::Return(0)
        );
        assert_eq!(
            (
                io.service.stats().references,
                pool_stats(io.service, interface).free
            ),
            (0, 4),
            "last actual user close releases the original channel exactly once"
        );
        r.exit(pid, Exit::Code(0)).unwrap();
        r.dispatch().unwrap();
        r.flush_io(&mut io).unwrap();
        assert_eq!(io.service.stats().actors, 0);
    });
}

#[test]
fn actual_exec_cloexec_and_exit_close_retired_streams_without_resurrecting_descriptions() {
    with_service(|s, r, interface, _, pid| {
        assert_eq!(r.dispatch().unwrap().unwrap().pid, pid);
        let input = r.grant(pid, u64::MAX, true, false).unwrap();
        let mut io = Actual::new(s);
        let keep = socket(r, &mut io, input, 53000, 0);
        let close = socket(r, &mut io, input, 53001, 1);
        io.service
            .network
            .deactivate_ipv6_slaac(interface, 2000)
            .unwrap();
        io.service.poll_tcp(0).unwrap();
        assert_eq!(io.service.stats().references, 2);
        let next = r.exec_path(pid, "/bin/prog", &[], &[], &mut io).unwrap();
        assert!(matches!(next, ExecOutcome::Replaced(_)));
        assert_eq!(
            (io.service.stats().actors, io.service.stats().references),
            (1, 1),
            "exec retires only cloexec references on revoked streams"
        );
        assert_eq!(pool_stats(io.service, interface).free, 3);
        assert_eq!(
            invoke(r, &mut io, 8, [close, 0, 0]),
            SysResult::Error(Errno::BadHandle)
        );
        assert_eq!(invoke(r, &mut io, 8, [keep, 0, 0]), SysResult::Return(0));
        assert_eq!(pool_stats(io.service, interface).free, 4);
        r.exit(pid, Exit::Code(0)).unwrap();
        r.dispatch().unwrap();
        r.flush_io(&mut io).unwrap();
        assert_eq!(
            (
                io.service.stats().actors,
                io.service.stats().sockets,
                io.service.stats().references
            ),
            (0, 0, 0)
        );
    });
}

#[test]
fn refreshed_lifetimes_and_preferred_expiry_keep_stream_live_until_exact_valid_expiry() {
    with_service(|s, _, interface, address, pid| {
        let object = connect(s, pid);
        advertise(&mut s.network, interface, 50000);
        s.advance(101000).unwrap();
        assert_eq!(s.poll_tcp(0), Ok(()));
        assert_eq!(
            stream(s, object).backend,
            retirement::Backend::Live,
            "refresh extends validity of the exact old address epoch"
        );
        assert_eq!(
            s.network.ipv6_address_table(interface).unwrap()[1]
                .unwrap()
                .id,
            address
        );
        s.advance(110000).unwrap();
        assert_eq!(s.poll_tcp(0), Ok(()));
        assert_eq!(
            stream(s, object).backend,
            retirement::Backend::Live,
            "deprecated but still valid address cannot retire an existing stream"
        );
        s.advance(150000).unwrap();
        assert_eq!(s.poll_tcp(0), Ok(()));
        assert_eq!(
            stream(s, object).backend,
            retirement::Backend::Retired { address },
            "exact valid lifetime expiry retires the matching address epoch"
        );
        assert_eq!(s.stats().references, 1);
        assert_eq!(s.retire(object), Ok(Retirement::Closed));
    });
}

#[test]
fn equal_address_bytes_new_epoch_never_revive_old_stream_or_listener() {
    with_service(|s, _, interface, address, pid| {
        let object = connect(s, pid);
        let listener = autonomous_listener(s, pid, interface, address);
        s.network.deactivate_ipv6_slaac(interface, 2000).unwrap();
        s.poll_tcp(0).unwrap();
        let next = activate(&mut s.network, interface, 3000);
        assert_eq!(next.address(), address.address());
        assert_ne!(next, address, "equal bytes must have a new address epoch");
        s.advance(4000).unwrap();
        s.poll_tcp(4).unwrap();
        assert_eq!(s.send(object, b"old"), Err(Errno::BadHandle));
        assert_eq!(s.accept6(listener, true, true), Err(Errno::BadHandle));
        assert_eq!(
            stream(s, object).backend,
            retirement::Backend::Retired { address }
        );
        assert_eq!(s.retire(listener), Ok(Retirement::AlreadyRemoved));
        assert_eq!(s.retire(object), Ok(Retirement::Closed));
        let fresh = connect_at(s, pid, 53001);
        assert_ne!(fresh, object);
        s.poll_tcp(0).unwrap();
        assert_eq!(stream(s, fresh).backend, retirement::Backend::Live);
        assert_eq!(s.retire(fresh), Ok(Retirement::Closed));
    });
}

#[test]
fn exact_old_channel_and_listener_generation_fail_instead_of_becoming_revocation() {
    with_service(|s, _, interface, _, pid| {
        let object = connect(s, pid);
        let old = stream(s, object).channel;
        assert_eq!(s.retire(object), Ok(Retirement::Closed));
        let fresh = connect_at(s, pid, 53001);
        let pool_at = s.tcp_pool_index(interface).unwrap();
        let pool = &mut s.tcp_pools[pool_at].as_mut().unwrap().1;
        assert_eq!(
            pool.channel_binding_state(&s.network, old),
            Err(TcpFailure::StaleSocket),
            "old channel generation is an identity error, never address revocation"
        );
        let listener = pool.bind_listener6(&mut s.network, 80, 1).unwrap();
        pool.close_listener(&mut s.network, listener).unwrap();
        let replacement = pool.bind_listener6(&mut s.network, 81, 1).unwrap();
        assert_ne!(replacement, listener);
        assert_eq!(
            pool.listener_binding_state(&s.network, listener),
            Err(TcpFailure::StaleSocket),
            "old listener generation is an identity error, never address revocation"
        );
        pool.close_listener(&mut s.network, replacement).unwrap();
        assert_eq!(s.poll_tcp(0), Ok(()));
        assert_eq!(s.retire(fresh), Ok(Retirement::Closed));
    });
}

#[test]
fn link_failure_remains_an_error_and_does_not_retire_live_descriptions() {
    with_service(|s, _, interface, _, pid| {
        let object = connect(s, pid);
        s.network.set_link(interface, false).unwrap();
        let at = s.tcp_pool_index(interface).unwrap();
        assert_eq!(
            s.tcp_pools[at]
                .as_ref()
                .unwrap()
                .1
                .channel_binding_state(&s.network, stream(s, object).channel),
            Err(TcpFailure::Core(Error::LinkDown)),
            "link failure is not typed address revocation"
        );
        assert_eq!(
            s.poll_tcp(0),
            Err(tcp_errno(TcpFailure::Core(Error::LinkDown)))
        );
        assert_eq!(
            stream(s, object).backend,
            retirement::Backend::Live,
            "arbitrary backend errors must not be swallowed into normal retirement"
        );
        assert_eq!(s.stats().references, 1);
        assert_eq!(s.retire(object), Ok(Retirement::Closed));
    });
}

#[test]
fn foreign_pool_identity_is_not_normal_retirement_and_last_close_keeps_the_owned_description() {
    with_service(|s, _, interface, _, pid| {
        peer::with_peer(|other| {
            let object = connect(s, pid);
            let real = stream(s, object).channel;
            let foreign = other
                .pool
                .connect6(
                    &other.network,
                    53000,
                    Endpoint6 {
                        address: global(17),
                        port: 80,
                    },
                )
                .unwrap();
            let at = s.tcp_pool_index(interface).unwrap();
            assert_eq!(
                s.tcp_pools[at]
                    .as_ref()
                    .unwrap()
                    .1
                    .channel_binding_state(&s.network, foreign),
                Err(TcpFailure::StaleSocket),
                "foreign lease cannot be a matching retired binding"
            );
            let description_at = s.tcp_index(object).unwrap();
            s.tcp_descriptions[description_at].as_mut().unwrap().channel = foreign;
            assert_eq!(s.poll_tcp(0), Err(Errno::BadHandle));
            assert_eq!(stream(s, object).backend, retirement::Backend::Live);
            assert_eq!(
                s.retire(object),
                Err(Errno::BadHandle),
                "foreign backend close cannot silently consume an owned Service description"
            );
            assert_eq!(s.stats().references, 1);
            s.tcp_descriptions[description_at].as_mut().unwrap().channel = real;
            assert_eq!(s.retire(object), Ok(Retirement::Closed));
            peer::finish(other, &[foreign]);
        });
    });
}

#[test]
fn actual_backlog_revocation_closes_unaccepted_children_but_keeps_accepted_buffers_to_final_close()
{
    with_service(|s, r, interface, address, pid| {
        peer::with_peer(|p| {
            let object = autonomous_listener(s, pid, interface, address);
            let clients = [53000, 53001].map(|port| {
                p.pool
                    .connect6(
                        &p.network,
                        port,
                        Endpoint6 {
                            address: address.address(),
                            port: 81,
                        },
                    )
                    .unwrap()
            });
            let listener = s
                .listeners
                .iter()
                .flatten()
                .find(|d| d.id == object)
                .unwrap()
                .listener;
            let pool_at = s.tcp_pool_index(interface).unwrap();
            let mut now = 2000;
            loop {
                peer::tick(s, r, pid, interface, p, now);
                let ready = s.tcp_pools[pool_at]
                    .as_ref()
                    .unwrap()
                    .1
                    .listener_stats(&s.network, listener)
                    .unwrap()
                    .ready;
                if ready == 2 {
                    break;
                }
                now += 10;
                assert!(
                    now < 4000,
                    "two real Service listener handshakes enter backlog"
                );
            }
            let accepted = s.accept6(object, true, true).unwrap().object;
            assert_eq!(s.send(accepted, b"queued-old-epoch"), Ok(16));
            s.poll_tcp(4).unwrap();
            let old_frame = s.network.peek_egress(interface, &credit()).unwrap();
            assert!(
                matches!(old_frame.origin, crate::network::egress::Origin::Tcp(origin)
                    if matches!(origin.tuple(), crate::network::egress::Tuple::V6 { local, .. }
                        if local.address == address.address())),
                "test stages an actual old-source TCP frame before revocation"
            );
            s.network.deactivate_ipv6_slaac(interface, now).unwrap();
            assert_eq!(
                s.poll_tcp(0),
                Ok(()),
                "queued listener children reconcile before backend removal"
            );
            assert_eq!((s.stats().sockets, s.stats().references), (2, 2));
            assert_eq!(
                (
                    pool_stats(s, interface).active,
                    pool_stats(s, interface).free
                ),
                (1, 3),
                "only accepted stream retains caller buffers after backlog revocation"
            );
            assert_eq!(s.accept6(object, true, true), Err(Errno::BadHandle));
            let next = activate(&mut s.network, interface, now + 10);
            assert_eq!(next.address(), address.address());
            assert_ne!(next, address);
            s.advance(now + 1010).unwrap();
            assert_eq!(s.poll_tcp(4), Ok(()));
            assert_eq!(
                s.network.peek_egress(interface, &credit()),
                Err(Error::WouldBlock),
                "queued old-source TCP frame cannot revive on identical new address bytes"
            );
            assert_eq!(s.send(accepted, b"retired"), Err(Errno::BadHandle));
            assert_eq!(s.retire(object), Ok(Retirement::AlreadyRemoved));
            assert_eq!(pool_stats(s, interface).free, 3);
            assert_eq!(s.retire(accepted), Ok(Retirement::Closed));
            assert_eq!(pool_stats(s, interface).free, 4);
            peer::finish(p, &clients);
        });
    });
}

#[test]
fn revoked_autonomous_sibling_preserves_actual_ipv4_and_static6_binary_transfer() {
    with_service(|s, r, interface, _, pid| {
        // A link-local listener replies to a link-local peer; the existing
        // source-scope route gate deliberately rejects fe80 -> global output.
        peer::with_peer_address(local(18), |p| {
            let static6 = s
                .open_tcp6(
                    pid,
                    Tcp6Open {
                        local_port: 80,
                        peer: None,
                        read: true,
                        write: true,
                    },
                )
                .unwrap();
            let v4 = s
                .open_tcp(
                    pid,
                    TcpOpen {
                        local_port: 81,
                        peer: None,
                        read: true,
                        write: true,
                    },
                )
                .unwrap();
            let clients = [
                p.pool
                    .connect6(
                        &p.network,
                        53000,
                        Endpoint6 {
                            address: local(1),
                            port: 80,
                        },
                    )
                    .unwrap(),
                p.pool
                    .connect(
                        &p.network,
                        53001,
                        Endpoint {
                            address: Ipv4([10, 0, 0, 1]),
                            port: 81,
                        },
                    )
                    .unwrap(),
            ];
            let mut now = 2000;
            let pool_at = s.tcp_pool_index(interface).unwrap();
            loop {
                peer::tick(s, r, pid, interface, p, now);
                let states = [static6, v4].map(|object| {
                    s.tcp_pools[pool_at]
                        .as_ref()
                        .unwrap()
                        .1
                        .state(&s.network, stream(s, object).channel)
                        .unwrap()
                });
                if states == [crate::network::tcp::State::Established; 2] {
                    break;
                }
                now += 10;
                assert!(
                    now < 4000,
                    "live static6/IPv4 handshakes complete: {states:?}; peer={:?}",
                    clients.map(|channel| p.pool.state(&p.network, channel))
                );
            }
            for object in [static6, v4] {
                assert_eq!(s.send(object, b"before\0"), Ok(7));
            }
            for _ in 0..20 {
                now += 10;
                peer::tick(s, r, pid, interface, p, now);
            }
            let mut data = [0; 16];
            for channel in clients {
                assert_eq!(
                    p.pool.receive(&p.network, channel, &mut data),
                    Ok(crate::network::tcp::Read::Bytes(7))
                );
                assert_eq!(&data[..7], b"before\0");
            }
            // Reserve the autonomous descriptor without dispatching an
            // unrelated unresolved SYN ahead of the live sibling traffic.
            let old = connect(s, pid);
            s.network.deactivate_ipv6_slaac(interface, now).unwrap();
            assert_eq!(s.poll_tcp(0), Ok(()));
            assert_eq!(s.send(old, b"revoked"), Err(Errno::BadHandle));
            for channel in clients {
                assert_eq!(p.pool.send(&p.network, channel, b"after\0"), Ok(6));
            }
            for _ in 0..20 {
                now += 10;
                peer::tick(s, r, pid, interface, p, now);
            }
            for object in [static6, v4] {
                assert_eq!(
                    s.receive(object, &mut data),
                    Ok(6),
                    "live sibling still transfers binary data after address revocation"
                );
                assert_eq!(&data[..6], b"after\0");
                assert_eq!(stream(s, object).backend, retirement::Backend::Live);
                assert_eq!(s.retire(object), Ok(Retirement::Closed));
            }
            assert_eq!(s.retire(old), Ok(Retirement::Closed));
            assert_eq!(pool_stats(s, interface).free, 4);
            peer::finish(p, &clients);
        });
    });
}

#[test]
fn ipv6_status_revalidates_granted_interface_generation_after_slot_reuse() {
    with_service(|service, runtime, id, _, pid| {
        service.authorize_query(runtime, pid, [id]).unwrap();
        service.authorize_ipv6_query(runtime, pid, id).unwrap();
        service.network.remove_interface(id).unwrap();
        let other = service
            .network
            .add_interface(InterfaceConfig::loopback())
            .unwrap();
        assert_eq!(other.slot, id.slot);
        assert_ne!(other.generation, id.generation);
        let mut b = [0xa5; 1024];
        assert_eq!(
            service.query_ipv6(pid, 1, &mut b),
            Err(Errno::Io),
            "IPV6_QUERY_STALE"
        );
        assert_eq!(b, [0xa5; 1024]);
        assert_eq!(
            service.authorize_ipv6_query(runtime, pid, other),
            Err(Errno::Permission)
        );
    });
}
