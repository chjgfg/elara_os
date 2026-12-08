//! Actual Service and Runtime ownership gates for idle transport transitions.
use super::tcp_lifecycle_fixture::*;
use super::*;
use crate::network::tcp::channels::{Attachment, Lifecycle, LifecycleBusy};
use crate::network::{
    tcp::{channels::Buffers, SocketStorage},
    InterfaceConfig,
};
use crate::user_runtime::ServiceIo;
use crate::user_runtime::{Call, DeviceIo, Exit, IoResult, SysResult, STACK_BASE};
use core::{assert, assert_eq, matches};
use std::boxed::Box;

fn run(test: impl FnOnce(&mut Service<'_>, &mut TestRuntime, InterfaceId, Pid) + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let mut runtime = runtime(100_000);
            let pid = spawn(&mut runtime, 1000).pid;
            let mut network = Network::new().unwrap();
            let interface = network.add_interface(InterfaceConfig::loopback()).unwrap();
            let mut storage = [SocketStorage::EMPTY; 4];
            let (mut rx, mut tx) = ([[0; 128]; 4], [[0; 128]; 4]);
            let mut buffers: [Option<Buffers<'_>>; 4] = core::array::from_fn(|_| None);
            for (slot, (rx, tx)) in buffers.iter_mut().zip(rx.iter_mut().zip(tx.iter_mut())) {
                *slot = Some(Buffers::new(rx, tx).unwrap());
            }
            let pool = Pool::open(
                &mut network,
                interface,
                &mut storage,
                &mut buffers,
                0,
                42,
                5000,
            )
            .unwrap();
            let mut service =
                Box::new(Service::with_tcp_pools(network, [(interface, pool)]).unwrap());
            service
                .authorize(
                    &mut runtime,
                    pid,
                    Policy::tcp(
                        interface,
                        [1000, 1099],
                        Ipv4::LOOPBACK,
                        32,
                        [1, 65535],
                        [true; 2],
                    )
                    .unwrap(),
                )
                .unwrap();
            test(&mut service, &mut runtime, interface, pid);
        })
        .unwrap()
        .join()
        .unwrap();
}
fn stream(service: &mut Service<'_>, pid: Pid) -> u64 {
    service
        .open_tcp(
            pid,
            TcpOpen {
                local_port: 1000,
                peer: None,
                read: true,
                write: true,
            },
        )
        .unwrap()
}
struct Actual<'s, 'a> {
    service: &'s mut Service<'a>,
    input: [u8; 64],
}
impl DeviceIo for Actual<'_, '_> {
    fn sockets(&mut self) -> Option<&mut dyn SocketServices> {
        Some(self.service)
    }
    fn read(&mut self, object: u64, out: &mut [u8]) -> IoResult {
        assert_eq!(object, u64::MAX);
        assert_eq!(out.len(), 64);
        out.copy_from_slice(&self.input);
        IoResult::Complete(64)
    }
    fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
        panic!("no host I/O in lifecycle fixture")
    }
}
fn invoke(
    runtime: &mut TestRuntime,
    io: &mut Actual<'_, '_>,
    number: u64,
    args: [u64; 3],
) -> SysResult {
    runtime.syscall(Call { number, args }, io)
}
#[test]
fn actual_syscall49_dup_fork_denied_stream_and_exit_all_keep_pool_busy_until_last_close() {
    run(|service, runtime, interface, pid| {
        assert_eq!(runtime.dispatch().unwrap().unwrap().pid, pid);
        let fixture = runtime.grant(pid, u64::MAX, true, false).unwrap();
        let mut io = Actual {
            service,
            input: [0; 64],
        };
        for (at, word) in [3u64, 1000, 0, 0, 3, 0, 0, 0].into_iter().enumerate() {
            io.input[at * 8..at * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        assert_eq!(
            invoke(runtime, &mut io, 0, [fixture, STACK_BASE, 64]),
            SysResult::Return(64)
        );
        let handle = invoke(runtime, &mut io, 49, [0, STACK_BASE, 64]).abi();
        assert!(handle > 0);
        let duplicate = invoke(runtime, &mut io, 16, [handle as u64, 0, 0]).abi();
        assert!(duplicate > 0);
        let child = runtime.fork(pid, &mut io).unwrap();
        assert_eq!(io.service.stats().references, 4);
        let object = io
            .service
            .tcp_descriptions
            .iter()
            .flatten()
            .next()
            .unwrap()
            .id;
        io.service.deny_tcp_for_test(object).unwrap();
        assert_eq!(
            io.service.tcp_pools[0].as_ref().unwrap().1.stats().active,
            0
        );
        assert_eq!(
            io.service.suspend_tcp_pool(interface),
            Ok(Lifecycle::Busy(LifecycleBusy::UserStreams)),
            "actual dup and inherited denied capabilities keep their epoch"
        );
        assert_eq!(
            invoke(runtime, &mut io, 8, [handle as u64, 0, 0]),
            SysResult::Return(0)
        );
        assert_eq!(io.service.stats().references, 3);
        assert_eq!(
            io.service.suspend_tcp_pool(interface),
            Ok(Lifecycle::Busy(LifecycleBusy::UserStreams))
        );
        runtime.exit(child.pid, Exit::Code(0)).unwrap();
        runtime.flush_io(&mut io).unwrap();
        assert_eq!(io.service.stats().references, 1);
        assert_eq!(
            io.service.suspend_tcp_pool(interface),
            Ok(Lifecycle::Busy(LifecycleBusy::UserStreams))
        );
        assert_eq!(
            invoke(runtime, &mut io, 8, [duplicate as u64, 0, 0]),
            SysResult::Return(0)
        );
        assert_eq!(io.service.stats().references, 0);
        assert_eq!(
            io.service.suspend_tcp_pool(interface),
            Ok(Lifecycle::Suspended { epoch: 1 })
        );
    });
}
#[test]
fn ordinary_user_stream_and_all_retained_references_are_busy_without_consumption() {
    run(|service, _, interface, pid| {
        let object = stream(service, pid);
        service.retain(object).unwrap();
        service.retain(object).unwrap();
        let before = service.stats();
        assert_eq!(
            service.suspend_tcp_pool(interface),
            Ok(Lifecycle::Busy(LifecycleBusy::UserStreams)),
            "live user descriptions prevent pool suspension"
        );
        assert_eq!(service.stats(), before);
        assert_eq!(
            service.retire(object),
            Ok(Retirement::Retained { references: 2 })
        );
        assert_eq!(
            service.suspend_tcp_pool(interface),
            Ok(Lifecycle::Busy(LifecycleBusy::UserStreams))
        );
        assert_eq!(
            service.retire(object),
            Ok(Retirement::Retained { references: 1 })
        );
        assert_eq!(
            service.suspend_tcp_pool(interface),
            Ok(Lifecycle::Busy(LifecycleBusy::UserStreams))
        );
        assert_eq!(service.retire(object), Ok(Retirement::Closed));
        assert_eq!(
            service.suspend_tcp_pool(interface),
            Ok(Lifecycle::Suspended { epoch: 1 })
        );
    });
}
#[test]
fn denied_tombstone_with_no_active_channels_still_blocks_until_last_reference() {
    run(|service, _, interface, pid| {
        let object = stream(service, pid);
        service.retain(object).unwrap();
        service.deny_tcp_for_test(object).unwrap();
        assert_eq!(service.tcp_pools[0].as_ref().unwrap().1.stats().active, 0);
        let before = service.stats();
        assert_eq!(
            service.suspend_tcp_pool(interface),
            Ok(Lifecycle::Busy(LifecycleBusy::UserStreams)),
            "denied capabilities remain owned until their final close"
        );
        assert_eq!(service.stats(), before);
        service.retire(object).unwrap();
        assert_eq!(
            service.suspend_tcp_pool(interface),
            Ok(Lifecycle::Busy(LifecycleBusy::UserStreams))
        );
        assert_eq!(service.retire(object), Ok(Retirement::AlreadyRemoved));
        assert_eq!(
            service.suspend_tcp_pool(interface),
            Ok(Lifecycle::Suspended { epoch: 1 })
        );
    });
}
#[test]
fn retained_listener_capability_is_busy_after_backend_listener_retirement() {
    run(|service, _, interface, pid| {
        let object = service
            .listen_tcp(
                pid,
                TcpListen {
                    local_port: 1000,
                    backlog: 1,
                    read: true,
                    write: true,
                },
            )
            .unwrap();
        service.retain(object).unwrap();
        let listener = service
            .listeners
            .iter()
            .flatten()
            .find(|description| description.id == object)
            .unwrap()
            .listener;
        service.tcp_pools[0]
            .as_mut()
            .unwrap()
            .1
            .close_listener(&mut service.network, listener)
            .unwrap();
        assert_eq!(service.tcp_pools[0].as_ref().unwrap().1.stats().active, 0);
        let before = service.stats();
        assert_eq!(
            service.suspend_tcp_pool(interface),
            Ok(Lifecycle::Busy(LifecycleBusy::UserListeners)),
            "listener user references outlive backend reservations"
        );
        assert_eq!(service.stats(), before);
    });
}
#[test]
fn suspended_pool_does_not_interrupt_udp_or_reset_original_runtime_accounting() {
    run(|service, runtime, interface, pid| {
        let owner = runtime.io_owner(pid).unwrap();
        assert!(matches!(
            runtime.service_io(owner, 73, || ((), 73)),
            ServiceIo::Complete { .. }
        ));
        let totals = runtime.io_totals();
        let key = &service.key as *const ServiceKey;
        let wire = service.wire_stats();
        let filtered = service.filtered;
        let socket = service.network.bind_udp(interface, 2000).unwrap();
        assert_eq!(
            service.suspend_tcp_pool(interface),
            Ok(Lifecycle::Suspended { epoch: 1 })
        );
        assert_eq!(
            service.tcp_pool_attachment(interface),
            Ok(Attachment::Suspended { epoch: 1 })
        );
        for _ in 0..4 {
            service.poll_tcp(0).unwrap();
        }
        service
            .network
            .send_udp(
                socket,
                Endpoint {
                    address: Ipv4::LOOPBACK,
                    port: 2000,
                },
                b"same-network",
                0,
            )
            .unwrap();
        let frame = service
            .network
            .take_transmit(interface, &mut Budget::new(65536, 65536, 64))
            .unwrap();
        service
            .network
            .ingest(
                interface,
                frame.as_bytes(),
                0,
                &mut Budget::new(65536, 65536, 64),
            )
            .unwrap();
        let mut out = [0; 32];
        assert_eq!(
            service.network.receive_udp(socket, &mut out).unwrap().bytes,
            12
        );
        assert_eq!(&out[..12], b"same-network");
        assert_eq!(
            service.resume_tcp_pool(interface),
            Ok(Lifecycle::Attached { epoch: 2 })
        );
        assert!(core::ptr::eq(key, &service.key));
        assert_eq!(runtime.io_owner(pid).unwrap(), owner);
        assert_eq!(runtime.io_totals(), totals);
        assert_eq!(service.wire_stats(), wire);
        assert_eq!(service.filtered, filtered);
        assert!(matches!(
            runtime.service_io(owner, 927, || ((), 0)),
            ServiceIo::Complete { .. }
        ));
        assert!(
            matches!(
                runtime.service_io(owner, 1, || ((), 0)),
                ServiceIo::Wait { .. }
            ),
            "rebind preserves the original cumulative Runtime budget"
        );
    });
}
#[test]
fn foreign_identity_is_an_error_even_when_local_user_references_exist() {
    run(|service, _, interface, pid| {
        let _ = stream(service, pid);
        let mut other = Network::new().unwrap();
        let foreign = other.add_interface(InterfaceConfig::loopback()).unwrap();
        let before = service.stats();
        assert!(matches!(
            service.suspend_tcp_pool(foreign),
            Err(TcpLifecycleError::Service(_))
        ));
        assert_eq!(service.stats(), before);
        assert_eq!(
            service.tcp_pool_attachment(interface),
            Ok(Attachment::Attached { epoch: 1 })
        );
    });
}

#[test]
fn service_attaches_original_deferred_or_suspended_pool_and_resumes_it_in_place() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            for deferred in [true, false] {
                let mut network = Network::new().unwrap();
                let interface = network.add_interface(InterfaceConfig::loopback()).unwrap();
                let mut storage = [SocketStorage::EMPTY];
                let (mut rx, mut tx) = ([0; 128], [0; 128]);
                let mut buffers = [Some(Buffers::new(&mut rx, &mut tx).unwrap())];
                let pool = if deferred {
                    Pool::deferred(&network, interface, &mut storage, &mut buffers, 0, 42, 5000)
                        .unwrap()
                } else {
                    let mut pool = Pool::open(
                        &mut network,
                        interface,
                        &mut storage,
                        &mut buffers,
                        0,
                        42,
                        5000,
                    )
                    .unwrap();
                    pool.suspend(&mut network).unwrap();
                    pool
                };
                let epoch = if deferred { 0 } else { 1 };
                let attached = Service::with_tcp_pools(network, [(interface, pool)]);
                assert_eq!(
                    attached.as_ref().map(|_| ()),
                    Ok(()),
                    "Service must attach the original deferred or suspended pool"
                );
                let mut service = attached.unwrap();
                assert_eq!(
                    service.tcp_pool_attachment(interface),
                    Ok(Attachment::Suspended { epoch })
                );
                let key = &service.key as *const ServiceKey;
                let before = service.tcp_pools[0].as_ref().unwrap().1.stats();
                service.poll_tcp(0).unwrap();
                assert_eq!(
                    service.resume_tcp_pool(interface),
                    Ok(Lifecycle::Attached { epoch: epoch + 1 })
                );
                assert_eq!(service.tcp_pools[0].as_ref().unwrap().1.stats(), before);
                assert!(core::ptr::eq(key, &service.key));
                let channel = service.tcp_pools[0]
                    .as_mut()
                    .unwrap()
                    .1
                    .listen(&service.network, 80)
                    .unwrap();
                assert_eq!(
                    service.tcp_pools[0]
                        .as_ref()
                        .unwrap()
                        .1
                        .state(&service.network, channel),
                    Ok(crate::network::tcp::State::Listen)
                );
            }
        })
        .unwrap()
        .join()
        .unwrap();
}
