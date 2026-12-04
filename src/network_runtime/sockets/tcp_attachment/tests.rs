use super::*;
use crate::memory::*;
use crate::network::{
    egress::{TcpOrigin, Tuple},
    tcp::{
        channels::{Attachment, Buffers, Lifecycle},
        Read, Retirement as TransportRetirement, SocketStorage, State,
    },
    InterfaceConfig,
};
use crate::task_runtime::policy::Bandwidth;
use crate::user_runtime::{Boot, Spawn, USER_BASE};
use crate::user_runtime::{ServiceIo, SocketAddress};
use core::{assert_ne, matches};
use std::{boxed::Box, collections::BTreeMap, vec, vec::Vec};

struct Ram {
    pages: Vec<[u8; 4096]>,
    active: Option<SpaceId>,
    maps: BTreeMap<(usize, u64), u64>,
}
impl Backend for Ram {
    fn create(&mut self, _: SpaceId) -> Result<(), BackendError> {
        Ok(())
    }
    fn destroy(&mut self, id: SpaceId) {
        self.maps.retain(|(slot, _), _| *slot != id.slot());
    }
    fn activate(&mut self, id: Option<SpaceId>) {
        self.active = id;
    }
    fn is_active(&self, id: SpaceId) -> bool {
        self.active == Some(id)
    }
    fn prepare(&mut self, _: SpaceId, _: u64) -> Result<(), BackendError> {
        Ok(())
    }
    fn install(&mut self, id: SpaceId, v: u64, p: u64, _: Permissions) {
        self.maps.insert((id.slot(), v), p);
    }
    fn remove(&mut self, id: SpaceId, v: u64) {
        self.maps.remove(&(id.slot(), v));
    }
    fn read(&self, p: u64, out: &mut [u8; 4096]) {
        out.copy_from_slice(&self.pages[p as usize / 4096]);
    }
    fn write(&mut self, p: u64, bytes: &[u8; 4096]) {
        self.pages[p as usize / 4096].copy_from_slice(bytes);
    }
}
type TestRuntime = Runtime<Ram, 128, 64, 128, 2>;
fn bandwidth(burst: u64) -> Bandwidth {
    Bandwidth {
        bytes: burst,
        period: 1,
        burst,
    }
}
fn runtime(burst: u64) -> TestRuntime {
    let pool = PhysicalMemory::new(
        0,
        &[MemoryRegion {
            start: 0,
            bytes: 128 * 4096,
            kind: MemoryKind::Usable,
        }],
        &[],
        0,
    )
    .unwrap();
    Runtime::with_bandwidth(
        MemoryManager::new(
            pool,
            Ram {
                pages: vec![[0; 4096]; 128],
                active: None,
                maps: BTreeMap::new(),
            },
        ),
        bandwidth(burst),
    )
    .unwrap()
}
fn spawn(r: &mut TestRuntime, burst: u64) -> Boot {
    let mut elf = vec![0; 8192];
    elf[..7].copy_from_slice(&[127, 69, 76, 70, 2, 1, 1]);
    for (at, value, n) in [
        (16, 2u64, 2),
        (18, 62, 2),
        (20, 1, 4),
        (24, USER_BASE + 4096, 8),
        (32, 64, 8),
        (52, 64, 2),
        (54, 56, 2),
        (56, 1, 2),
        (64, 1, 4),
        (68, 5, 4),
        (72, 4096, 8),
        (80, USER_BASE + 4096, 8),
        (96, 16, 8),
        (104, 4096, 8),
        (112, 4096, 8),
    ] {
        elf[at..at + n].copy_from_slice(&value.to_le_bytes()[..n]);
    }
    elf[4096..4112].copy_from_slice(b"ELARA ELF BYTES!");
    r.spawn(
        &elf,
        Spawn {
            bandwidth: bandwidth(burst),
            ..Spawn::default()
        },
    )
    .unwrap()
}
fn on_stack(action: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(action)
        .unwrap()
        .join()
        .unwrap();
}

fn credit() -> Budget {
    Budget::new(1_000_000, 1_000_000, 1000)
}
fn service() -> (Service<'static>, InterfaceId) {
    let mut network = Network::new().unwrap();
    let id = network.add_interface(InterfaceConfig::loopback()).unwrap();
    (Service::new(network).unwrap(), id)
}
fn test_pool<const N: usize>(service: &mut Service<'static>, id: InterfaceId) -> Pool<'static> {
    // Test-only fixed allocations; production attachment never allocates storage.
    let storage = Box::leak(Box::new([SocketStorage::EMPTY; N]));
    let mut buffers: [Option<Buffers<'static>>; N] = core::array::from_fn(|_| {
        Some(Buffers::new(Box::leak(Box::new([0; 64])), Box::leak(Box::new([0; 64]))).unwrap())
    });
    Pool::open(&mut service.network, id, storage, &mut buffers, 0, 17, 5000).unwrap()
}
fn deferred_pool(service: &Service<'static>, id: InterfaceId) -> Pool<'static> {
    let storage = Box::leak(Box::new([SocketStorage::EMPTY; 2]));
    let mut buffers = core::array::from_fn::<_, 2, _>(|_| {
        Some(Buffers::new(Box::leak(Box::new([0; 64])), Box::leak(Box::new([0; 64]))).unwrap())
    });
    Pool::deferred(&service.network, id, storage, &mut buffers, 0, 17, 5000).unwrap()
}
fn rejected<'a>(outcome: TcpAttachment<'a>, expected: TcpAttachError, assertion: &str) -> Pool<'a> {
    assert!(
        matches!(&outcome, TcpAttachment::Rejected { .. }),
        "assertion failed: {assertion}: unexpectedly attached"
    );
    match outcome {
        TcpAttachment::Rejected { pool, reason } => {
            assert_eq!(reason, expected, "{assertion}");
            pool
        }
        TcpAttachment::Attached => unreachable!("validated rejection above"),
    }
}
fn attached(outcome: TcpAttachment<'_>) {
    match outcome {
        TcpAttachment::Attached => {}
        TcpAttachment::Rejected { reason, .. } => panic!("expected attachment: {reason:?}"),
    }
}
fn peer() -> Endpoint {
    Endpoint {
        address: Ipv4::LOOPBACK,
        port: 80,
    }
}
fn queued_syn(service: &mut Service<'static>, id: InterfaceId) -> (Pool<'static>, Channel) {
    let mut pool = test_pool::<1>(service, id);
    let channel = pool.connect(&service.network, 53000, peer()).unwrap();
    assert!(pool.poll(&mut service.network, 0, 4).unwrap().queued > 0);
    (pool, channel)
}
fn backpressured(
    service: &mut Service<'_>,
    runtime: &mut TestRuntime,
    owner: IoOwner,
    id: InterfaceId,
) -> Vec<u8> {
    let before = runtime.io_totals();
    let mut packet = Vec::new();
    let result = service
        .transmit(runtime, owner, id, &mut credit(), |bytes| {
            packet.extend_from_slice(bytes);
            TransmitStatus::<()>::Backpressured
        })
        .unwrap();
    assert!(
        matches!(result, Transmit::Backpressured { charged } if charged == packet.len() as u64)
    );
    let after = runtime.io_totals();
    assert_eq!(after.0 - before.0, packet.len() as u64);
    assert_eq!(after.1, before.1);
    packet
}
fn relay(
    service: &mut Service<'_>,
    runtime: &mut TestRuntime,
    owner: IoOwner,
    id: InterfaceId,
    now: u64,
) {
    service.advance(now).unwrap();
    service.poll_tcp(4).unwrap();
    for _ in 0..8 {
        let mut packet = Vec::new();
        match service.transmit(runtime, owner, id, &mut credit(), |bytes| {
            packet.extend_from_slice(bytes);
            TransmitStatus::<()>::Accepted
        }) {
            Ok(Transmit::Accepted { .. }) => {
                assert!(matches!(
                    service.ingest(runtime, owner, id, &packet, &mut credit()),
                    Ok(Ingest::Processed { result: Ok(_), .. })
                ));
            }
            Err(OpenError::Network(Error::WouldBlock)) => break,
            other => panic!("relay: {other:?}"),
        }
    }
}

#[test]
fn tcp_attachment_invalid_interface_keeps_live_pool_queue_identity_and_budget() {
    on_stack(|| {
        let (mut service, id) = service();
        let mut runtime = runtime(1_000_000);
        let process = spawn(&mut runtime, 1_000_000);
        let owner = runtime.io_owner(process.pid).unwrap();
        let (pool, channel) = queued_syn(&mut service, id);
        let stats = pool.stats();
        let snapshot = service.network.interface_snapshot(id).unwrap();
        let egress = service.network.peek_egress(id, &credit()).unwrap();
        let bytes = backpressured(&mut service, &mut runtime, owner, id);
        let totals = runtime.io_totals();
        let core_stats = service.network.stats(id).unwrap();
        let invalid = InterfaceId {
            slot: usize::MAX,
            ..id
        };
        let mut pool = rejected(
            service.try_attach_tcp_pool(invalid, pool),
            TcpAttachError::Interface(Error::StaleInterface),
            "requested interface gate must reject before moving the pool",
        );
        assert_eq!(
            pool.interface_id(&service.network),
            Ok(id),
            "rejected live pool must retain full identity"
        );
        assert_eq!(
            pool.state(&service.network, channel),
            Ok(State::SynSent),
            "rejected live pool must retain original channel"
        );
        assert_eq!(pool.stats(), stats);
        assert_eq!(service.network.interface_snapshot(id).unwrap(), snapshot);
        assert_eq!(service.network.peek_egress(id, &credit()).unwrap(), egress);
        assert_eq!(runtime.io_totals(), totals);
        assert_eq!(service.network.stats(id).unwrap(), core_stats);
        assert_eq!(
            backpressured(&mut service, &mut runtime, owner, id),
            bytes,
            "rejected pool must keep exact queued original bytes"
        );
        let mut storage = [SocketStorage::EMPTY];
        let (mut rx, mut tx) = ([0; 64], [0; 64]);
        let mut buffers = [Some(Buffers::new(&mut rx, &mut tx).unwrap())];
        assert!(
            matches!(
                Pool::open(
                    &mut service.network,
                    id,
                    &mut storage,
                    &mut buffers,
                    0,
                    19,
                    5000
                ),
                Err(TcpFailure::Core(Error::TransportInUse))
            ),
            "rejection must not release original Network transport"
        );
        assert!(buffers[0].is_some());
        assert_eq!(
            pool.release(&mut service.network, channel, TcpRemove::AbortUnconfirmed),
            Ok(TcpRelease::Reusable)
        );
        attached(service.try_attach_tcp_pool(id, pool));
        assert_eq!(service.tcp_pools.iter().flatten().count(), 1);
    });
}

#[test]
fn tcp_attachment_interface_mismatch_returns_pool_for_correct_retry() {
    on_stack(|| {
        let (mut service, id) = service();
        let other = service
            .network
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
        let mut pool = test_pool::<2>(&mut service, id);
        let listener = pool.bind_listener(&mut service.network, 80, 1).unwrap();
        let channel = pool.connect(&service.network, 53000, peer()).unwrap();
        let listener_stats = pool.listener_stats(&service.network, listener).unwrap();
        let stats = pool.stats();
        let pool = rejected(
            service.try_attach_tcp_pool(other, pool),
            TcpAttachError::InterfaceMismatch {
                requested: other,
                actual: id,
            },
            "matching Network is insufficient for a different live interface",
        );
        assert_eq!(pool.stats(), stats);
        assert_eq!(
            pool.listener_stats(&service.network, listener).unwrap(),
            listener_stats,
            "rejection must preserve the full listener identity and backlog"
        );
        assert_eq!(pool.state(&service.network, channel), Ok(State::SynSent));
        attached(service.try_attach_tcp_pool(id, pool));
        assert_eq!(service.tcp_pools[0].as_ref().unwrap().0, id);
    });
}

#[test]
fn tcp_attachment_foreign_service_returns_original_pool_with_its_queue_intact() {
    on_stack(|| {
        let (mut original, id) = service();
        let (mut foreign, foreign_id) = service();
        let (pool, channel) = queued_syn(&mut original, id);
        let stats = pool.stats();
        let egress = original.network.peek_egress(id, &credit()).unwrap();
        let mut pool = rejected(
            foreign.try_attach_tcp_pool(foreign_id, pool),
            TcpAttachError::Pool(TcpFailure::Core(Error::StaleInterface)),
            "foreign Pool must keep the original transport error",
        );
        assert_eq!(pool.stats(), stats);
        assert_eq!(pool.state(&original.network, channel), Ok(State::SynSent));
        assert_eq!(original.network.peek_egress(id, &credit()).unwrap(), egress);
        assert_eq!(
            pool.shutdown(&mut foreign.network),
            Err(TcpFailure::Core(Error::StaleInterface))
        );
        assert_eq!(pool.state(&original.network, channel), Ok(State::SynSent));
        attached(original.try_attach_tcp_pool(id, pool));
        assert_eq!(foreign.tcp_pools.iter().flatten().count(), 0);
    });
}

#[test]
fn tcp_attachment_closed_pool_returns_bad_handle_without_losing_the_input() {
    on_stack(|| {
        let (mut service, id) = service();
        let mut pool = test_pool::<1>(&mut service, id);
        assert_eq!(
            pool.shutdown(&mut service.network),
            Ok(TransportRetirement::Closed)
        );
        let stats = pool.stats();
        let reason = TcpAttachError::Pool(TcpFailure::Closed);
        assert_eq!(
            reason.errno(),
            Errno::BadHandle,
            "closed Pool must preserve legacy BadHandle mapping"
        );
        let mut pool = rejected(
            service.try_attach_tcp_pool(id, pool),
            reason,
            "closed Pool must reject and return the closed input",
        );
        assert_eq!(pool.stats(), stats);
        assert_eq!(pool.interface_id(&service.network), Err(TcpFailure::Closed));
        assert_eq!(pool.shutdown(&mut service.network), Err(TcpFailure::Closed));
        let fresh = test_pool::<1>(&mut service, id);
        attached(service.try_attach_tcp_pool(id, fresh));
    });
}

#[test]
fn tcp_attachment_already_attached_preserves_both_pools_and_active_candidate() {
    on_stack(|| {
        let (mut service, id) = service();
        let old = test_pool::<1>(&mut service, id);
        attached(service.try_attach_tcp_pool(id, old));
        // Existing public Pool shutdown leaves the containing Service slot in
        // place. Exercise that real closed-slot state, not fabricated identities.
        service.tcp_pools[0]
            .as_mut()
            .unwrap()
            .1
            .shutdown(&mut service.network)
            .unwrap();
        let old_stats = service.tcp_pools[0].as_ref().unwrap().1.stats();
        let (pool, channel) = queued_syn(&mut service, id);
        let stats = pool.stats();
        let mut pool = rejected(
            service.try_attach_tcp_pool(id, pool),
            TcpAttachError::AlreadyAttached { interface: id },
            "AlreadyAttached must not overwrite the original Service slot",
        );
        assert_eq!(service.tcp_pools.iter().flatten().count(), 1);
        assert_eq!(service.tcp_pools[0].as_ref().unwrap().1.stats(), old_stats);
        assert_eq!(
            service.tcp_pools[0]
                .as_ref()
                .unwrap()
                .1
                .interface_id(&service.network),
            Err(TcpFailure::Closed)
        );
        assert_eq!(pool.stats(), stats);
        assert_eq!(pool.state(&service.network, channel), Ok(State::SynSent));
        assert_eq!(
            pool.shutdown(&mut service.network),
            Ok(TransportRetirement::Closed)
        );
    });
}

#[test]
fn tcp_attachment_full_service_returns_no_memory_and_recoverable_live_pool() {
    on_stack(|| {
        let (mut service, mut id) = service();
        for _ in 0..crate::network::INTERFACES {
            let pool = test_pool::<1>(&mut service, id);
            attached(service.try_attach_tcp_pool(id, pool));
            service.network.remove_interface(id).unwrap();
            id = service
                .network
                .add_interface(InterfaceConfig::loopback())
                .unwrap();
        }
        let original_stats: Vec<_> = service
            .tcp_pools
            .iter()
            .flatten()
            .map(|(_, p)| p.stats())
            .collect();
        let (pool, channel) = queued_syn(&mut service, id);
        let stats = pool.stats();
        let mut pool = rejected(
            service.try_attach_tcp_pool(id, pool),
            TcpAttachError::NoMemory,
            "full attachment array must preserve NoMemory and the rejected input",
        );
        assert_eq!(TcpAttachError::NoMemory.errno(), Errno::NoMemory);
        assert_eq!(pool.stats(), stats);
        assert_eq!(pool.state(&service.network, channel), Ok(State::SynSent));
        assert_eq!(
            service
                .tcp_pools
                .iter()
                .flatten()
                .map(|(_, p)| p.stats())
                .collect::<Vec<_>>(),
            original_stats
        );
        assert_eq!(
            pool.shutdown(&mut service.network),
            Ok(TransportRetirement::Closed)
        );
    });
}

#[test]
fn tcp_attachment_stale_interface_and_stale_pool_keep_distinct_errors_and_recovery() {
    on_stack(|| {
        let (mut service, old) = service();
        let pool = test_pool::<1>(&mut service, old);
        let stats = pool.stats();
        service.network.remove_interface(old).unwrap();
        let current = service
            .network
            .add_interface(InterfaceConfig::loopback())
            .unwrap();
        assert_ne!(old, current);
        let pool = rejected(
            service.try_attach_tcp_pool(old, pool),
            TcpAttachError::Interface(Error::StaleInterface),
            "stale requested InterfaceId must reject before Pool validation",
        );
        let mut pool = rejected(
            service.try_attach_tcp_pool(current, pool),
            TcpAttachError::Pool(TcpFailure::Core(Error::StaleInterface)),
            "new same-slot InterfaceId must not adopt the old Pool",
        );
        assert_eq!(pool.stats(), stats);
        assert_eq!(
            pool.shutdown(&mut service.network),
            Ok(TransportRetirement::AlreadyRemoved)
        );
    });
}

#[test]
fn tcp_attachment_retry_uses_original_stream_buffers_without_granting_user_rights() {
    on_stack(|| {
        let (mut service, id) = service();
        let mut runtime = runtime(1_000_000);
        let process = spawn(&mut runtime, 1_000_000);
        let owner = runtime.io_owner(process.pid).unwrap();
        let mut pool = test_pool::<2>(&mut service, id);
        let server = pool.listen(&service.network, 80).unwrap();
        let client = pool.connect(&service.network, 53000, peer()).unwrap();
        let invalid = InterfaceId {
            slot: usize::MAX,
            ..id
        };
        let pool = rejected(
            service.try_attach_tcp_pool(invalid, pool),
            TcpAttachError::Interface(Error::StaleInterface),
            "failed attach must retain original stream buffers for retry",
        );
        let totals = runtime.io_totals();
        attached(service.try_attach_tcp_pool(id, pool));
        assert_eq!(runtime.io_totals(), totals);
        assert_eq!((service.stats().actors, service.stats().sockets), (0, 0));
        assert_eq!(
            service.open_tcp(
                process.pid,
                TcpOpen {
                    local_port: 53001,
                    peer: Some(crate::user_runtime::SocketAddress {
                        ipv4: Ipv4::LOOPBACK.0,
                        port: 80
                    }),
                    read: true,
                    write: true
                }
            ),
            Err(Errno::Permission)
        );
        let mut query = [0; crate::user_runtime::sockets::QUERY_BYTES];
        assert_eq!(
            service.query_snapshot(process.pid, &mut query),
            Err(Errno::Permission)
        );
        let mut dhcp = [0; crate::user_runtime::sockets::DHCP_CONTROL_BYTES];
        assert_eq!(
            service.control_dhcp(
                process.pid,
                crate::user_runtime::sockets::DhcpAction::Status,
                &mut dhcp
            ),
            Err(Errno::Permission)
        );
        service.poll_tcp(4).unwrap();
        let before = runtime.io_totals();
        let mut called = false;
        assert!(service
            .transmit(&mut runtime, owner, id, &mut Budget::new(0, 0, 0), |_| {
                called = true;
                TransmitStatus::<()>::Accepted
            })
            .is_err());
        assert!(!called);
        assert_eq!(runtime.io_totals(), before);
        for now in (0..200).step_by(10) {
            relay(&mut service, &mut runtime, owner, id, now);
        }
        let pool = &mut service.tcp_pools[0].as_mut().unwrap().1;
        assert_eq!(pool.state(&service.network, client), Ok(State::Established));
        assert_eq!(pool.state(&service.network, server), Ok(State::Established));
        assert_eq!(
            pool.send(&service.network, client, &[0x5a; 96]),
            Ok(64),
            "the original bounded TX buffer must still back the returned Pool"
        );
        for now in (200..400).step_by(10) {
            relay(&mut service, &mut runtime, owner, id, now);
        }
        let pool = &mut service.tcp_pools[0].as_mut().unwrap().1;
        let mut out = [0; 96];
        assert_eq!(
            pool.receive(&service.network, server, &mut out),
            Ok(Read::Bytes(64))
        );
        assert_eq!(&out[..64], &[0x5a; 64]);
        assert_eq!(pool.stats().buffer_bytes, 256);
        assert!(runtime.io_totals().0 > before.0 && runtime.io_totals().1 > before.1);
    });
}

#[test]
fn tcp_attachment_legacy_api_preserves_success_and_error_mappings() {
    on_stack(|| {
        let (mut service, id) = service();
        let mut pool = test_pool::<1>(&mut service, id);
        pool.shutdown(&mut service.network).unwrap();
        assert_eq!(service.attach_tcp_pool(id, pool), Err(Errno::BadHandle));
        let pool = test_pool::<1>(&mut service, id);
        assert_eq!(service.attach_tcp_pool(id, pool), Ok(()));
        assert_eq!(
            TcpAttachError::Interface(Error::StaleInterface).errno(),
            Errno::Io
        );
        assert_eq!(
            TcpAttachError::InterfaceMismatch {
                requested: id,
                actual: id
            }
            .errno(),
            Errno::Invalid
        );
        assert_eq!(
            TcpAttachError::AlreadyAttached { interface: id }.errno(),
            Errno::Invalid
        );
    });
}

#[test]
fn tcp_attachment_deferred_and_suspended_preserve_queue_grant_and_original_runtime() {
    on_stack(|| {
        for deferred in [true, false] {
            let (mut service, id) = service();
            let mut runtime = runtime(1000);
            let process = spawn(&mut runtime, 1000);
            let owner = runtime.io_owner(process.pid).unwrap();
            service
                .authorize(
                    &mut runtime,
                    process.pid,
                    Policy::tcp(id, [1000, 1099], Ipv4::LOOPBACK, 32, [80, 80], [true; 2]).unwrap(),
                )
                .unwrap();
            assert!(matches!(
                runtime.service_io(owner, 73, || ((), 73)),
                ServiceIo::Complete { .. }
            ));
            let mut pool = if deferred {
                deferred_pool(&service, id)
            } else {
                test_pool::<2>(&mut service, id)
            };
            let epoch = if deferred { 0 } else { 1 };
            if !deferred {
                assert_eq!(
                    pool.suspend(&mut service.network),
                    Ok(Lifecycle::Suspended { epoch })
                );
            }
            let socket = service.network.bind_udp(id, 2000).unwrap();
            service
                .network
                .send_udp(
                    socket,
                    Endpoint {
                        address: Ipv4::LOOPBACK,
                        port: 2000,
                    },
                    b"same-queued-bytes",
                    0,
                )
                .unwrap();
            let candidate = service.network.peek_egress(id, &credit()).unwrap();
            let mut expected_packet = Vec::new();
            assert_eq!(
                service.network.transmit_with(id, &mut credit(), |bytes| {
                    expected_packet.extend_from_slice(bytes);
                    TransmitStatus::<()>::Backpressured
                }),
                Ok(TransmitStatus::Backpressured)
            );
            let stats = service.stats();
            let pool_stats = pool.stats();
            let totals = runtime.io_totals();
            let policy = service
                .domains
                .iter()
                .flatten()
                .next()
                .unwrap()
                .policies
                .unwrap()
                .iter()
                .next()
                .unwrap();
            let key = &service.key as *const ServiceKey;
            let snapshot = service.network.interface_snapshot(id).unwrap();
            assert_eq!(
                pool.interface_id(&service.network),
                Err(TcpFailure::InvalidState)
            );
            assert!(
                matches!(
                    service.try_attach_tcp_pool(id, pool),
                    TcpAttachment::Attached
                ),
                "assertion failed: typed attachment must accept original deferred or suspended storage"
            );
            assert_eq!(
                service.tcp_pool_attachment(id),
                Ok(Attachment::Suspended { epoch })
            );
            assert_eq!(service.stats(), stats);
            assert_eq!(service.network.interface_snapshot(id).unwrap(), snapshot);
            assert_eq!(
                service.network.peek_egress(id, &credit()).unwrap(),
                candidate
            );
            assert_eq!(
                service.resume_tcp_pool(id),
                Ok(Lifecycle::Attached { epoch: epoch + 1 })
            );
            assert_eq!(service.tcp_pools[0].as_ref().unwrap().1.stats(), pool_stats);
            assert_eq!(service.network.config(id).unwrap().address, Ipv4::LOOPBACK);
            assert_eq!(
                service
                    .domains
                    .iter()
                    .flatten()
                    .next()
                    .unwrap()
                    .policies
                    .unwrap()
                    .iter()
                    .next()
                    .unwrap(),
                policy
            );
            assert_eq!(runtime.io_owner(process.pid).unwrap(), owner);
            assert_eq!(runtime.io_totals(), totals);
            assert!(core::ptr::eq(key, &service.key));
            assert_eq!(
                service.network.peek_egress(id, &credit()).unwrap(),
                candidate
            );
            let packet = service.network.take_transmit(id, &mut credit()).unwrap();
            assert_eq!(
                packet.as_bytes(),
                expected_packet.as_slice(),
                "typed attachment and resume preserve exact queued UDP bytes"
            );
            let request = TcpOpen {
                local_port: 1000,
                peer: Some(SocketAddress {
                    ipv4: Ipv4::LOOPBACK.0,
                    port: 80,
                }),
                read: true,
                write: true,
            };
            let denied = TcpOpen {
                local_port: 1100,
                ..request
            };
            assert_eq!(
                service.open_tcp(process.pid, denied),
                Err(Errno::Permission)
            );
            assert!(
                service.open_tcp(process.pid, request).is_ok(),
                "typed attachment retains the original explicit grant"
            );
            assert!(matches!(
                runtime.service_io(owner, 927, || ((), 0)),
                ServiceIo::Complete { .. }
            ));
            assert!(
                matches!(
                    runtime.service_io(owner, 1, || ((), 0)),
                    ServiceIo::Wait { .. }
                ),
                "typed attachment cannot reset the original cumulative budget"
            );
        }
    });
}

#[test]
fn tcp_attachment_same_address_resume_rejects_old_channel_listener_and_wire_epoch() {
    on_stack(|| {
        let (mut service, id) = service();
        let mut pool = test_pool::<2>(&mut service, id);
        let channel = pool.listen(&service.network, 80).unwrap();
        pool.release(&mut service.network, channel, TcpRemove::AbortUnconfirmed)
            .unwrap();
        let listener = pool.bind_listener(&mut service.network, 81, 1).unwrap();
        pool.close_listener(&mut service.network, listener).unwrap();
        let origin = TcpOrigin {
            interface: id,
            epoch: 1,
            tuple: Tuple::V4 {
                local: Endpoint {
                    address: Ipv4::LOOPBACK,
                    port: 80,
                },
                peer: peer(),
            },
        };
        assert_eq!(
            pool.suspend(&mut service.network),
            Ok(Lifecycle::Suspended { epoch: 1 })
        );
        let before = pool.stats();
        attached(service.try_attach_tcp_pool(id, pool));
        assert_eq!(
            service.resume_tcp_pool(id),
            Ok(Lifecycle::Attached { epoch: 2 }),
            "typed same-address resume must acquire a fresh epoch"
        );
        let pool = &mut service.tcp_pools[0].as_mut().unwrap().1;
        assert_eq!(pool.stats(), before);
        assert_eq!(
            pool.state(&service.network, channel),
            Err(TcpFailure::StaleSocket)
        );
        assert_eq!(
            pool.listener_stats(&service.network, listener),
            Err(TcpFailure::StaleSocket)
        );
        assert_eq!(
            pool.wire_binding(&service.network, origin),
            Err(TcpFailure::StaleSocket),
            "typed attachment cannot revive old wire epochs at the same address"
        );
        assert_eq!(pool.listen(&service.network, 80), Err(TcpFailure::PortUsed));
        let fresh = pool.listen(&service.network, 82).unwrap();
        assert_ne!(fresh, channel);
        assert_eq!(pool.state(&service.network, fresh), Ok(State::Listen));
    });
}

#[test]
fn tcp_attachment_superseded_suspended_epoch_cannot_be_revived_by_same_address() {
    on_stack(|| {
        let (mut service, id) = service();
        let mut old = test_pool::<1>(&mut service, id);
        assert_eq!(
            old.suspend(&mut service.network),
            Ok(Lifecycle::Suspended { epoch: 1 })
        );
        let before = old.stats();
        let mut current = test_pool::<1>(&mut service, id);
        assert_eq!(
            current.suspend(&mut service.network),
            Ok(Lifecycle::Suspended { epoch: 2 })
        );
        let snapshot = service.network.interface_snapshot(id).unwrap();
        let old = rejected(
            service.try_attach_tcp_pool(id, old),
            TcpAttachError::Pool(TcpFailure::Core(Error::StaleTransport)),
            "typed attachment must reject superseded suspended epochs even at the same address",
        );
        assert_eq!(old.stats(), before);
        assert_eq!(
            old.interface_identity(&service.network),
            Err(TcpFailure::Core(Error::StaleTransport))
        );
        assert_eq!(service.network.interface_snapshot(id).unwrap(), snapshot);
        assert_eq!(service.tcp_pools.iter().flatten().count(), 0);
        attached(service.try_attach_tcp_pool(id, current));
        assert_eq!(
            service.resume_tcp_pool(id),
            Ok(Lifecycle::Attached { epoch: 3 })
        );
        let _old = rejected(
            service.try_attach_tcp_pool(id, old),
            TcpAttachError::Pool(TcpFailure::Core(Error::StaleTransport)),
            "a new active epoch must not revive a rejected suspended pool",
        );
        assert_eq!(
            service.tcp_pool_attachment(id),
            Ok(Attachment::Attached { epoch: 3 })
        );
    });
}

#[test]
fn tcp_attachment_foreign_suspended_rejection_returns_original_for_legal_retry() {
    on_stack(|| {
        let (mut original, id) = service();
        let (mut foreign, foreign_id) = service();
        let mut pool = test_pool::<1>(&mut original, id);
        pool.suspend(&mut original.network).unwrap();
        let before = pool.stats();
        let pool = rejected(
            foreign.try_attach_tcp_pool(foreign_id, pool),
            TcpAttachError::Pool(TcpFailure::Core(Error::StaleInterface)),
            "foreign suspended storage must return to its original Network",
        );
        let invalid = InterfaceId {
            slot: usize::MAX,
            ..id
        };
        let pool = rejected(
            original.try_attach_tcp_pool(invalid, pool),
            TcpAttachError::Interface(Error::StaleInterface),
            "invalid requested interface must also return the original suspended pool",
        );
        assert_eq!(
            pool.attachment(&original.network),
            Ok(Attachment::Suspended { epoch: 1 }),
            "rejection must preserve the original suspended transport for retry"
        );
        assert_eq!(pool.stats(), before);
        attached(original.try_attach_tcp_pool(id, pool));
        assert_eq!(
            original.resume_tcp_pool(id),
            Ok(Lifecycle::Attached { epoch: 2 })
        );
        assert_eq!(foreign.tcp_pools.iter().flatten().count(), 0);
    });
}
