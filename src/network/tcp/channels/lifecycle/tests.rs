use super::*;
use crate::network::egress::{Origin, TcpOrigin, Tuple};
use crate::network::{
    wire, Budget, Endpoint, Error, Frame, InterfaceConfig, Ipv4, Ipv6, Ipv6Config, Mac, Receive,
};
use core::{assert, assert_eq, assert_ne, matches};
#[path = "dhcp.rs"]
mod dhcp;
struct Node<'a> {
    network: Network,
    interface: InterfaceId,
    pool: Pool<'a>,
}
fn node<'a>(storage: &'a mut [SocketStorage<'a>], buffers: &mut [Option<Buffers<'a>>]) -> Node<'a> {
    numbered_node(1, storage, buffers)
}
fn numbered_node<'a>(
    n: u8,
    storage: &'a mut [SocketStorage<'a>],
    buffers: &mut [Option<Buffers<'a>>],
) -> Node<'a> {
    let mut network = Network::new().unwrap();
    let interface = network
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, n]), Ipv4([10, 0, 0, n]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    let pool = Pool::open(&mut network, interface, storage, buffers, 0, 42, 5000).unwrap();
    Node {
        network,
        interface,
        pool,
    }
}
fn paired_buffers<'a, const N: usize>(
    rx: &'a mut [[u8; 128]; N],
    tx: &'a mut [[u8; 128]; N],
) -> [Option<Buffers<'a>>; N] {
    let mut buffers = core::array::from_fn(|_| None);
    for (slot, (rx, tx)) in buffers.iter_mut().zip(rx.iter_mut().zip(tx.iter_mut())) {
        *slot = Some(Buffers::new(rx, tx).unwrap());
    }
    buffers
}
fn run(test: impl FnOnce(&mut Node<'_>) + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let mut storage = [SocketStorage::EMPTY; 4];
            let (mut rx, mut tx) = ([[0; 128]; 4], [[0; 128]; 4]);
            let mut buffers = paired_buffers(&mut rx, &mut tx);
            let mut node = node(&mut storage, &mut buffers);
            test(&mut node);
        })
        .unwrap()
        .join()
        .unwrap();
}
fn credit() -> Budget {
    Budget::new(1_000_000, 1_000_000, 1000)
}
fn peer() -> Endpoint {
    Endpoint {
        address: Ipv4([10, 0, 0, 2]),
        port: 80,
    }
}
fn ip_tcp(source: Endpoint, destination: Endpoint) -> Frame {
    let mut pseudo = [0; 32];
    pseudo[..4].copy_from_slice(&source.address.0);
    pseudo[4..8].copy_from_slice(&destination.address.0);
    pseudo[9] = 6;
    pseudo[11] = 20;
    let tcp = &mut pseudo[12..];
    tcp[..2].copy_from_slice(&source.port.to_be_bytes());
    tcp[2..4].copy_from_slice(&destination.port.to_be_bytes());
    tcp[7] = 1;
    tcp[12] = 0x50;
    tcp[13] = 2;
    tcp[14..16].copy_from_slice(&1024u16.to_be_bytes());
    let checksum = wire::checksum(&pseudo);
    pseudo[28..30].copy_from_slice(&checksum.to_be_bytes());
    wire::ipv4(source.address, destination.address, 6, &pseudo[12..])
}
fn outgoing(_node: &Node<'_>) -> Frame {
    ip_tcp(
        Endpoint {
            address: Ipv4([10, 0, 0, 1]),
            port: 53000,
        },
        peer(),
    )
    .clone()
}
fn relay(a: &mut Node<'_>, b: &mut Node<'_>, now: u64) {
    while let Ok(frame) = a.network.take_transmit(a.interface, &mut credit()) {
        b.network
            .ingest(b.interface, frame.as_bytes(), now, &mut credit())
            .unwrap();
    }
}
fn exchange(a: &mut Node<'_>, b: &mut Node<'_>, now: u64) {
    a.pool.poll(&mut a.network, now, 4).unwrap();
    relay(a, b, now);
    b.pool.poll(&mut b.network, now, 4).unwrap();
    relay(b, a, now);
}

#[test]
fn active_and_closed_unreleased_channels_are_busy_without_mutation() {
    run(|node| {
        let channel = node.pool.listen(&node.network, 80).unwrap();
        let before = node.pool.stats();
        assert_eq!(
            node.pool.suspend(&mut node.network),
            Ok(Lifecycle::Busy(LifecycleBusy::Channels)),
            "owned channels prevent suspension"
        );
        node.pool
            .transport
            .retire(&mut node.network, channel.0, Remove::AbortUnconfirmed)
            .unwrap();
        assert_eq!(node.pool.state(&node.network, channel), Ok(State::Closed));
        assert_eq!(
            node.pool.suspend(&mut node.network),
            Ok(Lifecycle::Busy(LifecycleBusy::Channels)),
            "closed channel remains owned until release"
        );
        assert_eq!(node.pool.stats(), before);
        node.pool
            .release(&mut node.network, channel, Remove::AbortUnconfirmed)
            .unwrap();
        assert!(matches!(
            node.pool.suspend(&mut node.network),
            Ok(Lifecycle::Suspended { .. })
        ));
    });
}
#[test]
fn listener_body_and_pending_backlog_are_busy_even_if_active_counter_is_zero() {
    run(|node| {
        let listener = node.pool.bind_listener(&mut node.network, 80, 1).unwrap();
        assert_eq!(
            node.pool.suspend(&mut node.network),
            Ok(Lifecycle::Busy(LifecycleBusy::Listeners)),
            "listener body owns the listening epoch"
        );
        node.pool
            .close_listener(&mut node.network, listener)
            .unwrap();
        let listener = node.pool.bind_listener(&mut node.network, 81, 1).unwrap();
        // Explicitly exercise the body independently of its transport reservations.
        for at in 0..node.pool.slots.len() {
            if let Slot::Pending { id, .. } = node.pool.slots[at] {
                node.pool
                    .release_slot(&mut node.network, at, id, Remove::AbortUnconfirmed)
                    .unwrap();
            }
        }
        assert_eq!(node.pool.stats().active, 0);
        assert_eq!(
            node.pool.suspend(&mut node.network),
            Ok(Lifecycle::Busy(LifecycleBusy::Listeners)),
            "zero channels do not erase listener ownership"
        );
        node.pool
            .close_listener(&mut node.network, listener)
            .unwrap();
    });
}
#[test]
fn staged_bytes_are_busy_and_keep_fifo_bytes_counters_and_epoch() {
    run(|node| {
        let packet = outgoing(node);
        assert!(node.pool.transport.outgoing.push(packet.clone()).is_ok());
        let before = node.network.stats(node.interface).unwrap();
        assert_eq!(
            node.pool.suspend(&mut node.network),
            Ok(Lifecycle::Busy(LifecycleBusy::StagedTransmit)),
            "old staged TCP bytes cannot acquire a new epoch"
        );
        assert_eq!(
            node.pool.transport.outgoing.front().unwrap().as_bytes(),
            packet.as_bytes()
        );
        assert_eq!(
            node.pool.attachment(&node.network),
            Ok(Attachment::Attached { epoch: 1 })
        );
        assert_eq!(node.network.stats(node.interface).unwrap(), before);
    });
}
#[test]
fn core_tcp_receive_is_busy_and_does_not_discard_received_bytes() {
    run(|node| {
        let incoming = ip_tcp(
            peer(),
            Endpoint {
                address: Ipv4([10, 0, 0, 1]),
                port: 53000,
            },
        );
        let frame = wire::wrap_ethernet(
            incoming.clone(),
            Mac([2, 0, 0, 0, 0, 2]),
            Mac([2, 0, 0, 0, 0, 1]),
        );
        assert_eq!(
            node.network
                .ingest(node.interface, frame.as_bytes(), 1, &mut credit()),
            Ok(Receive::Tcp)
        );
        let before = node.network.stats(node.interface).unwrap();
        assert_eq!(
            node.pool.suspend(&mut node.network),
            Ok(Lifecycle::Busy(LifecycleBusy::CoreReceive)),
            "core RX bytes prevent epoch replacement"
        );
        assert_eq!(node.network.stats(node.interface).unwrap(), before);
        assert_eq!(
            node.network
                .tcp_take(node.pool.transport.lease)
                .unwrap()
                .as_bytes(),
            incoming.as_bytes()
        );
    });
}
#[test]
fn core_tcp_transmit_is_busy_and_preserves_original_wire_origin() {
    run(|node| {
        let packet = outgoing(node);
        let _ = node
            .network
            .tcp_send(node.pool.transport.lease, packet.clone(), 0)
            .unwrap();
        let arp = wire::arp_packet(
            2,
            Mac([2, 0, 0, 0, 0, 2]),
            peer().address,
            Mac([2, 0, 0, 0, 0, 1]),
            Ipv4([10, 0, 0, 1]),
        );
        node.network
            .ingest(node.interface, arp.as_bytes(), 0, &mut credit())
            .unwrap();
        while node
            .network
            .take_transmit(node.interface, &mut credit())
            .is_ok()
        {}
        node.network
            .tcp_send(node.pool.transport.lease, packet, 0)
            .unwrap();
        let before = node.network.peek_egress(node.interface, &credit()).unwrap();
        assert!(matches!(before.origin, Origin::Tcp(_)));
        assert_eq!(
            node.pool.suspend(&mut node.network),
            Ok(Lifecycle::Busy(LifecycleBusy::CoreTransmit)),
            "core TX bytes prevent epoch replacement"
        );
        assert_eq!(
            node.network.peek_egress(node.interface, &credit()).unwrap(),
            before
        );
    });
}
#[test]
fn incomplete_tcp_reassembly_is_busy_and_preserves_fragment_ledger() {
    run(|node| {
        let mut fragment = wire::ipv4(peer().address, Ipv4([10, 0, 0, 1]), 6, &[0; 8]);
        fragment.bytes[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        wire::fix_ip_checksum(&mut fragment.bytes[..20]);
        let frame = wire::wrap_ethernet(fragment, Mac([2, 0, 0, 0, 0, 2]), Mac([2, 0, 0, 0, 0, 1]));
        assert!(matches!(
            node.network
                .ingest(node.interface, frame.as_bytes(), 1, &mut credit()),
            Ok(Receive::FragmentBuffered(_))
        ));
        let before = node.network.reassembly_stats();
        assert_eq!(
            node.pool.suspend(&mut node.network),
            Ok(Lifecycle::Busy(LifecycleBusy::Reassembly)),
            "unfinished TCP fragments must retain their original epoch"
        );
        assert_eq!(node.network.reassembly_stats(), before);
    });
}
#[test]
fn ipv6_sibling_prevents_ipv4_lifecycle_without_retiring_its_buffers() {
    run(|node| {
        let ip = Ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        node.network
            .configure_ipv6(node.interface, Ipv6Config::new(ip, 64, None).unwrap(), 0, 0)
            .unwrap();
        node.network.poll_ipv6_dad(node.interface, 0).unwrap();
        while node
            .network
            .take_transmit(node.interface, &mut credit())
            .is_ok()
        {}
        node.network.poll_ipv6_dad(node.interface, 1000).unwrap();
        let channel = node.pool.listen6(&node.network, 80).unwrap();
        let before = node.pool.stats();
        assert_eq!(
            node.pool.suspend(&mut node.network),
            Ok(Lifecycle::Busy(LifecycleBusy::Channels)),
            "IPv6 siblings share the original transport"
        );
        assert_eq!(node.pool.stats(), before);
        assert!(node.pool.state(&node.network, channel).is_ok());
    });
}
#[test]
fn same_address_new_epoch_rejects_old_channel_listener_and_wire_origin() {
    run(|node| {
        let channel = node.pool.listen(&node.network, 80).unwrap();
        let old_lease = node.pool.transport.lease;
        let origin = TcpOrigin {
            interface: node.interface,
            epoch: old_lease.epoch,
            tuple: Tuple::V4 {
                local: Endpoint {
                    address: Ipv4([10, 0, 0, 1]),
                    port: 80,
                },
                peer: peer(),
            },
        };
        node.pool
            .release(&mut node.network, channel, Remove::AbortUnconfirmed)
            .unwrap();
        let listener = node.pool.bind_listener(&mut node.network, 81, 1).unwrap();
        node.pool
            .close_listener(&mut node.network, listener)
            .unwrap();
        let generations = node.pool.transport.generations;
        let listener_generations = node.pool.listener_generations;
        let ports = node.pool.transport.ports;
        assert_eq!(
            node.pool.suspend(&mut node.network),
            Ok(Lifecycle::Suspended { epoch: 1 })
        );
        assert_eq!(
            node.pool.poll(&mut node.network, 0, 1),
            Err(Failure::InvalidState)
        );
        assert_eq!(
            node.pool.resume(&mut node.network, 0),
            Ok(Lifecycle::Attached { epoch: 2 }),
            "same IPv4 requires a fresh TCP epoch"
        );
        for slot in &node.pool.slots {
            if let Slot::Free(id) = slot {
                assert_eq!(
                    id.lease, node.pool.transport.lease,
                    "rebound free reservation must carry the new lease"
                );
            }
        }
        assert_eq!(node.pool.transport.generations, generations);
        assert_eq!(node.pool.listener_generations, listener_generations);
        assert_eq!(node.pool.transport.ports, ports);
        assert_eq!(
            node.pool.wire_binding(&node.network, origin),
            Err(Failure::StaleSocket),
            "old wire origins cannot bind to a new transport epoch"
        );
        assert_eq!(
            node.pool.state(&node.network, channel),
            Err(Failure::StaleSocket)
        );
        assert_eq!(
            node.pool.listener_stats(&node.network, listener),
            Err(Failure::StaleSocket)
        );
        assert_eq!(
            node.pool.listen(&node.network, 80),
            Err(Failure::PortUsed),
            "rebind cannot reset the original port history"
        );
        let new = node.pool.listen(&node.network, 82).unwrap();
        assert_ne!(new, channel);
        assert_ne!(new.0.lease, old_lease);
    });
}
#[test]
fn repeated_rebind_preserves_original_capacity_generations_exhaustion_and_counters() {
    run(|node| {
        let before = node.pool.stats();
        node.pool.transport.completions = 17;
        node.pool.listener_generations[0] = u64::MAX;
        node.pool.transport.generations[3] = u64::MAX;
        if let Slot::Free(id) = &mut node.pool.slots[3] {
            id.generation = u64::MAX;
        }
        node.pool.transport.entries[3].as_mut().unwrap().generation = u64::MAX;
        fn capacity(socket: &smoltcp::socket::Socket<'_>) -> usize {
            match socket {
                smoltcp::socket::Socket::Tcp(socket) => socket.recv_capacity(),
            }
        }
        let storage: [usize; 4] =
            core::array::from_fn(|at| capacity(node.pool.transport.retired[at].as_ref().unwrap()));
        for epoch in 1..=256 {
            assert_eq!(
                node.pool.suspend(&mut node.network),
                Ok(Lifecycle::Suspended { epoch })
            );
            assert_eq!(
                node.pool.resume(&mut node.network, epoch),
                Ok(Lifecycle::Attached { epoch: epoch + 1 })
            );
        }
        assert_eq!(node.pool.stats().buffer_bytes, before.buffer_bytes);
        assert_eq!(node.pool.stats().identity_exhausted, 1);
        assert_eq!(node.pool.transport.completions, 17);
        assert_eq!(node.pool.listener_generations[0], u64::MAX);
        let after: [usize; 4] =
            core::array::from_fn(|at| capacity(node.pool.transport.retired[at].as_ref().unwrap()));
        assert_eq!(after, storage);
    });
}
#[test]
fn foreign_network_stale_transport_link_and_clock_errors_are_not_normal_rebinds() {
    run(|node| {
        let mut foreign = Network::new().unwrap();
        assert_eq!(
            node.pool.suspend(&mut foreign),
            Err(LifecycleError::Transport(Failure::Core(
                Error::StaleInterface
            )))
        );
        assert!(matches!(
            node.pool.suspend(&mut node.network),
            Ok(Lifecycle::Suspended { .. })
        ));
        node.network.set_link(node.interface, false).unwrap();
        assert_eq!(
            node.pool.resume(&mut node.network, 5),
            Err(LifecycleError::Transport(Failure::Core(Error::LinkDown)))
        );
        assert_eq!(
            node.pool.attachment(&node.network),
            Ok(Attachment::Suspended { epoch: 1 })
        );
        node.network.set_link(node.interface, true).unwrap();
        node.network.expire_fragments(5).unwrap();
        assert_eq!(
            node.pool.resume(&mut node.network, 4),
            Err(LifecycleError::Transport(Failure::Core(
                Error::ClockReversed
            )))
        );
        assert_eq!(
            node.pool.resume(&mut node.network, u64::MAX),
            Err(LifecycleError::Transport(Failure::TimeOverflow))
        );
        let _replacement = node.network.tcp_open(node.interface, 5).unwrap();
        assert_eq!(
            node.pool.resume(&mut node.network, 5),
            Err(LifecycleError::Transport(Failure::Core(
                Error::StaleTransport
            )))
        );
    });
}

#[test]
fn idle_pool_suspends_without_destroying_original_buffers() {
    let mut storage = [SocketStorage::EMPTY; 2];
    let (mut rx, mut tx) = ([[0; 128]; 2], [[0; 128]; 2]);
    let mut buffers: [Option<Buffers<'_>>; 2] = core::array::from_fn(|_| None);
    for (slot, (rx, tx)) in buffers.iter_mut().zip(rx.iter_mut().zip(tx.iter_mut())) {
        *slot = Some(Buffers::new(rx, tx).unwrap());
    }
    let mut node = node(&mut storage, &mut buffers);
    assert!(node.network.config(node.interface).is_ok());
    let before = node.pool.stats();
    assert_eq!(
        node.pool.suspend(&mut node.network),
        Ok(Lifecycle::Suspended { epoch: 1 }),
        "idle pool must retain storage in an explicit suspended state"
    );
    assert_eq!(node.pool.stats(), before);
}
