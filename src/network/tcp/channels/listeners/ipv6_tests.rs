use super::*;
use crate::network::{
    ipv6::wire as wire6, tcp::SocketStorage, AddressState6, Budget, Frame, InterfaceConfig,
    InterfaceId, Ipv4, Ipv6, Ipv6Config, Mac, Receive,
};
use core::{assert, assert_eq, assert_ne, matches, panic};

struct Node<'a> {
    network: Network,
    interface: InterfaceId,
    pool: Pool<'a>,
}
fn address(last: u8) -> Ipv6 {
    Ipv6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
fn budget() -> Budget {
    Budget::new(65536, 65536, 64)
}
#[inline(never)]
fn configured(last: u8) -> (Network, InterfaceId) {
    let mut network = Network::new().unwrap();
    let interface = network
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, last]), Ipv4([10, 0, 0, last]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    network
        .configure_ipv6(
            interface,
            Ipv6Config::new(address(last), 64, None).unwrap(),
            0,
            0,
        )
        .unwrap();
    assert_eq!(
        network.poll_ipv6_dad(interface, 0).unwrap().state,
        AddressState6::ProbeQueued
    );
    network.take_transmit(interface, &mut budget()).unwrap();
    assert_eq!(
        network.poll_ipv6_dad(interface, 0).unwrap().state,
        AddressState6::Waiting { until: 1000 }
    );
    assert_eq!(
        network.poll_ipv6_dad(interface, 1000).unwrap().state,
        AddressState6::Preferred
    );
    (network, interface)
}
#[inline(never)]
fn node<'a>(
    last: u8,
    storage: &'a mut [SocketStorage<'a>],
    buffers: &mut [Option<super::super::Buffers<'a>>],
) -> Node<'a> {
    let (mut network, interface) = configured(last);
    let pool = Pool::open(
        &mut network,
        interface,
        storage,
        buffers,
        1000,
        42 + last as u64,
        5000,
    )
    .unwrap();
    Node {
        network,
        interface,
        pool,
    }
}
fn buffers<'a, const N: usize>(
    rx: &'a mut [[u8; 128]; N],
    tx: &'a mut [[u8; 128]; N],
) -> [Option<super::super::Buffers<'a>>; N] {
    let mut result = core::array::from_fn(|_| None);
    for (slot, (rx, tx)) in result.iter_mut().zip(rx.iter_mut().zip(tx.iter_mut())) {
        *slot = Some(super::super::Buffers::new(rx, tx).unwrap());
    }
    result
}
fn pair<const N: usize>(run: impl FnOnce(&mut Node<'_>, &mut Node<'_>)) {
    let (mut ac, mut bc) = ([SocketStorage::EMPTY; 4], [SocketStorage::EMPTY; N]);
    let (mut ar, mut at, mut br, mut bt) =
        ([[0; 128]; 4], [[0; 128]; 4], [[0; 128]; N], [[0; 128]; N]);
    let mut ab = buffers(&mut ar, &mut at);
    let mut bb = buffers(&mut br, &mut bt);
    let mut a = node(1, &mut ac, &mut ab);
    let mut b = node(2, &mut bc, &mut bb);
    run(&mut a, &mut b);
}
fn peer() -> Endpoint6 {
    Endpoint6 {
        address: address(2),
        port: 80,
    }
}
fn relay(a: &mut Node<'_>, b: &mut Node<'_>, now: u64) {
    loop {
        match a.network.take_transmit(a.interface, &mut budget()) {
            Ok(frame) => {
                b.network
                    .ingest(b.interface, frame.as_bytes(), now, &mut budget())
                    .unwrap();
            }
            Err(Error::WouldBlock) => return,
            Err(error) => panic!("TCP6 listener relay: {error:?}"),
        }
    }
}
fn tick(a: &mut Node<'_>, b: &mut Node<'_>, now: u64) {
    a.pool.poll(&mut a.network, now, 4).unwrap();
    relay(a, b, now);
    b.pool.poll(&mut b.network, now, 4).unwrap();
    relay(b, a, now);
}
fn clients(a: &mut Node<'_>) -> [Channel; 2] {
    [
        a.pool.connect6(&a.network, 53000, peer()).unwrap(),
        a.pool.connect6(&a.network, 53001, peer()).unwrap(),
    ]
}
fn connected(a: &mut Node<'_>, b: &mut Node<'_>, listener: ListenerId) -> ([Channel; 2], u64) {
    let clients = clients(a);
    for now in (1000..3000).step_by(10) {
        tick(a, b, now);
        if b.pool.listener_stats(&b.network, listener).unwrap().ready == 2 {
            return (clients, now + 10);
        }
    }
    panic!("two actual TCP6 listener handshakes");
}

#[test]
fn tcp6_listener_fifo_follows_wire_completion_and_close_preserves_binary_streams() {
    pair::<4>(|a, b| {
        let listener = b.pool.bind_listener6(&mut b.network, 80, 2).unwrap();
        let clients = clients(a);
        let mut now = 1000;
        let mut acknowledgements: [Option<Frame>; 2] = core::array::from_fn(|_| None);
        // Hold only final handshake ACKs. ND can resolve the two SYN-ACKs on
        // different polls, so observing SynReceived alone cannot prove both
        // final ACKs have already been generated at the client.
        while acknowledgements.iter().any(Option::is_none) {
            assert!(now < 3000, "two final IPv6 handshake ACKs on the wire");
            a.pool.poll(&mut a.network, now, 4).unwrap();
            loop {
                let frame = match a.network.take_transmit(a.interface, &mut budget()) {
                    Ok(frame) => frame,
                    Err(Error::WouldBlock) => break,
                    Err(error) => panic!("handshake capture: {error:?}"),
                };
                let bytes = frame.as_bytes();
                if bytes.len() >= 74
                    && bytes[12..14] == [0x86, 0xdd]
                    && bytes[20] == 6
                    && bytes[67] == 0x10
                {
                    let port = u16::from_be_bytes(bytes[54..56].try_into().unwrap());
                    let at = usize::from(port - 53000);
                    assert!(at < 2 && acknowledgements[at].is_none());
                    acknowledgements[at] = Some(frame);
                } else {
                    b.network
                        .ingest(b.interface, bytes, now, &mut budget())
                        .unwrap();
                }
            }
            b.pool.poll(&mut b.network, now, 4).unwrap();
            relay(b, a, now);
            now += 10;
        }
        assert_eq!(
            b.pool.listener_stats(&b.network, listener).unwrap().ready,
            0
        );
        for frame in acknowledgements.iter().rev() {
            assert_eq!(
                b.network.ingest(
                    b.interface,
                    frame.as_ref().unwrap().as_bytes(),
                    now,
                    &mut budget()
                ),
                Ok(Receive::Tcp)
            );
        }
        b.pool.poll(&mut b.network, now, 4).unwrap();
        let first = b.pool.accept6(&b.network, listener).unwrap();
        let second = b.pool.accept6(&b.network, listener).unwrap();
        assert_eq!(
            [first.peer.port, second.peer.port],
            [53001, 53000],
            "wire completion, not slot order"
        );
        assert_eq!([first.peer.address, second.peer.address], [address(1); 2]);
        assert_ne!(first.channel, second.channel);
        assert_eq!(
            b.pool.close_listener(&mut b.network, listener),
            Ok(Release::Reusable)
        );
        assert_eq!(
            b.pool.accept6(&b.network, listener),
            Err(Failure::StaleSocket)
        );
        assert_eq!(a.pool.send(&a.network, clients[1], b"a\0z"), Ok(3));
        assert_eq!(a.pool.send(&a.network, clients[0], b"b\0y"), Ok(3));
        for _ in 0..4 {
            now += 10;
            tick(a, b, now);
        }
        let mut data = [0; 3];
        assert_eq!(
            b.pool.receive(&b.network, first.channel, &mut data),
            Ok(super::super::super::Read::Bytes(3))
        );
        assert_eq!(&data, b"a\0z");
        assert_eq!(
            b.pool.receive(&b.network, second.channel, &mut data),
            Ok(super::super::super::Read::Bytes(3))
        );
        assert_eq!(&data, b"b\0y");
        for stream in [first.channel, second.channel] {
            b.pool
                .release(&mut b.network, stream, Remove::AbortUnconfirmed)
                .unwrap();
        }
        assert_eq!(b.pool.stats().free, 4);
    });
}

#[test]
fn tcp6_listener_wrong_family_keeps_pending_and_ready_connections_untouched() {
    pair::<4>(|a, b| {
        let listener = b.pool.bind_listener6(&mut b.network, 80, 2).unwrap();
        let before = b.pool.listener_stats(&b.network, listener).unwrap();
        assert_eq!(
            b.pool.accept(&b.network, listener),
            Err(Failure::Core(Error::AddressFamilyMismatch))
        );
        assert_eq!(b.pool.listener_stats(&b.network, listener).unwrap(), before);
        let (_, _) = connected(a, b, listener);
        let ready = b.pool.listener_stats(&b.network, listener).unwrap();
        assert_eq!(ready.ready, 2);
        for _ in 0..2 {
            assert_eq!(
                b.pool.accept(&b.network, listener),
                Err(Failure::Core(Error::AddressFamilyMismatch))
            );
            assert_eq!(b.pool.listener_stats(&b.network, listener).unwrap(), ready);
        }
        let first = b.pool.accept6(&b.network, listener).unwrap();
        let second = b.pool.accept6(&b.network, listener).unwrap();
        assert_eq!([first.peer.port, second.peer.port], [53000, 53001]);
        let v4 = a.pool.bind_listener(&mut a.network, 81, 1).unwrap();
        assert_eq!(
            a.pool.accept6(&a.network, v4),
            Err(Failure::Core(Error::AddressFamilyMismatch))
        );
        a.pool.close_listener(&mut a.network, v4).unwrap();
        assert_eq!(
            a.pool.bind_listener6(&mut a.network, 81, 1),
            Err(Failure::PortUsed)
        );
    });
}

#[test]
fn tcp6_listener_preflight_stale_tokens_and_shared_port_history_are_atomic() {
    pair::<4>(|a, b| {
        let before = b.pool.stats();
        for backlog in [0, 5] {
            assert_eq!(
                b.pool.bind_listener6(&mut b.network, 80, backlog),
                Err(Failure::InvalidConfig)
            );
            assert_eq!(b.pool.stats(), before);
        }
        let listener = b.pool.bind_listener6(&mut b.network, 80, 4).unwrap();
        assert_eq!(b.pool.stats().free, 0);
        assert_eq!(
            a.pool.accept6(&a.network, listener),
            Err(Failure::StaleSocket)
        );
        assert_eq!(
            b.pool.bind_listener(&mut b.network, 81, 1),
            Err(Failure::Capacity)
        );
        assert_eq!(
            b.pool.close_listener(&mut b.network, listener),
            Ok(Release::Reusable)
        );
        assert_eq!(b.pool.stats().free, 4);
        assert_eq!(b.pool.listen6(&b.network, 80), Err(Failure::PortUsed));
        assert_eq!(b.pool.listen(&b.network, 80), Err(Failure::PortUsed));
        assert_eq!(
            b.pool.bind_listener6(&mut b.network, 80, 1),
            Err(Failure::PortUsed)
        );
        let next = b.pool.bind_listener6(&mut b.network, 81, 4).unwrap();
        assert_ne!(listener, next);
        assert_eq!(
            b.pool.accept6(&b.network, listener),
            Err(Failure::StaleSocket)
        );
        assert_eq!(
            b.pool.close_listener(&mut b.network, listener),
            Err(Failure::StaleSocket)
        );
        assert_eq!(b.pool.listener_stats(&b.network, next).unwrap().pending, 4);
    });
}

fn reset_from(frame: &Frame) -> Frame {
    let mut reset = frame.clone();
    assert_eq!(reset.bytes[20], 6);
    let seq = u32::from_be_bytes(reset.bytes[58..62].try_into().unwrap())
        .wrapping_add(u32::from(reset.bytes[67] & 2 != 0));
    reset.len = 74;
    reset.bytes[18..20].copy_from_slice(&20u16.to_be_bytes());
    reset.bytes[58..62].copy_from_slice(&seq.to_be_bytes());
    reset.bytes[66] = 0x50;
    reset.bytes[67] = 4;
    reset.bytes[70..72].fill(0);
    let source = Ipv6(reset.bytes[22..38].try_into().unwrap());
    let destination = Ipv6(reset.bytes[38..54].try_into().unwrap());
    let checksum = wire6::transport_checksum(source, destination, 6, &reset.bytes[54..74]);
    reset.bytes[70..72].copy_from_slice(&checksum.to_be_bytes());
    reset
}

#[test]
fn tcp6_listener_reset_prunes_only_aborted_peer_and_rearms_original_buffers() {
    pair::<4>(|a, b| {
        let listener = b.pool.bind_listener6(&mut b.network, 80, 2).unwrap();
        let (clients, now) = connected(a, b, listener);
        assert_eq!(
            a.pool.send(&a.network, clients[0], b"next sequence"),
            Ok(13)
        );
        a.pool.poll(&mut a.network, now, 4).unwrap();
        let frame = a.network.take_transmit(a.interface, &mut budget()).unwrap();
        let reset = reset_from(&frame);
        assert_eq!(
            b.network
                .ingest(b.interface, reset.as_bytes(), now, &mut budget()),
            Ok(Receive::Tcp)
        );
        b.pool.poll(&mut b.network, now, 4).unwrap();
        let stats = b.pool.listener_stats(&b.network, listener).unwrap();
        assert_eq!((stats.ready, stats.pending), (1, 2));
        assert_eq!(
            b.pool
                .accept6(&b.network, listener)
                .map(|accepted| accepted.peer.port),
            Ok(53001)
        );
        assert_eq!(
            b.pool.accept6(&b.network, listener),
            Err(Failure::WouldBlock)
        );
    });
}

#[test]
fn tcp6_listener_original_capacity_wait_and_rearm_never_reuse_stream_identity() {
    pair::<2>(|a, b| {
        let listener = b.pool.bind_listener6(&mut b.network, 80, 2).unwrap();
        let (_, mut now) = connected(a, b, listener);
        let first = b.pool.accept6(&b.network, listener).unwrap();
        let second = b.pool.accept6(&b.network, listener).unwrap();
        b.pool.poll(&mut b.network, now, 4).unwrap();
        let stats = b.pool.listener_stats(&b.network, listener).unwrap();
        assert_eq!(
            (stats.pending, stats.buffer_wait, b.pool.stats().free),
            (0, 2, 0)
        );
        b.pool
            .release(&mut b.network, first.channel, Remove::AbortUnconfirmed)
            .unwrap();
        b.pool.poll(&mut b.network, now, 4).unwrap();
        let stats = b.pool.listener_stats(&b.network, listener).unwrap();
        assert_eq!(
            (stats.pending, stats.buffer_wait, b.pool.stats().free),
            (1, 1, 0)
        );
        let next_client = a.pool.connect6(&a.network, 53002, peer()).unwrap();
        for _ in 0..200 {
            now += 10;
            tick(a, b, now);
            if b.pool.listener_stats(&b.network, listener).unwrap().ready == 1 {
                break;
            }
        }
        let next = b.pool.accept6(&b.network, listener).unwrap();
        assert_eq!(next.peer.port, 53002);
        assert_ne!(next.channel, first.channel);
        assert_eq!(
            b.pool.send(&b.network, first.channel, b"stale"),
            Err(Failure::StaleSocket)
        );
        assert_eq!(
            a.pool.state(&a.network, next_client),
            Ok(State::Established)
        );
        b.pool.close_listener(&mut b.network, listener).unwrap();
        assert_eq!(
            b.pool.state(&b.network, second.channel),
            Ok(State::Established)
        );
        assert_eq!(
            b.pool.state(&b.network, next.channel),
            Ok(State::Established)
        );
        for stream in [second.channel, next.channel] {
            b.pool
                .release(&mut b.network, stream, Remove::AbortUnconfirmed)
                .unwrap();
        }
        assert_eq!(b.pool.stats().free, 2);
    });
}

#[test]
fn tcp6_half_open_backlog_consumes_one_original_slot_without_growing() {
    pair::<4>(|a, b| {
        let listener = b.pool.bind_listener6(&mut b.network, 80, 1).unwrap();
        a.pool.connect6(&a.network, 53000, peer()).unwrap();
        let mut now = 1000;
        loop {
            assert!(now < 3000, "real IPv6 half-open handshake");
            a.pool.poll(&mut a.network, now, 4).unwrap();
            relay(a, b, now);
            b.pool.poll(&mut b.network, now, 4).unwrap();
            if b.pool.transport.entries.iter().flatten().any(|entry| matches!(entry.owned, super::super::super::Owned::Active(handle) if b.pool.transport.sockets.get::<super::super::super::protocol::Socket>(handle).state() == State::SynReceived)) { break; }
            relay(b, a, now);
            now += 10;
        }
        assert_eq!(
            b.pool.listener_stats(&b.network, listener).unwrap().pending,
            1
        );
        assert_eq!(
            b.pool.listener_stats(&b.network, listener).unwrap().ready,
            0
        );
        assert_eq!(b.pool.stats().free, 3);
        a.pool.connect6(&a.network, 53001, peer()).unwrap();
        now += 10;
        a.pool.poll(&mut a.network, now, 4).unwrap();
        relay(a, b, now);
        b.pool.poll(&mut b.network, now, 4).unwrap();
        assert_eq!(
            b.pool.listener_stats(&b.network, listener).unwrap().pending,
            1
        );
        assert_eq!(
            b.pool.listener_stats(&b.network, listener).unwrap().ready,
            0
        );
        assert_eq!(b.pool.stats().free, 3);
        b.pool.close_listener(&mut b.network, listener).unwrap();
        assert_eq!(b.pool.stats().free, 4);
    });
}
