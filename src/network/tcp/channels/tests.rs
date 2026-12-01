use super::*;
use crate::network::{Budget, Error, InterfaceConfig, Ipv4, Mac};

struct Node<'a> {
    network: Network,
    interface: InterfaceId,
    pool: Pool<'a>,
}
fn node<'a>(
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
    let pool = Pool::open(
        &mut network,
        interface,
        storage,
        buffers,
        0,
        42 + n as u64,
        5000,
    )
    .unwrap();
    Node {
        network,
        interface,
        pool,
    }
}
fn peer() -> Endpoint {
    Endpoint {
        address: Ipv4([10, 0, 0, 2]),
        port: 80,
    }
}
#[test]
fn passive_port_rearm_chooses_original_slot_after_unrelated_earlier_slot_is_free() {
    let mut storage = [SocketStorage::EMPTY, SocketStorage::EMPTY];
    let (mut ar, mut at, mut br, mut bt) = ([0; 64], [0; 64], [0; 64], [0; 64]);
    let mut buffers = [
        Some(Buffers::new(&mut ar, &mut at).unwrap()),
        Some(Buffers::new(&mut br, &mut bt).unwrap()),
    ];
    let mut a = node(1, &mut storage, &mut buffers);
    let first = a.pool.listen(&a.network, 80).unwrap();
    let second = a.pool.listen(&a.network, 81).unwrap();
    a.pool
        .release(&mut a.network, first, Remove::AbortUnconfirmed)
        .unwrap();
    a.pool
        .release(&mut a.network, second, Remove::AbortUnconfirmed)
        .unwrap();
    let rearmed = a.pool.listen(&a.network, 81);
    assert_eq!(
        rearmed.as_ref().map(|_| ()),
        Ok(()),
        "original passive slot must remain usable: {rearmed:?}"
    );
    let rearmed = rearmed.unwrap();
    assert_eq!(rearmed.0.slot, second.0.slot);
    assert_ne!(rearmed, second);
    assert_eq!(a.pool.stats().free, 1);
    assert_eq!(a.pool.state(&a.network, rearmed), Ok(State::Listen));
}
fn relay(a: &mut Node<'_>, b: &mut Node<'_>, now: u64) -> usize {
    let mut budget = Budget::new(65536, 65536, 64);
    let mut count = 0;
    loop {
        match a.network.take_transmit(a.interface, &mut budget) {
            Ok(frame) => {
                b.network
                    .ingest(b.interface, frame.as_bytes(), now, &mut budget)
                    .unwrap();
                count += 1;
            }
            Err(Error::WouldBlock) => return count,
            Err(error) => panic!("unexpected frame error {error:?}"),
        }
    }
}
fn tick(a: &mut Node<'_>, b: &mut Node<'_>, now: u64) -> usize {
    a.pool.poll(&mut a.network, now, 4).unwrap();
    let count = relay(a, b, now);
    b.pool.poll(&mut b.network, now, 4).unwrap();
    count + relay(b, a, now)
}

#[test]
fn failed_pool_open_keeps_all_external_buffers_and_original_transport_available() {
    let mut network = Network::new().unwrap();
    let interface = network
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, 1]), Ipv4([10, 0, 0, 1]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    let mut storage = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 64], [0; 64]);
    let mut buffers = [Some(Buffers::new(&mut rx, &mut tx).unwrap())];
    let mut wrong_capacity = [SocketStorage::EMPTY, SocketStorage::EMPTY];
    assert!(core::matches!(
        Pool::open(
            &mut network,
            interface,
            &mut wrong_capacity,
            &mut buffers,
            0,
            17,
            5000
        ),
        Err(Failure::InvalidConfig)
    ));
    assert!(buffers[0].is_some());
    assert!(core::matches!(
        Pool::open(
            &mut network,
            interface,
            &mut storage,
            &mut buffers,
            0,
            0,
            5000
        ),
        Err(Failure::InvalidConfig)
    ));
    assert!(buffers[0].is_some());
    let mut fresh = [SocketStorage::EMPTY];
    let mut valid = Pool::open(
        &mut network,
        interface,
        &mut fresh,
        &mut buffers,
        0,
        17,
        5000,
    )
    .unwrap();
    assert!(buffers[0].is_none());
    assert_eq!(
        valid.stats(),
        Stats {
            free: 1,
            active: 0,
            revoked: 0,
            buffer_bytes: 128
        }
    );
    valid.shutdown(&mut network).unwrap();
}

#[test]
fn release_requires_active_identity_and_reuses_registered_buffers_without_reusing_tokens() {
    let mut storage = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 64], [0; 64]);
    let mut buffers = [Some(Buffers::new(&mut rx, &mut tx).unwrap())];
    let mut a = node(1, &mut storage, &mut buffers);
    assert_eq!(a.pool.listen(&a.network, 0), Err(Failure::InvalidConfig));
    assert_eq!(a.pool.stats().free, 1);
    let first = a.pool.listen(&a.network, 80).unwrap();
    assert_eq!(a.pool.listen(&a.network, 81), Err(Failure::Capacity));
    assert_eq!(
        a.pool.release(&mut a.network, first, Remove::OnlyClosed),
        Err(Failure::InvalidState)
    );
    assert_eq!(a.pool.stats().active, 1);
    assert_eq!(
        a.pool
            .release(&mut a.network, first, Remove::AbortUnconfirmed),
        Ok(Release::Reusable)
    );
    assert_eq!(
        a.pool.send(&a.network, first, b"stale"),
        Err(Failure::StaleSocket)
    );
    let second = a.pool.listen(&a.network, 80).unwrap();
    assert_ne!(first, second);
    assert_eq!(
        a.pool.close_write(&a.network, first),
        Err(Failure::StaleSocket)
    );
    assert_eq!(a.pool.stats().buffer_bytes, 128);
    assert_eq!(
        a.pool
            .release(&mut a.network, second, Remove::AbortUnconfirmed),
        Ok(Release::Reusable)
    );
    a.pool.shutdown(&mut a.network).unwrap();
    assert_eq!(a.pool.listen(&a.network, 80), Err(Failure::Closed));
    assert_eq!(
        a.pool.connect(&a.network, 53001, peer()),
        Err(Failure::Closed)
    );
    assert_eq!(
        a.pool.stats(),
        Stats {
            free: 0,
            active: 0,
            revoked: 1,
            buffer_bytes: 128
        }
    );
}

#[test]
fn foreign_pool_and_network_cannot_release_or_reopen_original_channel() {
    let mut ac = [SocketStorage::EMPTY];
    let mut bc = [SocketStorage::EMPTY];
    let (mut ar, mut at, mut br, mut bt) = ([0; 64], [0; 64], [0; 64], [0; 64]);
    let mut ab = [Some(Buffers::new(&mut ar, &mut at).unwrap())];
    let mut bb = [Some(Buffers::new(&mut br, &mut bt).unwrap())];
    let mut a = node(1, &mut ac, &mut ab);
    let mut b = node(2, &mut bc, &mut bb);
    let c = a.pool.connect(&a.network, 53000, peer()).unwrap();
    assert_eq!(b.pool.state(&b.network, c), Err(Failure::StaleSocket));
    assert_eq!(
        b.pool.release(&mut b.network, c, Remove::AbortUnconfirmed),
        Err(Failure::StaleSocket)
    );
    assert_eq!(
        a.pool.release(&mut b.network, c, Remove::AbortUnconfirmed),
        Err(Failure::StaleSocket)
    );
    assert_eq!(a.pool.state(&a.network, c), Ok(State::SynSent));
    a.network.remove_interface(a.interface).unwrap();
    assert_eq!(
        a.pool.release(&mut a.network, c, Remove::AbortUnconfirmed),
        Ok(Release::Revoked)
    );
    assert_eq!(a.pool.stats().revoked, 1);
    assert_eq!(
        a.pool.connect(&a.network, 53001, peer()),
        Err(Failure::Core(Error::StaleInterface))
    );
    assert_eq!(
        a.pool.shutdown(&mut a.network),
        Ok(Retirement::AlreadyRemoved)
    );
}

#[test]
fn real_tcp_channel_handshake_partial_stream_fin_and_eof_use_original_core() {
    let mut ac = [SocketStorage::EMPTY];
    let mut bc = [SocketStorage::EMPTY];
    let (mut ar, mut at, mut br, mut bt) = ([0; 64], [0; 64], [0; 64], [0; 64]);
    let mut ab = [Some(Buffers::new(&mut ar, &mut at).unwrap())];
    let mut bb = [Some(Buffers::new(&mut br, &mut bt).unwrap())];
    let mut a = node(1, &mut ac, &mut ab);
    let mut b = node(2, &mut bc, &mut bb);
    let server = b.pool.listen(&b.network, 80).unwrap();
    assert_eq!(b.pool.peer(&b.network, server), Ok(Accept::Pending));
    let client = a.pool.connect(&a.network, 53000, peer()).unwrap();
    let mut frames = 0;
    let mut established = None;
    for now in (0..1000).step_by(10) {
        frames += tick(&mut a, &mut b, now);
        if a.pool.state(&a.network, client) == Ok(State::Established)
            && b.pool.state(&b.network, server) == Ok(State::Established)
        {
            established = Some(now);
            break;
        }
    }
    let now = established.expect("actual SYN/SYN-ACK/ACK handshake");
    assert!(frames >= 5);
    assert_eq!(
        b.pool.peer(&b.network, server),
        Ok(Accept::Connected(Endpoint {
            address: Ipv4([10, 0, 0, 1]),
            port: 53000,
        }))
    );
    assert_eq!(a.pool.send(&a.network, client, &[0x5a; 96]), Ok(64));
    let mut received = 0;
    let mut out = [0; 17];
    for step in 1..100 {
        tick(&mut a, &mut b, now + step * 10);
        match b.pool.receive(&b.network, server, &mut out).unwrap() {
            Read::Bytes(n) => {
                assert!(n > 0);
                assert_eq!(&out[..n], &[0x5a; 17][..n]);
                received += n;
                if received == 64 {
                    break;
                }
            }
            Read::WouldBlock => {}
            other => panic!("unexpected stream read {other:?}"),
        }
    }
    assert_eq!(received, 64);
    a.pool.close_write(&a.network, client).unwrap();
    let mut eof = false;
    for step in 100..200 {
        tick(&mut a, &mut b, now + step * 10);
        if b.pool.receive(&b.network, server, &mut out) == Ok(Read::EndOfStream) {
            eof = true;
            break;
        }
    }
    assert!(eof, "real peer FIN must produce EOF");
    for (node, channel) in [(&mut a, client), (&mut b, server)] {
        assert_eq!(
            node.pool
                .release(&mut node.network, channel, Remove::AbortUnconfirmed),
            Ok(Release::Reusable)
        );
        assert_eq!(node.pool.stats().active, 0);
        assert_eq!(node.pool.stats().free, 1);
    }
}

#[test]
fn closed_tcp_channel_drains_buffered_payload_before_fin_eof() {
    let mut a_storage = [SocketStorage::EMPTY];
    let mut b_storage = [SocketStorage::EMPTY];
    let (mut ar, mut at, mut br, mut bt) = ([0; 128], [0; 128], [0; 128], [0; 128]);
    let mut ab = [Some(Buffers::new(&mut ar, &mut at).unwrap())];
    let mut bb = [Some(Buffers::new(&mut br, &mut bt).unwrap())];
    let mut a = node(1, &mut a_storage, &mut ab);
    let mut b = node(2, &mut b_storage, &mut bb);
    let client = a.pool.connect(&a.network, 53000, peer()).unwrap();
    let server = b.pool.listen(&b.network, 80).unwrap();
    let mut established = false;
    for now in (0..5000).step_by(10) {
        tick(&mut a, &mut b, now);
        if a.pool.state(&a.network, client) == Ok(State::Established)
            && b.pool.state(&b.network, server) == Ok(State::Established)
        {
            established = true;
            break;
        }
    }
    assert!(established, "actual TCP handshake");
    let payload = [0x6d; 73];
    assert_eq!(a.pool.send(&a.network, client, &payload), Ok(payload.len()));
    a.pool.close_write(&a.network, client).unwrap();
    b.pool.close_write(&b.network, server).unwrap();
    let mut closed = false;
    for now in (5000..30_000).step_by(10) {
        tick(&mut a, &mut b, now);
        if b.pool.state(&b.network, server) == Ok(State::Closed) {
            closed = true;
            break;
        }
    }
    assert!(
        closed,
        "server transport must reach Closed before buffered receive"
    );
    let mut received = [0; 96];
    assert_eq!(
        b.pool.receive(&b.network, server, &mut received),
        Ok(Read::Bytes(73))
    );
    assert_eq!(&received[..73], &payload);
    assert_eq!(
        b.pool.receive(&b.network, server, &mut received),
        Ok(Read::EndOfStream)
    );
    for (node, channel) in [(&mut a, client), (&mut b, server)] {
        assert_eq!(
            node.pool
                .release(&mut node.network, channel, Remove::AbortUnconfirmed),
            Ok(Release::Reusable)
        );
    }
}
