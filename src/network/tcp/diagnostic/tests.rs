use super::*;
use crate::network::{Budget, InterfaceConfig, Mac};
use core::{assert, assert_eq, assert_ne, matches};

struct Node<'a> {
    network: Network,
    interface: InterfaceId,
    transport: Service<'a>,
}
fn node<'a>(last: u8, storage: &'a mut [SocketStorage<'a>]) -> Node<'a> {
    let mut network = Network::new().unwrap();
    let interface = network
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, last]), Ipv4([10, 0, 0, last]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    let transport =
        Service::open(&mut network, interface, storage, 0, 42 + last as u64, 5000).unwrap();
    Node {
        network,
        interface,
        transport,
    }
}
fn relay(a: &mut Node<'_>, b: &mut Node<'_>, now: u64) {
    let mut budget = Budget::new(1_000_000, 1_000_000, 1000);
    loop {
        match a.network.take_transmit(a.interface, &mut budget) {
            Ok(frame) => {
                b.network
                    .ingest(b.interface, frame.as_bytes(), now, &mut budget)
                    .unwrap();
            }
            Err(Error::WouldBlock) => break,
            Err(error) => panic!("diagnostic relay: {error:?}"),
        }
    }
}
fn tick(a: &mut Node<'_>, b: &mut Node<'_>, now: u64) {
    a.transport.poll(&mut a.network, now, 4).unwrap();
    relay(a, b, now);
    b.transport.poll(&mut b.network, now, 4).unwrap();
    relay(b, a, now);
}
fn remote() -> Endpoint {
    Endpoint {
        address: Ipv4([10, 0, 0, 2]),
        port: 80,
    }
}

#[test]
fn diagnostic4_closed_listen_and_identity_errors_are_distinct() {
    let mut storage = [SocketStorage::EMPTY; 2];
    let (mut rx0, mut tx0, mut rx1, mut tx1) = ([0; 128], [0; 128], [0; 128], [0; 128]);
    let mut a = node(1, &mut storage);
    let listener = a
        .transport
        .listen(&a.network, 80, &mut rx0, &mut tx0)
        .unwrap();
    let client = a
        .transport
        .connect(&a.network, 53000, remote(), &mut rx1, &mut tx1)
        .unwrap();
    assert_eq!(
        a.transport.diagnostic4(&a.network, listener),
        Ok(Diagnostic4::Excluded(DiagnosticExcluded4::Listen))
    );
    let snapshot = Diagnostic4::Connection {
        interface: a.interface,
        local: Endpoint {
            address: Ipv4([10, 0, 0, 1]),
            port: 53000,
        },
        remote: remote(),
        state: State::SynSent,
    };
    let before = (
        a.transport.now,
        a.transport.outgoing.len(),
        a.network.stats(a.interface).unwrap(),
    );
    for _ in 0..16 {
        assert_eq!(a.transport.diagnostic4(&a.network, client), Ok(snapshot));
    }
    assert_eq!(
        before,
        (
            a.transport.now,
            a.transport.outgoing.len(),
            a.network.stats(a.interface).unwrap()
        )
    );
    let mut stale = client;
    stale.generation += 1;
    assert_eq!(
        a.transport.diagnostic4(&a.network, stale),
        Err(Failure::StaleSocket)
    );
    let mut foreign = Network::new().unwrap();
    foreign.add_interface(InterfaceConfig::loopback()).unwrap();
    assert!(a.transport.diagnostic4(&foreign, client).is_err());
    a.transport
        .retire(&mut a.network, client, Remove::AbortUnconfirmed)
        .unwrap();
    assert_eq!(
        a.transport.diagnostic4(&a.network, client),
        Ok(Diagnostic4::Excluded(DiagnosticExcluded4::Closed))
    );
    a.transport
        .remove(&mut a.network, client, Remove::OnlyClosed)
        .unwrap();
    assert_eq!(
        a.transport.diagnostic4(&a.network, client),
        Err(Failure::StaleSocket)
    );
}

#[test]
fn diagnostic4_reads_real_established_finwait_and_closewait_without_driving_io() {
    let mut ac = [SocketStorage::EMPTY];
    let mut bc = [SocketStorage::EMPTY];
    let (mut ar, mut at, mut br, mut bt) = ([0; 128], [0; 128], [0; 128], [0; 128]);
    let mut a = node(1, &mut ac);
    let mut b = node(2, &mut bc);
    let server = b
        .transport
        .listen(&b.network, 80, &mut br, &mut bt)
        .unwrap();
    let client = a
        .transport
        .connect(&a.network, 53000, remote(), &mut ar, &mut at)
        .unwrap();
    let mut now = 0;
    while now < 1000 {
        tick(&mut a, &mut b, now);
        now += 10;
        if a.transport.state(&a.network, client) == Ok(State::Established)
            && b.transport.state(&b.network, server) == Ok(State::Established)
        {
            break;
        }
    }
    assert_eq!(
        a.transport.state(&a.network, client),
        Ok(State::Established)
    );
    assert_eq!(a.transport.send(&a.network, client, b"original"), Ok(8));
    a.transport.close_write(&a.network, client).unwrap();
    let pending = a.transport.outgoing.len();
    for _ in 0..16 {
        assert!(matches!(a.transport.diagnostic4(&a.network, client),
            Ok(Diagnostic4::Connection { state: State::FinWait1, local, remote: peer, .. })
                if local.port == 53000 && peer == remote()));
    }
    assert_eq!(a.transport.outgoing.len(), pending);
    for _ in 0..100 {
        tick(&mut a, &mut b, now);
        now += 10;
        if b.transport.state(&b.network, server) == Ok(State::CloseWait) {
            break;
        }
    }
    assert!(matches!(b.transport.diagnostic4(&b.network, server),
        Ok(Diagnostic4::Connection { state: State::CloseWait, local, remote, .. })
            if local.port == 80 && remote.port == 53000));
    let mut bytes = [0; 8];
    assert_eq!(
        b.transport.receive(&b.network, server, &mut bytes),
        Ok(Read::Bytes(8))
    );
    assert_eq!(&bytes, b"original");
}

#[test]
fn diagnostic4_pool_requires_original_active_channel_after_release_and_reuse() {
    use crate::network::tcp::channels::{Buffers, Pool};
    let mut network = Network::new().unwrap();
    let interface = network.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut storage = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 128], [0; 128]);
    let mut buffers = [Some(Buffers::new(&mut rx, &mut tx).unwrap())];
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
    let peer = Endpoint {
        address: Ipv4::LOOPBACK,
        port: 80,
    };
    let channel = pool.connect(&network, 54000, peer).unwrap();
    assert!(matches!(
        pool.diagnostic4(&network, channel),
        Ok(Diagnostic4::Connection {
            state: State::SynSent,
            ..
        })
    ));
    pool.release(&mut network, channel, Remove::AbortUnconfirmed)
        .unwrap();
    assert_eq!(
        pool.diagnostic4(&network, channel),
        Err(Failure::StaleSocket)
    );
    let next = pool.connect(&network, 54001, peer).unwrap();
    assert_ne!(channel, next);
    assert_eq!(
        pool.diagnostic4(&network, channel),
        Err(Failure::StaleSocket)
    );
    assert!(
        matches!(pool.diagnostic4(&network, next), Ok(Diagnostic4::Connection { local, .. }) if local.port == 54001)
    );
}
