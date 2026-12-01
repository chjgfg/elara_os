//! Executable static TCP6 on original pooled buffers and real Ethernet ND; no host sockets.
use elara_network::network::{
    tcp::{
        channels::{Buffers, Pool, Release},
        Failure, Quiescence, Read, Remove, SocketStorage, State,
    },
    AddressState6, Budget, Endpoint6, Error, InterfaceConfig, InterfaceId, Ipv4, Ipv6, Ipv6Config,
    Mac, Network,
};

struct Node<'a> {
    network: Network,
    interface: InterfaceId,
    pool: Pool<'a>,
}
fn node<'a>(
    number: u8,
    storage: &'a mut [SocketStorage<'a>],
    buffers: &mut [Option<Buffers<'a>>],
) -> Node<'a> {
    let mut network = Network::new().unwrap();
    let interface = network
        .add_interface(
            InterfaceConfig::ethernet(
                Mac([2, 0, 0, 0, 0, number]),
                Ipv4([10, 0, 0, number]),
                24,
                1500,
            )
            .unwrap(),
        )
        .unwrap();
    network
        .configure_ipv6(
            interface,
            Ipv6Config::new(address(number), 64, None).unwrap(),
            0,
            0,
        )
        .unwrap();
    assert_eq!(
        network.poll_ipv6_dad(interface, 0).unwrap().state,
        AddressState6::ProbeQueued
    );
    let dad = network
        .take_transmit(interface, &mut Budget::new(65536, 65536, 64))
        .unwrap();
    trace(dad.as_bytes(), 0);
    assert_eq!(
        network.poll_ipv6_dad(interface, 0).unwrap().state,
        AddressState6::Waiting { until: 1000 }
    );
    assert_eq!(
        network.poll_ipv6_dad(interface, 1000).unwrap().state,
        AddressState6::Preferred
    );
    let pool = Pool::open(
        &mut network,
        interface,
        storage,
        buffers,
        1000,
        0x1234_5678 + number as u64,
        5000,
    )
    .unwrap();
    Node {
        network,
        interface,
        pool,
    }
}
fn relay(a: &mut Node<'_>, b: &mut Node<'_>, now: u64) {
    let mut budget = Budget::new(65536, 65536, 64);
    loop {
        match a.network.take_transmit(a.interface, &mut budget) {
            Ok(frame) => {
                let bytes = frame.as_bytes();
                trace(bytes, now);
                b.network
                    .ingest(b.interface, bytes, now, &mut budget)
                    .unwrap();
            }
            Err(Error::WouldBlock) => return,
            Err(error) => panic!("relay error {error:?}"),
        }
    }
}
fn tick(a: &mut Node<'_>, b: &mut Node<'_>, now: &mut u64) {
    a.pool.poll(&mut a.network, *now, 4).unwrap();
    relay(a, b, *now);
    b.pool.poll(&mut b.network, *now, 4).unwrap();
    relay(b, a, *now);
    *now += 10;
}
fn main() {
    let (mut ac, mut bc) = ([SocketStorage::EMPTY], [SocketStorage::EMPTY]);
    let (mut ar, mut at, mut br, mut bt) = ([0; 16], [0; 16], [0; 16], [0; 16]);
    let mut ab = [Some(Buffers::new(&mut ar, &mut at).unwrap())];
    let mut bb = [Some(Buffers::new(&mut br, &mut bt).unwrap())];
    let mut a = node(1, &mut ac, &mut ab);
    let mut b = node(2, &mut bc, &mut bb);
    let server = b.pool.listen6(&b.network, 80).unwrap();
    let client = a
        .pool
        .connect6(
            &a.network,
            53000,
            Endpoint6 {
                address: address(2),
                port: 80,
            },
        )
        .unwrap();
    let mut now = 1000;
    let mut ready = false;
    for _ in 0..100 {
        tick(&mut a, &mut b, &mut now);
        if a.pool.state(&a.network, client) == Ok(State::Established)
            && b.pool.state(&b.network, server) == Ok(State::Established)
        {
            ready = true;
            break;
        }
    }
    assert!(ready, "actual stream handshake deadline");
    let request = b"reliable TCP\0request";
    let reply = b"reply after EOF";
    let mut sent = a.pool.send(&a.network, client, request).unwrap();
    assert_eq!(sent, 16);
    assert!(sent < request.len());
    let (mut inbound, mut outbound) = ([0; 64], [0; 64]);
    let (mut received, mut echoed) = (0, 0);
    let (mut tx_closed, mut server_eof, mut client_eof) = (false, false, false);
    for _ in 0..300 {
        tick(&mut a, &mut b, &mut now);
        if sent != request.len() {
            match a.pool.send(&a.network, client, &request[sent..]) {
                Ok(n) => sent += n,
                Err(Failure::WouldBlock) => {}
                other => panic!("partial send retry {other:?}"),
            }
        }
        if sent == request.len() && !tx_closed {
            a.pool.close_write(&a.network, client).unwrap();
            tx_closed = true;
        }
        if !server_eof {
            match b
                .pool
                .receive(&b.network, server, &mut inbound[received..received + 5])
                .unwrap()
            {
                Read::Bytes(n) => received += n,
                Read::WouldBlock => {}
                Read::EndOfStream => {
                    assert_eq!(&inbound[..received], request);
                    server_eof = true;
                    assert_eq!(b.pool.send(&b.network, server, reply), Ok(reply.len()));
                    b.pool.close_write(&b.network, server).unwrap();
                }
            }
        }
        if !client_eof {
            match a
                .pool
                .receive(&a.network, client, &mut outbound[echoed..echoed + 3])
                .unwrap()
            {
                Read::Bytes(n) => echoed += n,
                Read::WouldBlock => {}
                Read::EndOfStream => client_eof = true,
            }
        }
        if server_eof && client_eof {
            break;
        }
    }
    assert!(server_eof && client_eof, "bidirectional EOF deadline");
    assert_eq!(&outbound[..echoed], reply);
    for _ in 0..8 {
        tick(&mut a, &mut b, &mut now);
    }
    assert_eq!(b.pool.state(&b.network, server), Ok(State::Closed));
    assert_eq!(
        a.pool.quiescence(&a.network, client),
        Ok(Quiescence::FinAcknowledged)
    );
    assert_eq!(
        b.pool.quiescence(&b.network, server),
        Ok(Quiescence::ClosedUnconfirmed)
    );
    for (node, channel) in [(&mut a, client), (&mut b, server)] {
        assert_eq!(
            node.pool
                .release(&mut node.network, channel, Remove::AbortUnconfirmed),
            Ok(Release::Reusable)
        );
        assert_eq!(node.pool.stats().active, 0);
        assert_eq!(node.pool.stats().free, 1);
        assert_eq!(
            node.pool.send(&node.network, channel, b"stale"),
            Err(Failure::StaleSocket)
        );
    }
    let next = b.pool.listen6(&b.network, 80).unwrap();
    assert_ne!(next, server);
    a.pool.shutdown(&mut a.network).unwrap();
    b.pool.shutdown(&mut b.network).unwrap();
    println!("TCP6_CHANNEL_STREAM_OK sent={sent} reply={echoed} tx_capacity=16 receive_chunks=5,3 both_eof=true stale_rejected=true passive_rearmed=true backend=in_process");
}

fn address(last: u8) -> Ipv6 {
    let mut bytes = [0; 16];
    bytes[..4].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
    bytes[15] = last;
    Ipv6(bytes)
}
fn trace(bytes: &[u8], now: u64) {
    print!("TCP6_FRAME time={now} hex=");
    for byte in bytes {
        print!("{byte:02x}");
    }
    println!();
}
