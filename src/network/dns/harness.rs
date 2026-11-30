//! Runnable UDP-TC -> TCP DNS exchange on the same caller-owned core and service.
use elara_network::network::{dns::*, tcp, *};
use std::matches;

fn pump(n: &mut Network, i: InterfaceId, now: u64) -> Result<(), Error> {
    let mut credit = Budget::new(65536, 65536, 64);
    while let Ok(frame) = n.take_transmit(i, &mut credit) {
        super::emit("DNS_TCP_PACKET_HEX", frame.as_bytes());
        n.ingest(i, frame.as_bytes(), now, &mut credit)?;
    }
    Ok(())
}
pub fn run(input: Option<&[u8]>) -> Result<(), Error> {
    let mut network = Network::new()?;
    let interface = network.add_interface(InterfaceConfig::loopback())?;
    let udp = network.bind_udp(interface, 53)?;
    let mut resolver = Resolver::open(
        &mut network,
        interface,
        Config {
            server: Endpoint {
                address: Ipv4::LOOPBACK,
                port: 53,
            },
            source_port: 53000,
            timeout_ms: 10000,
            retry_ms: 1,
            attempts: 3,
            max_ttl_seconds: 2,
        },
    )
    .unwrap();
    let mut storage = [tcp::SocketStorage::EMPTY, tcp::SocketStorage::EMPTY];
    let (mut rx, mut tx, mut server_rx, mut server_tx, mut response) =
        ([0; 128], [0; 16], [0; 128], [0; 32], [0; 1024]);
    let mut service =
        tcp::Service::open(&mut network, interface, &mut storage, 0, 1234, 10000).unwrap();
    let mut listener = service
        .listen(&network, 53, &mut server_rx, &mut server_tx)
        .unwrap();
    let mut channel = resolver
        .attach_tcp(&network, &mut service, &mut rx, &mut tx, &mut response)
        .unwrap();
    let mut now = 0;
    for round in 0..2 {
        resolver.clear_cache();
        let Lookup::Pending(id) = resolver
            .begin(
                &mut network,
                Name::new("example.test").unwrap(),
                RecordType::A,
                0x1234 + round,
                now,
            )
            .unwrap()
        else {
            panic!("new query")
        };
        pump(&mut network, interface, now)?;
        let mut query = [0; MESSAGE_BYTES];
        let request = network.receive_udp(udp, &mut query)?;
        let mut message = [0; 1026];
        let length = if let Some(input) = input {
            assert!(input.len() <= 1024);
            message[2..input.len() + 2].copy_from_slice(input);
            input.len()
        } else {
            message[2..request.bytes + 2].copy_from_slice(&query[..request.bytes]);
            message[4..6].copy_from_slice(&0x8180u16.to_be_bytes());
            message[9] = 1;
            let answer = [0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 10, 9, 8, 7];
            message[request.bytes + 2..request.bytes + 2 + answer.len()].copy_from_slice(&answer);
            request.bytes + answer.len()
        };
        message[..2].copy_from_slice(&(length as u16).to_be_bytes());
        message[2..4].copy_from_slice(&(0x1234u16 + round).to_be_bytes());
        query[2..4].copy_from_slice(&0x8380u16.to_be_bytes());
        network.send_udp(udp, request.source, &query[..request.bytes], now)?;
        pump(&mut network, interface, now)?;
        query[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
        let (mut got, mut sent) = (0, 0);
        let mut received = [0; MESSAGE_BYTES + 2];
        let deadline = now + 10000;
        loop {
            now += 1;
            assert!(now < deadline, "TCP fallback deadline");
            resolver
                .poll_with_tcp(
                    &mut network,
                    &mut service,
                    &mut channel,
                    now,
                    4,
                    PortCredit::Ready(54000 + round),
                )
                .unwrap();
            pump(&mut network, interface, now)?;
            if service.state(&network, listener) == Ok(tcp::State::Established) {
                match service
                    .receive(&network, listener, &mut received[got..request.bytes + 2])
                    .unwrap()
                {
                    tcp::Read::Bytes(count) => got += count,
                    tcp::Read::WouldBlock => {}
                    tcp::Read::EndOfStream => panic!("query EOF"),
                }
                if got == request.bytes + 2 && sent < length + 2 {
                    assert_eq!(&received[..2], &(request.bytes as u16).to_be_bytes());
                    assert_eq!(&received[2..got], &query[..request.bytes]);
                    // Fragment the length prefix itself, then use short writes.
                    let end = (sent + if sent < 2 { 1 } else { 7 }).min(length + 2);
                    match service.send(&network, listener, &message[sent..end]) {
                        Ok(count) => sent += count,
                        Err(tcp::Failure::WouldBlock) => {}
                        other => panic!("response write {other:?}"),
                    }
                }
            }
            if let Progress::Ready(result) = resolver.progress(id).unwrap() {
                assert!(result.is_ok(), "automatic TCP DNS result {result:?}");
                let answer = result.unwrap();
                assert_eq!(answer.valid_until_ms, now + 2000);
                let Resolution::Addresses {
                    canonical,
                    addresses,
                } = answer.resolution
                else {
                    panic!("address answer")
                };
                assert_eq!(addresses[0], Some(Address::V4(Ipv4([10, 9, 8, 7]))));
                super::emit("DNS_TCP_CANONICAL_HEX", canonical.as_wire());
                assert_eq!(
                    network.receive_udp(udp, &mut [0; 512]),
                    Err(Error::WouldBlock)
                );
                assert!(matches!(resolver.take(id), Ok(Progress::Ready(Ok(_)))));
                assert!(matches!(
                    resolver
                        .begin(
                            &mut network,
                            Name::new("example.test").unwrap(),
                            RecordType::A,
                            0x8000 + round,
                            now
                        )
                        .unwrap(),
                    Lookup::Cached(_)
                ));
                println!("DNS_TCP_EXCHANGE_OK round={} response_bytes={} ttl_ms=2000 local_close=abort_unconfirmed", round, length);
                break;
            }
        }
        service
            .retire(&mut network, listener, tcp::Remove::AbortUnconfirmed)
            .unwrap();
        listener = service.relisten(&network, listener).unwrap();
    }
    channel
        .close(&mut resolver, &mut network, &mut service)
        .unwrap();
    resolver.close(&mut network).unwrap();
    service.shutdown(&mut network).unwrap();
    println!("DNS_TCP_FALLBACK_OK exchanges=2 reused_buffers=true backend=in_process");
    Ok(())
}
