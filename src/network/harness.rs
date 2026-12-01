//! Pure in-process acceptance program. It never opens a host network socket.
use elara_network::network::*;
use std::{env, matches};
#[path = "dns/harness.rs"]
mod dns_demo;
#[path = "fragment_harness.rs"]
mod fragments_demo;
#[path = "history/harness.rs"]
mod history_demo;
#[path = "icmp/harness.rs"]
mod icmp_demo;
#[path = "ipv6/harness.rs"]
mod ipv6_demo;
#[path = "ipv6/nd/harness.rs"]
mod nd_demo;
fn credit() -> Budget {
    Budget::new(4096, 4096, 64)
}
fn config(n: u8) -> InterfaceConfig {
    InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, n]), Ipv4([10, 0, 0, n]), 24, MTU).unwrap()
}
fn relay(
    a: &mut Network,
    ai: InterfaceId,
    b: &mut Network,
    bi: InterfaceId,
    budget: &mut Budget,
    now: u64,
) -> Result<(), Error> {
    loop {
        match a.take_transmit(ai, budget) {
            Ok(frame) => {
                b.ingest(bi, frame.as_bytes(), now, budget)?;
            }
            Err(Error::WouldBlock) => return Ok(()),
            Err(error) => return Err(error),
        }
    }
}
fn loopback() -> Result<(), Error> {
    let mut n = Network::new()?;
    let i = n.add_interface(InterfaceConfig::loopback())?;
    let a = n.bind_udp(i, 1000)?;
    let b = n.bind_udp(i, 2000)?;
    let mut budget = credit();
    n.send_udp(
        a,
        Endpoint {
            address: Ipv4::LOOPBACK,
            port: 2000,
        },
        b"hello",
        0,
    )?;
    let frame = n.take_transmit(i, &mut budget)?;
    n.ingest(i, frame.as_bytes(), 0, &mut budget)?;
    let mut bytes = [0; 5];
    let info = n.receive_udp(b, &mut bytes)?;
    assert_eq!(bytes, *b"hello");
    n.send_udp(b, info.source, b"reply", 1)?;
    let frame = n.take_transmit(i, &mut budget)?;
    n.ingest(i, frame.as_bytes(), 1, &mut budget)?;
    n.receive_udp(a, &mut bytes)?;
    assert_eq!(bytes, *b"reply");
    n.send_echo(i, Ipv4::LOOPBACK, 99, 7, b"ping!", 2)?;
    for _ in 0..2 {
        let frame = n.take_transmit(i, &mut budget)?;
        n.ingest(i, frame.as_bytes(), 2, &mut budget)?;
    }
    let echo = n.receive_echo(i, &mut bytes)?;
    assert_eq!((echo.identifier, echo.sequence, bytes), (99, 7, *b"ping!"));
    let stats = n.stats(i)?;
    assert_eq!((stats.tx_frames, stats.rx_frames), (4, 4));
    println!(
        "LOOPBACK_ICMP_UDP_OK tx_frames={} rx_frames={} tx_bytes={} rx_bytes={}",
        stats.tx_frames, stats.rx_frames, stats.tx_bytes, stats.rx_bytes
    );
    Ok(())
}
fn ethernet() -> Result<(), Error> {
    let mut a = Network::new()?;
    let mut b = Network::new()?;
    let ai = a.add_interface(config(1))?;
    let bi = b.add_interface(config(2))?;
    let sa = a.bind_udp(ai, 1000)?;
    let sb = b.bind_udp(bi, 2000)?;
    let mut budget = credit();
    let destination = Endpoint {
        address: Ipv4([10, 0, 0, 2]),
        port: 2000,
    };
    assert!(matches!(
        a.send_udp(sa, destination, b"hello", 0)?,
        SendOutcome::Resolving { probes_sent: 1, .. }
    ));
    relay(&mut a, ai, &mut b, bi, &mut budget, 0)?;
    relay(&mut b, bi, &mut a, ai, &mut budget, 0)?;
    assert_eq!(b.receive_udp(sb, &mut [0; 5]), Err(Error::WouldBlock));
    assert!(matches!(
        a.send_udp(sa, destination, b"hello", 1)?,
        SendOutcome::Queued { .. }
    ));
    relay(&mut a, ai, &mut b, bi, &mut budget, 1)?;
    let mut bytes = [0; 5];
    let info = b.receive_udp(sb, &mut bytes)?;
    assert_eq!(bytes, *b"hello");
    b.send_udp(sb, info.source, b"reply", 2)?;
    relay(&mut b, bi, &mut a, ai, &mut budget, 2)?;
    a.receive_udp(sa, &mut bytes)?;
    assert_eq!(bytes, *b"reply");
    a.send_echo(ai, destination.address, 23, 17, b"ping!", 3)?;
    relay(&mut a, ai, &mut b, bi, &mut budget, 3)?;
    relay(&mut b, bi, &mut a, ai, &mut budget, 3)?;
    let echo = a.receive_echo(ai, &mut bytes)?;
    assert_eq!((echo.identifier, echo.sequence, bytes), (23, 17, *b"ping!"));
    let x = a.stats(ai)?;
    let y = b.stats(bi)?;
    assert_eq!(
        (x.tx_frames + y.tx_frames, x.rx_frames + y.rx_frames),
        (6, 6)
    );
    println!(
        "ETHERNET_ARP_UDP_ICMP_OK tx_frames={} rx_frames={} tx_bytes={} rx_bytes={}",
        x.tx_frames + y.tx_frames,
        x.rx_frames + y.rx_frames,
        x.tx_bytes + y.tx_bytes,
        x.rx_bytes + y.rx_bytes
    );
    Ok(())
}
fn decode(text: &str) -> Result<Frame, Error> {
    if !text.len().is_multiple_of(2) || text.len() > FRAME_BYTES * 2 {
        return Err(Error::InvalidConfig);
    }
    let mut bytes = [0; FRAME_BYTES];
    for (i, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        let digit = |byte: u8| match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            _ => Err(Error::InvalidConfig),
        };
        bytes[i] = digit(pair[0])? * 16 + digit(pair[1])?;
    }
    Frame::from_bytes(&bytes[..text.len() / 2])
}
fn emit(label: &str, bytes: &[u8]) {
    print!("{label}=");
    for byte in bytes {
        print!("{byte:02x}");
    }
    println!();
}
fn wire_roundtrip(input: &str, arp_reply: &str) -> Result<(), Error> {
    let mut n = Network::new()?;
    let i = n.add_interface(config(2))?;
    let socket = n.bind_udp(i, 4321)?;
    let mut budget = credit();
    let input = decode(input)?;
    assert_eq!(n.ingest(i, input.as_bytes(), 0, &mut budget)?, Receive::Udp);
    let mut output = [0; UDP_BYTES];
    let info = n.receive_udp(socket, &mut output)?;
    let payload = &output[..info.bytes];
    emit("RECEIVED_HEX", payload);
    assert!(matches!(
        n.send_udp(socket, info.source, payload, 0)?,
        SendOutcome::Resolving { .. }
    ));
    emit("ARP_HEX", n.take_transmit(i, &mut budget)?.as_bytes());
    assert_eq!(
        n.ingest(i, decode(arp_reply)?.as_bytes(), 0, &mut budget)?,
        Receive::NeighborLearned
    );
    assert!(matches!(
        n.send_udp(socket, info.source, payload, 0)?,
        SendOutcome::Queued { .. }
    ));
    emit("UDP_HEX", n.take_transmit(i, &mut budget)?.as_bytes());
    println!("WIRE_ROUNDTRIP_OK bytes={}", payload.len());
    Ok(())
}
fn filtering() -> Result<(), Error> {
    let mut n = Network::new()?;
    let i = n.add_interface(InterfaceConfig::loopback())?;
    let sender = n.bind_udp(i, 7)?;
    let receiver = n.bind_udp(i, 8)?;
    let mut policy = Policy::new(Action::Drop, Action::Drop);
    policy.push(Rule {
        direction: Direction::Both,
        action: Action::Allow,
        matcher: Matcher::Ipv4 {
            source: None,
            destination: None,
            protocol: Some(17),
            source_port: None,
            destination_port: Some(PortRange::new(8, 8)?),
        },
    })?;
    n.set_filter(i, policy)?;
    let destination = Endpoint {
        address: Ipv4::LOOPBACK,
        port: 8,
    };
    n.send_udp(sender, destination, b"policy", 0)?;
    let mut budget = credit();
    let frame = n.take_transmit(i, &mut budget)?;
    assert_eq!(n.ingest(i, frame.as_bytes(), 0, &mut budget)?, Receive::Udp);
    let mut output = [0; 6];
    assert_eq!(n.receive_udp(receiver, &mut output)?.bytes, 6);
    assert_eq!(&output, b"policy");
    assert_eq!(
        n.send_udp(
            sender,
            Endpoint {
                port: 9,
                ..destination
            },
            b"deny",
            0
        ),
        Err(Error::Filtered)
    );
    assert_eq!(n.filter_stats(i)?.blocked_sends, 1);
    n.send_udp(sender, destination, b"revoke", 0)?;
    assert_eq!(n.set_filter(i, Policy::new(Action::Drop, Action::Drop))?, 1);
    assert!(matches!(
        n.take_transmit(i, &mut budget),
        Err(Error::WouldBlock)
    ));
    println!("NETWORK_FILTER_OK delivered_bytes=6 blocked_sends=1 purged=1 backend=in_process");
    Ok(())
}
fn dns_roundtrip(input: Option<&str>) -> Result<(), Error> {
    use dns::{Address, Lookup, Name, Progress, RecordType, Resolution, Resolver};
    let mut n = Network::new()?;
    let i = n.add_interface(InterfaceConfig::loopback())?;
    let server = n.bind_udp(i, 53)?;
    let mut resolver = Resolver::open(
        &mut n,
        i,
        dns::Config {
            server: Endpoint {
                address: Ipv4::LOOPBACK,
                port: 53,
            },
            source_port: 53000,
            timeout_ms: 1000,
            retry_ms: 100,
            attempts: 3,
            max_ttl_seconds: 3600,
        },
    )
    .expect("explicit resolver configuration");
    // Fixed nonce is solely for this deterministic in-process fixture, not an
    // entropy source or the eventual user-facing resolver's default.
    let Lookup::Pending(id) = resolver
        .begin(
            &mut n,
            Name::new("example.test").unwrap(),
            RecordType::A,
            0x1234,
            0,
        )
        .unwrap()
    else {
        panic!("new query")
    };
    let mut budget = credit();
    let query = n.take_transmit(i, &mut budget)?;
    n.ingest(i, query.as_bytes(), 0, &mut budget)?;
    let mut bytes = [0; dns::MESSAGE_BYTES];
    let info = n.receive_udp(server, &mut bytes)?;
    emit("DNS_QUERY_HEX", &bytes[..info.bytes]);
    let response = if let Some(input) = input {
        decode(input)?
    } else {
        bytes[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        bytes[7] = 1;
        let tail = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 10, 9, 8, 7];
        bytes[info.bytes..info.bytes + tail.len()].copy_from_slice(&tail);
        Frame::from_bytes(&bytes[..info.bytes + tail.len()])?
    };
    n.send_udp(server, info.source, response.as_bytes(), 10)?;
    let response = n.take_transmit(i, &mut budget)?;
    n.ingest(i, response.as_bytes(), 10, &mut budget)?;
    let report = resolver.poll(&mut n, 10, 4).unwrap();
    assert_eq!(report.received, 1);
    assert_eq!(report.ignored, 0);
    let Progress::Ready(Ok(answer)) = resolver.take(id).unwrap() else {
        panic!("DNS response not resolved")
    };
    let Resolution::Addresses {
        canonical,
        addresses,
    } = answer.resolution
    else {
        panic!("address answer")
    };
    assert_eq!(addresses[0], Some(Address::V4(Ipv4([10, 9, 8, 7]))));
    emit("DNS_CANONICAL_HEX", canonical.as_wire());
    assert_eq!(answer.valid_until_ms, 30_010);
    assert_eq!(
        resolver
            .begin(
                &mut n,
                Name::new("EXAMPLE.test.").unwrap(),
                RecordType::A,
                22,
                11
            )
            .unwrap(),
        Lookup::Cached(answer)
    );
    assert_eq!(
        n.take_transmit(i, &mut budget).err(),
        Some(Error::WouldBlock)
    );
    resolver.close(&mut n).unwrap();
    println!("DNS_RESOLVER_OK address=10.9.8.7 ttl_ms=30000 cache_hit=true backend=in_process");
    Ok(())
}
fn tcp_link(
    a: &mut Network,
    ai: InterfaceId,
    b: &mut Network,
    bi: InterfaceId,
    now: u64,
) -> Result<(), Error> {
    let mut budget = credit();
    loop {
        match a.take_transmit(ai, &mut budget) {
            Ok(frame) => {
                if frame.as_bytes().get(12..14) == Some(&[8, 0])
                    && frame.as_bytes().get(23) == Some(&6)
                {
                    emit("TCP_FRAME_HEX", frame.as_bytes());
                }
                b.ingest(bi, frame.as_bytes(), now, &mut budget)?;
            }
            Err(Error::WouldBlock) => return Ok(()),
            Err(error) => return Err(error),
        }
    }
}
fn tcp_stream() -> Result<(), Error> {
    let mut a = Network::new()?;
    let mut b = Network::new()?;
    let (ai, bi) = (a.add_interface(config(1))?, b.add_interface(config(2))?);
    let (mut ac, mut bc) = ([tcp::SocketStorage::EMPTY], [tcp::SocketStorage::EMPTY]);
    let (mut ar, mut at, mut br, mut bt) = ([0; 1024], [0; 1024], [0; 1024], [0; 1024]);
    let mut client = tcp::Service::open(&mut a, ai, &mut ac, 0, 0x12345678, 5000).unwrap();
    let mut server = tcp::Service::open(&mut b, bi, &mut bc, 0, 0x87654321, 5000).unwrap();
    let sid = server.listen(&b, 80, &mut br, &mut bt).unwrap();
    let cid = client
        .connect(
            &a,
            53000,
            Endpoint {
                address: Ipv4([10, 0, 0, 2]),
                port: 80,
            },
            &mut ar,
            &mut at,
        )
        .unwrap();
    let mut now = 0;
    let mut ready = false;
    for _ in 0..100 {
        client.poll(&mut a, now, 4).unwrap();
        tcp_link(&mut a, ai, &mut b, bi, now)?;
        server.poll(&mut b, now, 4).unwrap();
        tcp_link(&mut b, bi, &mut a, ai, now)?;
        now += 10;
        if client.state(&a, cid).unwrap() == tcp::State::Established
            && server.state(&b, sid).unwrap() == tcp::State::Established
        {
            ready = true;
            break;
        }
    }
    assert!(ready, "TCP handshake deadline");
    let payload = b"reliable TCP\0request";
    let reply = b"reply after EOF";
    assert_eq!(client.send(&a, cid, payload).unwrap(), payload.len());
    client.close_write(&a, cid).unwrap();
    let (mut inbound, mut outbound) = ([0; 64], [0; 64]);
    let (mut received, mut echoed) = (0, 0);
    let (mut server_eof, mut client_eof) = (false, false);
    for _ in 0..200 {
        client.poll(&mut a, now, 4).unwrap();
        tcp_link(&mut a, ai, &mut b, bi, now)?;
        server.poll(&mut b, now, 4).unwrap();
        tcp_link(&mut b, bi, &mut a, ai, now)?;
        if !server_eof {
            match server.receive(&b, sid, &mut inbound[received..]).unwrap() {
                tcp::Read::Bytes(n) => received += n,
                tcp::Read::WouldBlock => {}
                tcp::Read::EndOfStream => {
                    server_eof = true;
                    assert_eq!(&inbound[..received], payload);
                    assert_eq!(server.send(&b, sid, reply).unwrap(), reply.len());
                    server.close_write(&b, sid).unwrap();
                }
            }
        }
        if !client_eof {
            match client.receive(&a, cid, &mut outbound[echoed..]).unwrap() {
                tcp::Read::Bytes(n) => echoed += n,
                tcp::Read::WouldBlock => {}
                tcp::Read::EndOfStream => client_eof = true,
            }
        }
        now += 10;
        if server_eof && client_eof {
            break;
        }
    }
    assert!(server_eof && client_eof);
    assert_eq!(&outbound[..echoed], reply);
    for _ in 0..8 {
        client.poll(&mut a, now, 4).unwrap();
        tcp_link(&mut a, ai, &mut b, bi, now)?;
        server.poll(&mut b, now, 4).unwrap();
        tcp_link(&mut b, bi, &mut a, ai, now)?;
        now += 10;
    }
    assert_eq!(server.state(&b, sid).unwrap(), tcp::State::Closed);
    client.shutdown(&mut a).unwrap();
    server.shutdown(&mut b).unwrap();
    println!("TCP_STREAM_OK sent_bytes={} reply_bytes={} peer_eof=true client_eof=true backend=in_process",received,echoed);
    Ok(())
}
fn main() -> Result<(), Error> {
    let args: Vec<String> = env::args().collect();
    if args.len() == 4 && args[1] == "--ipv6-nd" {
        return nd_demo::run(&args[2], &args[3]);
    }
    if args.len() == 2 && args[1] == "--ipv6-nd" {
        return nd_demo::demo();
    }
    if args.len() == 6 && args[1] == "--sent-history" {
        return history_demo::run(&args[2..]);
    }
    if args.len() == 6 && args[1] == "--icmp-errors" {
        return icmp_demo::run(&args[2..]);
    }
    if args.len() >= 5 && args[1] == "--fragments" {
        return fragments_demo::run(&args[2], &args[3..]);
    }
    if args.len() == 4 && args[1] == "--wire" {
        return wire_roundtrip(&args[2], &args[3]);
    }
    if args.len() == 3 && args[1] == "--dns" {
        return dns_roundtrip(Some(&args[2]));
    }
    if args.len() == 3 && args[1] == "--ipv6" {
        return ipv6_demo::run(Some(&args[2]));
    }
    if args.len() == 3 && args[1] == "--dns-tcp" {
        return dns_demo::run(Some(decode(&args[2])?.as_bytes()));
    }
    assert_eq!(
        args.len(),
        1,
        "expected no args, --wire UDP_HEX ARP_REPLY_HEX, --dns RESPONSE_HEX, --dns-tcp RESPONSE_HEX, --ipv6 PACKET_HEX, or --ipv6-nd [UDP_HEX NA_HEX]"
    );
    loopback()?;
    ipv6_demo::run(None)?;
    nd_demo::demo()?;
    ethernet()?;
    filtering()?;
    dns_roundtrip(None)?;
    tcp_stream()?;
    dns_demo::run(None)?;
    println!(
        "NETWORK_CORE_OK state_bytes={} backend=in_process",
        core::mem::size_of::<Network>()
    );
    Ok(())
}
