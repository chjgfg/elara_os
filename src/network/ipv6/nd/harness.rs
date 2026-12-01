//! Public original-core API only; independent vectors are supplied by Python.
use elara_network::network::*;
use std::matches;
fn address(last: u8) -> Ipv6 {
    Ipv6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
fn interface(n: &mut Network, last: u8) -> Result<InterfaceId, Error> {
    let i = n.add_interface(super::config(last))?;
    n.configure_ipv6(i, Ipv6Config::new(address(last), 64, None)?, 0, 0)?;
    Ok(i)
}
fn ready(n: &mut Network, i: InterfaceId, emit: bool) -> Result<(), Error> {
    assert_eq!(n.poll_ipv6_dad(i, 0)?.state, AddressState6::ProbeQueued);
    let probe = n.take_transmit(i, &mut super::credit())?;
    if emit {
        super::emit("IPV6_ND_DAD_HEX", probe.as_bytes());
    }
    assert_eq!(
        n.poll_ipv6_dad(i, 0)?.state,
        AddressState6::Waiting { until: 1000 }
    );
    assert_eq!(n.poll_ipv6_dad(i, 1000)?.state, AddressState6::Preferred);
    Ok(())
}
pub fn run(input: &str, neighbor: &str) -> Result<(), Error> {
    let mut n = Network::new()?;
    let i = interface(&mut n, 2)?;
    ready(&mut n, i, true)?;
    let socket = n.bind_udp6(i, 4321)?;
    let four = n.bind_udp(i, 4321)?;
    let incoming = super::decode(input)?;
    let mut budget = Budget::new(20_000, 20_000, 20);
    assert_eq!(
        n.ingest(i, incoming.as_bytes(), 1000, &mut budget)?,
        Receive::Udp
    );
    let mut bytes = [0; UDP6_BYTES];
    let info = n.receive_udp6(socket, &mut bytes)?;
    assert_eq!(
        info.source,
        Endpoint6 {
            address: address(1),
            port: 1234
        }
    );
    assert_eq!(n.peek_udp(four), Err(Error::WouldBlock));
    super::emit("IPV6_ND_RECEIVED_HEX", &bytes[..info.bytes]);
    assert!(
        matches!(n.send_udp6(socket,info.source,&bytes[..info.bytes],1000)?,SendOutcome::Resolving {next_hop,..} if next_hop==address(1))
    );
    let probe = n.take_transmit(i, &mut budget)?;
    super::emit("IPV6_ND_NS_HEX", probe.as_bytes());
    let advertisement = super::decode(neighbor)?;
    assert_eq!(
        n.ingest(i, advertisement.as_bytes(), 1000, &mut budget)?,
        Receive::NeighborLearned
    );
    assert!(matches!(
        n.send_udp6(socket, info.source, &bytes[..info.bytes], 1000)?,
        SendOutcome::Queued { .. }
    ));
    assert_eq!(
        n.transmit_recorded_with::<()>(i, &mut budget, 1000, |frame| {
            super::emit("IPV6_ND_UDP_HEX", frame);
            TransmitStatus::Accepted
        })?,
        RecordedTransmit::Accepted(TransmitTracking::Exempt(TrackingExemption::NotIpv4))
    );
    assert_eq!(
        n.take_transmit(i, &mut budget).err(),
        Some(Error::WouldBlock)
    );
    println!(
        "IPV6_ND_WIRE_OK bytes={} shared_sockets=8 shared_neighbors=8 backend=in_process",
        info.bytes
    );
    Ok(())
}
pub fn demo() -> Result<(), Error> {
    let mut a = Network::new()?;
    let mut b = Network::new()?;
    let ai = interface(&mut a, 1)?;
    let bi = interface(&mut b, 2)?;
    ready(&mut a, ai, false)?;
    ready(&mut b, bi, false)?;
    let client = a.bind_udp6(ai, 1234)?;
    let server = b.bind_udp6(bi, 4321)?;
    let destination = Endpoint6 {
        address: address(2),
        port: 4321,
    };
    let payload = b"Ethernet IPv6 ND UDP";
    assert!(matches!(
        a.send_udp6(client, destination, payload, 1000)?,
        SendOutcome::Resolving { .. }
    ));
    let mut budget = Budget::new(100_000, 100_000, 100);
    super::relay(&mut a, ai, &mut b, bi, &mut budget, 1000)?;
    super::relay(&mut b, bi, &mut a, ai, &mut budget, 1000)?;
    a.send_udp6(client, destination, payload, 1000)?;
    super::relay(&mut a, ai, &mut b, bi, &mut budget, 1000)?;
    let mut bytes = [0; 64];
    let info = b.receive_udp6(server, &mut bytes)?;
    assert_eq!(&bytes[..info.bytes], payload);
    assert!(matches!(
        b.send_udp6(server, info.source, &bytes[..info.bytes], 1000)?,
        SendOutcome::Resolving { .. }
    ));
    super::relay(&mut b, bi, &mut a, ai, &mut budget, 1000)?;
    super::relay(&mut a, ai, &mut b, bi, &mut budget, 1000)?;
    b.send_udp6(server, info.source, &bytes[..info.bytes], 1000)?;
    super::relay(&mut b, bi, &mut a, ai, &mut budget, 1000)?;
    let reply = a.receive_udp6(client, &mut bytes)?;
    assert_eq!(&bytes[..reply.bytes], payload);
    println!("IPV6_ETHERNET_ND_DAD_OK bytes={} peers=2 shared_sockets=8 shared_neighbors=8 backend=in_process",reply.bytes);
    Ok(())
}
