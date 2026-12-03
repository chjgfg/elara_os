use super::*;
use crate::network::{
    ipv6::{
        addressing::{AddressId6, SlaacPolicy6},
        wire as wire6,
    },
    AddressState6, Budget, Frame, InterfaceConfig, InterfaceId, Ipv4, Ipv6, Ipv6Config, Mac,
    Receive,
};
use core::{assert, assert_eq, assert_ne, matches, panic};
fn mac(last: u8) -> Mac {
    Mac([2, 0, 0, 0, 0, last])
}
fn local(last: u8) -> Ipv6 {
    Ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
fn global(last: u8) -> Ipv6 {
    Ipv6([0x20, 1, 0xd, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
fn credit() -> Budget {
    Budget::new(1_000_000, 1_000_000, 10000)
}
fn advertisement(valid: u32, preferred: u32) -> Frame {
    let mut p = Frame::empty();
    p.len = 96;
    p.bytes[0] = 0x60;
    p.bytes[4..6].copy_from_slice(&56u16.to_be_bytes());
    p.bytes[6] = 58;
    p.bytes[7] = 255;
    p.bytes[8..24].copy_from_slice(&local(99).0);
    p.bytes[24..40].copy_from_slice(&Ipv6::ALL_NODES.0);
    p.bytes[40] = 134;
    p.bytes[46..48].copy_from_slice(&300u16.to_be_bytes());
    p.bytes[56] = 3;
    p.bytes[57] = 4;
    p.bytes[58] = 64;
    p.bytes[59] = 0xc0;
    p.bytes[60..64].copy_from_slice(&valid.to_be_bytes());
    p.bytes[64..68].copy_from_slice(&preferred.to_be_bytes());
    p.bytes[72..88].copy_from_slice(&global(0).0);
    p.bytes[88] = 1;
    p.bytes[89] = 1;
    p.bytes[90..96].copy_from_slice(&mac(99).0);
    let checksum = wire6::transport_checksum(local(99), Ipv6::ALL_NODES, 58, &p.bytes[40..96]);
    p.bytes[42..44].copy_from_slice(&checksum.to_be_bytes());
    p
}
fn advertise(n: &mut Network, i: InterfaceId, valid: u32, preferred: u32, now: u64) {
    let frame = crate::network::wire::wrap_ethernet(
        advertisement(valid, preferred),
        mac(99),
        Ipv6::ALL_NODES.multicast_mac(),
    );
    assert_eq!(
        n.ingest(i, frame.as_bytes(), now, &mut credit()),
        Ok(Receive::RouterAdvertisement)
    );
}
fn activate(n: &mut Network, i: InterfaceId, now: u64) -> AddressId6 {
    n.poll_ipv6_slaac(i, now).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_slaac(i, now).unwrap();
    n.poll_ipv6_slaac(i, now + 1000).unwrap();
    let info = n.ipv6_address_table(i).unwrap()[1].unwrap();
    assert_eq!(info.dad, AddressState6::Preferred);
    n.activate_ipv6_slaac(i, info.id, now + 1000).unwrap();
    info.id
}

#[inline(never)]
fn configure(n: &mut Network, last: u8, valid: u32, preferred: u32) -> (InterfaceId, AddressId6) {
    let i = n
        .add_interface(
            InterfaceConfig::ethernet(mac(last), Ipv4([10, 0, 0, last]), 24, 1500).unwrap(),
        )
        .unwrap();
    n.configure_ipv6(i, Ipv6Config::new(local(last), 64, None).unwrap(), 0, 0)
        .unwrap();
    n.poll_ipv6_dad(i, 0).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_dad(i, 0).unwrap();
    assert_eq!(
        n.poll_ipv6_dad(i, 1000).unwrap().state,
        AddressState6::Preferred
    );
    n.set_ipv6_router_discovery(i, true, 1000).unwrap();
    n.set_ipv6_slaac(
        i,
        SlaacPolicy6::CandidateOnly {
            identifier: [0, 0, 0, 0, 0, 0, 0, last + 16],
            initial_delay_ms: 0,
        },
        1000,
    )
    .unwrap();
    advertise(n, i, valid, preferred, 1000);
    let id = activate(n, i, 1000);
    (i, id)
}
struct Node<'a> {
    n: Network,
    i: InterfaceId,
    address: AddressId6,
    t: Service<'a>,
}
#[inline(never)]
fn node<'a>(last: u8, storage: &'a mut [SocketStorage<'a>]) -> Node<'a> {
    let mut n = Network::new().unwrap();
    let (i, address) = configure(&mut n, last, 100, 60);
    let t = Service::open(&mut n, i, storage, 2000, 0x9876 + last as u64, 60_000).unwrap();
    Node { n, i, address, t }
}
#[derive(Default)]
struct Proof {
    dropped: bool,
    auto_payload_frames: usize,
    global_ns: bool,
}
fn relay(a: &mut Node<'_>, b: &mut Node<'_>, now: u64, proof: &mut Proof, drop_auto: bool) {
    for _ in 0..4 {
        match a.n.take_transmit(a.i, &mut credit()) {
            Ok(frame) => {
                if let Ok(crate::network::wire::NetworkPayload::Ipv6(bytes)) =
                    crate::network::wire::network_payload(
                        crate::network::Link::Ethernet(mac(1)),
                        frame.as_bytes(),
                    )
                {
                    let ip = wire6::packet(bytes).unwrap();
                    if ip.protocol == 58 && ip.data.first() == Some(&135) && ip.source == global(17)
                    {
                        proof.global_ns = true;
                    }
                    if drop_auto
                        && ip.protocol == 6
                        && ip.source == global(17)
                        && ip.data.len() >= (ip.data[12] >> 4) as usize * 4
                    {
                        let payload = &ip.data[(ip.data[12] >> 4) as usize * 4..];
                        if !payload.is_empty() {
                            proof.auto_payload_frames += 1;
                            if !proof.dropped {
                                proof.dropped = true;
                                continue;
                            }
                        }
                    }
                }
                b.n.ingest(b.i, frame.as_bytes(), now, &mut credit())
                    .unwrap();
            }
            Err(Error::WouldBlock) => return,
            Err(error) => panic!("SLAAC TCP relay {error:?}"),
        }
    }
}
fn tick(a: &mut Node<'_>, b: &mut Node<'_>, now: u64, proof: &mut Proof, drop_auto: bool) {
    let reports = [
        a.t.poll(&mut a.n, now, 4).unwrap(),
        b.t.poll(&mut b.n, now, 4).unwrap(),
    ];
    for report in reports {
        assert!(
            report.generated <= 4 && report.received <= 4 && report.queued <= 4,
            "original per-poll work bound"
        );
    }
    relay(a, b, now, proof, drop_auto);
    relay(b, a, now, proof, false);
}
fn endpoint(address: Ipv6, port: u16) -> Endpoint6 {
    Endpoint6 { address, port }
}
#[test]
fn ipv4_static6_and_slaac6_transfer_concurrently_with_real_retransmission_and_fin_on_three_persistent_addresses(
) {
    let (mut ac, mut bc) = ([SocketStorage::EMPTY; 3], [SocketStorage::EMPTY; 3]);
    let (mut ar, mut at, mut br, mut bt) =
        ([[0; 256]; 3], [[0; 256]; 3], [[0; 256]; 3], [[0; 256]; 3]);
    let mut a = node(1, &mut ac);
    let mut b = node(2, &mut bc);
    let [sr4, srs, sra] = &mut br;
    let [st4, sts, sta] = &mut bt;
    let servers = [
        b.t.listen(&b.n, 8080, sr4, st4).unwrap(),
        b.t.listen6(&b.n, 8081, srs, sts).unwrap(),
        b.t.listen6_address(&b.n, 8082, b.address, sra, sta)
            .unwrap(),
    ];
    let [cr4, crs, cra] = &mut ar;
    let [ct4, cts, cta] = &mut at;
    let clients = [
        a.t.connect(
            &a.n,
            53000,
            Endpoint {
                address: Ipv4([10, 0, 0, 2]),
                port: 8080,
            },
            cr4,
            ct4,
        )
        .unwrap(),
        a.t.connect6(&a.n, 53001, endpoint(local(2), 8081), crs, cts)
            .unwrap(),
        a.t.connect6(&a.n, 53002, endpoint(global(18), 8082), cra, cta)
            .unwrap(),
    ];
    let mut proof = Proof::default();
    let mut now = 2000;
    let mut connected = false;
    for _ in 0..1000 {
        tick(&mut a, &mut b, now, &mut proof, false);
        now += 10;
        if clients
            .into_iter()
            .all(|id| a.t.state(&a.n, id) == Ok(State::Established))
            && servers
                .into_iter()
                .all(|id| b.t.state(&b.n, id) == Ok(State::Established))
        {
            connected = true;
            break;
        }
    }
    assert!(
        connected,
        "three persistent source identities must establish together"
    );
    assert!(
        proof.global_ns,
        "autonomous TCP must use its real global NS source"
    );
    assert_eq!(
        b.t.accept6(&b.n, servers[1]),
        Ok(Accept6::Connected(endpoint(local(1), 53001)))
    );
    assert_eq!(
        b.t.accept6(&b.n, servers[2]),
        Ok(Accept6::Connected(endpoint(global(17), 53002)))
    );
    for node in [&a, &b] {
        assert_eq!(
            node.t.interface.ip_addrs().len(),
            3,
            "IPv4 and both IPv6 CIDRs stay registered together"
        );
        assert!(node.t.interface.has_ip_addr(IpAddress::Ipv4(
            node.n.config(node.i).unwrap().address.0.into()
        )));
        assert!(node
            .t
            .interface
            .has_ip_addr(IpAddress::Ipv6(node.address.address().0.into())));
    }
    // Expire preferred lifetime through actual RA while retaining valid
    // lifetime and the established socket epochs on both original stacks.
    advertise(&mut a.n, a.i, 100, 0, now);
    advertise(&mut b.n, b.i, 100, 0, now);
    assert_eq!(
        a.n.ipv6_address_table(a.i).unwrap()[1].unwrap().id,
        a.address
    );
    assert!(!a.n.ipv6_address_table(a.i).unwrap()[1]
        .unwrap()
        .preferred
        .live(now));
    assert_eq!(
        a.n.select_ipv6_source(a.i, b.address.address()),
        Err(Error::NoRoute),
        "deprecated TCP source cannot seed another connection"
    );
    assert_eq!(a.t.state(&a.n, clients[2]), Ok(State::Established));
    let payloads = [
        b"ipv4\0\xff".as_slice(),
        b"static6\0\xfe".as_slice(),
        b"slaac6\0\xfd".as_slice(),
    ];
    for (id, bytes) in clients.into_iter().zip(payloads) {
        assert_eq!(a.t.send(&a.n, id, bytes), Ok(bytes.len()));
        a.t.close_write(&a.n, id).unwrap();
    }
    let mut received = [0; 3];
    let mut reverse = [0; 3];
    let mut eof = [false; 3];
    let mut replied = [false; 3];
    let mut other_progress = false;
    let response = b"reply\0\xfc";
    for _ in 0..2000 {
        tick(&mut a, &mut b, now, &mut proof, true);
        now += 10;
        for k in 0..3 {
            let mut bytes = [0; 32];
            match b.t.receive(&b.n, servers[k], &mut bytes).unwrap() {
                Read::Bytes(n) => {
                    assert_eq!(&bytes[..n], &payloads[k][received[k]..received[k] + n]);
                    received[k] += n;
                }
                Read::EndOfStream => eof[k] = true,
                Read::WouldBlock => {}
            }
            if received[k] == payloads[k].len() && !replied[k] {
                assert_eq!(b.t.send(&b.n, servers[k], response), Ok(response.len()));
                b.t.close_write(&b.n, servers[k]).unwrap();
                replied[k] = true;
            }
            match a.t.receive(&a.n, clients[k], &mut bytes).unwrap() {
                Read::Bytes(n) => {
                    assert_eq!(&bytes[..n], &response[reverse[k]..reverse[k] + n]);
                    reverse[k] += n;
                }
                Read::EndOfStream | Read::WouldBlock => {}
            }
        }
        other_progress |= proof.dropped
            && received[2] == 0
            && received[0] == payloads[0].len()
            && received[1] == payloads[1].len();
        if eof == [true; 3]
            && reverse == [response.len(); 3]
            && clients
                .into_iter()
                .all(|id| a.t.quiescence(&a.n, id) == Ok(Quiescence::FinAcknowledged))
        {
            assert!(
                proof.dropped && proof.auto_payload_frames >= 2,
                "actual lost autonomous segment must retransmit"
            );
            assert!(
                other_progress,
                "loss on autonomous TCP cannot stall the IPv4/static IPv6 siblings"
            );
            for id in clients {
                a.t.retire(&mut a.n, id, Remove::AbortUnconfirmed).unwrap();
            }
            for id in servers {
                b.t.retire(&mut b.n, id, Remove::AbortUnconfirmed).unwrap();
            }
            assert_eq!(a.t.interface.ip_addrs().len(), 3);
            return;
        }
    }
    panic!(
        "three-source binary data/FIN not complete received={received:?} reverse={reverse:?} eof={eof:?}"
    );
}

#[test]
fn exact_address_epoch_revokes_all_capabilities_before_poll_and_equal_bytes_cannot_resurrect_them()
{
    let (mut storage, mut rx, mut tx) = ([SocketStorage::EMPTY; 2], [[0; 73]; 2], [[0; 91]; 2]);
    let mut a = node(1, &mut storage);
    let [r0, r1] = &mut rx;
    let [t0, t1] = &mut tx;
    let old = a.t.listen6_address(&a.n, 8080, a.address, r0, t0).unwrap();
    let sibling = a.t.listen(&a.n, 8081, r1, t1).unwrap();
    a.n.deactivate_ipv6_slaac(a.i, 2000).unwrap();
    assert_eq!(
        a.t.state(&a.n, old),
        Err(Failure::StaleSocket),
        "revocation immediately denies old TCP state"
    );
    assert_eq!(a.t.send(&a.n, old, b"no"), Err(Failure::StaleSocket));
    assert_eq!(
        a.t.receive(&a.n, old, &mut [0; 4]),
        Err(Failure::StaleSocket)
    );
    assert_eq!(a.t.accept6(&a.n, old), Err(Failure::StaleSocket));
    assert_eq!(a.t.close_write(&a.n, old), Err(Failure::StaleSocket));
    assert_eq!(a.t.quiescence(&a.n, old), Err(Failure::StaleSocket));
    assert_eq!(a.t.state(&a.n, sibling), Ok(State::Listen));
    advertise(&mut a.n, a.i, 100, 60, 2000);
    let fresh_address = activate(&mut a.n, a.i, 2000);
    assert_eq!(fresh_address.address(), a.address.address());
    assert_ne!(fresh_address, a.address);
    assert_eq!(
        a.t.state(&a.n, old),
        Err(Failure::StaleSocket),
        "same address bytes never revive an old TCP epoch"
    );
    let report = a.t.poll(&mut a.n, 3000, 0).unwrap();
    assert_eq!(
        report.closed_connections, 1,
        "invalid TCP descriptor retires before maintenance even at zero work"
    );
    assert!(matches!(
        a.t.entries[old.slot].unwrap().owned,
        Owned::Closed
    ));
    let Some(smoltcp::socket::Socket::Tcp(socket)) = &a.t.retired[old.slot] else {
        panic!("original TCP buffer retained")
    };
    assert_eq!((socket.recv_capacity(), socket.send_capacity()), (73, 91));
    assert_eq!(a.t.state(&a.n, sibling), Ok(State::Listen));
    assert_eq!(
        a.t.relisten(&a.n, old),
        Err(Failure::Core(Error::NoRoute)),
        "relisten cannot silently migrate a revoked autonomous identity to static IPv6"
    );
    let fresh =
        a.t.listen6_address_reserved(&a.n, old, 8080, fresh_address)
            .unwrap();
    assert_eq!(fresh.slot, old.slot);
    assert!(fresh.generation > old.generation);
    assert_eq!(
        a.t.entries[fresh.slot].unwrap().ipv6_address,
        Some(fresh_address)
    );
    assert_eq!(a.t.state(&a.n, fresh), Ok(State::Listen));
    assert_eq!(a.t.state(&a.n, old), Err(Failure::StaleSocket));
    assert_eq!(a.t.interface.ip_addrs().len(), 3);
}

#[test]
fn valid_relisten_keeps_the_exact_binding_and_explicit_ipv4_reuse_keeps_the_original_buffers() {
    let (mut storage, mut rx, mut tx) = ([SocketStorage::EMPTY; 1], [0; 37], [0; 53]);
    let mut a = node(1, &mut storage);
    let old =
        a.t.listen6_address(&a.n, 8080, a.address, &mut rx, &mut tx)
            .unwrap();
    a.t.retire(&mut a.n, old, Remove::AbortUnconfirmed).unwrap();
    let fresh = a.t.relisten(&a.n, old).unwrap();
    assert_ne!(fresh, old);
    assert_eq!(
        a.t.entries[fresh.slot].unwrap().ipv6_address,
        Some(a.address),
        "relisten preserves the original exact IPv6 source"
    );
    a.n.deactivate_ipv6_slaac(a.i, 2000).unwrap();
    a.t.retire(&mut a.n, fresh, Remove::AbortUnconfirmed)
        .unwrap();
    let v4 =
        a.t.reconnect(
            &a.n,
            fresh,
            53000,
            Endpoint {
                address: Ipv4([10, 0, 0, 2]),
                port: 80,
            },
        )
        .unwrap();
    assert!(v4.generation > fresh.generation);
    assert_eq!(a.t.entries[v4.slot].unwrap().ipv6_address, None);
    let handle = a.t.entries[v4.slot].unwrap().handle().unwrap();
    let socket = a.t.sockets.get::<protocol::Socket>(handle);
    assert_eq!(
        (socket.recv_capacity(), socket.send_capacity()),
        (37, 53),
        "explicit family reuse retains the caller buffers"
    );
    assert_eq!(socket.recv_queue(), 0);
    assert_eq!(socket.send_queue(), 0);
    assert_eq!(a.t.state(&a.n, fresh), Err(Failure::StaleSocket));
}

#[test]
fn deprecated_address_keeps_existing_tcp_but_cannot_create_new_connections_or_listeners() {
    let (mut storage, mut rx, mut tx) = ([SocketStorage::EMPTY; 3], [[0; 64]; 3], [[0; 64]; 3]);
    let mut n = Network::new().unwrap();
    let (i, address) = configure(&mut n, 1, 100, 5);
    let mut t = Service::open(&mut n, i, &mut storage, 2000, 42, 60_000).unwrap();
    let [r0, r1, r2] = &mut rx;
    let [t0, t1, t2] = &mut tx;
    let old = t.listen6_address(&n, 8080, address, r0, t0).unwrap();
    n.poll_ipv6_slaac(i, 6000).unwrap();
    assert_eq!(
        t.state(&n, old),
        Ok(State::Listen),
        "deprecated but valid TCP binding stays usable"
    );
    assert_eq!(
        t.listen6_address(&n, 8081, address, r1, t1),
        Err(Failure::Core(Error::NoRoute)),
        "deprecated source cannot bind a new TCP listener"
    );
    assert_eq!(
        t.connect6(&n, 53000, endpoint(global(18), 80), r2, t2),
        Err(Failure::Core(Error::NoRoute)),
        "deprecated source cannot start a new TCP connection"
    );
    t.poll(&mut n, 6000, 0).unwrap();
    assert_eq!(
        t.interface.ip_addrs().len(),
        3,
        "deprecated valid CIDR remains persistent"
    );
    let report = t.poll(&mut n, 101000, 0).unwrap();
    assert_eq!(report.closed_connections, 1);
    assert_eq!(t.state(&n, old), Err(Failure::StaleSocket));
    assert_eq!(
        t.interface.ip_addrs().len(),
        2,
        "only invalid autonomous CIDR is removed"
    );
}

#[test]
fn persistent_address_and_route_capacity_failures_do_not_publish_partial_cidr_changes() {
    let mut storage = [SocketStorage::EMPTY; 1];
    let mut a = node(1, &mut storage);
    let extra = IpCidr::new(IpAddress::v4(10, 1, 0, 1), 24);
    a.t.interface
        .update_ip_addrs(|addresses| addresses.push(extra).unwrap());
    assert_eq!(
        a.t.sync6(&a.n),
        Err(Failure::Capacity),
        "CIDR capacity failure is explicit before publication"
    );
    assert_eq!(a.t.interface.ip_addrs().len(), 2);
    assert_eq!(a.t.interface.ip_addrs()[1], extra);
    assert!(
        a.t.interface.routes().get_default_ipv6_route().is_none(),
        "CIDR failure cannot publish a route first"
    );
    a.t.interface.update_ip_addrs(|addresses| {
        addresses.pop();
    });
    a.t.interface.routes_mut().update(|routes| {
        for k in 1..=smoltcp::config::IFACE_MAX_ROUTE_COUNT {
            if routes
                .push(smoltcp::iface::Route {
                    cidr: IpCidr::new(IpAddress::v4(10, 2, k as u8, 0), 24),
                    via_router: IpAddress::v4(10, 0, 0, 254),
                    preferred_until: None,
                    expires_at: None,
                })
                .is_err()
            {
                break;
            }
        }
    });
    assert_eq!(
        a.t.sync6(&a.n),
        Err(Failure::Capacity),
        "route capacity failure is explicit before CIDR publication"
    );
    assert_eq!(a.t.interface.ip_addrs().len(), 1);
    assert!(a.t.interface.routes().get_default_ipv6_route().is_none());
    assert!(a.t.interface.routes().get_default_ipv4_route().is_some());
    a.t.interface
        .routes_mut()
        .update(|routes| routes.retain(|route| route.is_ipv4_gateway()));
    a.t.sync6(&a.n).unwrap();
    a.t.sync6(&a.n).unwrap();
    assert_eq!(a.t.interface.ip_addrs().len(), 3);
    assert_eq!(IP_ADDRESS_SLOTS, 3);
    assert_eq!(smoltcp::config::IFACE_MAX_ADDR_COUNT, 3);
    assert_eq!(
        (CONNECTIONS, QUEUE_DEPTH, MAX_BUFFER_BYTES),
        (4, 4, 65535),
        "original socket packet and byte bounds are unchanged"
    );
}

#[test]
fn final_core_tcp_handoff_advances_clock_before_validating_autonomous_source() {
    let (mut storage, mut rx, mut tx) = ([SocketStorage::EMPTY; 1], [0; 64], [0; 64]);
    let mut a = node(1, &mut storage);
    a.t.connect6(&a.n, 53000, endpoint(global(18), 80), &mut rx, &mut tx)
        .unwrap();
    let report = a.t.poll(&mut a.n, 2000, 4).unwrap();
    assert!(matches!(report.egress, Egress::Resolving6 { .. }));
    let syn = a.t.outgoing.front().unwrap().clone();
    assert_eq!(
        wire6::packet(syn.as_bytes()).unwrap().source,
        a.address.address()
    );
    let queued = a.n.egress_candidates(a.i).unwrap();
    let result = a.n.tcp_send6(a.t.lease, syn, 101000);
    assert_eq!(
        result,
        Err(Error::Packet(crate::network::PacketError::Source)),
        "expired TCP source is denied after the requested clock advance"
    );
    assert_eq!(
        a.n.egress_candidates(a.i).unwrap(),
        queued,
        "final rejection never appends a TCP frame or shifts an exact selection"
    );
}

use crate::network::tcp::channels::{Buffers, Channel, Pool, Release, WireBinding};
struct PoolNode<'a> {
    n: Network,
    i: InterfaceId,
    address: AddressId6,
    p: Pool<'a>,
}
fn buffers<'a, const N: usize>(
    rx: &'a mut [[u8; 128]; N],
    tx: &'a mut [[u8; 128]; N],
) -> [Option<Buffers<'a>>; N] {
    let mut result = core::array::from_fn(|_| None);
    for (slot, (rx, tx)) in result.iter_mut().zip(rx.iter_mut().zip(tx.iter_mut())) {
        *slot = Some(Buffers::new(rx, tx).unwrap());
    }
    result
}
#[inline(never)]
fn pool_node<'a>(
    last: u8,
    storage: &'a mut [SocketStorage<'a>],
    buffers: &mut [Option<Buffers<'a>>],
) -> PoolNode<'a> {
    let mut n = Network::new().unwrap();
    let (i, address) = configure(&mut n, last, 100, 60);
    let p = Pool::open(&mut n, i, storage, buffers, 2000, 42 + last as u64, 60_000).unwrap();
    PoolNode { n, i, address, p }
}
fn pool_relay(a: &mut PoolNode<'_>, b: &mut PoolNode<'_>, now: u64) {
    for _ in 0..4 {
        match a.n.take_transmit(a.i, &mut credit()) {
            Ok(frame) => {
                b.n.ingest(b.i, frame.as_bytes(), now, &mut credit())
                    .unwrap();
            }
            Err(Error::WouldBlock) => return,
            Err(error) => panic!("autonomous backlog relay {error:?}"),
        }
    }
}
fn pool_tick(a: &mut PoolNode<'_>, b: &mut PoolNode<'_>, now: u64) {
    a.p.poll(&mut a.n, now, 4).unwrap();
    pool_relay(a, b, now);
    b.p.poll(&mut b.n, now, 4).unwrap();
    pool_relay(b, a, now);
}
#[test]
fn revoked_autonomous_wire_owner_never_blocks_ipv4_sibling_or_becomes_transport_control() {
    let (mut storage, mut rx, mut tx) = ([SocketStorage::EMPTY; 3], [[0; 128]; 3], [[0; 128]; 3]);
    let mut memory = buffers(&mut rx, &mut tx);
    let mut a = pool_node(1, &mut storage, &mut memory);
    a.p.listen6_address(&a.n, 8080, a.address).unwrap();
    let v4 =
        a.p.connect(
            &a.n,
            53000,
            Endpoint {
                address: Ipv4([10, 0, 0, 1]),
                port: 8081,
            },
        )
        .unwrap();
    let v6 =
        a.p.connect6(&a.n, 53001, endpoint(a.address.address(), 8080))
            .unwrap();
    for _ in 0..3 {
        a.p.poll(&mut a.n, 2000, 4).unwrap();
    }
    let mut origins = [None; 2];
    for candidate in a.n.egress_candidates(a.i).unwrap().into_iter().flatten() {
        let crate::network::egress::Origin::Tcp(origin) = candidate.egress().origin else {
            continue;
        };
        let index = match origin.tuple() {
            crate::network::egress::Tuple::V4 { .. } => 0,
            crate::network::egress::Tuple::V6 { .. } => 1,
        };
        origins[index] = Some(origin);
    }
    let [Some(origin4), Some(origin6)] = origins else {
        panic!("real IPv4 and autonomous TCP SYN ownership on original core queue")
    };
    assert_eq!(a.p.wire_binding(&a.n, origin4), Ok(WireBinding::Stream(v4)));
    assert_eq!(a.p.wire_binding(&a.n, origin6), Ok(WireBinding::Stream(v6)));
    a.n.deactivate_ipv6_slaac(a.i, 2000).unwrap();
    assert_eq!(
        a.p.wire_binding(&a.n, origin4),
        Ok(WireBinding::Stream(v4)),
        "invalid autonomous sibling cannot poison a valid IPv4 wire owner"
    );
    assert_eq!(
        a.p.wire_binding(&a.n, origin6),
        Err(Failure::StaleSocket),
        "revoked exact wire tuple cannot escape as transport control"
    );
    let bytes = a.p.stats().buffer_bytes;
    a.p.poll(&mut a.n, 2000, 0).unwrap();
    assert_eq!(
        a.p.wire_binding(&a.n, origin6),
        Err(Failure::StaleSocket),
        "retired but unreleased autonomous tuple still cannot become transport control"
    );
    assert_eq!(a.p.state(&a.n, v6), Err(Failure::StaleSocket));
    assert_eq!(
        a.p.release(&mut a.n, v6, Remove::AbortUnconfirmed),
        Ok(Release::Reusable)
    );
    assert_eq!(a.p.stats().buffer_bytes, bytes);
}

#[test]
fn stale_listener_binding_and_backlog_failure_never_claim_port_or_consume_original_buffers() {
    let (mut storage, mut rx, mut tx) = ([SocketStorage::EMPTY; 4], [[0; 128]; 4], [[0; 128]; 4]);
    let mut memory = buffers(&mut rx, &mut tx);
    let mut a = pool_node(1, &mut storage, &mut memory);
    let before = a.p.stats();
    assert_eq!(
        a.p.bind_listener6_address(&mut a.n, 8080, 5, a.address),
        Err(Failure::InvalidConfig)
    );
    assert_eq!(a.p.stats(), before);
    a.n.deactivate_ipv6_slaac(a.i, 2000).unwrap();
    advertise(&mut a.n, a.i, 100, 60, 2000);
    let current = activate(&mut a.n, a.i, 2000);
    assert_eq!(current.address(), a.address.address());
    assert_eq!(
        a.p.bind_listener6_address(&mut a.n, 8080, 2, a.address),
        Err(Failure::Core(Error::NoRoute)),
        "stale listener identity is rejected before original reservations are claimed"
    );
    assert_eq!(a.p.stats(), before);
    let listener = a.p.bind_listener6(&mut a.n, 8080, 2).unwrap();
    assert_eq!(a.p.listener_stats(&a.n, listener).unwrap().pending, 2);
    assert_eq!(a.p.stats().free, 2);
    assert_eq!(a.p.stats().buffer_bytes, before.buffer_bytes);
    assert_eq!(
        a.p.close_listener(&mut a.n, listener),
        Ok(Release::Reusable)
    );
}

#[test]
fn autonomous_shared_listener_preserves_real_completion_fifo_binary_buffers_and_ipv4_on_revocation()
{
    let (mut ac, mut bc) = ([SocketStorage::EMPTY; 4], [SocketStorage::EMPTY; 4]);
    let (mut ar, mut at, mut br, mut bt) =
        ([[0; 128]; 4], [[0; 128]; 4], [[0; 128]; 4], [[0; 128]; 4]);
    let mut ab = buffers(&mut ar, &mut at);
    let mut bb = buffers(&mut br, &mut bt);
    let mut a = pool_node(1, &mut ac, &mut ab);
    let mut b = pool_node(2, &mut bc, &mut bb);
    let listener =
        b.p.bind_listener6_address(&mut b.n, 8080, 2, b.address)
            .unwrap();
    let ipv4 = b.p.bind_listener(&mut b.n, 8081, 1).unwrap();
    let bytes = b.p.stats().buffer_bytes;
    let clients: [Channel; 2] = [
        a.p.connect6(&a.n, 53000, endpoint(b.address.address(), 8080))
            .unwrap(),
        a.p.connect6(&a.n, 53001, endpoint(b.address.address(), 8080))
            .unwrap(),
    ];
    let mut now = 2000;
    let mut final_acks: [Option<Frame>; 2] = core::array::from_fn(|_| None);
    while final_acks.iter().any(Option::is_none) {
        assert!(now < 5000, "two real autonomous final handshake ACKs");
        a.p.poll(&mut a.n, now, 4).unwrap();
        for _ in 0..4 {
            let frame = match a.n.take_transmit(a.i, &mut credit()) {
                Ok(frame) => frame,
                Err(Error::WouldBlock) => break,
                Err(error) => panic!("final ACK capture {error:?}"),
            };
            let raw = frame.as_bytes();
            if raw.len() >= 74 && raw[12..14] == [0x86, 0xdd] && raw[20] == 6 && raw[67] == 0x10 {
                let index = usize::from(u16::from_be_bytes([raw[54], raw[55]]) - 53000);
                assert!(index < 2 && final_acks[index].is_none());
                final_acks[index] = Some(frame);
            } else {
                b.n.ingest(b.i, raw, now, &mut credit()).unwrap();
            }
        }
        b.p.poll(&mut b.n, now, 4).unwrap();
        pool_relay(&mut b, &mut a, now);
        now += 10;
    }
    assert_eq!(b.p.listener_stats(&b.n, listener).unwrap().ready, 0);
    for frame in final_acks.iter().rev() {
        assert_eq!(
            b.n.ingest(b.i, frame.as_ref().unwrap().as_bytes(), now, &mut credit()),
            Ok(Receive::Tcp)
        );
    }
    b.p.poll(&mut b.n, now, 4).unwrap();
    assert_eq!(b.p.listener_stats(&b.n, listener).unwrap().ready, 2);
    assert_eq!(
        b.p.accept(&b.n, listener),
        Err(Failure::Core(Error::AddressFamilyMismatch)),
        "wrong family cannot consume autonomous completion FIFO"
    );
    let first = b.p.accept6(&b.n, listener).unwrap();
    let second = b.p.accept6(&b.n, listener).unwrap();
    assert_eq!(
        [first.peer.port, second.peer.port],
        [53001, 53000],
        "autonomous accept FIFO follows real wire completion rather than storage slot"
    );
    assert_eq!(
        [first.peer.address, second.peer.address],
        [a.address.address(); 2]
    );
    assert_ne!(first.channel, second.channel);
    now += 10;
    pool_tick(&mut a, &mut b, now);
    let stats = b.p.listener_stats(&b.n, listener).unwrap();
    assert_eq!(
        (stats.pending, stats.buffer_wait),
        (1, 1),
        "accepted autonomous streams retain original buffers within the four-slot backlog bound"
    );
    a.p.send(&a.n, clients[1], b"a\0\xff").unwrap();
    b.p.send(&b.n, second.channel, b"b\0\xfe").unwrap();
    for _ in 0..5 {
        now += 10;
        pool_tick(&mut a, &mut b, now);
    }
    let mut data = [0; 3];
    assert_eq!(
        b.p.receive(&b.n, first.channel, &mut data),
        Ok(Read::Bytes(3))
    );
    assert_eq!(&data, b"a\0\xff");
    assert_eq!(a.p.receive(&a.n, clients[0], &mut data), Ok(Read::Bytes(3)));
    assert_eq!(&data, b"b\0\xfe");
    b.n.deactivate_ipv6_slaac(b.i, now).unwrap();
    assert_eq!(
        b.p.listener_stats(&b.n, listener),
        Err(Failure::StaleSocket),
        "revocation immediately invalidates autonomous listener authority"
    );
    assert_eq!(b.p.accept6(&b.n, listener), Err(Failure::StaleSocket));
    let retired = b.p.poll(&mut b.n, now, 0);
    assert!(
        retired.is_ok(),
        "revoked listener closes unaccepted children before further listener polling"
    );
    retired.unwrap();
    assert_eq!(
        b.p.stats().free,
        1,
        "revocation releases only the unaccepted autonomous child"
    );
    assert_eq!(
        b.p.stats().active,
        3,
        "accepted streams keep ownership until explicit release"
    );
    assert_eq!(
        b.p.listener_stats(&b.n, ipv4).unwrap().pending,
        1,
        "autonomous listener revocation preserves IPv4 backlog"
    );
    assert_eq!(b.p.state(&b.n, first.channel), Err(Failure::StaleSocket));
    for channel in [first.channel, second.channel] {
        assert_eq!(
            b.p.release(&mut b.n, channel, Remove::AbortUnconfirmed),
            Ok(Release::Reusable)
        );
    }
    assert_eq!(b.p.stats().free, 3);
    assert_eq!(b.p.stats().buffer_bytes, bytes);
}

#[test]
fn replacing_autonomous_iid_preserves_ipv4_static6_and_exact_three_cidr_capacity_across_epochs() {
    let (mut storage, mut rx, mut tx) = ([SocketStorage::EMPTY; 3], [[0; 80]; 3], [[0; 96]; 3]);
    let mut a = node(1, &mut storage);
    let [r0, r1, r2] = &mut rx;
    let [t0, t1, t2] = &mut tx;
    let mut stream = a.t.listen6_address(&a.n, 8080, a.address, r0, t0).unwrap();
    let v4 = a.t.listen(&a.n, 8081, r1, t1).unwrap();
    let static6 = a.t.listen6(&a.n, 8082, r2, t2).unwrap();
    let mut now = 2000;
    for last in 50..53 {
        let old = stream;
        let old_address = a.t.entries[old.slot].unwrap().ipv6_address.unwrap();
        a.n.deactivate_ipv6_slaac(a.i, now).unwrap();
        assert_eq!(a.t.poll(&mut a.n, now, 0).unwrap().closed_connections, 1);
        assert_eq!(a.t.interface.ip_addrs().len(), 2);
        a.n.set_ipv6_slaac(
            a.i,
            SlaacPolicy6::CandidateOnly {
                identifier: [0, 0, 0, 0, 0, 0, 0, last],
                initial_delay_ms: 0,
            },
            now,
        )
        .unwrap();
        advertise(&mut a.n, a.i, 100, 60, now);
        let address = activate(&mut a.n, a.i, now);
        now += 1000;
        stream =
            a.t.listen6_address_reserved(&a.n, old, 8080, address)
                .unwrap();
        assert!(stream.generation > old.generation);
        assert_ne!(address, old_address);
        assert_eq!(a.t.state(&a.n, old), Err(Failure::StaleSocket));
        assert_eq!(a.t.state(&a.n, v4), Ok(State::Listen));
        assert_eq!(a.t.state(&a.n, static6), Ok(State::Listen));
        assert_eq!(a.t.state(&a.n, stream), Ok(State::Listen));
        assert_eq!(
            a.t.interface.ip_addrs().len(),
            3,
            "repeated address epochs never grow or rotate the fixed CIDR array"
        );
        assert!(
            !a.t.interface
                .has_ip_addr(IpAddress::Ipv6(old_address.address().0.into())),
            "old autonomous CIDR is removed while siblings persist"
        );
        assert!(a
            .t
            .interface
            .has_ip_addr(IpAddress::Ipv6(local(1).0.into())));
        assert!(a.t.interface.has_ip_addr(IpAddress::v4(10, 0, 0, 1)));
        assert!(a
            .t
            .interface
            .has_ip_addr(IpAddress::Ipv6(address.address().0.into())));
    }
}

#[test]
fn zero_work_poll_retires_original_autonomous_staging_without_moving_ipv4_fifo_ticket() {
    let (mut storage, mut rx, mut tx) = ([SocketStorage::EMPTY; 1], [0; 64], [0; 64]);
    let mut a = node(1, &mut storage);
    let stream =
        a.t.connect6(
            &a.n,
            53000,
            endpoint(a.address.address(), 80),
            &mut rx,
            &mut tx,
        )
        .unwrap();
    a.t.poll(&mut a.n, 2000, 4).unwrap();
    let frame = a.n.take_transmit(a.i, &mut credit()).unwrap();
    let crate::network::wire::NetworkPayload::Ipv6(raw) = crate::network::wire::network_payload(
        crate::network::Link::Ethernet(mac(1)),
        frame.as_bytes(),
    )
    .unwrap() else {
        panic!("real autonomous SYN")
    };
    let staged = Frame::from_bytes(raw).unwrap();
    assert_eq!(
        a.n.ingest(a.i, frame.as_bytes(), 2000, &mut credit()),
        Ok(Receive::Tcp)
    );
    assert!(a.t.outgoing.push(staged).is_ok());
    let udp = a.n.bind_udp(a.i, 5000).unwrap();
    a.n.send_udp(
        udp,
        Endpoint {
            address: Ipv4([10, 0, 0, 1]),
            port: 5000,
        },
        b"survivor",
        2000,
    )
    .unwrap();
    let survivor = a.n.egress_candidates(a.i).unwrap()[0].unwrap();
    a.n.deactivate_ipv6_slaac(a.i, 2000).unwrap();
    assert_eq!(a.t.outgoing.len(), 1);
    assert_eq!(a.t.poll(&mut a.n, 2000, 0).unwrap().closed_connections, 1);
    assert_eq!(
        a.t.outgoing.len(),
        0,
        "address retirement clears the original TCP staging before any work budget"
    );
    assert!(a.t.retired[stream.slot].is_some());
    assert_eq!(
        a.n.egress_candidates(a.i).unwrap()[0],
        Some(survivor),
        "TCP epoch retirement preserves unrelated IPv4 FIFO and exact ticket"
    );
    assert_eq!(
        a.t.poll(&mut a.n, 2000, 4).unwrap().received,
        0,
        "retired autonomous ingress cannot be consumed later"
    );
}

#[test]
fn legacy_default_ipv6_entrypoints_keep_closed_service_error_before_address_lookup() {
    let (mut storage, mut rx, mut tx, mut extra_rx, mut extra_tx) = (
        [SocketStorage::EMPTY; 1],
        [0; 64],
        [0; 64],
        [0; 64],
        [0; 64],
    );
    let mut a = node(1, &mut storage);
    let reserved = a.t.reserve(&a.n, &mut rx, &mut tx).unwrap();
    a.t.shutdown(&mut a.n).unwrap();
    assert_eq!(
        a.t.listen6(&a.n, 8080, &mut extra_rx, &mut extra_tx),
        Err(Failure::Closed),
        "default IPv6 listen retains the original closed-service error"
    );
    assert_eq!(
        a.t.listen6_reserved(&a.n, reserved, 8080),
        Err(Failure::Closed)
    );
    let (mut pool_storage, mut pool_rx, mut pool_tx) =
        ([SocketStorage::EMPTY; 1], [[0; 128]; 1], [[0; 128]; 1]);
    let mut memory = buffers(&mut pool_rx, &mut pool_tx);
    let mut b = pool_node(2, &mut pool_storage, &mut memory);
    b.p.shutdown(&mut b.n).unwrap();
    assert_eq!(b.p.listen6(&b.n, 8080), Err(Failure::Closed));
    assert_eq!(b.p.bind_listener6(&mut b.n, 8080, 1), Err(Failure::Closed));
}
