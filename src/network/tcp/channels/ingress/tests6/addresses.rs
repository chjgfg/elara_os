//! Real DHCP loss and SLAAC lifecycle on the same borrowed dual-family pool.
use super::*;
use crate::network::{
    dhcp::{self, Config, Event, Phase, Progress},
    ipv6::addressing::{AddressId6, SlaacPolicy6},
    tcp::channels::BindingState,
    wire, AddressState6, Ipv6Config, Mac,
};
use core::matches;
use std::{vec, vec::Vec};

fn mac(last: u8) -> Mac {
    Mac([2, 0, 0, 0, 0, last])
}
fn local(last: u8) -> Ipv6 {
    Ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
fn global(last: u8) -> Ipv6 {
    Ipv6([0x20, 1, 0xd, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
fn dhcp_reply(message: u8) -> Frame {
    let mut bytes: Vec<u8> = vec![0; 240];
    bytes[..4].copy_from_slice(&[2, 1, 6, 0]);
    bytes[4..8].copy_from_slice(&0x01020304u32.to_be_bytes());
    bytes[16..20].copy_from_slice(&[10, 0, 0, 1]);
    bytes[28..34].copy_from_slice(&mac(1).0);
    bytes[236..240].copy_from_slice(&[99, 130, 83, 99]);
    for (code, value) in [
        (53, &[message][..]),
        (54, &[10, 0, 0, 99][..]),
        (1, &[255, 255, 255, 0][..]),
        (3, &[10, 0, 0, 99][..]),
        (51, &40u32.to_be_bytes()[..]),
        (58, &20u32.to_be_bytes()[..]),
        (59, &35u32.to_be_bytes()[..]),
    ] {
        bytes.extend_from_slice(&[code, value.len() as u8]);
        bytes.extend_from_slice(value);
    }
    bytes.push(255);
    bytes.resize(300, 0);
    let udp = wire::udp_packet(Ipv4([10, 0, 0, 99]), dhcp::BROADCAST, 67, 68, &bytes);
    wire::wrap_ethernet(
        wire::ipv4(Ipv4([10, 0, 0, 99]), dhcp::BROADCAST, 17, udp.as_bytes()),
        mac(99),
        Mac::BROADCAST,
    )
}
fn acquire(n: &mut Network, i: InterfaceId) {
    n.start_dhcp(i, Config::bounded(0x01020304), 0).unwrap();
    assert_eq!(
        n.poll_dhcp(i, 0),
        Ok(Progress::Queued {
            phase: Phase::Selecting
        })
    );
    n.take_transmit(i, &mut credit()).unwrap();
    for (message, now, event) in [
        (2, 1, Event::OfferAccepted),
        (5, 2, Event::LeaseAcknowledged),
    ] {
        assert_eq!(
            n.ingest(i, dhcp_reply(message).as_bytes(), now, &mut credit()),
            Ok(Receive::Dhcp(event))
        );
        n.poll_dhcp(i, now).unwrap();
        n.take_transmit(i, &mut credit()).unwrap();
    }
    n.poll_dhcp(i, 3).unwrap();
    assert!(matches!(n.poll_dhcp(i, 1003), Ok(Progress::Bound(_))));
}
fn advertise(n: &mut Network, i: InterfaceId, now: u64, valid: u32, preferred: u32) {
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
    p.bytes[56..60].copy_from_slice(&[3, 4, 64, 0xc0]);
    p.bytes[60..64].copy_from_slice(&valid.to_be_bytes());
    p.bytes[64..68].copy_from_slice(&preferred.to_be_bytes());
    p.bytes[72..88].copy_from_slice(&global(0).0);
    p.bytes[88..90].copy_from_slice(&[1, 1]);
    p.bytes[90..96].copy_from_slice(&mac(99).0);
    let checksum = wire6::transport_checksum(local(99), Ipv6::ALL_NODES, 58, &p.bytes[40..96]);
    p.bytes[42..44].copy_from_slice(&checksum.to_be_bytes());
    let frame = wire::wrap_ethernet(p, mac(99), Ipv6::ALL_NODES.multicast_mac());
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
fn configure(n: &mut Network, last: u8) -> (InterfaceId, AddressId6) {
    let config = if last == 1 {
        InterfaceConfig::ethernet_unconfigured(mac(last), 1500).unwrap()
    } else {
        InterfaceConfig::ethernet(mac(last), Ipv4([10, 0, 0, last]), 24, 1500).unwrap()
    };
    let i = n.add_interface(config).unwrap();
    if last == 1 {
        acquire(n, i);
    }
    n.configure_ipv6(i, Ipv6Config::new(local(last), 64, None).unwrap(), 1003, 0)
        .unwrap();
    n.poll_ipv6_dad(i, 1003).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_dad(i, 1003).unwrap();
    assert_eq!(
        n.poll_ipv6_dad(i, 2003).unwrap().state,
        AddressState6::Preferred
    );
    n.set_ipv6_router_discovery(i, true, 2003).unwrap();
    n.set_ipv6_slaac(
        i,
        SlaacPolicy6::CandidateOnly {
            identifier: [0, 0, 0, 0, 0, 0, 0, last + 16],
            initial_delay_ms: 0,
        },
        2003,
    )
    .unwrap();
    advertise(n, i, 2003, 100, 5);
    let address = activate(n, i, 2003);
    (i, address)
}
struct Node<'a> {
    n: Network,
    i: InterfaceId,
    address: AddressId6,
    pool: Pool<'a>,
}
fn node<'a>(
    last: u8,
    storage: &'a mut [SocketStorage<'a>],
    buffers: &mut [Option<Buffers<'a>>],
) -> Node<'a> {
    let mut n = Network::new().unwrap();
    let (i, address) = configure(&mut n, last);
    let pool = Pool::open(
        &mut n,
        i,
        storage,
        buffers,
        3003,
        17 + u64::from(last),
        600_000,
    )
    .unwrap();
    Node {
        n,
        i,
        address,
        pool,
    }
}
fn relay(a: &mut Node<'_>, b: &mut Node<'_>, now: u64) {
    while let Ok(frame) = a.n.take_transmit(a.i, &mut credit()) {
        b.n.ingest(b.i, frame.as_bytes(), now, &mut credit())
            .unwrap();
    }
}
fn pair(
    run: impl FnOnce(&mut Node<'_>, &mut Node<'_>, Channel, Channel, Channel, Frame, u64)
        + Send
        + 'static,
) {
    std::thread::Builder::new()
        .stack_size(12 * 1024 * 1024)
        .spawn(move || {
            let (mut sa, mut sb) = ([SocketStorage::EMPTY; 4], [SocketStorage::EMPTY; 4]);
            let (mut ar, mut at, mut br, mut bt) =
                ([[0; 128]; 4], [[0; 128]; 4], [[0; 128]; 4], [[0; 128]; 4]);
            let mut ab = buffers(&mut ar, &mut at);
            let mut bb = buffers(&mut br, &mut bt);
            let mut a = node(1, &mut sa, &mut ab);
            let mut b = node(2, &mut sb, &mut bb);
            // The IPv4 slot deliberately precedes the healthy IPv6 slot.
            let v4 = a.pool.listen(&a.n, 81).unwrap();
            let server = a.pool.listen6_address(&a.n, 80, a.address).unwrap();
            let client = b
                .pool
                .connect6(
                    &b.n,
                    53000,
                    Endpoint6 {
                        address: a.address.address(),
                        port: 80,
                    },
                )
                .unwrap();
            let mut now = 3003;
            for _ in 0..100 {
                a.pool.poll(&mut a.n, now, 4).unwrap();
                relay(&mut a, &mut b, now);
                b.pool.poll(&mut b.n, now, 4).unwrap();
                relay(&mut b, &mut a, now);
                now += 10;
                if a.pool.state(&a.n, server) == Ok(State::Established)
                    && b.pool.state(&b.n, client) == Ok(State::Established)
                {
                    break;
                }
            }
            assert_eq!(
                a.pool.state(&a.n, server),
                Ok(State::Established),
                "actual SLAAC TCP6 handshake"
            );
            assert_eq!(b.pool.state(&b.n, client), Ok(State::Established));
            b.pool.send(&b.n, client, b"hello").unwrap();
            b.pool.poll(&mut b.n, now, 4).unwrap();
            let frame = b.n.take_transmit(b.i, &mut credit()).unwrap();
            let candidate = observed(&a.n, a.i, &frame);
            assert_eq!(candidate.address(), a.address);
            assert_eq!(
                a.pool.ingress_binding6(&a.n, candidate),
                Ok(IngressBinding::Established(server))
            );
            run(&mut a, &mut b, server, client, v4, frame, now);
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn tcp6_ingress_revoked_ipv4_sibling_does_not_hide_healthy_flow_before_or_after_poll() {
    pair(|a, _, server, _, v4, frame, now| {
        let candidate = observed(&a.n, a.i, &frame);
        a.n.stop_dhcp(a.i, now).unwrap();
        assert!(matches!(
            a.pool.channel_binding_state(&a.n, v4),
            Ok(BindingState::Ipv4Revoked(_))
        ));
        assert_eq!(a.pool.state(&a.n, v4), Err(Failure::StaleSocket));
        assert_eq!(
            a.pool.ingress_binding6(&a.n, candidate),
            Ok(IngressBinding::Established(server)),
            "TCP6 RX unrelated revoked IPv4 binding before poll"
        );
        a.pool.poll(&mut a.n, now, 4).unwrap();
        assert_eq!(
            a.pool.ingress_binding6(&a.n, candidate),
            Ok(IngressBinding::Established(server)),
            "TCP6 RX unrelated revoked IPv4 binding after poll"
        );
        assert_eq!(
            a.n.ingest(a.i, frame.as_bytes(), now, &mut credit()),
            Ok(Receive::Tcp)
        );
        a.pool.poll(&mut a.n, now, 4).unwrap();
        let mut out = [0; 8];
        assert_eq!(a.pool.receive(&a.n, server, &mut out), Ok(Read::Bytes(5)));
        assert_eq!(&out[..5], b"hello");
    });
}

#[test]
fn tcp6_ingress_deprecated_valid_established_address_remains_usable() {
    pair(|a, _, server, _, _, frame, _| {
        a.n.expire_fragments(8000).unwrap();
        let info = a.n.ipv6_address_table(a.i).unwrap()[1].unwrap();
        assert!(!info.preferred.live(8000));
        assert!(info.valid.live(8000));
        let candidate = observed(&a.n, a.i, &frame);
        assert_eq!(
            a.pool.ingress_binding6(&a.n, candidate),
            Ok(IngressBinding::Established(server)),
            "TCP6 RX deprecated but valid established address"
        );
    });
}

#[test]
fn tcp6_ingress_real_slaac_retirement_and_same_bytes_new_generation_reject_old_binding() {
    pair(|a, _, _, _, _, frame, now| {
        let candidate = observed(&a.n, a.i, &frame);
        a.n.deactivate_ipv6_slaac(a.i, now).unwrap();
        assert_eq!(a.n.preview_tcp6_ingress(a.i, frame.as_bytes()), Ok(None));
        assert_eq!(
            a.pool.ingress_binding6(&a.n, candidate),
            Err(Failure::StaleSocket)
        );
        advertise(&mut a.n, a.i, now + 1, 100, 60);
        let fresh = activate(&mut a.n, a.i, now + 1);
        assert_eq!(fresh.address(), candidate.address().address());
        assert_ne!(fresh.generation(), candidate.address().generation());
        let fresh_candidate = observed(&a.n, a.i, &frame);
        assert_eq!(fresh_candidate.address(), fresh);
        assert_eq!(
            a.pool.ingress_binding6(&a.n, candidate),
            Err(Failure::StaleSocket),
            "TCP6 RX old SLAAC observation remains stale"
        );
        assert_eq!(
            a.pool.ingress_binding6(&a.n, fresh_candidate),
            Err(Failure::StaleSocket),
            "TCP6 RX new SLAAC address cannot inherit old TCP binding"
        );
    });
}

#[test]
fn tcp6_ingress_expired_slaac_address_has_no_candidate_or_binding() {
    pair(|a, _, _, _, _, frame, _| {
        let candidate = observed(&a.n, a.i, &frame);
        a.n.expire_fragments(103000).unwrap();
        assert_eq!(a.n.preview_tcp6_ingress(a.i, frame.as_bytes()), Ok(None));
        assert_eq!(
            a.pool.ingress_binding6(&a.n, candidate),
            Err(Failure::StaleSocket),
            "TCP6 RX valid lifetime expiration"
        );
    });
}

#[test]
fn tcp6_ingress_matching_socket_requires_exact_address_metadata() {
    connected(|n, pool, i, server, _, frame| {
        let candidate = observed(n, i, &frame);
        pool.transport.entries[server.0.slot]
            .as_mut()
            .unwrap()
            .ipv6_address = None;
        assert_eq!(
            pool.ingress_binding6(n, candidate),
            Err(Failure::StaleSocket),
            "TCP6 RX matching tuple still requires exact address metadata"
        );
    });
}

#[test]
fn tcp6_ingress_ethernet_mac_static_dad_and_mtu_reuse_delivery_gates() {
    connected(|_, _, _, _, _, packet| {
        let mut n = Network::new().unwrap();
        let i = n
            .add_interface(
                InterfaceConfig::ethernet(mac(1), Ipv4([10, 0, 0, 1]), 24, 1280).unwrap(),
            )
            .unwrap();
        let mut storage = [SocketStorage::EMPTY; 1];
        let (mut rx, mut tx) = ([[0; 128]; 1], [[0; 128]; 1]);
        let mut buffers = buffers(&mut rx, &mut tx);
        let _pool = Pool::open(&mut n, i, &mut storage, &mut buffers, 0, 17, 5000).unwrap();
        n.configure_ipv6(i, Ipv6Config::new(local(1), 64, None).unwrap(), 0, 0)
            .unwrap();
        let mut ip = packet;
        ip.bytes[8..24].copy_from_slice(&local(2).0);
        ip.bytes[24..40].copy_from_slice(&local(1).0);
        fix_checksum(&mut ip);
        let frame = wire::wrap_ethernet(ip.clone(), mac(2), mac(1));
        assert_eq!(
            n.preview_tcp6_ingress(i, frame.as_bytes()),
            Ok(None),
            "TCP6 RX static tentative address"
        );
        n.poll_ipv6_dad(i, 0).unwrap();
        n.take_transmit(i, &mut credit()).unwrap();
        n.poll_ipv6_dad(i, 0).unwrap();
        assert_eq!(
            n.poll_ipv6_dad(i, 1000).unwrap().state,
            AddressState6::Preferred
        );
        assert!(n
            .preview_tcp6_ingress(i, frame.as_bytes())
            .unwrap()
            .is_some());
        let malformed = wire::wrap_ethernet(ip.clone(), Mac::BROADCAST, mac(1));
        assert_eq!(
            n.preview_tcp6_ingress(i, malformed.as_bytes()),
            Err(PacketError::Ethernet.into()),
            "TCP6 RX malformed Ethernet source retains parser error"
        );
        let foreign = wire::wrap_ethernet(ip.clone(), mac(2), mac(3));
        assert_eq!(
            n.preview_tcp6_ingress(i, foreign.as_bytes()),
            Ok(None),
            "TCP6 RX Ethernet destination MAC"
        );
        for source in [local(1), Ipv6::UNSPECIFIED] {
            let mut bad = ip.clone();
            bad.bytes[8..24].copy_from_slice(&source.0);
            fix_checksum(&mut bad);
            let frame = wire::wrap_ethernet(bad, mac(2), mac(1));
            assert_eq!(
                n.preview_tcp6_ingress(i, frame.as_bytes()),
                Ok(None),
                "TCP6 RX source validity and local-address spoofing"
            );
        }
        let mut bad = ip;
        bad.len = 1281;
        bad.bytes[4..6].copy_from_slice(&1241u16.to_be_bytes());
        fix_checksum(&mut bad);
        let frame = wire::wrap_ethernet(bad, mac(2), mac(1));
        assert_eq!(
            n.preview_tcp6_ingress(i, frame.as_bytes()),
            Ok(None),
            "TCP6 RX configured interface MTU"
        );
    });
}
