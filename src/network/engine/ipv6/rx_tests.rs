use super::*;
use crate::network::{AddressState6, Ipv6Config};

fn address(last: u8) -> Ipv6 {
    Ipv6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
fn mac(last: u8) -> Mac {
    Mac([2, 0, 0, 0, 0, last])
}
fn credit() -> Budget {
    Budget::new(100_000, 100_000, 100)
}
fn packet(source: Ipv6) -> Frame {
    wire6::udp_packet(
        Endpoint6 {
            address: source,
            port: 1000,
        },
        Endpoint6 {
            address: address(1),
            port: 2000,
        },
        b"udp6-rx",
    )
    .unwrap()
}

#[test]
fn preview_requires_live_dad_filter_exact_mac_source_and_udp6_checksum() {
    let mut n = Network::new().unwrap();
    let i = n
        .add_interface(InterfaceConfig::ethernet(mac(1), Ipv4([10, 0, 0, 1]), 24, 1500).unwrap())
        .unwrap();
    n.configure_ipv6(i, Ipv6Config::new(address(1), 64, None).unwrap(), 0, 0)
        .unwrap();
    let socket = n.bind_udp6(i, 2000).unwrap();
    let frame = wire::wrap_ethernet(packet(address(2)), mac(2), mac(1));
    assert_eq!(
        n.preview_udp6_ingress(i, frame.as_bytes()),
        Ok(None),
        "UDP6 RX must not select a tentative address"
    );
    n.poll_ipv6_dad(i, 0).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_dad(i, 0).unwrap();
    assert_eq!(
        n.poll_ipv6_dad(i, 1000).unwrap().state,
        AddressState6::Preferred
    );
    let expected = Some((
        socket,
        Endpoint6 {
            address: address(1),
            port: 2000,
        },
        Endpoint6 {
            address: address(2),
            port: 1000,
        },
    ));
    assert_eq!(n.preview_udp6_ingress(i, frame.as_bytes()), Ok(expected));
    let stats = n.stats(i).unwrap();
    assert_eq!(n.preview_udp6_ingress(i, frame.as_bytes()), Ok(expected));
    assert_eq!(
        n.stats(i).unwrap(),
        stats,
        "read-only UDP6 preview must not consume frame or mutate counters"
    );
    assert_eq!(n.peek_udp6(socket), Err(Error::WouldBlock));
    n.set_filter(i, filter::Policy::new(Action::Drop, Action::Allow))
        .unwrap();
    assert_eq!(
        n.preview_udp6_ingress(i, frame.as_bytes()),
        Ok(None),
        "UDP6 RX must apply the original ingress filter"
    );
    n.set_filter(i, filter::Policy::new(Action::Allow, Action::Allow))
        .unwrap();
    let wrong_mac = wire::wrap_ethernet(packet(address(2)), mac(2), mac(3));
    assert_eq!(
        n.preview_udp6_ingress(i, wrong_mac.as_bytes()),
        Ok(None),
        "UDP6 RX requires the exact destination MAC"
    );
    let local_spoof = wire::wrap_ethernet(packet(address(1)), mac(2), mac(1));
    assert_eq!(
        n.preview_udp6_ingress(i, local_spoof.as_bytes()),
        Ok(None),
        "UDP6 RX rejects a peer MAC claiming a local address"
    );
    let multicast = wire::wrap_ethernet(packet(address(2)), Mac([0x33, 0x33, 0, 0, 0, 2]), mac(1));
    assert!(n.preview_udp6_ingress(i, multicast.as_bytes()).is_err());
    let mut bad = frame.clone();
    bad.bytes[61] ^= 1;
    assert!(
        n.preview_udp6_ingress(i, bad.as_bytes()).is_err(),
        "UDP6 RX must verify the full mandatory transport checksum"
    );
    bad = frame.clone();
    bad.bytes[60..62].fill(0);
    assert!(n.preview_udp6_ingress(i, bad.as_bytes()).is_err());
    bad = frame.clone();
    bad.bytes[20] = 44;
    assert!(
        n.preview_udp6_ingress(i, bad.as_bytes()).is_err(),
        "UDP6 RX cannot attribute IPv6 fragments"
    );
    bad = frame.clone();
    bad.bytes[20] = 58;
    assert_eq!(
        n.preview_udp6_ingress(i, bad.as_bytes()),
        Ok(None),
        "ND and ICMPv6 remain worker owned"
    );
    n.close_udp(socket).unwrap();
    assert_eq!(n.preview_udp6_ingress(i, frame.as_bytes()), Ok(None));
    let replacement = n.bind_udp6(i, 2000).unwrap();
    assert_ne!(socket, replacement);
    assert_eq!(
        n.preview_udp6_ingress(i, frame.as_bytes())
            .unwrap()
            .unwrap()
            .0,
        replacement,
        "UDP6 RX must use the current socket generation"
    );
    n.set_link(i, false).unwrap();
    assert_eq!(n.preview_udp6_ingress(i, frame.as_bytes()), Ok(None));
    n.set_link(i, true).unwrap();
    assert_eq!(
        n.preview_udp6_ingress(i, frame.as_bytes()),
        Ok(None),
        "UDP6 RX cannot reuse an address before DAD after a link cycle"
    );
    n.close_udp(replacement).unwrap();
    n.remove_interface(i).unwrap();
    assert!(
        n.preview_udp6_ingress(i, frame.as_bytes()).is_err(),
        "UDP6 RX rejects stale interfaces"
    );
}
