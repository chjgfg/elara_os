use super::*;
use core::{assert_eq, assert_ne};
#[test]
fn query_snapshots_validate_instance_generation_and_read_current_configuration() {
    let mut n = Network::new().unwrap();
    let config =
        InterfaceConfig::ethernet(Mac([2, 1, 2, 3, 4, 5]), Ipv4([10, 7, 0, 3]), 23, 1400).unwrap();
    let id = n.add_interface(config).unwrap();
    let initial = n.interface_snapshot(id).unwrap();
    assert_eq!(initial.config, config);
    assert!(initial.up);
    n.set_link(id, false).unwrap();
    assert!(!n.interface_snapshot(id).unwrap().up);
    let mut foreign = Network::new().unwrap();
    foreign.add_interface(config).unwrap();
    assert_eq!(foreign.interface_snapshot(id), Err(Error::StaleInterface));
    assert_eq!(foreign.interface_route(id, 0), Err(Error::StaleInterface));
    n.remove_interface(id).unwrap();
    let replacement = n.add_interface(config).unwrap();
    assert_ne!(id, replacement);
    assert_eq!(n.interface_snapshot(id), Err(Error::StaleInterface));
    assert_eq!(n.interface_route(id, 0), Err(Error::StaleInterface));
    assert_eq!(n.interface_snapshot(replacement).unwrap().id, replacement);
}
#[test]
fn query_route_view_never_includes_other_interfaces_or_mutates_route_selection() {
    let mut n = Network::new().unwrap();
    let a = n
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 1, 2, 3, 4, 5]), Ipv4([10, 7, 0, 3]), 24, 1400)
                .unwrap(),
        )
        .unwrap();
    let b = n
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 1, 2, 3, 4, 6]), Ipv4([10, 8, 0, 3]), 24, 1400)
                .unwrap(),
        )
        .unwrap();
    let route = Route {
        interface: a,
        network: Ipv4([0; 4]),
        prefix: 0,
        gateway: Some(Ipv4([10, 7, 0, 1])),
        metric: 71,
    };
    let other = Route {
        interface: b,
        gateway: Some(Ipv4([10, 8, 0, 1])),
        ..route
    };
    n.add_route(other).unwrap();
    n.add_route(route).unwrap();
    for _ in 0..2 {
        assert_eq!(n.interface_route(a, 0), Ok(Some(route)));
        assert_eq!(n.interface_route(a, 1), Ok(None));
        assert_eq!(n.interface_route(b, 0), Ok(Some(other)));
        assert_eq!(n.interface_route(a, usize::MAX), Ok(None));
    }
    n.remove_route(route).unwrap();
    assert_eq!(n.interface_route(a, 0), Ok(None));
    assert_eq!(n.interface_route(b, 0), Ok(Some(other)));
}

#[test]
fn udp_snapshot4_reads_original_interface_even_with_equal_unconfigured_tuple() {
    let mut network = Network::new().unwrap();
    let ids = [7, 8].map(|last| {
        network
            .add_interface(
                InterfaceConfig::ethernet_unconfigured(Mac([2, 1, 2, 3, 4, last]), 1500).unwrap(),
            )
            .unwrap()
    });
    let sockets = ids.map(|id| network.bind_udp(id, 53000).unwrap());
    for (id, socket) in ids.into_iter().zip(sockets) {
        let before = network.stats(id).unwrap();
        for _ in 0..16 {
            assert_eq!(
                network.udp_snapshot4(socket),
                Ok((
                    id,
                    Endpoint {
                        address: Ipv4([0; 4]),
                        port: 53000
                    }
                ))
            );
        }
        assert_eq!(network.stats(id), Ok(before));
    }
    let foreign = Network::new().unwrap();
    assert_eq!(foreign.udp_snapshot4(sockets[0]), Err(Error::StaleSocket));
    network.close_udp(sockets[0]).unwrap();
    let replacement = network.bind_udp(ids[0], 53000).unwrap();
    assert_ne!(replacement, sockets[0]);
    assert_eq!(network.udp_snapshot4(sockets[0]), Err(Error::StaleSocket));
    assert_eq!(network.udp_snapshot4(replacement).unwrap().0, ids[0]);
}

#[test]
fn udp_snapshot4_never_consumes_queued_data() {
    let mut network = Network::new().unwrap();
    let interface = network.add_interface(InterfaceConfig::loopback()).unwrap();
    let socket = network.bind_udp(interface, 53000).unwrap();
    let peer = Endpoint {
        address: Ipv4::LOOPBACK,
        port: 53000,
    };
    network.send_udp(socket, peer, b"observe-only", 0).unwrap();
    let mut budget = Budget::new(65536, 65536, 64);
    let frame = network.take_transmit(interface, &mut budget).unwrap();
    network
        .ingest(interface, frame.as_bytes(), 0, &mut budget)
        .unwrap();
    let queued = network.peek_udp(socket).unwrap();
    let stats = network.stats(interface).unwrap();
    for _ in 0..16 {
        assert_eq!(network.udp_snapshot4(socket), Ok((interface, peer)));
        assert_eq!(network.peek_udp(socket), Ok(queued));
    }
    assert_eq!(network.stats(interface), Ok(stats));
    let mut bytes = [0; 12];
    assert_eq!(network.receive_udp(socket, &mut bytes).unwrap().bytes, 12);
    assert_eq!(&bytes, b"observe-only");
}
