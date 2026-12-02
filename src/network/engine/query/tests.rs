use super::*;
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
