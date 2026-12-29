use super::*;
use crate::network::{dhcp, InterfaceConfig, Mac, ManualNetworkConfig};
use core::{assert, assert_eq};

const MAC: Mac = Mac([2, 0, 0, 0, 0, 1]);
const ALT_MAC: Mac = Mac([2, 0, 0, 0, 0, 2]);

#[test]
fn manual_state_reuses_the_dhcp_allocation() {
    let configuration_bytes = core::mem::size_of::<Configuration>();
    let dhcp_bytes = core::mem::size_of::<Option<dhcp::Client>>();
    assert!(configuration_bytes <= dhcp_bytes);
    std::println!(
        "NETWORK_LAYOUT network={} interface={} ipv4_state={} dhcp_state={}",
        core::mem::size_of::<Network>(),
        core::mem::size_of::<Interface>(),
        configuration_bytes,
        dhcp_bytes,
    );
}

fn manual(address: [u8; 4], gateway: [u8; 4]) -> ManualNetworkConfig {
    let mut routes = [None; ROUTES];
    routes[0] = Some(ManualRoute {
        network: Ipv4([0, 0, 0, 0]),
        prefix: 0,
        gateway: Some(Ipv4(gateway)),
        metric: 17,
    });
    ManualNetworkConfig {
        address: Ipv4(address),
        prefix: 24,
        dns: [Some(Ipv4([10, 0, 0, 53])), Some(Ipv4([10, 0, 0, 54]))],
        routes,
    }
}

fn network() -> (Network, InterfaceId) {
    let mut network = Network::new().unwrap();
    let interface = network
        .add_interface(InterfaceConfig::ethernet_unconfigured(MAC, 1500).unwrap())
        .unwrap();
    (network, interface)
}

#[test]
fn manual_configuration_commits_address_route_and_dhcp_priority_as_one_state() {
    let (mut network, interface) = network();
    let config = manual([10, 0, 0, 2], [10, 0, 0, 1]);

    network.apply_manual_config(interface, config, 0).unwrap();

    assert_eq!(network.config(interface).unwrap().address(), config.address);
    assert_eq!(network.manual_configuration(interface), Ok(Some(config)));
    assert_eq!(network.routes.iter().flatten().count(), 1);
    assert_eq!(network.routes[0].unwrap().metric, 17);
    assert_eq!(
        network.start_dhcp(interface, dhcp::Config::bounded(9), 0),
        Err(Error::InvalidConfig)
    );
    assert_eq!(network.dhcp_status(interface), Ok(dhcp::Status::Disabled));

    network.clear_manual_config(interface, 0).unwrap();
    assert_eq!(network.config(interface).unwrap().address(), Ipv4([0; 4]));
    assert_eq!(network.manual_configuration(interface), Ok(None));
    assert_eq!(network.routes.iter().flatten().count(), 0);
    assert_eq!(
        network.start_dhcp(interface, dhcp::Config::bounded(9), 0),
        Ok(())
    );
}

#[test]
fn invalid_manual_replacement_preserves_committed_address_routes_and_udp_socket() {
    let (mut network, interface) = network();
    let original = manual([10, 0, 0, 2], [10, 0, 0, 1]);
    network.apply_manual_config(interface, original, 0).unwrap();
    let socket = network.bind_udp(interface, 53).unwrap();
    let before_routes = network.routes;
    let invalid = manual([10, 0, 0, 3], [10, 1, 0, 1]);

    assert_eq!(
        network.apply_manual_config(interface, invalid, 0),
        Err(Error::InvalidRoute)
    );
    assert_eq!(
        network.config(interface).unwrap().address(),
        original.address
    );
    assert_eq!(network.manual_configuration(interface), Ok(Some(original)));
    assert_eq!(network.routes, before_routes);
    assert_eq!(network.close_udp(socket), Ok(()));

    let second = network
        .add_interface(InterfaceConfig::ethernet_unconfigured(ALT_MAC, 1500).unwrap())
        .unwrap();
    assert_eq!(
        network.apply_manual_config(second, original, 0),
        Err(Error::AddressInUse)
    );
    assert_eq!(network.config(second).unwrap().address(), Ipv4([0; 4]));
}

#[test]
fn manual_replacement_revokes_ipv4_and_waits_for_original_transport_retirement() {
    let (mut network, interface) = network();
    let original = manual([10, 0, 0, 2], [10, 0, 0, 1]);
    network.apply_manual_config(interface, original, 0).unwrap();
    let socket = network.bind_udp(interface, 53).unwrap();
    let replacement = manual([10, 0, 0, 3], [10, 0, 0, 1]);
    network
        .apply_manual_config(interface, replacement, 0)
        .unwrap();
    assert_eq!(network.close_udp(socket), Err(Error::StaleSocket));
    assert_eq!(
        network.config(interface).unwrap().address(),
        replacement.address
    );

    let transport = network.tcp_open(interface, 1).unwrap();
    let requested = manual([10, 0, 0, 4], [10, 0, 0, 1]);
    assert_eq!(
        network.apply_manual_config(interface, requested, 1),
        Ok(ManualConfigProgress::RetiringTcp)
    );
    assert_eq!(network.manual_configuration(interface), Ok(None));
    assert_eq!(network.config(interface).unwrap().address(), Ipv4([0; 4]));
    assert_eq!(network.routes, [None; ROUTES]);
    let generation = network.tcp_ipv4_generation(transport).unwrap();
    assert_eq!(
        network.apply_manual_config(interface, requested, 2),
        Ok(ManualConfigProgress::RetiringTcp)
    );
    assert_eq!(network.tcp_ipv4_generation(transport), Ok(generation));
    assert_eq!(
        network.apply_manual_config(interface, replacement, 2),
        Err(Error::InvalidConfig)
    );
    assert_eq!(
        network.start_dhcp(interface, dhcp::Config::bounded(12), 2),
        Err(Error::InvalidConfig)
    );
    network.tcp_close(transport).unwrap();
    assert_eq!(network.tcp_open(interface, 2), Err(Error::WouldBlock));
    assert_eq!(
        network.apply_manual_config(interface, requested, 2),
        Ok(ManualConfigProgress::Applied)
    );
    assert_eq!(network.manual_configuration(interface), Ok(Some(requested)));
}

#[test]
fn clearing_manual_configuration_waits_for_retirement_even_after_withdrawal() {
    let (mut network, interface) = network();
    let config = manual([10, 0, 0, 2], [10, 0, 0, 1]);
    network.apply_manual_config(interface, config, 0).unwrap();
    let transport = network.tcp_open(interface, 0).unwrap();
    assert_eq!(
        network.clear_manual_config(interface, 1),
        Ok(ManualConfigProgress::RetiringTcp)
    );
    assert_eq!(
        network.clear_manual_config(interface, 2),
        Ok(ManualConfigProgress::RetiringTcp)
    );
    network.tcp_close(transport).unwrap();
    assert_eq!(
        network.clear_manual_config(interface, 2),
        Ok(ManualConfigProgress::Applied)
    );
    assert_eq!(network.manual_configuration(interface), Ok(None));
    assert_eq!(
        network.start_dhcp(interface, dhcp::Config::bounded(13), 2),
        Ok(())
    );
}

#[test]
fn exhausted_generation_rejects_reconfiguration_before_withdrawing_live_state() {
    let (mut network, interface) = network();
    let config = manual([10, 0, 0, 2], [10, 0, 0, 1]);
    network.apply_manual_config(interface, config, 0).unwrap();
    let transport = network.tcp_open(interface, 0).unwrap();
    network.interface_mut(interface.slot).tcp_ipv4_generation = Some(u64::MAX);
    let socket = network.bind_udp(interface, 53).unwrap();
    let replacement = manual([10, 0, 0, 3], [10, 0, 0, 1]);
    assert_eq!(
        network.apply_manual_config(interface, replacement, 1),
        Err(Error::IdentityExhausted)
    );
    assert_eq!(network.manual_configuration(interface), Ok(Some(config)));
    assert_eq!(network.now, 0);
    assert_eq!(network.close_udp(socket), Ok(()));
    network.tcp_close(transport).unwrap();
}

#[test]
fn route_ownership_preserves_sparse_order_and_releases_reused_interface_slots() {
    let (mut network, interface) = network();
    let mut config = manual([10, 0, 0, 2], [10, 0, 0, 1]);
    config.routes.swap(0, ROUTES - 1);
    network.apply_manual_config(interface, config, 1).unwrap();
    assert_eq!(network.manual_configuration(interface), Ok(Some(config)));
    let owned = network.routes[0].unwrap();
    assert_eq!(network.remove_route(owned), Err(Error::InvalidRoute));
    assert_eq!(network.manual_configuration(interface), Ok(Some(config)));

    network.remove_interface(interface).unwrap();
    assert_eq!(network.routes, [None; ROUTES]);
    let replacement = network
        .add_interface(InterfaceConfig::ethernet(MAC, config.address, 24, 1500).unwrap())
        .unwrap();
    assert_eq!(replacement.slot, interface.slot);
    assert_eq!(
        network.manual_configuration(interface),
        Err(Error::StaleInterface)
    );
    let external = Route {
        interface: replacement,
        ..owned
    };
    network.add_route(external).unwrap();
    assert_eq!(network.remove_route(external), Ok(()));
}

fn bound_client(network: &mut Network, interface: InterfaceId) -> Route {
    let lease = dhcp::Lease {
        address: Ipv4([10, 0, 1, 2]),
        prefix: 24,
        router: Some(Ipv4([10, 0, 1, 1])),
        dns: [Some(Ipv4([10, 0, 1, 53])), None],
        server: Ipv4([10, 0, 1, 1]),
        obtained_at: 0,
        renew_at: 50,
        rebind_at: 80,
        expires_at: 100,
    };
    let route = Route {
        interface,
        network: Ipv4([0; 4]),
        prefix: 0,
        gateway: lease.router,
        metric: 100,
    };
    let slot = network.routes.iter().position(Option::is_none).unwrap();
    network.routes[slot] = Some(route);
    let mut client = dhcp::Client::new(dhcp::Config::bounded(11), 0).unwrap();
    client.state.lease = Some(lease);
    client.state.phase = dhcp::Phase::Bound;
    client.route = Some(slot);
    let current = network.interface_mut(interface.slot);
    current.config.address = lease.address;
    current.config.prefix = lease.prefix;
    current.ipv4_configuration = Configuration::Dhcp(client);
    route
}

#[test]
fn invalid_request_at_lease_deadline_has_no_clock_or_lease_side_effects() {
    let (mut network, interface) = network();
    let route = bound_client(&mut network, interface);
    let before = network.dhcp_status(interface).unwrap();
    let socket = network.bind_udp(interface, 53).unwrap();
    let invalid = manual([10, 0, 1, 3], [10, 2, 0, 1]);
    assert_eq!(
        network.apply_manual_config(interface, invalid, 100),
        Err(Error::InvalidRoute)
    );
    assert_eq!(network.now, 0);
    assert_eq!(network.dhcp_status(interface), Ok(before));
    assert_eq!(
        network.config(interface).unwrap().address(),
        Ipv4([10, 0, 1, 2])
    );
    assert_eq!(network.routes[0], Some(route));
    assert_eq!(network.close_udp(socket), Ok(()));
}

#[test]
fn successful_commit_does_not_resurrect_another_interfaces_expired_dhcp_route() {
    let (mut network, interface) = network();
    let other = network
        .add_interface(InterfaceConfig::ethernet_unconfigured(ALT_MAC, 1500).unwrap())
        .unwrap();
    let expired_route = bound_client(&mut network, other);
    let config = manual([10, 0, 0, 2], [10, 0, 0, 1]);
    network.apply_manual_config(interface, config, 100).unwrap();
    assert!(!network.routes.contains(&Some(expired_route)));
    assert_eq!(network.config(other).unwrap().address(), Ipv4([0; 4]));
    assert_eq!(network.manual_configuration(interface), Ok(Some(config)));
    assert_eq!(network.routes.iter().flatten().count(), 1);
}

#[test]
fn route_capacity_rejection_preserves_other_interfaces_and_the_callers_clock() {
    let (mut network, interface) = network();
    let other = network
        .add_interface(InterfaceConfig::ethernet(ALT_MAC, Ipv4([10, 0, 1, 2]), 24, 1500).unwrap())
        .unwrap();
    for metric in 0..ROUTES {
        network
            .add_route(Route {
                interface: other,
                network: Ipv4([0; 4]),
                prefix: 0,
                gateway: Some(Ipv4([10, 0, 1, 1])),
                metric: metric as u16,
            })
            .unwrap();
    }
    let before = network.routes;
    let config = manual([10, 0, 0, 2], [10, 0, 0, 1]);
    assert_eq!(
        network.apply_manual_config(interface, config, 100),
        Err(Error::RouteFull)
    );
    assert_eq!(network.now, 0);
    assert_eq!(network.routes, before);
    assert_eq!(network.manual_configuration(interface), Ok(None));
    assert_eq!(network.config(interface).unwrap().address(), Ipv4([0; 4]));
    assert_eq!(
        network.interface(interface.slot).manual_route_positions(),
        [None; ROUTES]
    );
}

#[test]
fn manual_takeover_at_the_dhcp_deadline_reuses_its_route_without_old_udp() {
    let (mut network, interface) = network();
    let old_route = bound_client(&mut network, interface);
    let old_socket = network.bind_udp(interface, 53).unwrap();
    let config = manual([10, 0, 0, 2], [10, 0, 0, 1]);
    network.apply_manual_config(interface, config, 100).unwrap();
    assert_eq!(network.dhcp_status(interface), Ok(dhcp::Status::Disabled));
    assert_eq!(network.manual_configuration(interface), Ok(Some(config)));
    assert_eq!(network.routes.iter().flatten().count(), 1);
    assert!(!network.routes.contains(&Some(old_route)));
    assert_eq!(network.close_udp(old_socket), Err(Error::StaleSocket));
    network.clear_manual_config(interface, 101).unwrap();
    assert_eq!(network.routes, [None; ROUTES]);
    assert_eq!(
        network.interface(interface.slot).manual_route_positions(),
        [None; ROUTES]
    );
}
