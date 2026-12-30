//! Same readiness observer used by the baremetal first-attach gate.
use super::*;
use crate::network::{
    tcp::{channels::Buffers, SocketStorage},
    InterfaceConfig, Mac, ManualConfigProgress, ManualNetworkConfig, ManualRoute, MTU,
};
use core::{assert, assert_eq};
use std::boxed::Box;

#[test]
fn initial_tcp_configuration_manual_without_dns_attaches_original_deferred_pool() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let mut network = Network::new().unwrap();
            let id = network
                .add_interface(
                    InterfaceConfig::ethernet_unconfigured(Mac([2, 0, 0, 0, 0, 42]), MTU).unwrap(),
                )
                .unwrap();
            let mut storage = [SocketStorage::EMPTY; 1];
            let (mut rx, mut tx) = ([0; 128], [0; 128]);
            let mut buffers = [Some(Buffers::new(&mut rx, &mut tx).unwrap())];
            let pool =
                Pool::deferred(&network, id, &mut storage, &mut buffers, 0, 42, 5000).unwrap();
            let before = pool.stats();
            let mut service = Box::new(Service::with_tcp_pools(network, [(id, pool)]).unwrap());
            assert_eq!(
                service.initial_tcp_configuration(id),
                Ok(TcpInitialConfiguration::Waiting)
            );
            service
                .start_dhcp(id, crate::network::dhcp::Config::bounded(42), 0)
                .unwrap();
            assert_eq!(
                service.initial_tcp_configuration(id),
                Ok(TcpInitialConfiguration::Waiting),
                "unbound DHCP is not first-attach readiness"
            );
            let mut config = ManualNetworkConfig {
                address: Ipv4([10, 0, 2, 42]),
                prefix: 24,
                dns: [None; 2],
                routes: [None; 8],
            };
            config.routes[7] = Some(ManualRoute {
                network: Ipv4([0; 4]),
                prefix: 0,
                gateway: Some(Ipv4([10, 0, 2, 2])),
                metric: 321,
            });
            assert_eq!(
                service.apply_manual_config(id, config, 1),
                Ok(ManualConfigProgress::Applied)
            );
            assert_eq!(
                service.initial_tcp_configuration(id),
                Ok(TcpInitialConfiguration::Manual),
                "cold manual Apply without DNS or DHCP must enable first attach"
            );
            assert_eq!(
                service.tcp_pool_attachment(id),
                Ok(Attachment::Suspended { epoch: 0 }),
                "readiness observation cannot acquire an epoch"
            );
            assert_eq!(service.tcp_pools[0].as_ref().unwrap().1.stats(), before);
            assert_eq!(
                service.resume_tcp_pool(id),
                Ok(Lifecycle::Attached { epoch: 1 })
            );
            assert_eq!(service.tcp_pools[0].as_ref().unwrap().1.stats(), before);
            let mut replacement = config;
            replacement.address = Ipv4([10, 0, 2, 43]);
            assert_eq!(
                service.apply_manual_config(id, replacement, 2),
                Ok(ManualConfigProgress::RetiringTcp)
            );
            assert_eq!(
                service.initial_tcp_configuration(id),
                Ok(TcpInitialConfiguration::Waiting),
                "requested but retiring manual bytes are not applied readiness"
            );
            assert!(service.stats().actors == 0 && service.stats().sockets == 0);
        })
        .unwrap()
        .join()
        .unwrap();
}
