use super::*;
use crate::network::{
    dhcp,
    tcp::channels::{Buffers, Pool},
    tcp::SocketStorage,
    Ipv6Config,
};

#[test]
fn ipv4_generation_exhaustion_never_wraps_and_does_not_revoke_shared_ipv6_lease() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let mut network = Network::new().unwrap();
            let interface = network
                .add_interface(
                    InterfaceConfig::ethernet_unconfigured(Mac([2, 0, 0, 0, 0, 1]), 1500).unwrap(),
                )
                .unwrap();
            network
                .start_dhcp(interface, dhcp::Config::bounded(42), 0)
                .unwrap();
            let at = network.interface_index(interface).unwrap();
            network.interface_mut(at).config.address = Ipv4([10, 0, 0, 1]);
            network.interface_mut(at).config.prefix = 24;
            network
                .configure_ipv6(
                    interface,
                    Ipv6Config::new(
                        Ipv6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                        64,
                        None,
                    )
                    .unwrap(),
                    0,
                    0,
                )
                .unwrap();
            network.poll_ipv6_dad(interface, 0).unwrap();
            network
                .take_transmit(interface, &mut Budget::new(65536, 65536, 64))
                .unwrap();
            network.poll_ipv6_dad(interface, 0).unwrap();
            network.poll_ipv6_dad(interface, 1000).unwrap();
            let mut storage = [SocketStorage::EMPTY; 2];
            let (mut rx, mut tx) = ([[0; 128]; 2], [[0; 128]; 2]);
            let mut buffers = [Some(Buffers::new(&mut rx[0], &mut tx[0]).unwrap()), None];
            let mut pool = Pool::open(
                &mut network,
                interface,
                &mut storage[..1],
                &mut buffers[..1],
                1000,
                42,
                5000,
            )
            .unwrap();
            let shared = Lease {
                interface,
                epoch: network.interface(at).tcp_epoch,
            };
            network.interface_mut(at).tcp_ipv4_generation = Some(u64::MAX);
            network.stop_dhcp(interface, 1001).unwrap();
            assert_eq!(network.tcp_ipv4_generation(shared), Ok(None));
            assert_eq!(
                pool.poll(&mut network, 1001, 0).unwrap().closed_connections,
                0
            );
            // Core configuration can recover independently; exhausted TCP4 identity
            // stays exhausted across future open/close instead of wrapping to zero.
            network.interface_mut(at).config.address = Ipv4([10, 0, 0, 1]);
            network.interface_mut(at).config.prefix = 24;
            network.interface_mut(at).tcp_ipv4_lost = false;
            assert_eq!(network.tcp_address4(shared), Err(Error::IdentityExhausted));
            assert!(network.tcp_static_address6(shared).is_ok());
            assert!(pool.listen6(&network, 80).is_ok());
            pool.shutdown(&mut network).unwrap();
            let reopened = network.tcp_open(interface, 1001).unwrap();
            assert_eq!(
                network.tcp_address4(reopened),
                Err(Error::IdentityExhausted)
            );
            assert!(network.tcp_static_address6(reopened).is_ok());
        })
        .unwrap()
        .join()
        .unwrap();
}
