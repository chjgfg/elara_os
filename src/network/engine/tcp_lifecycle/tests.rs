use super::*;
use crate::network::tcp::{
    channels::{Buffers, Pool},
    SocketStorage,
};
use core::{assert_eq, matches};

#[test]
fn exhausted_epoch_keeps_transport_suspended_without_advancing_clock() {
    let mut network = Network::new().unwrap();
    let interface = network.add_interface(InterfaceConfig::loopback()).unwrap();
    network.interface_mut(interface.slot).tcp_epoch = u64::MAX;
    let lease = network.tcp_deferred_lease(interface, 0).unwrap();
    assert_eq!(
        network.tcp_resume(lease, 10),
        Err(LifecycleError::Transport(
            crate::network::tcp::Failure::Core(Error::IdentityExhausted)
        )),
        "TCP epoch exhaustion cannot reset identity or advance time"
    );
    assert_eq!(network.now, 0);
    assert!(!network.interface(interface.slot).tcp_active);
    assert_eq!(network.interface(interface.slot).tcp_epoch, u64::MAX);
}
#[test]
fn changed_ipv4_is_an_error_while_original_pool_is_attached() {
    let mut network = Network::new().unwrap();
    let interface = network.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut storage = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 128], [0; 128]);
    let mut buffers = [Some(Buffers::new(&mut rx, &mut tx).unwrap())];
    let mut pool = Pool::open(
        &mut network,
        interface,
        &mut storage,
        &mut buffers,
        0,
        42,
        5000,
    )
    .unwrap();
    network.interface_mut(interface.slot).config.address = Ipv4([127, 0, 0, 2]);
    assert_eq!(
        pool.suspend(&mut network),
        Err(LifecycleError::ConfigurationChanged),
        "changed configuration cannot be mistaken for ordinary idle suspension"
    );
    assert!(matches!(
        pool.attachment(&network),
        Ok(crate::network::tcp::channels::Attachment::Attached { epoch: 1 })
    ));
    assert_eq!(network.interface(interface.slot).tcp_epoch, 1);
    assert!(network.interface(interface.slot).tcp_active);
    assert_eq!(pool.stats().free, 1);
}

#[test]
fn failed_open_and_close_do_not_clear_a_lost_ipv4_epoch() {
    let mut network = Network::new().unwrap();
    let interface = network.add_interface(InterfaceConfig::loopback()).unwrap();
    let lease = network.tcp_open(interface, 5).unwrap();
    network.interface_mut(interface.slot).tcp_ipv4_lost = true;
    network.tcp_close(lease).unwrap();
    assert!(network.interface(interface.slot).tcp_ipv4_lost);
    assert_eq!(network.tcp_open(interface, 4), Err(Error::ClockReversed));
    assert!(network.interface(interface.slot).tcp_ipv4_lost);
    assert_eq!(network.interface(interface.slot).tcp_epoch, 1);
    assert_eq!(network.now, 5);
    let replacement = network.tcp_open(interface, 6).unwrap();
    assert_eq!(replacement.epoch, 2);
    assert!(!network.interface(interface.slot).tcp_ipv4_lost);
    assert!(network.tcp_rebind_config(replacement, true, 6).is_ok());
}

#[test]
fn stale_epoch_precedes_new_epochs_configuration_loss() {
    let mut network = Network::new().unwrap();
    let interface = network.add_interface(InterfaceConfig::loopback()).unwrap();
    let lease = network.tcp_open(interface, 0).unwrap();
    network.tcp_close(lease).unwrap();
    let replacement = network.tcp_open(interface, 1).unwrap();
    network.interface_mut(interface.slot).tcp_ipv4_lost = true;
    assert_eq!(
        network.tcp_rebind_config(lease, true, 1),
        Err(Error::StaleTransport.into()),
        "old epoch cannot inherit the replacement epochs configuration loss"
    );
    network.tcp_close(replacement).unwrap();
    assert_eq!(
        network.tcp_rebind_config(lease, false, 1),
        Err(Error::StaleTransport.into()),
        "closed replacement cannot resurrect a stale suspended epoch"
    );
    assert_eq!(
        network.tcp_rebind_config(replacement, false, 1),
        Err(LifecycleError::ConfigurationLost)
    );
}
