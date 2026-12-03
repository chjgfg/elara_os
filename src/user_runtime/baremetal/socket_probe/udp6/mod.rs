//! Static-address IPv6 probe on the same private hub, Runtime and two NICs.
use crate::network::{AddressState6, InterfaceId, Ipv6, Ipv6Config, Network};
#[cfg(all(feature = "network-udp6-probe", not(feature = "network-tcp6-probe")))]
use crate::network_runtime::sockets::Policy;
use crate::network_runtime::sockets::Service;
use core::{format_args, matches};

pub(super) fn address(last: u8) -> Ipv6 {
    Ipv6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
pub(super) fn configure(network: &mut Network, ids: [InterfaceId; 2]) {
    for (index, id) in ids.into_iter().enumerate() {
        // Explicit deterministic initial delay is restricted to this closed test.
        network
            .configure_ipv6(
                id,
                Ipv6Config::new(address(index as u8 + 1), 64, None).unwrap(),
                0,
                0,
            )
            .unwrap();
    }
}
#[cfg(all(feature = "network-udp6-probe", not(feature = "network-tcp6-probe")))]
pub(super) fn policy(id: InterfaceId, index: usize) -> Policy {
    let mut local = [22000 + index as u16; 2];
    let mut remote = [22001 - index as u16; 2];
    if cfg!(feature = "network-udp6-rx-owner-probe") {
        if index == 0 {
            local[1] = 22002;
        } else {
            remote[1] = 22002;
        }
    }
    Policy::udp6(id, local, address(2 - index as u8), 128, remote, [true; 2]).unwrap()
}
pub(super) fn poll(
    service: &mut Service<'_>,
    id: InterfaceId,
    index: usize,
    now_ms: u64,
    tag: &str,
) {
    let previous = service.ipv6_address(id).unwrap().state;
    let progress = service.poll_ipv6_dad(id).unwrap();
    assert!(
        !matches!(
            progress.state,
            AddressState6::Duplicate | AddressState6::ClockExhausted
        ),
        "RING3_{}_DAD_FAILED",
        tag
    );
    if previous != progress.state {
        super::machine::print(format_args!(
            "RING3_{}_DAD index={} state={:?} now_ms={}\n",
            tag, index, progress.state, now_ms
        ));
    }
}
pub(super) fn done(service: &Service<'_>, ids: [InterfaceId; 2], tag: &str) {
    for id in ids {
        assert_eq!(
            service.ipv6_address(id).unwrap().state,
            AddressState6::Preferred,
            "RING3_{}_DAD_COMPLETE",
            tag
        );
    }
}
