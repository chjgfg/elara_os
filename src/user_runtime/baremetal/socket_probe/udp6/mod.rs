//! Static-address IPv6 probe on the same private hub, Runtime and two NICs.
use crate::network::{AddressState6, InterfaceId, Ipv6, Ipv6Config, Network};
use crate::network_runtime::sockets::{Policy, Service};
use core::{format_args, matches};

fn address(last: u8) -> Ipv6 {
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
pub(super) fn policy(id: InterfaceId, index: usize) -> Policy {
    Policy::udp6(
        id,
        [22000 + index as u16; 2],
        address(2 - index as u8),
        128,
        [22001 - index as u16; 2],
        [true; 2],
    )
    .unwrap()
}
pub(super) fn poll(service: &mut Service<'_>, id: InterfaceId, index: usize, now_ms: u64) {
    let previous = service.ipv6_address(id).unwrap().state;
    let progress = service.poll_ipv6_dad(id).unwrap();
    assert!(
        !matches!(
            progress.state,
            AddressState6::Duplicate | AddressState6::ClockExhausted
        ),
        "RING3_UDP6_DAD_FAILED"
    );
    if previous != progress.state {
        super::machine::print(format_args!(
            "RING3_UDP6_DAD index={} state={:?} now_ms={}\n",
            index, progress.state, now_ms
        ));
    }
}
pub(super) fn done(service: &Service<'_>, ids: [InterfaceId; 2]) {
    for id in ids {
        assert_eq!(
            service.ipv6_address(id).unwrap().state,
            AddressState6::Preferred,
            "RING3_UDP6_DAD_COMPLETE"
        );
    }
}
