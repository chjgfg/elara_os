//! TCP6 probe grants only; the shared IPv6 worker owns DAD and ND.
use super::udp6::address;
use crate::network::InterfaceId;
use crate::network_runtime::sockets::Policy;

pub(super) fn policy(id: InterfaceId, index: usize) -> Policy {
    Policy::tcp6(
        id,
        [23000 + index as u16; 2],
        address(2 - index as u8),
        128,
        [23001 - index as u16; 2],
        [true; 2],
    )
    .unwrap()
}
