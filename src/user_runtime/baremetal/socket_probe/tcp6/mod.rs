//! TCP6 probe grants only; the shared IPv6 worker owns DAD and ND.
use super::udp6::address;
use crate::network::InterfaceId;
use crate::network_runtime::sockets::Policy;

pub(super) fn policy(id: InterfaceId, index: usize) -> Policy {
    let mut local = [23000 + index as u16; 2];
    let mut remote = [23001 - index as u16; 2];
    if cfg!(feature = "network-listener6-probe") {
        if index == 0 {
            local[0] -= 2;
        } else {
            remote[0] -= 2;
        }
    }
    Policy::tcp6(id, local, address(2 - index as u8), 128, remote, [true; 2]).unwrap()
}
