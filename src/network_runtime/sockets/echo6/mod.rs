//! Echo6 policy, descriptions and read-only RX attribution.
pub(super) mod description;
pub(super) mod rx;
use super::{Echo6Open, Errno, InterfaceId, Ipv6, Policy, PolicyAddress, Protocol};
pub(super) use description::Description;

impl Policy {
    pub fn echo6(
        interface: InterfaceId,
        network: Ipv6,
        prefix: u8,
        rights: [bool; 2],
    ) -> Result<Self, Errno> {
        if prefix > 128 || rights == [false; 2] || network.bits() & !Ipv6::mask(prefix) != 0 {
            return Err(Errno::Invalid);
        }
        Ok(Self {
            protocol: Protocol::Echo6,
            interface,
            local: [1, 1],
            network: PolicyAddress::V6(network),
            prefix,
            remote: [1, 1],
            read: rights[0],
            write: rights[1],
        })
    }

    pub(super) fn allows_echo6(self, request: Echo6Open) -> bool {
        let address = Ipv6(request.peer);
        self.protocol == Protocol::Echo6
            && match self.network {
                PolicyAddress::V6(network) => {
                    (network.bits() ^ address.bits()) & Ipv6::mask(self.prefix) == 0
                }
                PolicyAddress::V4(_) => false,
            }
            && (address == Ipv6::LOOPBACK || address.unicast())
            && (request.read || request.write)
            && (!request.read || self.read)
            && (!request.write || self.write)
    }
}

#[cfg(test)]
mod tests;
