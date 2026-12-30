//! Shared IPv6 base wire/filter and UDP on loopback or explicit static Ethernet.
//! Ethernet uses bounded NS/NA and DAD; RA, NUD and user ABI remain separate.
use super::{Error, MTU};
pub mod addressing;
pub(crate) mod echo;
pub mod nd;
pub mod nud;
pub mod ra;
pub mod rs;
pub(crate) mod wire;
pub use nd::{AddressState6, DadProgress6, Ipv6Config, DAD_WAIT_MS};
pub const UDP6_BYTES: usize = MTU - 48;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6(pub [u8; 16]);
impl Ipv6 {
    pub const UNSPECIFIED: Self = Self([0; 16]);
    pub const LOOPBACK: Self = Self([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    pub const ALL_NODES: Self = Self([0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    pub(crate) fn unicast(self) -> bool {
        self != Self::UNSPECIFIED
            && self != Self::LOOPBACK
            && self.0[0] != 0xff
            && self.0[..12] != [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]
    }
    pub(crate) fn link_local(self) -> bool {
        self.0[0] == 0xfe && self.0[1] & 0xc0 == 0x80
    }
    pub(crate) fn solicited_node(self) -> Self {
        let mut bytes = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0, 0, 0];
        bytes[13..].copy_from_slice(&self.0[13..]);
        Self(bytes)
    }
    pub(crate) fn multicast_mac(self) -> crate::network::Mac {
        crate::network::Mac([0x33, 0x33, self.0[12], self.0[13], self.0[14], self.0[15]])
    }
    pub(crate) fn bits(self) -> u128 {
        u128::from_be_bytes(self.0)
    }
    pub(crate) fn mask(length: u8) -> u128 {
        if length == 0 {
            0
        } else {
            u128::MAX << (128 - length)
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix6 {
    network: Ipv6,
    length: u8,
}
impl Prefix6 {
    pub fn new(network: Ipv6, length: u8) -> Result<Self, Error> {
        if length > 128 || network.bits() & !Ipv6::mask(length) != 0 {
            return Err(Error::InvalidFilter);
        }
        Ok(Self { network, length })
    }
    pub(crate) fn contains(self, address: Ipv6) -> bool {
        (self.network.bits() ^ address.bits()) & Ipv6::mask(self.length) == 0
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint6 {
    pub address: Ipv6,
    pub port: u16,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DatagramInfo6 {
    pub source: Endpoint6,
    pub bytes: usize,
}
#[cfg(test)]
mod tests;
