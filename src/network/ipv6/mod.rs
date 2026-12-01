//! Shared IPv6 wire/filter groundwork and UDP on the existing loopback interface.
//! Ethernet IPv6 addresses, routing, ND/DAD/RA and user ABI are not enabled here.
use super::{Error, MTU};
pub(crate) mod wire;
pub const UDP6_BYTES: usize = MTU - 48;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6(pub [u8; 16]);
impl Ipv6 {
    pub const UNSPECIFIED: Self = Self([0; 16]);
    pub const LOOPBACK: Self = Self([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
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
