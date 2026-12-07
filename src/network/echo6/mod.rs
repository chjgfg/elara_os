//! Static-source Echo6 identities and bounded reply metadata.
use super::{ipv6::echo::PAYLOAD_BYTES, InterfaceId, Ipv6};

/// An observation of one Network-managed Echo6 lifecycle, never a user grant.
/// Only Network may create the complete interface/epoch/static-source binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Echo6Binding {
    pub(in crate::network) interface: InterfaceId,
    pub(in crate::network) epoch: u64,
    pub(in crate::network) local: Ipv6,
}
impl Echo6Binding {
    pub const fn interface(self) -> InterfaceId {
        self.interface
    }
    pub const fn epoch(self) -> u64 {
        self.epoch
    }
    pub const fn local(self) -> Ipv6 {
        self.local
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EchoInfo6 {
    pub source: Ipv6,
    pub destination: Ipv6,
    pub identifier: u16,
    pub sequence: u16,
    pub bytes: usize,
}

pub(in crate::network) struct Queued {
    pub source: Ipv6,
    pub destination: Ipv6,
    pub identifier: u16,
    pub sequence: u16,
    pub len: usize,
    pub bytes: [u8; PAYLOAD_BYTES],
}
impl Queued {
    pub fn info(&self) -> EchoInfo6 {
        EchoInfo6 {
            source: self.source,
            destination: self.destination,
            identifier: self.identifier,
            sequence: self.sequence,
            bytes: self.len,
        }
    }
}
