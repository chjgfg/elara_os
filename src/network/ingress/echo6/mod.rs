//! Read-only Echo6 observations with explicit worker fallbacks.
use crate::network::{Echo6Binding, Error, InterfaceId, Ipv6, PacketError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Echo6Ingress {
    pub(in crate::network) binding: Echo6Binding,
    pub(in crate::network) peer: Ipv6,
    pub(in crate::network) identifier: u16,
    pub(in crate::network) sequence: u16,
}
impl Echo6Ingress {
    pub const fn binding(self) -> Echo6Binding {
        self.binding
    }
    pub const fn interface(self) -> InterfaceId {
        self.binding.interface()
    }
    pub const fn epoch(self) -> u64 {
        self.binding.epoch()
    }
    pub const fn local(self) -> Ipv6 {
        self.binding.local()
    }
    pub const fn peer(self) -> Ipv6 {
        self.peer
    }
    pub const fn identifier(self) -> u16 {
        self.identifier
    }
    pub const fn sequence(self) -> u16 {
        self.sequence
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Echo6Skip {
    NotEcho,
    InterfaceDown,
    Oversized,
    WrongDestination,
    InvalidSource,
    Filtered,
    NotLocal,
    NotReply,
    Packet(PacketError),
    Binding(Error),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Echo6Preview {
    Candidate(Echo6Ingress),
    Worker(Echo6Skip),
}
