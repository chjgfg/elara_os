//! Read-only ingress observations, never admission permits or user capabilities.
mod echo6;
use super::{ipv6::addressing::AddressId6, Endpoint, Endpoint6, InterfaceId, Ipv4};
pub use echo6::{Echo6Ingress, Echo6Preview, Echo6Skip};

/// A validated local, unfragmented IPv4 Echo reply observation. It carries
/// the original complete interface identity and wire tuple, never a reader
/// authorization, request lifecycle decision, or promise of delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Echo4Ingress {
    pub(in crate::network) interface: InterfaceId,
    pub(in crate::network) local: Ipv4,
    pub(in crate::network) peer: Ipv4,
    pub(in crate::network) identifier: u16,
    pub(in crate::network) sequence: u16,
}
impl Echo4Ingress {
    pub fn interface(self) -> InterfaceId {
        self.interface
    }
    pub fn local(self) -> Ipv4 {
        self.local
    }
    pub fn peer(self) -> Ipv4 {
        self.peer
    }
    pub fn identifier(self) -> u16 {
        self.identifier
    }
    pub fn sequence(self) -> u16 {
        self.sequence
    }
}

/// Explicit worker fallbacks. `NotEcho` preserves other transports' original
/// ownership paths; every other variant describes observed IPv4 ICMP input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Echo4Skip {
    NotEcho,
    InterfaceDown,
    Oversized,
    WrongDestination,
    Fragmented,
    Filtered,
    NotLocal,
    NotReply,
    InvalidCode,
    Truncated,
    Checksum,
}

/// Read-only classification before the original serialized ingest and charge.
/// A candidate still needs the original service binding and Waiting tuple.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Echo4Preview {
    Candidate(Echo4Ingress),
    Worker(Echo4Skip),
}

/// A validated local, unfragmented TCP4 ACK/data observation. The exact
/// interface instance/generation and active TCP epoch accompany its tuple.
/// This does not promise delivery, sequence acceptance, or TCP CPU attribution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tcp4Ingress {
    pub(in crate::network) interface: InterfaceId,
    pub(in crate::network) epoch: u64,
    pub(in crate::network) local: Endpoint,
    pub(in crate::network) peer: Endpoint,
}
impl Tcp4Ingress {
    pub fn interface(self) -> InterfaceId {
        self.interface
    }
    pub fn local(self) -> Endpoint {
        self.local
    }
    pub fn peer(self) -> Endpoint {
        self.peer
    }
}

/// Exact wire classes eligible for the separately scoped half-closed reader.
/// EstablishedOnly retains all legacy Established observations, including FIN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tcp6IngressKind {
    Ack,
    Data,
    EstablishedOnly,
}

/// Read-only IPv6 observation carrying the exact local address generation.
/// Like `Tcp4Ingress`, this is neither admission nor TCP sequence acceptance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tcp6Ingress {
    pub(in crate::network) interface: InterfaceId,
    pub(in crate::network) epoch: u64,
    pub(in crate::network) address: AddressId6,
    pub(in crate::network) kind: Tcp6IngressKind,
    pub(in crate::network) local: Endpoint6,
    pub(in crate::network) peer: Endpoint6,
}
impl Tcp6Ingress {
    pub fn kind(self) -> Tcp6IngressKind {
        self.kind
    }
    pub fn interface(self) -> InterfaceId {
        self.interface
    }
    pub fn address(self) -> AddressId6 {
        self.address
    }
    pub fn local(self) -> Endpoint6 {
        self.local
    }
    pub fn peer(self) -> Endpoint6 {
        self.peer
    }
}
