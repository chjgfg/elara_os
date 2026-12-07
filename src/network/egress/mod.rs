//! Read-only wire provenance from the original queued datagram, before splitting.
//! These observations are not user capabilities or proof of a backend handoff.
use super::{AddressFamily, Endpoint, Endpoint6, Error, InterfaceId, SocketId};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tuple {
    V4 { local: Endpoint, peer: Endpoint },
    V6 { local: Endpoint6, peer: Endpoint6 },
}

/// The interface instance/generation and active transport epoch accompany the
/// full tuple. It cannot be constructed from a userspace port or socket number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpOrigin {
    pub(crate) interface: InterfaceId,
    pub(crate) epoch: u64,
    pub(crate) tuple: Tuple,
}
impl TcpOrigin {
    pub fn interface(self) -> InterfaceId {
        self.interface
    }
    pub fn transport_epoch(self) -> u64 {
        self.epoch
    }
    pub fn tuple(self) -> Tuple {
        self.tuple
    }
}

/// Traffic without a live matching UDP socket or active TCP transport is
/// explicit. A caller must decide its service cost instead of guessing an owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlOrigin {
    Arp,
    Icmp4 { kind: u8 },
    Icmp6 { kind: u8 },
    UnboundUdp { tuple: Tuple },
    InactiveTcp { tuple: Tuple },
    OtherIp { family: AddressFamily, protocol: u8 },
    OtherEtherType { protocol: u16 },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Udp {
        socket: SocketId,
        tuple: Tuple,
    },
    Tcp(TcpOrigin),
    Echo {
        source: super::Ipv4,
        destination: super::Ipv4,
        identifier: u16,
        sequence: u16,
    },
    Echo6 {
        binding: super::Echo6Binding,
        destination: super::Ipv6,
        identifier: u16,
        sequence: u16,
    },
    Control(ControlOrigin),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Egress {
    pub interface: InterfaceId,
    pub origin: Origin,
    /// Actual next wire frame, including link headers/padding and this fragment.
    pub wire_bytes: usize,
}

/// An observation of one exact next fragment of one queued datagram. This is
/// not an admission permit; every gate is revalidated at the recorded handoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EgressCandidate {
    pub(in crate::network) egress: Egress,
    pub(in crate::network) identity: (u64, usize),
}
impl EgressCandidate {
    pub fn egress(self) -> Egress {
        self.egress
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectionError {
    Network(Error),
    StaleCandidate,
    EarlierFlowPacket,
}
impl From<Error> for SelectionError {
    fn from(error: Error) -> Self {
        Self::Network(error)
    }
}
