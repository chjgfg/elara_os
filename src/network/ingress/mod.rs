//! Read-only ingress observations, never admission permits or user capabilities.
use super::{Endpoint, InterfaceId};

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
