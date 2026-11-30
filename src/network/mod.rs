//! Bounded, allocation-free IPv4 endpoint policy. No driver, task or host socket
//! is created here. The caller supplies monotonic time, I/O credit and frames.
mod engine;
mod queue;
mod types;
mod wire;
pub use engine::Network;
pub use types::{
    Budget, BudgetRemaining, DatagramInfo, EchoInfo, Endpoint, Error, Frame, Ignore,
    InterfaceConfig, InterfaceId, InterfaceStats, Ipv4, Link, Mac, PacketError, Receive, Route,
    SendOutcome, SocketId, TransmitStatus, ARP_ATTEMPTS, ARP_RETRY_MS, FRAME_BYTES, INTERFACES,
    MTU, NEIGHBORS, NEIGHBOR_TTL_MS, QUEUE_DEPTH, ROUTES, SOCKETS, UDP_BYTES,
};
#[cfg(test)]
mod tests;
