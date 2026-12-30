//! Bounded, allocation-free IPv4 endpoints, static IPv6 UDP/ND/DAD and filtering.
//! No driver, task or host socket
//! is created here. The caller supplies monotonic time, I/O credit and frames.
pub mod dhcp;
pub mod dns;
pub mod echo6;
pub use echo6::{Echo6Binding, EchoInfo6};
pub mod egress;
mod engine;
mod filter;
mod fragment;
mod history;
mod icmp;
pub mod ingress;
pub mod ipv6;
mod queue;
pub mod tcp;
mod types;
mod wire;
pub use engine::{
    InterfaceSnapshot, NeighborMaintenance6, NeighborPoll6, NeighborSnapshot6, Network,
};
pub use filter::{
    Action, Direction, FilterStats, Matcher, Policy, PortRange, Prefix, Rule, FILTER_RULES,
};
pub use fragment::{FragmentProgress, ReassemblyStats, REASSEMBLIES, REASSEMBLY_MS};
pub use history::{
    AssociationMiss, IcmpAssociation, IcmpNotification, RecordedTransmit, SentOrigin, SentPacket,
    SentPacketId, SentStats, TrackingExemption, TransmitTracking, SENT_PACKETS, SENT_PACKET_MS,
};
pub use icmp::{
    DeferredErrorCompletion, DeferredErrorEntry, DeferredErrorId, DeferredErrorStatus,
    ErrorPollReport, ErrorReply, ErrorRevocation, ErrorSuppression, ErrorWait, ExpiryReport,
    FragmentExpiry, IcmpErrorKind, IcmpStats, QuotedPacket, UnverifiedIcmpError, DEFERRED_ERRORS,
    ERROR_BACKOFF_MS, ERROR_BURST, ERROR_DEADLINE_MS, ERROR_REFILL_MS, QUOTE_BYTES,
};
pub use ipv6::{
    AddressState6, DadProgress6, DatagramInfo6, Endpoint6, Ipv6, Ipv6Config, Prefix6, DAD_WAIT_MS,
    UDP6_BYTES,
};
pub use types::{
    AddressFamily, Budget, BudgetRemaining, DatagramInfo, EchoInfo, Endpoint, Error, Frame, Ignore,
    InterfaceConfig, InterfaceId, InterfaceStats, Ipv4, Link, Mac, ManualConfigProgress,
    ManualConfigState, ManualNetworkConfig, ManualRoute, PacketError, Receive, Route, SendOutcome,
    SocketId, TransmitStatus, ARP_ATTEMPTS, ARP_RETRY_MS, FRAME_BYTES, INTERFACES, MTU, NEIGHBORS,
    NEIGHBOR_TTL_MS, QUEUE_DEPTH, ROUTES, SOCKETS, UDP_BYTES,
};
#[cfg(test)]
mod tests;
