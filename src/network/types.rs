use super::fragment::FragmentProgress;
use super::wire;
pub const MTU: usize = 1500;
pub const FRAME_BYTES: usize = MTU + 14;
pub const UDP_BYTES: usize = MTU - 28;
pub const INTERFACES: usize = 4;
pub const SOCKETS: usize = 8;
pub const QUEUE_DEPTH: usize = 4;
pub const NEIGHBORS: usize = 8;
pub const ROUTES: usize = 8;
pub const ARP_RETRY_MS: u64 = 1000;
pub const ARP_ATTEMPTS: u8 = 3;
pub const NEIGHBOR_TTL_MS: u64 = 60_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4(pub [u8; 4]);
impl Ipv4 {
    pub const LOOPBACK: Self = Self([127, 0, 0, 1]);
    pub(crate) fn bits(self) -> u32 {
        u32::from_be_bytes(self.0)
    }
    pub(crate) fn mask(prefix: u8) -> u32 {
        if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        }
    }
    pub(crate) fn contains(self, other: Self, prefix: u8) -> bool {
        (self.bits() ^ other.bits()) & Self::mask(prefix) == 0
    }
    pub(crate) fn unicast(self) -> bool {
        self.0[0] != 0 && self.0[0] < 224 && self != Self([255; 4])
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mac(pub [u8; 6]);
impl Mac {
    pub const BROADCAST: Self = Self([255; 6]);
    pub(crate) fn unicast(self) -> bool {
        self.0[0] & 1 == 0 && self.0 != [0; 6]
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    Loopback,
    Ethernet(Mac),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterfaceConfig {
    pub(crate) link: Link,
    pub(crate) address: Ipv4,
    pub(crate) prefix: u8,
    pub(crate) mtu: usize,
}
impl InterfaceConfig {
    /// Ethernet with IPv4 disabled. Only the dedicated DHCP bootstrap path may
    /// use 0.0.0.0; ordinary IPv4 routing and ingress remain closed. IPv6 may be
    /// configured independently on the same interface identity.
    pub fn ethernet_unconfigured(mac: Mac, mtu: usize) -> Result<Self, Error> {
        if !mac.unicast() || !(576..=MTU).contains(&mtu) {
            return Err(Error::InvalidConfig);
        }
        Ok(Self {
            link: Link::Ethernet(mac),
            address: Ipv4([0; 4]),
            prefix: 0,
            mtu,
        })
    }
    pub fn loopback() -> Self {
        Self {
            link: Link::Loopback,
            address: Ipv4::LOOPBACK,
            prefix: 8,
            mtu: MTU,
        }
    }
    pub fn ethernet(mac: Mac, address: Ipv4, prefix: u8, mtu: usize) -> Result<Self, Error> {
        if prefix > 32
            || !mac.unicast()
            || !address.unicast()
            || address.0[0] == 127
            || !(68..=MTU).contains(&mtu)
        {
            return Err(Error::InvalidConfig);
        }
        let config = Self {
            link: Link::Ethernet(mac),
            address,
            prefix,
            mtu,
        };
        if !config.host(address) {
            return Err(Error::InvalidConfig);
        }
        Ok(config)
    }
    pub fn address(self) -> Ipv4 {
        self.address
    }
    pub fn link(self) -> Link {
        self.link
    }
    pub fn mtu(self) -> usize {
        self.mtu
    }
    pub(crate) fn host(self, address: Ipv4) -> bool {
        if !address.unicast() {
            return false;
        }
        if self.prefix < 31 && self.address.contains(address, self.prefix) {
            let host = address.bits() & !Ipv4::mask(self.prefix);
            if host == 0 || host == !Ipv4::mask(self.prefix) {
                return false;
            }
        }
        true
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterfaceId {
    pub(crate) instance: u64,
    pub(crate) slot: usize,
    pub(crate) generation: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketId {
    pub(crate) instance: u64,
    pub(crate) slot: usize,
    pub(crate) generation: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub address: Ipv4,
    pub port: u16,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub interface: InterfaceId,
    pub network: Ipv4,
    pub prefix: u8,
    pub gateway: Option<Ipv4>,
    pub metric: u16,
}
/// One fixed-capacity IPv4 route in a privileged manual configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManualRoute {
    pub network: Ipv4,
    pub prefix: u8,
    pub gateway: Option<Ipv4>,
    pub metric: u16,
}
/// Complete bounded IPv4 address, route, and DNS configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManualNetworkConfig {
    pub address: Ipv4,
    pub prefix: u8,
    pub dns: [Option<Ipv4>; 2],
    pub routes: [Option<ManualRoute>; ROUTES],
}
/// A committed withdrawal is distinct from publication of its replacement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManualConfigProgress {
    Applied,
    /// Poll the original TCP pool, then retry the same configuration request.
    /// The old IPv4 configuration is withdrawn; the replacement is not live.
    RetiringTcp,
}
/// Pending requests are not applied configuration and cannot authorize traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManualConfigState {
    Inactive,
    Applied(ManualNetworkConfig),
    Retiring {
        requested: Option<ManualNetworkConfig>,
    },
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InterfaceStats {
    /// Valid source options skipped because all shared slots were occupied.
    pub nd_learning_full: u64,
    pub rx_frames: u64,
    pub rx_bytes: u64,
    pub rx_rejected: u64,
    pub tx_frames: u64,
    pub tx_bytes: u64,
    pub tx_discarded: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketError {
    Dhcp,
    Ipv6,
    ExtensionHeader,
    Tcp,
    Truncated,
    Oversize,
    Ethernet,
    Arp,
    Ipv4,
    Checksum,
    Fragment,
    Options,
    Source,
    Udp,
    Icmp,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    AddressTentative,
    DuplicateAddress,
    AddressFamilyMismatch,
    TransportInUse,
    StaleTransport,
    InvalidConfig,
    IdentityExhausted,
    InterfaceFull,
    StaleInterface,
    SocketFull,
    StaleSocket,
    AddressInUse,
    InvalidEndpoint,
    RouteFull,
    InvalidRoute,
    NoRoute,
    LinkDown,
    TransmitFull,
    ReceiveFull,
    NeighborFull,
    NeighborTimeout,
    NeighborTimersExpired,
    StaleNeighborTimers,
    ReassemblyFull,
    DeferredErrorFull,
    StaleDeferredError,
    SentHistoryFull,
    StaleSentPacket,
    ClockReversed,
    TimeOverflow,
    BudgetExhausted,
    InvalidFilter,
    FilterFull,
    Filtered,
    WouldBlock,
    BufferTooSmall { needed: usize },
    MessageTooLarge,
    Packet(PacketError),
}
impl From<PacketError> for Error {
    fn from(error: PacketError) -> Self {
        Self::Packet(error)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ignore {
    UnsolicitedNeighbor,
    TentativeAddress,
    Filtered,
    NotForUs,
    UnsupportedProtocol,
    UnboundPort,
    UnsolicitedArp,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Receive {
    Dhcp(super::dhcp::Event),
    DuplicateAddress,
    IcmpError,
    ErrorReply {
        reason: Ignore,
        reply: super::icmp::ErrorReply,
    },
    FragmentBuffered(FragmentProgress),
    Tcp,
    Udp,
    EchoReply,
    ReplyQueued,
    NeighborLearned,
    RouterAdvertisement,
    Ignored(Ignore),
}
/// Resolving never retains the caller's payload. Retry explicitly at retry_at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendOutcome<A = Ipv4> {
    Queued {
        bytes: usize,
    },
    Resolving {
        next_hop: A,
        retry_at: u64,
        probes_sent: u8,
    },
}
/// Result of synchronously copying a frame into a trusted backend.
/// Accepted means backend ownership, not physical transmission completion.
#[derive(Debug, PartialEq, Eq)]
pub enum TransmitStatus<E> {
    Accepted,
    Backpressured,
    Rejected(E),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DatagramInfo {
    pub source: Endpoint,
    pub bytes: usize,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EchoInfo {
    pub source: Ipv4,
    pub identifier: u16,
    pub sequence: u16,
    pub bytes: usize,
}
#[derive(Clone)]
pub struct Frame {
    pub(crate) bytes: [u8; FRAME_BYTES],
    pub(crate) len: usize,
}
impl Frame {
    pub(crate) fn empty() -> Self {
        Self {
            bytes: [0; FRAME_BYTES],
            len: 0,
        }
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > FRAME_BYTES {
            return Err(Error::MessageTooLarge);
        }
        let mut frame = Self::empty();
        frame.bytes[..bytes.len()].copy_from_slice(bytes);
        frame.len = bytes.len();
        Ok(frame)
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}
#[derive(Debug)]
pub struct Budget {
    remaining: BudgetRemaining,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetRemaining {
    pub receive_bytes: usize,
    pub transmit_bytes: usize,
    pub packets: usize,
}
impl Budget {
    pub fn new(receive_bytes: usize, transmit_bytes: usize, packets: usize) -> Self {
        Self {
            remaining: BudgetRemaining {
                receive_bytes,
                transmit_bytes,
                packets,
            },
        }
    }
    pub fn remaining(&self) -> BudgetRemaining {
        self.remaining
    }
    pub(crate) fn check(&self, receive: bool, bytes: usize) -> Result<(), Error> {
        let left = if receive {
            self.remaining.receive_bytes
        } else {
            self.remaining.transmit_bytes
        };
        if self.remaining.packets == 0 || left < bytes {
            return Err(Error::BudgetExhausted);
        }
        Ok(())
    }
    pub(crate) fn charge(&mut self, receive: bool, bytes: usize) -> Result<(), Error> {
        self.check(receive, bytes)?;
        let left = if receive {
            &mut self.remaining.receive_bytes
        } else {
            &mut self.remaining.transmit_bytes
        };
        *left -= bytes;
        self.remaining.packets -= 1;
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
}
#[derive(Clone, Copy)]
pub(crate) enum DatagramSource {
    Ipv4(Endpoint),
    Ipv6(super::Endpoint6),
}
impl DatagramSource {
    pub fn v4(self) -> Result<Endpoint, Error> {
        match self {
            Self::Ipv4(peer) => Ok(peer),
            Self::Ipv6(_) => Err(Error::AddressFamilyMismatch),
        }
    }
    pub fn v6(self) -> Result<super::Endpoint6, Error> {
        match self {
            Self::Ipv6(peer) => Ok(peer),
            Self::Ipv4(_) => Err(Error::AddressFamilyMismatch),
        }
    }
}
pub(crate) struct Datagram {
    pub source: DatagramSource,
    pub len: usize,
    pub bytes: [u8; UDP_BYTES],
}
pub(crate) struct Echo {
    pub source: Ipv4,
    pub identifier: u16,
    pub sequence: u16,
    pub len: usize,
    pub bytes: [u8; UDP_BYTES],
}
pub(crate) fn copy_payload(payload: &[u8]) -> [u8; UDP_BYTES] {
    let mut bytes = [0; UDP_BYTES];
    bytes[..payload.len()].copy_from_slice(payload);
    bytes
}
pub(crate) fn output_ip(
    config: InterfaceConfig,
    destination: Ipv4,
    protocol: u8,
    data: &[u8],
) -> Result<Frame, Error> {
    if data.len() + 20 > config.mtu {
        return Err(Error::MessageTooLarge);
    }
    Ok(wire::ipv4(config.address, destination, protocol, data))
}
