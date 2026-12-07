//! Bounded ICMPv4 control messages. Notifications are deliberately unverified:
//! a valid quote is not proof that this stack sent the quoted packet.
use super::{wire, Error, InterfaceId, Ipv4, PacketError};
use core::matches;

pub const ERROR_BURST: u8 = 4;
pub const ERROR_REFILL_MS: u64 = 250;
pub const QUOTE_BYTES: usize = 28;
pub const DEFERRED_ERRORS: usize = 4;
pub const ERROR_DEADLINE_MS: u64 = 5000;
pub const ERROR_BACKOFF_MS: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeferredErrorId {
    pub(super) instance: u64,
    pub(super) slot: usize,
    pub(super) generation: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorWait {
    Neighbor { next_hop: Ipv4, probes_sent: u8 },
    TransmitQueue,
    NeighborTable,
    RateLimit,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorRevocation {
    Ipv4Reconfigured,
    PolicyChanged,
    LinkDown,
    InterfaceRemoved,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeferredErrorCompletion {
    /// Ownership transferred to the original TX FIFO, not physical completion.
    Queued {
        bytes: usize,
    },
    Expired,
    Cancelled,
    Revoked(ErrorRevocation),
    Suppressed(ErrorSuppression),
    Failed(Error),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeferredErrorStatus {
    Pending {
        reason: ErrorWait,
        retry_at: u64,
        expires_at: u64,
    },
    Complete(DeferredErrorCompletion),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeferredErrorEntry {
    Vacant,
    Occupied {
        id: DeferredErrorId,
        interface: InterfaceId,
        status: DeferredErrorStatus,
    },
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ErrorPollReport {
    pub attempted: usize,
    pub expired: usize,
    pub completed: usize,
}
#[derive(Clone, Copy)]
pub(super) struct PendingError {
    pub interface: InterfaceId,
    pub state: PendingState,
}
#[derive(Clone, Copy)]
pub(super) enum PendingState {
    Owned {
        kind: IcmpErrorKind,
        quote: QuotedPacket,
        reason: ErrorWait,
        retry_at: u64,
        expires_at: u64,
    },
    Complete(DeferredErrorCompletion),
}
impl PendingError {
    pub fn status(self) -> DeferredErrorStatus {
        match self.state {
            PendingState::Owned {
                reason,
                retry_at,
                expires_at,
                ..
            } => DeferredErrorStatus::Pending {
                reason,
                retry_at,
                expires_at,
            },
            PendingState::Complete(result) => DeferredErrorStatus::Complete(result),
        }
    }
}
#[derive(Clone, Copy)]
pub(super) enum Attempt {
    Queued {
        bytes: usize,
    },
    Resolving {
        next_hop: Ipv4,
        retry_at: u64,
        probes_sent: u8,
    },
    Suppressed(ErrorSuppression),
    RateLimited {
        retry_after_ms: u64,
    },
    Failed(Error),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IcmpErrorKind {
    DestinationUnreachable { code: u8, next_hop_mtu: u16 },
    TimeExceeded { reassembly: bool },
    ParameterProblem { code: u8, pointer: u8 },
}
impl IcmpErrorKind {
    pub(crate) fn fields(self) -> (u8, u8, [u8; 4]) {
        match self {
            Self::DestinationUnreachable { code, next_hop_mtu } => {
                let mtu = next_hop_mtu.to_be_bytes();
                (3, code, [0, 0, mtu[0], mtu[1]])
            }
            Self::TimeExceeded { reassembly } => (11, u8::from(reassembly), [0; 4]),
            Self::ParameterProblem { code, pointer } => (12, code, [pointer, 0, 0, 0]),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotedPacket {
    bytes: [u8; QUOTE_BYTES],
}
impl QuotedPacket {
    pub fn as_bytes(&self) -> &[u8; QUOTE_BYTES] {
        &self.bytes
    }
    pub fn source(&self) -> Ipv4 {
        Ipv4(self.bytes[12..16].try_into().expect("IPv4"))
    }
    pub fn destination(&self) -> Ipv4 {
        Ipv4(self.bytes[16..20].try_into().expect("IPv4"))
    }
    pub fn protocol(&self) -> u8 {
        self.bytes[9]
    }
    pub fn identification(&self) -> u16 {
        wire::word(&self.bytes, 4)
    }
    pub fn transport_prefix(&self) -> &[u8] {
        &self.bytes[20..]
    }
    pub(crate) fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes[..QUOTE_BYTES].try_into().expect("checked quote"),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnverifiedIcmpError {
    pub reporter: Ipv4,
    pub kind: IcmpErrorKind,
    pub quote: QuotedPacket,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorSuppression {
    NoFirstFragment,
    PoisonedAssembly,
    NonInitialFragment,
    IcmpError,
    InvalidAddress,
    ShortQuote,
}
/// Deferred transfers the original quote into bounded caller-polled ownership.
/// RateLimited/Failed retain no payload; failures never overwrite existing TX.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorReply {
    Queued {
        bytes: usize,
    },
    Deferred {
        id: DeferredErrorId,
        retry_at: u64,
        expires_at: u64,
    },
    Suppressed(ErrorSuppression),
    RateLimited {
        retry_after_ms: u64,
    },
    Failed(Error),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FragmentExpiry {
    Idle,
    Removed {
        interface: InterfaceId,
        reply: ErrorReply,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpiryReport {
    pub expired: usize,
    pub entries: [FragmentExpiry; super::REASSEMBLIES],
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IcmpStats {
    pub error_attempts: u64,
    pub queued: u64,
    pub deferred: u64,
    pub retry_attempts: u64,
    pub deferred_queued: u64,
    pub deferred_expired: u64,
    pub deferred_cancelled: u64,
    pub deferred_revoked: u64,
    pub deferred_failed: u64,
    pub suppressed: u64,
    pub rate_limited: u64,
    pub failed: u64,
    pub notifications: u64,
    pub notification_overflow: u64,
    pub notifications_revoked: u64,
}
impl IcmpStats {
    pub(crate) fn record(&mut self, reply: ErrorReply) {
        self.error_attempts = self.error_attempts.saturating_add(1);
        let counter = match reply {
            ErrorReply::Queued { .. } => &mut self.queued,
            ErrorReply::Deferred { .. } => &mut self.deferred,
            ErrorReply::Suppressed(_) => &mut self.suppressed,
            ErrorReply::RateLimited { .. } => &mut self.rate_limited,
            ErrorReply::Failed(_) => &mut self.failed,
        };
        *counter = counter.saturating_add(1);
    }
}
pub(super) struct Limiter {
    updated: u64,
    tokens: u8,
}
impl Limiter {
    pub fn new() -> Self {
        Self {
            updated: 0,
            tokens: ERROR_BURST,
        }
    }
    pub fn admit(&mut self, now: u64) -> Result<(), u64> {
        let elapsed = now - self.updated;
        let refills = elapsed / ERROR_REFILL_MS;
        self.tokens = (u64::from(self.tokens) + refills).min(u64::from(ERROR_BURST)) as u8;
        self.updated += refills * ERROR_REFILL_MS;
        if self.tokens == 0 {
            return Err(ERROR_REFILL_MS - (now - self.updated));
        }
        self.tokens -= 1;
        Ok(())
    }
}
pub(super) fn is_error(kind: u8) -> bool {
    matches!(kind, 3 | 4 | 5 | 11 | 12)
}
pub(super) fn suppression(bytes: &[u8]) -> Result<(), ErrorSuppression> {
    if bytes.len() < QUOTE_BYTES {
        return Err(ErrorSuppression::ShortQuote);
    }
    if wire::word(bytes, 6) & 0x1fff != 0 {
        return Err(ErrorSuppression::NonInitialFragment);
    }
    if bytes[9] == 1 && is_error(bytes[20]) {
        return Err(ErrorSuppression::IcmpError);
    }
    let source = Ipv4(bytes[12..16].try_into().expect("IPv4"));
    let destination = Ipv4(bytes[16..20].try_into().expect("IPv4"));
    if !source.unicast() || !destination.unicast() {
        return Err(ErrorSuppression::InvalidAddress);
    }
    Ok(())
}
pub(super) fn packet(kind: IcmpErrorKind, quote: &[u8]) -> super::Frame {
    let mut result = super::Frame::empty();
    result.len = 8 + QUOTE_BYTES;
    let (kind, code, rest) = kind.fields();
    result.bytes[0] = kind;
    result.bytes[1] = code;
    result.bytes[4..8].copy_from_slice(&rest);
    result.bytes[8..result.len].copy_from_slice(&quote[..QUOTE_BYTES]);
    let checksum = wire::checksum(result.as_bytes());
    result.bytes[2..4].copy_from_slice(&checksum.to_be_bytes());
    result
}
/// Outer ICMP checksum has already been checked by the common receive gate.
pub(super) fn decode(ip: &wire::Ip<'_>, local: Ipv4) -> Result<UnverifiedIcmpError, PacketError> {
    let bytes = ip.data;
    if bytes.len() < 8 + QUOTE_BYTES {
        return Err(PacketError::Truncated);
    }
    let kind = match (bytes[0], bytes[1]) {
        (3, code @ 0..=15) => IcmpErrorKind::DestinationUnreachable {
            code,
            next_hop_mtu: if code == 4 { wire::word(bytes, 6) } else { 0 },
        },
        (11, code @ 0..=1) => IcmpErrorKind::TimeExceeded {
            reassembly: code == 1,
        },
        (12, code @ 0..=2) => IcmpErrorKind::ParameterProblem {
            code,
            pointer: bytes[4],
        },
        _ => return Err(PacketError::Icmp),
    };
    let quoted = &bytes[8..];
    // This is a truncated quote, not a complete IP datagram. TTL may already
    // be zero. Never ask the complete-packet parser to accept truncation.
    if quoted[0] != 0x45
        || wire::word(quoted, 2) < QUOTE_BYTES as u16
        || wire::checksum(&quoted[..20]) != 0
        || wire::word(quoted, 6) & 0x9fff != 0
    {
        return Err(PacketError::Icmp);
    }
    let quote = QuotedPacket::from_bytes(quoted);
    if quote.source() != local
        || !quote.destination().unicast()
        || (quote.protocol() == 1 && is_error(quoted[20]))
    {
        return Err(PacketError::Icmp);
    }
    Ok(UnverifiedIcmpError {
        reporter: ip.source,
        kind,
        quote,
    })
}
