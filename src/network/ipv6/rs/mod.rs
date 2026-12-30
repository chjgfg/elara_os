//! Caller-driven solicitation of routers on the existing static address.
//! No worker, entropy source, address assignment or additional packet queue.
use super::{wire, Ipv6};
use crate::network::{Frame, Mac};

pub const RS_INTERVAL_MS: u64 = 4000;
pub const RS_ATTEMPTS: u8 = 3;
pub const MAX_RS_INTERVAL_MS: u64 = 3_600_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Retry {
    Bounded,
    Resilient { previous_ms: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Poll6 {
    NeedsSample,
    Progress(RouterSolicitation6),
}

/// Scale one uniform word into inclusive millisecond bins, without exposing
/// the word to observers. Timer jitter only, never a source of new entropy.
pub(crate) fn scale(word: u64, max: u64) -> u64 {
    ((u128::from(word) * (u128::from(max) + 1)) >> 64) as u64
}

/// RFC 7559 §2 / RFC 3315 §14. The first interval is IRT ±10%; later
/// intervals are twice the *previous randomized* interval ±10% of that
/// previous value. Reapply jitter around MRT when the result exceeds it.
pub(crate) fn interval(previous_ms: u64, word: u64) -> u64 {
    let jitter = |base: u64, spread: u64| base - spread + scale(word, 2 * spread);
    let ms = if previous_ms == 0 {
        jitter(RS_INTERVAL_MS, RS_INTERVAL_MS / 10)
    } else {
        jitter(2 * previous_ms, previous_ms / 10)
    };
    if ms > MAX_RS_INTERVAL_MS {
        jitter(MAX_RS_INTERVAL_MS, MAX_RS_INTERVAL_MS / 10)
    } else {
        ms
    }
}
pub const ALL_ROUTERS: Ipv6 = Ipv6([0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouterSolicitation6 {
    Disabled,
    AwaitingAddress,
    StaticGateway,
    Ready {
        accepted: u8,
    },
    Queued {
        accepted: u8,
    },
    /// An untimed handoff has no fresh clock. The next explicit poll anchors
    /// the conservative interval; queue time can never shorten that interval.
    Submitted {
        accepted: u8,
    },
    Waiting {
        accepted: u8,
        retry_at: u64,
    },
    Exhausted {
        accepted: u8,
    },
    RouterReceived {
        accepted: u8,
    },
    ClockExhausted {
        accepted: u8,
    },
}
impl RouterSolicitation6 {
    pub(crate) fn accepted(self) -> u8 {
        match self {
            Self::Ready { accepted }
            | Self::Queued { accepted }
            | Self::Submitted { accepted }
            | Self::Waiting { accepted, .. }
            | Self::Exhausted { accepted }
            | Self::RouterReceived { accepted }
            | Self::ClockExhausted { accepted } => accepted,
            Self::Disabled | Self::AwaitingAddress | Self::StaticGateway => 0,
        }
    }
}

pub(crate) fn packet(source: Ipv6, mac: Mac) -> Frame {
    let mut frame = Frame::empty();
    frame.len = 56;
    frame.bytes[0] = 0x60;
    frame.bytes[4..6].copy_from_slice(&16u16.to_be_bytes());
    frame.bytes[6] = 58;
    frame.bytes[7] = 255;
    frame.bytes[8..24].copy_from_slice(&source.0);
    frame.bytes[24..40].copy_from_slice(&ALL_ROUTERS.0);
    frame.bytes[40] = 133;
    frame.bytes[48] = 1;
    frame.bytes[49] = 1;
    frame.bytes[50..56].copy_from_slice(&mac.0);
    let checksum = wire::transport_checksum(source, ALL_ROUTERS, 58, &frame.bytes[40..56]);
    frame.bytes[42..44].copy_from_slice(&checksum.to_be_bytes());
    frame
}
