//! Caller-driven solicitation of routers on the existing static address.
//! No worker, entropy source, address assignment or additional packet queue.
use super::{wire, Ipv6};
use crate::network::{Frame, Mac};

pub const RS_INTERVAL_MS: u64 = 4000;
pub const RS_ATTEMPTS: u8 = 3;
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
