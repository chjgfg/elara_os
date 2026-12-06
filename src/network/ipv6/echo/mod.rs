//! Bounded ICMPv6 Echo wire format; engine policy and ownership stay separate.
//! The original IPv6 packet parser and pseudo-header checksum remain shared.
use super::{wire, Ipv6};
use crate::network::{Error, Frame, PacketError, MTU};

pub(crate) const PAYLOAD_BYTES: usize = MTU - 40 - 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Request,
    Reply,
}
impl Kind {
    fn wire(self) -> u8 {
        match self {
            Self::Request => 128,
            Self::Reply => 129,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Message<'a> {
    pub kind: Kind,
    pub identifier: u16,
    pub sequence: u16,
    pub data: &'a [u8],
}

pub(crate) fn parse<'a>(ip: &wire::Packet<'a>) -> Result<Message<'a>, PacketError> {
    if ip.protocol != 58 {
        return Err(PacketError::Icmp);
    }
    let data = ip.data;
    if data.len() < 8 {
        return Err(PacketError::Truncated);
    }
    if data.len() > 8 + PAYLOAD_BYTES {
        return Err(PacketError::Oversize);
    }
    if data[1] != 0 {
        return Err(PacketError::Icmp);
    }
    let kind = match data[0] {
        128 => Kind::Request,
        129 => Kind::Reply,
        _ => return Err(PacketError::Icmp),
    };
    if wire::transport_checksum(ip.source, ip.destination, 58, data) != 0 {
        return Err(PacketError::Checksum);
    }
    Ok(Message {
        kind,
        identifier: u16::from_be_bytes([data[4], data[5]]),
        sequence: u16::from_be_bytes([data[6], data[7]]),
        data: &data[8..],
    })
}

pub(crate) fn packet(
    source: Ipv6,
    destination: Ipv6,
    kind: Kind,
    identifier: u16,
    sequence: u16,
    data: &[u8],
) -> Result<Frame, Error> {
    if data.len() > PAYLOAD_BYTES {
        return Err(Error::MessageTooLarge);
    }
    let mut frame = Frame::empty();
    frame.len = 48 + data.len();
    frame.bytes[0] = 0x60;
    frame.bytes[4..6].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    frame.bytes[6] = 58;
    frame.bytes[7] = 64;
    frame.bytes[8..24].copy_from_slice(&source.0);
    frame.bytes[24..40].copy_from_slice(&destination.0);
    frame.bytes[40] = kind.wire();
    frame.bytes[44..46].copy_from_slice(&identifier.to_be_bytes());
    frame.bytes[46..48].copy_from_slice(&sequence.to_be_bytes());
    frame.bytes[48..frame.len].copy_from_slice(data);
    let checksum = wire::transport_checksum(source, destination, 58, &frame.bytes[40..frame.len]);
    frame.bytes[42..44].copy_from_slice(&checksum.to_be_bytes());
    Ok(frame)
}

#[cfg(test)]
mod tests;
