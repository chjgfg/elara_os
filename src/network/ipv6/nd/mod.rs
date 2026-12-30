//! Bounded static-address Ethernet ND subset (RFC 4861/4862).
//! No RA, NUD, SLAAC, MLD, proxying, extensions, or implicit host setup.
use super::{wire, Ipv6};
use crate::network::{Error, Frame, Mac, PacketError};
pub const DAD_WAIT_MS: u64 = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6Config {
    pub(crate) address: Ipv6,
    pub(crate) prefix: u8,
    pub(crate) gateway: Option<Ipv6>,
}
impl Ipv6Config {
    pub fn new(address: Ipv6, prefix: u8, gateway: Option<Ipv6>) -> Result<Self, Error> {
        if !address.unicast() || prefix > 128 {
            return Err(Error::InvalidConfig);
        }
        let config = Self {
            address,
            prefix,
            gateway,
        };
        if gateway.is_some_and(|g| !g.unicast() || g == address || !config.on_link(g)) {
            return Err(Error::InvalidRoute);
        }
        Ok(config)
    }
    pub fn address(self) -> Ipv6 {
        self.address
    }
    pub fn prefix(self) -> u8 {
        self.prefix
    }
    pub fn gateway(self) -> Option<Ipv6> {
        self.gateway
    }
    pub(crate) fn on_link(self, address: Ipv6) -> bool {
        address.link_local()
            || (self.address.bits() ^ address.bits()) & Ipv6::mask(self.prefix) == 0
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressState6 {
    ProbeNeeded {
        not_before: u64,
    },
    ProbeQueued,
    /// Accepted by the backend; next explicit poll anchors a conservative wait.
    ProbeSubmitted,
    Waiting {
        until: u64,
    },
    Preferred,
    Duplicate,
    ClockExhausted,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DadProgress6 {
    pub address: Ipv6,
    pub state: AddressState6,
}
#[derive(Clone, Copy)]
pub(crate) struct Address6 {
    pub config: Ipv6Config,
    pub state: AddressState6,
}
pub(crate) enum Message {
    Solicitation {
        target: Ipv6,
        source_mac: Option<Mac>,
    },
    Advertisement {
        target: Ipv6,
        target_mac: Option<Mac>,
        solicited: bool,
        override_mac: bool,
        router: bool,
    },
}
/// Validate before touching DAD or the shared neighbor cache. Unknown options
/// are skipped; lengths and total count remain bounded by the 1500-byte MTU.
pub(crate) fn parse(ip: &wire::Packet<'_>, source_mac: Mac) -> Result<Message, PacketError> {
    let data = ip.data;
    if ip.protocol != 58 || ip.hop_limit != 255 || data.len() < 24 || data[1] != 0 {
        return Err(PacketError::Icmp);
    }
    if wire::transport_checksum(ip.source, ip.destination, 58, data) != 0 {
        return Err(PacketError::Checksum);
    }
    let target = Ipv6(data[8..24].try_into().expect("ND target"));
    if !target.unicast() || !source_mac.unicast() {
        return Err(PacketError::Source);
    }
    let option_type = match data[0] {
        135 => 1,
        136 => 2,
        _ => return Err(PacketError::Icmp),
    };
    let mut option = None;
    let mut cursor = 24;
    while cursor < data.len() {
        if data.len() - cursor < 2 {
            return Err(PacketError::Options);
        }
        let size = usize::from(data[cursor + 1]) * 8;
        if size == 0 || size > data.len() - cursor {
            return Err(PacketError::Options);
        }
        if data[cursor] == option_type {
            if size != 8 || option.is_some() {
                return Err(PacketError::Options);
            }
            let mac = Mac(data[cursor + 2..cursor + 8].try_into().expect("ND MAC"));
            if !mac.unicast() || mac != source_mac {
                return Err(PacketError::Source);
            }
            option = Some(mac);
        }
        cursor += size;
    }
    if data[0] == 135 {
        if ip.source == Ipv6::UNSPECIFIED {
            if ip.destination != target.solicited_node() || option.is_some() {
                return Err(PacketError::Source);
            }
        } else if !ip.source.unicast() {
            return Err(PacketError::Source);
        }
        Ok(Message::Solicitation {
            target,
            source_mac: option,
        })
    } else {
        let solicited = data[4] & 0x40 != 0;
        if !ip.source.unicast() || (ip.destination.0[0] == 0xff && solicited) {
            return Err(PacketError::Source);
        }
        Ok(Message::Advertisement {
            target,
            target_mac: option,
            solicited,
            override_mac: data[4] & 0x20 != 0,
            router: data[4] & 0x80 != 0,
        })
    }
}
pub(crate) fn solicitation(source: Ipv6, target: Ipv6, mac: Mac) -> Frame {
    let mut packet = message(
        source,
        target.solicited_node(),
        target,
        135,
        0,
        if source == Ipv6::UNSPECIFIED {
            None
        } else {
            Some((1, mac))
        },
    );
    finish(&mut packet);
    packet
}
pub(crate) fn advertisement(source: Ipv6, destination: Ipv6, mac: Mac, solicited: bool) -> Frame {
    let mut packet = message(
        source,
        destination,
        source,
        136,
        if solicited { 0x60 } else { 0x20 },
        Some((2, mac)),
    );
    finish(&mut packet);
    packet
}
pub(crate) fn unicast_solicitation(source: Ipv6, target: Ipv6, mac: Mac) -> Frame {
    let mut packet = message(source, target, target, 135, 0, Some((1, mac)));
    finish(&mut packet);
    packet
}
fn message(
    source: Ipv6,
    destination: Ipv6,
    target: Ipv6,
    kind: u8,
    flags: u8,
    mac: Option<(u8, Mac)>,
) -> Frame {
    let mut packet = Frame::empty();
    packet.len = if mac.is_some() { 72 } else { 64 };
    packet.bytes[0] = 0x60;
    packet.bytes[4..6].copy_from_slice(&((packet.len - 40) as u16).to_be_bytes());
    packet.bytes[6] = 58;
    packet.bytes[7] = 255;
    packet.bytes[8..24].copy_from_slice(&source.0);
    packet.bytes[24..40].copy_from_slice(&destination.0);
    packet.bytes[40] = kind;
    packet.bytes[44] = flags;
    packet.bytes[48..64].copy_from_slice(&target.0);
    if let Some((kind, mac)) = mac {
        packet.bytes[64] = kind;
        packet.bytes[65] = 1;
        packet.bytes[66..72].copy_from_slice(&mac.0);
    }
    packet
}
fn finish(packet: &mut Frame) {
    let ip = wire::packet(packet.as_bytes()).expect("constructed ND");
    let checksum = wire::transport_checksum(ip.source, ip.destination, 58, ip.data);
    packet.bytes[42..44].copy_from_slice(&checksum.to_be_bytes());
}
#[cfg(test)]
mod tests;
