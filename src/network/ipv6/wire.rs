//! RFC 8200 base header and RFC 8200 section 8.1 UDP pseudo-header.
//! Extension headers (including atomic fragments) and jumbograms are rejected.
//! Extension bytes cannot become transport ports.
use super::{Endpoint6, Ipv6, UDP6_BYTES};
use crate::network::{wire, Error, Frame, PacketError, MTU};
use core::matches;
pub(crate) struct Packet<'a> {
    pub source: Ipv6,
    pub destination: Ipv6,
    pub protocol: u8,
    pub hop_limit: u8,
    pub data: &'a [u8],
}
pub(crate) fn packet(bytes: &[u8]) -> Result<Packet<'_>, PacketError> {
    if bytes.len() < 40 {
        return Err(PacketError::Truncated);
    }
    if bytes[0] >> 4 != 6 {
        return Err(PacketError::Ipv6);
    }
    let length = 40 + wire::word(bytes, 4) as usize;
    if length > bytes.len() {
        return Err(PacketError::Truncated);
    }
    if length > MTU {
        return Err(PacketError::Oversize);
    }
    // This milestone does not walk extension chains. Reject before filtering
    // or delivery, rather than silently matching extension bytes as UDP ports.
    if matches!(
        bytes[6],
        0 | 43 | 44 | 50 | 51 | 60 | 135 | 139 | 140 | 253 | 254
    ) {
        return Err(PacketError::ExtensionHeader);
    }
    Ok(Packet {
        source: Ipv6(bytes[8..24].try_into().expect("IPv6 source")),
        destination: Ipv6(bytes[24..40].try_into().expect("IPv6 destination")),
        protocol: bytes[6],
        hop_limit: bytes[7],
        // Hop Limit zero is valid for local delivery (RFC 8200 section 3).
        data: &bytes[40..length],
    })
}
fn sum(bytes: &[u8]) -> u32 {
    let mut total = 0;
    let mut pairs = bytes.chunks_exact(2);
    for pair in &mut pairs {
        total += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    if let [last] = pairs.remainder() {
        total += (*last as u32) << 8;
    }
    total
}
fn checksum(source: Ipv6, destination: Ipv6, bytes: &[u8]) -> u16 {
    transport_checksum(source, destination, 17, bytes)
}
pub(crate) fn transport_checksum(
    source: Ipv6,
    destination: Ipv6,
    protocol: u8,
    bytes: &[u8],
) -> u16 {
    let mut total = sum(&source.0)
        + sum(&destination.0)
        + sum(&(bytes.len() as u32).to_be_bytes())
        + u32::from(protocol)
        + sum(bytes);
    while total > 65535 {
        total = (total & 65535) + (total >> 16);
    }
    !(total as u16)
}
pub(crate) fn tcp(ip: &Packet<'_>) -> Result<(u16, u16), PacketError> {
    use smoltcp::wire::TcpPacket;
    if ip.protocol != 6 {
        return Err(PacketError::Tcp);
    }
    let packet = TcpPacket::new_checked(ip.data).map_err(|_| PacketError::Tcp)?;
    if packet.src_port() == 0 || packet.dst_port() == 0 {
        return Err(PacketError::Tcp);
    }
    if transport_checksum(ip.source, ip.destination, 6, ip.data) != 0 {
        return Err(PacketError::Checksum);
    }
    Ok((packet.src_port(), packet.dst_port()))
}
pub(crate) fn udp<'a>(ip: &Packet<'a>) -> Result<wire::Udp<'a>, PacketError> {
    let bytes = ip.data;
    if bytes.len() < 8 {
        return Err(PacketError::Truncated);
    }
    if ip.protocol != 17
        || wire::word(bytes, 4) as usize != bytes.len()
        || wire::word(bytes, 2) == 0
    {
        return Err(PacketError::Udp);
    }
    if wire::word(bytes, 6) == 0 || checksum(ip.source, ip.destination, bytes) != 0 {
        return Err(PacketError::Checksum);
    }
    Ok(wire::Udp {
        source: wire::word(bytes, 0),
        destination: wire::word(bytes, 2),
        data: &bytes[8..],
    })
}
pub(crate) fn udp_packet(
    source: Endpoint6,
    destination: Endpoint6,
    data: &[u8],
) -> Result<Frame, Error> {
    if data.len() > UDP6_BYTES {
        return Err(Error::MessageTooLarge);
    }
    let mut frame = Frame::empty();
    frame.len = 48 + data.len();
    frame.bytes[0] = 0x60;
    let length = (8 + data.len()) as u16;
    frame.bytes[4..6].copy_from_slice(&length.to_be_bytes());
    frame.bytes[6] = 17;
    frame.bytes[7] = 64;
    frame.bytes[8..24].copy_from_slice(&source.address.0);
    frame.bytes[24..40].copy_from_slice(&destination.address.0);
    frame.bytes[40..42].copy_from_slice(&source.port.to_be_bytes());
    frame.bytes[42..44].copy_from_slice(&destination.port.to_be_bytes());
    frame.bytes[44..46].copy_from_slice(&length.to_be_bytes());
    frame.bytes[48..frame.len].copy_from_slice(data);
    let check = checksum(
        source.address,
        destination.address,
        &frame.bytes[40..frame.len],
    );
    frame.bytes[46..48].copy_from_slice(&if check == 0 { u16::MAX } else { check }.to_be_bytes());
    Ok(frame)
}
