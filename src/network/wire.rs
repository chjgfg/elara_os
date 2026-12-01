use super::types::{Frame, Ipv4, Link, Mac, PacketError};
/// EtherType remains authoritative on Ethernet; loopback carries a raw IP
/// packet. Unknown loopback versions reach the validating IPv4 rejection gate.
pub(crate) enum NetworkPayload<'a> {
    Ipv4(&'a [u8]),
    Ipv6(&'a [u8]),
    Other,
}
pub(crate) fn network_payload(link: Link, bytes: &[u8]) -> Result<NetworkPayload<'_>, PacketError> {
    match link {
        Link::Loopback if bytes.first().is_some_and(|b| b >> 4 == 6) => {
            Ok(NetworkPayload::Ipv6(bytes))
        }
        Link::Loopback => Ok(NetworkPayload::Ipv4(bytes)),
        Link::Ethernet(_) => {
            let frame = ethernet(bytes)?;
            Ok(match frame.protocol {
                0x0800 => NetworkPayload::Ipv4(frame.data),
                0x86dd => NetworkPayload::Ipv6(frame.data),
                _ => NetworkPayload::Other,
            })
        }
    }
}
pub(crate) fn word(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}
fn put(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_be_bytes());
}
fn sum(bytes: &[u8]) -> u32 {
    let mut result = 0;
    let mut chunks = bytes.chunks_exact(2);
    for pair in &mut chunks {
        result += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        result += (*last as u32) << 8;
    }
    result
}
fn fold(mut sum: u32) -> u16 {
    while sum > u16::MAX as u32 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
pub(crate) fn checksum(bytes: &[u8]) -> u16 {
    fold(sum(bytes))
}
pub(crate) fn udp_checksum(source: Ipv4, destination: Ipv4, bytes: &[u8]) -> u16 {
    fold(sum(&source.0) + sum(&destination.0) + 17 + bytes.len() as u32 + sum(bytes))
}
pub(crate) struct Ethernet<'a> {
    pub source: Mac,
    pub destination: Mac,
    pub protocol: u16,
    pub data: &'a [u8],
}
pub(crate) fn ethernet(bytes: &[u8]) -> Result<Ethernet<'_>, PacketError> {
    if bytes.len() < 14 {
        return Err(PacketError::Truncated);
    }
    let destination = Mac(bytes[..6].try_into().expect("MAC length"));
    let source = Mac(bytes[6..12].try_into().expect("MAC length"));
    if !source.unicast() {
        return Err(PacketError::Ethernet);
    }
    Ok(Ethernet {
        source,
        destination,
        protocol: word(bytes, 12),
        data: &bytes[14..],
    })
}
pub(crate) struct Arp {
    pub operation: u16,
    pub sender_mac: Mac,
    pub sender_ip: Ipv4,
    pub target_mac: Mac,
    pub target_ip: Ipv4,
}
pub(crate) fn arp(bytes: &[u8]) -> Result<Arp, PacketError> {
    if bytes.len() < 28 {
        return Err(PacketError::Truncated);
    }
    if word(bytes, 0) != 1
        || word(bytes, 2) != 0x0800
        || bytes[4..6] != [6, 4]
        || ![1, 2].contains(&word(bytes, 6))
    {
        return Err(PacketError::Arp);
    }
    Ok(Arp {
        operation: word(bytes, 6),
        sender_mac: Mac(bytes[8..14].try_into().expect("MAC length")),
        sender_ip: Ipv4(bytes[14..18].try_into().expect("IPv4 length")),
        target_mac: Mac(bytes[18..24].try_into().expect("MAC length")),
        target_ip: Ipv4(bytes[24..28].try_into().expect("IPv4 length")),
    })
}
pub(crate) struct Ip<'a> {
    pub source: Ipv4,
    pub destination: Ipv4,
    pub protocol: u8,
    pub data: &'a [u8],
    pub identification: u16,
    pub offset: usize,
    pub more: bool,
    pub traffic: u8,
}
impl Ip<'_> {
    pub fn fragmented(&self) -> bool {
        self.offset != 0 || self.more
    }
}
pub(crate) fn ip(bytes: &[u8]) -> Result<Ip<'_>, PacketError> {
    let packet = ip_header(bytes)?;
    if packet.fragmented() {
        return Err(PacketError::Fragment);
    }
    Ok(packet)
}
pub(crate) fn ip_header(bytes: &[u8]) -> Result<Ip<'_>, PacketError> {
    if bytes.len() < 20 {
        return Err(PacketError::Truncated);
    }
    let header = ((bytes[0] & 15) as usize) * 4;
    let total = word(bytes, 2) as usize;
    if bytes[0] >> 4 != 4 || header < 20 || total < header || bytes[8] == 0 {
        return Err(PacketError::Ipv4);
    }
    if total > bytes.len() {
        return Err(PacketError::Truncated);
    }
    if header != 20 {
        return Err(PacketError::Options);
    }
    let flags = word(bytes, 6);
    if flags & 0x8000 != 0 {
        return Err(PacketError::Fragment);
    }
    if checksum(&bytes[..header]) != 0 {
        return Err(PacketError::Checksum);
    }
    let offset = (flags as usize & 0x1fff) * 8;
    let more = flags & 0x2000 != 0;
    if (offset != 0 || more)
        && (flags & 0x4000 != 0
            || total == 20
            || (more && !(total - 20).is_multiple_of(8))
            || offset + total - 20 > super::MTU - 20)
    {
        return Err(PacketError::Fragment);
    }
    Ok(Ip {
        source: Ipv4(bytes[12..16].try_into().expect("IPv4 length")),
        destination: Ipv4(bytes[16..20].try_into().expect("IPv4 length")),
        protocol: bytes[9],
        data: &bytes[header..total],
        identification: word(bytes, 4),
        offset,
        more,
        traffic: bytes[1],
    })
}
pub(crate) fn fix_ip_checksum(bytes: &mut [u8]) {
    bytes[10..12].fill(0);
    let check = checksum(&bytes[..20]);
    put(bytes, 10, check);
}
pub(crate) struct Udp<'a> {
    pub source: u16,
    pub destination: u16,
    pub data: &'a [u8],
}
pub(crate) fn tcp(ip: &Ip<'_>) -> Result<(u16, u16), PacketError> {
    use smoltcp::wire::{IpAddress, TcpPacket};
    let packet = TcpPacket::new_checked(ip.data).map_err(|_| PacketError::Tcp)?;
    if packet.src_port() == 0 || packet.dst_port() == 0 {
        return Err(PacketError::Tcp);
    }
    if !packet.verify_checksum(
        &IpAddress::v4(
            ip.source.0[0],
            ip.source.0[1],
            ip.source.0[2],
            ip.source.0[3],
        ),
        &IpAddress::v4(
            ip.destination.0[0],
            ip.destination.0[1],
            ip.destination.0[2],
            ip.destination.0[3],
        ),
    ) {
        return Err(PacketError::Checksum);
    }
    Ok((packet.src_port(), packet.dst_port()))
}
pub(crate) fn udp<'a>(ip: &Ip<'a>) -> Result<Udp<'a>, PacketError> {
    let bytes = ip.data;
    if bytes.len() < 8 {
        return Err(PacketError::Truncated);
    }
    if word(bytes, 4) as usize != bytes.len() || word(bytes, 2) == 0 {
        return Err(PacketError::Udp);
    }
    // IPv4 permits a zero UDP checksum; all generated datagrams carry one.
    if word(bytes, 6) != 0 && udp_checksum(ip.source, ip.destination, bytes) != 0 {
        return Err(PacketError::Checksum);
    }
    Ok(Udp {
        source: word(bytes, 0),
        destination: word(bytes, 2),
        data: &bytes[8..],
    })
}
pub(crate) fn ipv4(source: Ipv4, destination: Ipv4, protocol: u8, data: &[u8]) -> Frame {
    let mut frame = Frame::empty();
    frame.len = 20 + data.len();
    let bytes = &mut frame.bytes;
    bytes[0] = 0x45;
    put(bytes, 2, frame.len as u16);
    put(bytes, 6, 0x4000);
    bytes[8] = 64;
    bytes[9] = protocol;
    bytes[12..16].copy_from_slice(&source.0);
    bytes[16..20].copy_from_slice(&destination.0);
    let check = checksum(&bytes[..20]);
    put(bytes, 10, check);
    bytes[20..frame.len].copy_from_slice(data);
    frame
}
pub(crate) fn udp_packet(
    source: Ipv4,
    destination: Ipv4,
    source_port: u16,
    destination_port: u16,
    data: &[u8],
) -> Frame {
    let mut frame = Frame::empty();
    frame.len = 8 + data.len();
    put(&mut frame.bytes, 0, source_port);
    put(&mut frame.bytes, 2, destination_port);
    put(&mut frame.bytes, 4, frame.len as u16);
    frame.bytes[8..frame.len].copy_from_slice(data);
    let check = udp_checksum(source, destination, frame.as_bytes());
    put(
        &mut frame.bytes,
        6,
        if check == 0 { u16::MAX } else { check },
    );
    frame
}
pub(crate) fn echo(kind: u8, identifier: u16, sequence: u16, data: &[u8]) -> Frame {
    let mut frame = Frame::empty();
    frame.len = data.len() + 8;
    frame.bytes[0] = kind;
    put(&mut frame.bytes, 4, identifier);
    put(&mut frame.bytes, 6, sequence);
    frame.bytes[8..frame.len].copy_from_slice(data);
    let check = checksum(frame.as_bytes());
    put(&mut frame.bytes, 2, check);
    frame
}
pub(crate) fn wrap_ethernet(mut ip: Frame, source: Mac, destination: Mac) -> Frame {
    ip.bytes.copy_within(..ip.len, 14);
    ip.len += 14;
    ip.bytes[..6].copy_from_slice(&destination.0);
    ip.bytes[6..12].copy_from_slice(&source.0);
    let protocol = if ip.bytes[14] >> 4 == 6 {
        0x86dd
    } else {
        0x0800
    };
    put(&mut ip.bytes, 12, protocol);
    ip.len = ip.len.max(60);
    ip
}
pub(crate) fn arp_packet(
    operation: u16,
    source_mac: Mac,
    source: Ipv4,
    target_mac: Mac,
    target: Ipv4,
) -> Frame {
    // Ethernet minimum payload is padded here; the adapter owns FCS/preamble.
    let mut frame = Frame::empty();
    frame.len = 60;
    let destination = if operation == 1 {
        Mac::BROADCAST
    } else {
        target_mac
    };
    frame.bytes[..6].copy_from_slice(&destination.0);
    frame.bytes[6..12].copy_from_slice(&source_mac.0);
    put(&mut frame.bytes, 12, 0x0806);
    let bytes = &mut frame.bytes[14..42];
    put(bytes, 0, 1);
    put(bytes, 2, 0x0800);
    bytes[4] = 6;
    bytes[5] = 4;
    put(bytes, 6, operation);
    bytes[8..14].copy_from_slice(&source_mac.0);
    bytes[14..18].copy_from_slice(&source.0);
    bytes[18..24].copy_from_slice(&target_mac.0);
    bytes[24..28].copy_from_slice(&target.0);
    frame
}
