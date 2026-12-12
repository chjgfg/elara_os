use super::{Client, Kind, Lease, BROADCAST, CLIENT_PORT, DHCP_BYTES, SERVER_PORT, ZERO};
use crate::network::{wire, Error, Frame, InterfaceConfig, Ipv4, Mac, PacketError};

pub(crate) struct Reply {
    pub message: u8,
    pub address: Ipv4,
    pub server: Ipv4,
    pub prefix: Option<u8>,
    pub router: Option<Ipv4>,
    pub dns: [Option<Ipv4>; 2],
    pub seconds: Option<u32>,
    pub renew: Option<u32>,
    pub rebind: Option<u32>,
}
fn bad<T>() -> Result<T, Error> {
    Err(PacketError::Dhcp.into())
}
fn address(bytes: &[u8]) -> Ipv4 {
    Ipv4(bytes.try_into().expect("checked IPv4 length"))
}
fn number(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes.try_into().expect("checked DHCP u32"))
}
fn usable(ip: Ipv4) -> bool {
    ip.unicast() && ip.0[0] != 127
}
pub(crate) fn reply_ports(bytes: &[u8]) -> bool {
    let Ok(ip) = wire::ip(bytes) else {
        return false;
    };
    if ip.protocol != 17 {
        return false;
    }
    wire::udp(&ip).is_ok_and(|udp| udp.source == SERVER_PORT && udp.destination == CLIENT_PORT)
}
pub(crate) fn parse(bytes: &[u8], mac: Mac, client: Client, current: Ipv4) -> Result<Reply, Error> {
    let ip = wire::ip(bytes)?;
    if ip.protocol != 17 || !usable(ip.source) {
        return bad();
    }
    let udp = wire::udp(&ip)?;
    let b = udp.data;
    if udp.source != SERVER_PORT
        || udp.destination != CLIENT_PORT
        || !(241..=DHCP_BYTES).contains(&b.len())
        || b[..4] != [2, 1, 6, 0]
        || number(&b[4..8]) != client.state.transaction_id
        || b[24..28] != [0; 4]
        || b[28..34] != mac.0
        || b[34..44] != [0; 10]
        || b[236..240] != [99, 130, 83, 99]
    {
        return bad();
    }
    let yiaddr = address(&b[16..20]);
    if ip.destination != BROADCAST
        && !(current.unicast() && ip.destination == current)
        && !(yiaddr.unicast() && ip.destination == yiaddr)
    {
        return bad();
    }
    let mut result = Reply {
        message: 0,
        address: yiaddr,
        server: ZERO,
        prefix: None,
        router: None,
        dns: [None; 2],
        seconds: None,
        renew: None,
        rebind: None,
    };
    let mut seen = [false; 256];
    let mut at = 240;
    let mut end = false;
    while at < b.len() {
        let code = b[at] as usize;
        at += 1;
        if code == 0 {
            continue;
        }
        if code == 255 {
            end = true;
            break;
        }
        let len = *b.get(at).ok_or(PacketError::Dhcp)? as usize;
        at += 1;
        let value = b
            .get(at..at.checked_add(len).ok_or(PacketError::Dhcp)?)
            .ok_or(PacketError::Dhcp)?;
        at += len;
        if seen[code] {
            return bad();
        }
        seen[code] = true;
        match code {
            1 if len == 4 => {
                let mask = number(value);
                let prefix = mask.leading_ones() as u8;
                if mask != Ipv4::mask(prefix) {
                    return bad();
                }
                result.prefix = Some(prefix);
            }
            3 if len == 4 => result.router = Some(address(value)),
            6 if len == 4 || len == 8 => {
                for (slot, v) in result.dns.iter_mut().zip(value.chunks_exact(4)) {
                    *slot = Some(address(v));
                }
            }
            51 if len == 4 => result.seconds = Some(number(value)),
            53 if len == 1 => result.message = value[0],
            54 if len == 4 => result.server = address(value),
            58 if len == 4 => result.renew = Some(number(value)),
            59 if len == 4 => result.rebind = Some(number(value)),
            1 | 3 | 6 | 51 | 53 | 54 | 58 | 59 | 52 => return bad(),
            _ => {}
        }
    }
    if !end
        || b[at..].iter().any(|v| *v != 0)
        || ![2, 5, 6].contains(&result.message)
        || result.server != ip.source
        || !usable(result.server)
        || result.dns.iter().flatten().any(|ip| !usable(*ip))
        || (result.message == 6 && yiaddr != ZERO)
    {
        return bad();
    }
    Ok(result)
}
impl Reply {
    pub fn lease(&self, mac: Mac, mtu: usize, now: u64) -> Result<Lease, Error> {
        let prefix = self.prefix.ok_or(PacketError::Dhcp)?;
        let config = InterfaceConfig::ethernet(mac, self.address, prefix, mtu)
            .map_err(|_| Error::Packet(PacketError::Dhcp))?;
        if self.router.is_some_and(|ip| {
            !config.host(ip)
                || ip == self.address
                || !usable(ip)
                || !self.address.contains(ip, prefix)
        }) {
            return bad();
        }
        let duration = self.seconds.ok_or(PacketError::Dhcp)?;
        // Infinite leases and sub-four-second lifetimes are deliberately unsupported.
        if duration < 4 || duration == u32::MAX {
            return bad();
        }
        let renew = self.renew.unwrap_or(duration / 2);
        let rebind = self.rebind.unwrap_or((u64::from(duration) * 7 / 8) as u32);
        if renew == 0 || renew >= rebind || rebind >= duration {
            return bad();
        }
        let deadline = |seconds| {
            now.checked_add(u64::from(seconds) * 1_000)
                .ok_or(Error::TimeOverflow)
        };
        Ok(Lease {
            address: self.address,
            prefix,
            router: self.router,
            dns: self.dns,
            server: self.server,
            obtained_at: now,
            renew_at: deadline(renew)?,
            rebind_at: deadline(rebind)?,
            expires_at: deadline(duration)?,
        })
    }
}
pub(crate) fn request(client: Client, mac: Mac, kind: Kind) -> Frame {
    let mut bytes = [0u8; 300];
    bytes[..4].copy_from_slice(&[1, 1, 6, 0]);
    bytes[4..8].copy_from_slice(&client.state.transaction_id.to_be_bytes());
    // Always request broadcast replies until bound; renewal is unicast.
    if kind != Kind::Renew {
        bytes[10] = 0x80;
    }
    if let Some(lease) = client.state.lease {
        if kind == Kind::Renew || kind == Kind::Rebind {
            bytes[12..16].copy_from_slice(&lease.address.0);
        }
    }
    bytes[28..34].copy_from_slice(&mac.0);
    bytes[236..240].copy_from_slice(&[99, 130, 83, 99]);
    let message = match kind {
        Kind::Discover => 1,
        Kind::Decline => 4,
        _ => 3,
    };
    bytes[240..243].copy_from_slice(&[53, 1, message]);
    let mut at = 243;
    if kind == Kind::Discover {
        if let Some(preferred) = client.preferred {
            bytes[at..at + 2].copy_from_slice(&[50, 4]);
            bytes[at + 2..at + 6].copy_from_slice(&preferred.0);
            at += 6;
        }
    }
    if kind == Kind::Request || kind == Kind::Decline {
        let (requested, server) = if kind == Kind::Decline {
            let lease = client.state.candidate.expect("DECLINE candidate");
            (lease.address, lease.server)
        } else {
            client.offered.expect("selected offer")
        };
        bytes[at..at + 2].copy_from_slice(&[50, 4]);
        bytes[at + 2..at + 6].copy_from_slice(&requested.0);
        at += 6;
        bytes[at..at + 2].copy_from_slice(&[54, 4]);
        bytes[at + 2..at + 6].copy_from_slice(&server.0);
        at += 6;
    }
    bytes[at..at + 9].copy_from_slice(&[55, 7, 1, 3, 6, 51, 54, 58, 59]);
    at += 9;
    bytes[at..at + 4].copy_from_slice(&[57, 2, 2, 64]);
    at += 4; // 576-byte IP datagram
    bytes[at] = 255;
    let source = if kind == Kind::Renew || kind == Kind::Rebind {
        client.state.lease.expect("bound lease").address
    } else {
        ZERO
    };
    let destination = if kind == Kind::Renew {
        client.state.lease.expect("bound lease").server
    } else {
        BROADCAST
    };
    let udp = wire::udp_packet(source, destination, CLIENT_PORT, SERVER_PORT, &bytes);
    wire::ipv4(source, destination, 17, udp.as_bytes())
}
pub(crate) fn is_control(bytes: &[u8], xid: u32) -> bool {
    let Ok(frame) = wire::ethernet(bytes) else {
        return false;
    };
    if frame.protocol != 0x0800 {
        return false;
    }
    let Ok(ip) = wire::ip(frame.data) else {
        return false;
    };
    if ip.protocol != 17 {
        return false;
    }
    let Ok(udp) = wire::udp(&ip) else {
        return false;
    };
    udp.source == CLIENT_PORT
        && udp.destination == SERVER_PORT
        && udp.data.len() >= 240
        && udp.data[..4] == [1, 1, 6, 0]
        && number(&udp.data[4..8]) == xid
}
