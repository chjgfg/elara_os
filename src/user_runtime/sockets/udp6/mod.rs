//! Explicit connected IPv6 datagram request; no new syscall or handle pool.
use super::word;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketAddress6 {
    pub ipv6: [u8; 16],
    pub port: u16,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Udp6Open {
    pub local_port: u16,
    pub peer: SocketAddress6,
    pub read: bool,
    pub write: bool,
}
/// Called only after the original 64-byte request validates ports and rights.
pub(super) fn request(header: &[u8; 64]) -> Udp6Open {
    let mut ipv6 = [0; 16];
    ipv6[..8].copy_from_slice(&word(header, 2).to_be_bytes());
    ipv6[8..].copy_from_slice(&word(header, 3).to_be_bytes());
    Udp6Open {
        local_port: word(header, 1) as u16,
        peer: SocketAddress6 {
            ipv6,
            port: word(header, 6) as u16,
        },
        read: word(header, 4) & 1 != 0,
        write: word(header, 4) & 2 != 0,
    }
}
