//! Static IPv6 streams reuse syscall 49 and the original stream handle kind.
use super::{udp6, word, SocketAddress6};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tcp6Open {
    pub local_port: u16,
    /// None is one passive stream; shared-listener backlog is a separate API.
    pub peer: Option<SocketAddress6>,
    pub read: bool,
    pub write: bool,
}

/// The parent validates all ports, rights, passive zeros and reserved words.
pub(super) fn request(header: &[u8; 64]) -> Tcp6Open {
    let request = udp6::request(header);
    Tcp6Open {
        local_port: request.local_port,
        peer: (word(header, 0) == 6).then_some(request.peer),
        read: request.read,
        write: request.write,
    }
}
