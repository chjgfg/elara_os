//! Full-address Echo6 request on the existing syscall49 capability boundary.
use super::word;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Echo6Open {
    pub peer: [u8; 16],
    pub read: bool,
    pub write: bool,
}

/// Called only after op0 validates the no-port tuple, rights, and reserved words.
pub(super) fn request(header: &[u8; 64]) -> Echo6Open {
    let mut peer = [0; 16];
    peer[..8].copy_from_slice(&word(header, 2).to_be_bytes());
    peer[8..].copy_from_slice(&word(header, 3).to_be_bytes());
    Echo6Open {
        peer,
        read: word(header, 4) & 1 != 0,
        write: word(header, 4) & 2 != 0,
    }
}

#[cfg(test)]
mod tests;
