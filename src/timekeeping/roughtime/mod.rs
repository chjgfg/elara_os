//! Bounded IETF Roughtime draft-08/draft-11 verification. No RTC, TLS, I/O,
//! allocator or implicit authority. Callers own entropy, peer policy and timing.
#![no_std]
#![forbid(unsafe_code)]

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha512};

pub const REQUEST_BYTES: usize = 1024;
pub const MAX_RESPONSE_BYTES: usize = 4096;
pub const DRAFT08: u32 = 0x8000_0008;
pub const DRAFT11: u32 = 0x8000_000b;
const CERT_CONTEXT: &[u8] = b"RoughTime v1 delegation signature--\0";
const RESPONSE_CONTEXT: &[u8] = b"RoughTime v1 response signature\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Malformed,
    UnsupportedVersion,
    InvalidKey,
    InvalidSignature,
    NonceMismatch,
    InvalidProof,
    DelegationRange,
    Uncertain,
    Overflow,
    InvalidPolicy,
}

/// These bounds supplement signature verification; server signatures alone
/// cannot bound network delay, local oscillator drift or a dishonest server.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub max_radius_seconds: u32,
    pub max_round_trip_ns: u64,
}

/// Constructible only after both signatures and the complete nonce proof pass.
/// This is evidence from the pinned server, not a claim of independent consensus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verified {
    midpoint: u64,
    radius: u32,
    round_trip_ns: u64,
    version: u32,
    provenance: [u8; 32],
}
impl Verified {
    pub const fn midpoint_seconds(&self) -> u64 {
        self.midpoint
    }
    pub const fn version(&self) -> u32 {
        self.version
    }
    pub const fn provenance(&self) -> [u8; 32] {
        self.provenance
    }
    /// At receive time, signed midpoint +/- radius plus the entire round trip.
    /// No assumption of symmetric delay; callers add local quantization/drift.
    pub fn uncertainty_ns(&self) -> Result<u64, Error> {
        u64::from(self.radius)
            .checked_mul(1_000_000_000)
            .and_then(|n| n.checked_add(self.round_trip_ns))
            .ok_or(Error::Overflow)
    }
}

fn hash(parts: &[&[u8]]) -> [u8; 64] {
    let mut state = Sha512::new();
    for part in parts {
        state.update(part);
    }
    state.finalize().into()
}
fn word(bytes: &[u8]) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        bytes.try_into().map_err(|_| Error::Malformed)?,
    ))
}
fn wide(bytes: &[u8]) -> Result<u64, Error> {
    Ok(u64::from_le_bytes(
        bytes.try_into().map_err(|_| Error::Malformed)?,
    ))
}
fn tag(name: &[u8; 4]) -> u32 {
    u32::from_le_bytes(*name)
}

/// Header validated once; every returned value remains borrowed from the packet.
struct Message<'a> {
    bytes: &'a [u8],
    count: usize,
    payload: usize,
}
impl<'a> Message<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() < 8 || bytes.len() > MAX_RESPONSE_BYTES || !bytes.len().is_multiple_of(4) {
            return Err(Error::Malformed);
        }
        let count = word(&bytes[..4])? as usize;
        if count == 0 || count > 32 || count * 8 > bytes.len() {
            return Err(Error::Malformed);
        }
        let payload = count * 8;
        let mut previous_tag = None;
        let mut previous_offset = 0;
        for i in 0..count {
            let at = 4 * count + 4 * i;
            let current = word(&bytes[at..at + 4])?;
            if previous_tag.is_some_and(|last| last >= current) {
                return Err(Error::Malformed);
            }
            previous_tag = Some(current);
            let end = if i + 1 == count {
                bytes.len() - payload
            } else {
                word(&bytes[4 + i * 4..8 + i * 4])? as usize
            };
            if !end.is_multiple_of(4) || end < previous_offset || end > bytes.len() - payload {
                return Err(Error::Malformed);
            }
            previous_offset = end;
        }
        Ok(Self {
            bytes,
            count,
            payload,
        })
    }
    fn get(&self, name: &[u8; 4]) -> Result<&'a [u8], Error> {
        for i in 0..self.count {
            let at = 4 * self.count + 4 * i;
            if word(&self.bytes[at..at + 4])? != tag(name) {
                continue;
            }
            let begin = if i == 0 {
                0
            } else {
                word(&self.bytes[4 * i..4 * i + 4])? as usize
            };
            let end = if i + 1 == self.count {
                self.bytes.len() - self.payload
            } else {
                word(&self.bytes[4 * i + 4..4 * i + 8])? as usize
            };
            return Ok(&self.bytes[self.payload + begin..self.payload + end]);
        }
        Err(Error::Malformed)
    }
    fn fixed<const N: usize>(&self, name: &[u8; 4]) -> Result<&'a [u8; N], Error> {
        self.get(name)?.try_into().map_err(|_| Error::Malformed)
    }
}

/// Fresh 32-byte nonce must come from the approved entropy service. An all-zero
/// nonce is rejected, but this function cannot certify caller entropy quality.
pub fn request(key: &[u8; 32], nonce: &[u8; 32]) -> Result<[u8; REQUEST_BYTES], Error> {
    if *nonce == [0; 32] {
        return Err(Error::InvalidPolicy);
    }
    let verifying = VerifyingKey::from_bytes(key).map_err(|_| Error::InvalidKey)?;
    if verifying.is_weak() {
        return Err(Error::InvalidKey);
    }
    let server = hash(&[&[0xff], key]);
    let mut out = [0; REQUEST_BYTES];
    out[..8].copy_from_slice(b"ROUGHTIM");
    out[8..12].copy_from_slice(&1012u32.to_le_bytes());
    // Sorted by numeric little-endian tag: VER, SRV, NONC, ZZZZ.
    let message = &mut out[12..];
    message[..4].copy_from_slice(&4u32.to_le_bytes());
    for (i, offset) in [8u32, 40, 72].iter().enumerate() {
        message[4 + i * 4..8 + i * 4].copy_from_slice(&offset.to_le_bytes());
    }
    for (i, name) in [b"VER\0", b"SRV\0", b"NONC", b"ZZZZ"].iter().enumerate() {
        message[16 + i * 4..20 + i * 4].copy_from_slice(*name);
    }
    message[32..36].copy_from_slice(&DRAFT11.to_le_bytes());
    message[36..40].copy_from_slice(&DRAFT08.to_le_bytes());
    message[40..72].copy_from_slice(&server[..32]);
    message[72..104].copy_from_slice(nonce);
    Ok(out)
}

fn signature(key: &[u8; 32], context: &[u8], message: &[u8], sig: &[u8; 64]) -> Result<(), Error> {
    let key = VerifyingKey::from_bytes(key).map_err(|_| Error::InvalidKey)?;
    // Only the two small signed submessages are permitted; no packet-sized stack copy.
    if message.len() > 256 || context.len() + message.len() > 320 {
        return Err(Error::Malformed);
    }
    let mut signed = [0; 320];
    signed[..context.len()].copy_from_slice(context);
    signed[context.len()..context.len() + message.len()].copy_from_slice(message);
    key.verify_strict(
        &signed[..context.len() + message.len()],
        &Signature::from_bytes(sig),
    )
    .map_err(|_| Error::InvalidSignature)
}

pub fn verify(
    key: &[u8; 32],
    nonce: &[u8; 32],
    packet: &[u8],
    round_trip_ns: u64,
    policy: Policy,
) -> Result<Verified, Error> {
    if policy.max_round_trip_ns == 0 || policy.max_radius_seconds > 60 || *nonce == [0; 32] {
        return Err(Error::InvalidPolicy);
    }
    if round_trip_ns > policy.max_round_trip_ns {
        return Err(Error::Uncertain);
    }
    if packet.len() < 12
        || packet.len() > MAX_RESPONSE_BYTES
        || &packet[..8] != b"ROUGHTIM"
        || word(&packet[8..12])? as usize != packet.len() - 12
    {
        return Err(Error::Malformed);
    }
    let reply = Message::parse(&packet[12..])?;
    let version = word(reply.get(b"VER\0")?)?;
    if version != DRAFT08 && version != DRAFT11 {
        return Err(Error::UnsupportedVersion);
    }
    if reply.fixed::<32>(b"NONC")? != nonce {
        return Err(Error::NonceMismatch);
    }
    let cert = Message::parse(reply.get(b"CERT")?)?;
    let delegation_bytes = cert.get(b"DELE")?;
    signature(key, CERT_CONTEXT, delegation_bytes, cert.fixed(b"SIG\0")?)?;
    let delegation = Message::parse(delegation_bytes)?;
    let min = wide(delegation.get(b"MINT")?)?;
    let max = wide(delegation.get(b"MAXT")?)?;
    let response_bytes = reply.get(b"SREP")?;
    signature(
        delegation.fixed(b"PUBK")?,
        RESPONSE_CONTEXT,
        response_bytes,
        reply.fixed(b"SIG\0")?,
    )?;
    let response = Message::parse(response_bytes)?;
    let midpoint = wide(response.get(b"MIDP")?)?;
    let radius = word(response.get(b"RADI")?)?;
    let low = midpoint
        .checked_sub(u64::from(radius))
        .ok_or(Error::DelegationRange)?;
    let high = midpoint
        .checked_add(u64::from(radius))
        .ok_or(Error::DelegationRange)?;
    if min > max || low < min || high > max || high > 253_402_300_799 {
        return Err(Error::DelegationRange);
    }
    if radius > policy.max_radius_seconds {
        return Err(Error::Uncertain);
    }
    let mut index = word(reply.get(b"INDX")?)?;
    let path = reply.get(b"PATH")?;
    if !path.len().is_multiple_of(32) || path.len() > 32 * 32 {
        return Err(Error::InvalidProof);
    }
    let leaf = hash(&[&[0], nonce]);
    let mut root: [u8; 32] = leaf[..32].try_into().map_err(|_| Error::InvalidProof)?;
    for sibling in path.chunks_exact(32) {
        let value = if index & 1 == 0 {
            hash(&[&[1], &root, sibling])
        } else {
            hash(&[&[1], sibling, &root])
        };
        root.copy_from_slice(&value[..32]);
        index >>= 1;
    }
    if index != 0 || response.fixed::<32>(b"ROOT")? != &root {
        return Err(Error::InvalidProof);
    }
    let digest = hash(&[key, packet]);
    Ok(Verified {
        midpoint,
        radius,
        round_trip_ns,
        version,
        provenance: digest[..32].try_into().map_err(|_| Error::Overflow)?,
    })
}

#[cfg(test)]
extern crate std;
#[cfg(test)]
mod tests;
