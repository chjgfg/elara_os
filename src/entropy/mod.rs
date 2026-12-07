//! Bounded seed acquisition. Policy approval is explicit; no PRNG or fallback.
use core::sync::atomic::{AtomicU64, Ordering};

pub const HEADER_BYTES: usize = 48;
pub const PACKET_BYTES: usize = 256;
pub const SEED_BYTES: usize = PACKET_BYTES - HEADER_BYTES;
pub const WORD_ATTEMPTS: usize = 16;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cost {
    pub admission_bytes: u64,
    pub max_word_attempts: u64,
}
pub fn cost(packet_bytes: usize) -> Result<Cost, Error> {
    if packet_bytes <= HEADER_BYTES || packet_bytes > PACKET_BYTES {
        return Err(Error::InvalidLength);
    }
    let attempts = (packet_bytes - HEADER_BYTES).div_ceil(8) as u64 * WORD_ATTEMPTS as u64;
    Ok(Cost {
        admission_bytes: HEADER_BYTES as u64 + attempts * 8,
        max_word_attempts: attempts,
    })
}
const MAGIC: [u8; 4] = *b"ERS1";
const OBJECT_DOMAIN: u64 = 1 << 62;
static IDENTITIES: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidLength,
    Unapproved,
    Retired,
    Unsupported,
    Unavailable,
    Identity,
    Exhausted,
}

/// A source class, not a statistical or remote attestation claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    CpuRdseed = 1,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quality {
    /// Hardware seed material; virtualized delivery remains explicitly marked.
    HardwareSeed = 1,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Descriptor {
    pub source: Source,
    pub quality: Quality,
    pub supported: bool,
    pub virtualized: bool,
}

/// Implementations belong to the trusted kernel. Test sources cannot be selected
/// through the user ABI. A missing word is retried only WORD_ATTEMPTS times.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WordResult {
    Ready([u8; 8]),
    Retry,
}
pub trait Provider {
    fn descriptor(&self) -> Descriptor;
    fn try_word(&mut self) -> Result<WordResult, Error>;
}

/// The platform chooses this policy explicitly. CPUID alone never approves it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Approval {
    TrustCpuRdseed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub instance: u64,
    pub generation: u64,
    pub object: u64,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub attempts: u64,
    pub words: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Unapproved,
    Approved,
    Retired,
}

pub struct Service<P> {
    provider: P,
    identity: Identity,
    descriptor: Descriptor,
    state: State,
    stats: Stats,
}
fn allocate_identity(identities: &AtomicU64) -> Result<u64, Error> {
    identities
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            // The tag bit must never be allocated as part of the raw ID.
            // Once exhausted, this counter stays exhausted instead of aliasing.
            if n > 0 && n < OBJECT_DOMAIN {
                Some(n + 1)
            } else {
                None
            }
        })
        .map_err(|_| Error::Exhausted)
}
fn unique() -> Result<u64, Error> {
    allocate_identity(&IDENTITIES)
}
impl<P: Provider> Service<P> {
    pub fn new(provider: P) -> Result<Self, Error> {
        let instance = unique()?;
        let object = unique()? | OBJECT_DOMAIN;
        let descriptor = provider.descriptor();
        Ok(Self {
            provider,
            identity: Identity {
                instance,
                generation: 1,
                object,
            },
            descriptor,
            state: State::Unapproved,
            stats: Stats::default(),
        })
    }
    pub fn identity(&self) -> Identity {
        self.identity
    }
    pub fn descriptor(&self) -> Descriptor {
        self.descriptor
    }
    pub fn stats(&self) -> Stats {
        self.stats
    }
    pub fn approve(&mut self, approval: Approval) -> Result<(), Error> {
        if self.state == State::Retired {
            return Err(Error::Retired);
        }
        if !self.descriptor.supported {
            return Err(Error::Unsupported);
        }
        match (approval, self.descriptor.source, self.descriptor.quality) {
            (Approval::TrustCpuRdseed, Source::CpuRdseed, Quality::HardwareSeed) => {
                self.state = State::Approved;
                Ok(())
            }
        }
    }
    /// Revocation is irreversible for this generation. Replacement requires a
    /// new object and a new explicit approval; old capabilities cannot revive.
    pub fn revoke(&mut self) {
        self.state = State::Retired;
    }
    pub fn replace(&mut self, provider: P) -> Result<(), Error> {
        self.revoke();
        let generation = self
            .identity
            .generation
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        let object = unique()? | OBJECT_DOMAIN;
        self.descriptor = provider.descriptor();
        self.provider = provider;
        self.identity.generation = generation;
        self.identity.object = object;
        self.state = State::Unapproved;
        Ok(())
    }
    /// Publishes exactly one full packet, or leaves the caller buffer unchanged.
    pub fn read_packet(&mut self, object: u64, output: &mut [u8]) -> Result<usize, Error> {
        if object != self.identity.object {
            return Err(Error::Identity);
        }
        if !self.descriptor.supported {
            return Err(Error::Unsupported);
        }
        match self.state {
            State::Unapproved => return Err(Error::Unapproved),
            State::Retired => return Err(Error::Retired),
            State::Approved => {}
        }
        if output.len() <= HEADER_BYTES || output.len() > PACKET_BYTES {
            return Err(Error::InvalidLength);
        }
        let mut packet = [0u8; PACKET_BYTES];
        let bytes = output.len() - HEADER_BYTES;
        for chunk in packet[HEADER_BYTES..output.len()].chunks_mut(8) {
            let mut word = None;
            for _ in 0..WORD_ATTEMPTS {
                self.stats.attempts = self.stats.attempts.saturating_add(1);
                match self.provider.try_word()? {
                    WordResult::Ready(seed) => {
                        self.stats.words = self.stats.words.saturating_add(1);
                        word = Some(seed);
                        break;
                    }
                    WordResult::Retry => {}
                }
            }
            let seed = word.ok_or(Error::Unavailable)?;
            chunk.copy_from_slice(&seed[..chunk.len()]);
        }
        packet[..4].copy_from_slice(&MAGIC);
        packet[4..6].copy_from_slice(&1u16.to_le_bytes());
        packet[6..8].copy_from_slice(&(HEADER_BYTES as u16).to_le_bytes());
        packet[8..10].copy_from_slice(&(self.descriptor.source as u16).to_le_bytes());
        packet[10..12].copy_from_slice(&(self.descriptor.quality as u16).to_le_bytes());
        packet[12..16].copy_from_slice(&u32::from(self.descriptor.virtualized).to_le_bytes());
        packet[16..24].copy_from_slice(&self.identity.instance.to_le_bytes());
        packet[24..32].copy_from_slice(&self.identity.generation.to_le_bytes());
        packet[32..40].copy_from_slice(&self.identity.object.to_le_bytes());
        packet[40..42].copy_from_slice(&(bytes as u16).to_le_bytes());
        output.copy_from_slice(&packet[..output.len()]);
        Ok(output.len())
    }
}

#[cfg(test)]
mod tests;
