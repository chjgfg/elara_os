//! Dedicated-region double-bank crash commit. The caller owns an already
//! prepared exclusive device; this module never acquires runtime/driver locks.
use super::crash::{crc32, put, word, CrashRecord, CRASH_BYTES};
use crate::memory::{BackendError, SectorDevice};

pub const BANK_SECTORS: u64 = 1 + CRASH_BYTES as u64 / 512;
pub const REGION_SECTORS: u64 = BANK_SECTORS * 2;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceIdentity {
    pub instance: u64,
    pub generation: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub first: u64,
    pub sectors: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    InvalidRegion,
    Overlap,
    Identity,
    Unsupported,
    Corrupt,
    Io(BackendError),
    Unprepared,
    Exhausted,
    Busy,
    Capacity,
    ReadUncertain,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreparedRegion {
    identity: DeviceIdentity,
    first: u64,
    sectors: u64,
}
impl PreparedRegion {
    /// Only a trusted platform calls this after device ownership/range proof.
    /// This is not a user capability constructor. No disk writes occur here.
    pub fn authorize(
        identity: DeviceIdentity,
        total: u64,
        first: u64,
        sectors: u64,
        reserved: &[Span],
    ) -> Result<Self, StoreError> {
        let end = first
            .checked_add(sectors)
            .ok_or(StoreError::InvalidRegion)?;
        if identity.instance == 0
            || identity.generation == 0
            || sectors != REGION_SECTORS
            || end > total
        {
            return Err(StoreError::InvalidRegion);
        }
        for s in reserved {
            let other = s
                .first
                .checked_add(s.sectors)
                .ok_or(StoreError::InvalidRegion)?;
            if s.sectors != 0 && first < other && s.first < end {
                return Err(StoreError::Overlap);
            }
        }
        Ok(Self {
            identity,
            first,
            sectors,
        })
    }
    pub const fn first(self) -> u64 {
        self.first
    }
    pub const fn identity(self) -> DeviceIdentity {
        self.identity
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BankState {
    Empty,
    Committed { sequence: u64, boot: u64 },
    Corrupt,
    Unsupported,
    IdentityMismatch,
    ReadFailed(BackendError),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recovery {
    Empty,
    Recovered {
        bank: usize,
        sequence: u64,
        boot: u64,
        degraded: bool,
    },
    Damaged {
        banks: [BankState; 2],
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersistResult {
    Persisted {
        sequence: u64,
        bank: usize,
        logical_bytes: u64,
        written_bytes: u64,
    },
    SerialOnly {
        reason: StoreError,
        attempted_bytes: u64,
    },
    Partial {
        reason: StoreError,
        attempted_bytes: u64,
    },
    Unavailable {
        reason: StoreError,
    },
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreCost {
    pub logical_bytes: u64,
    pub attempted_bytes: u64,
    pub confirmed_bytes: u64,
    pub flush_attempts: u64,
    pub failures: u64,
}
pub struct Store {
    region: PreparedRegion,
    bank: usize,
    sequence: u64,
    prepared: bool,
    read_uncertain: bool,
    pub recovery: Recovery,
    pub cost: StoreCost,
}
impl Store {
    pub fn recover(
        disk: &mut impl SectorDevice,
        observed: DeviceIdentity,
        region: PreparedRegion,
    ) -> Result<Self, StoreError> {
        if observed != region.identity {
            return Err(StoreError::Identity);
        }
        if region
            .first
            .checked_add(region.sectors)
            .is_none_or(|e| e > disk.sectors())
        {
            return Err(StoreError::InvalidRegion);
        }
        let mut banks = [BankState::Empty; 2];
        for (bank, state) in banks.iter_mut().enumerate() {
            *state = scan(disk, region, bank);
        }
        let read_uncertain = banks
            .iter()
            .any(|state| core::matches!(state, BankState::ReadFailed(_)));
        if let [BankState::Committed { sequence: a, .. }, BankState::Committed { sequence: b, .. }] =
            banks
        {
            if a == b {
                return Err(StoreError::Corrupt);
            }
        }
        let mut selected = None;
        for (bank, state) in banks.iter().enumerate() {
            if let BankState::Committed { sequence, boot } = *state {
                if selected.is_none_or(|(_, s, _)| sequence > s) {
                    selected = Some((bank, sequence, boot));
                }
            }
        }
        let recovery = if let Some((bank, sequence, boot)) = selected {
            Recovery::Recovered {
                bank,
                sequence,
                boot,
                degraded: banks
                    .iter()
                    .any(|s| !core::matches!(s, BankState::Empty | BankState::Committed { .. })),
            }
        } else if banks == [BankState::Empty; 2] {
            Recovery::Empty
        } else {
            Recovery::Damaged { banks }
        };
        let (bank, sequence) = selected.map_or((1, 0), |(b, s, _)| (b, s));
        // Damaged volumes require an explicit administrative clear; no format.
        let prepared = !read_uncertain && !core::matches!(recovery, Recovery::Damaged { .. });
        Ok(Self {
            region,
            bank,
            sequence,
            prepared,
            read_uncertain,
            recovery,
            cost: StoreCost::default(),
        })
    }
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }
    pub const fn region(&self) -> PreparedRegion {
        self.region
    }
    pub fn read_latest(
        &self,
        disk: &mut impl SectorDevice,
        observed: DeviceIdentity,
        out: &mut [u8; CRASH_BYTES],
    ) -> Result<Recovery, StoreError> {
        if observed != self.region.identity {
            return Err(StoreError::Identity);
        }
        if self.sequence == 0 {
            return Ok(self.recovery);
        }
        read_payload(disk, self.region, self.bank, out).map_err(StoreError::Io)?;
        let record = CrashRecord::decode(out).map_err(|_| StoreError::Corrupt)?;
        if record.sequence != self.sequence {
            return Err(StoreError::Corrupt);
        }
        Ok(self.recovery)
    }
    pub fn persist(
        &mut self,
        disk: &mut impl SectorDevice,
        observed: DeviceIdentity,
        record: &mut CrashRecord,
    ) -> PersistResult {
        if observed != self.region.identity {
            return PersistResult::Unavailable {
                reason: StoreError::Identity,
            };
        }
        if !self.prepared {
            return PersistResult::Unavailable {
                reason: if self.read_uncertain {
                    StoreError::ReadUncertain
                } else {
                    StoreError::Unprepared
                },
            };
        }
        let Some(sequence) = self.sequence.checked_add(1) else {
            return PersistResult::Unavailable {
                reason: StoreError::Exhausted,
            };
        };
        record.sequence = sequence;
        let bytes = match record.encode() {
            Ok(b) => b,
            Err(_) => {
                return PersistResult::Unavailable {
                    reason: StoreError::Capacity,
                }
            }
        };
        let bank = 1 - self.bank;
        let base = self.region.first + bank as u64 * BANK_SECTORS;
        let before = self.cost.attempted_bytes;
        self.cost.logical_bytes = self.cost.logical_bytes.saturating_add(CRASH_BYTES as u64);
        let mut header = [0; 512];
        header[..8].copy_from_slice(b"ELCDSK01");
        put(&mut header, 8, 1);
        put(&mut header, 16, CRASH_BYTES as u64);
        put(&mut header, 24, sequence);
        put(&mut header, 32, record.boot);
        put(&mut header, 40, self.region.identity.instance);
        put(&mut header, 48, self.region.identity.generation);
        put(&mut header, 56, crc32(&bytes) as u64);
        put(&mut header, 64, 0xc011_17ed_5afe_cafe);
        let hcrc = crc32(&header[..508]);
        header[508..].copy_from_slice(&hcrc.to_le_bytes());
        let result = (|| {
            for (i, chunk) in bytes.chunks_exact(512).enumerate() {
                self.cost.attempted_bytes = self.cost.attempted_bytes.saturating_add(512);
                let sector: &[u8; 512] = chunk.try_into().map_err(|_| BackendError::Corrupt)?;
                disk.write_sector(base + 1 + i as u64, sector)?;
            }
            self.cost.flush_attempts = self.cost.flush_attempts.saturating_add(1);
            disk.flush_emergency()?;
            self.cost.attempted_bytes = self.cost.attempted_bytes.saturating_add(512);
            disk.write_sector(base, &header)?;
            self.cost.flush_attempts = self.cost.flush_attempts.saturating_add(1);
            disk.flush_emergency()
        })(); // commit publication follows confirmed final flush
        if let Err(error) = result {
            self.prepared = false;
            self.cost.failures = self.cost.failures.saturating_add(1);
            return PersistResult::Partial {
                reason: StoreError::Io(error),
                attempted_bytes: self.cost.attempted_bytes - before,
            };
        }
        self.bank = bank;
        self.sequence = sequence;
        self.cost.confirmed_bytes = self
            .cost
            .confirmed_bytes
            .saturating_add(CRASH_BYTES as u64 + 512);
        self.recovery = Recovery::Recovered {
            bank,
            sequence,
            boot: record.boot,
            degraded: false,
        };
        PersistResult::Persisted {
            sequence,
            bank,
            logical_bytes: CRASH_BYTES as u64,
            written_bytes: self.cost.attempted_bytes - before,
        }
    }
    /// Explicit privileged operation. Any uncertain clear quarantines the store.
    pub fn clear(
        &mut self,
        disk: &mut impl SectorDevice,
        observed: DeviceIdentity,
    ) -> Result<(), StoreError> {
        if observed != self.region.identity {
            return Err(StoreError::Identity);
        }
        self.prepared = false;
        for bank in 0..2 {
            self.cost.attempted_bytes = self.cost.attempted_bytes.saturating_add(512);
            disk.write_sector(self.region.first + bank * BANK_SECTORS, &[0; 512])
                .map_err(StoreError::Io)?;
        }
        self.cost.flush_attempts = self.cost.flush_attempts.saturating_add(1);
        disk.flush_normal().map_err(StoreError::Io)?;
        self.sequence = 0;
        self.bank = 1;
        self.read_uncertain = false;
        self.recovery = Recovery::Empty;
        self.prepared = true;
        Ok(())
    }
}
fn read_payload(
    disk: &mut impl SectorDevice,
    region: PreparedRegion,
    bank: usize,
    out: &mut [u8; CRASH_BYTES],
) -> Result<(), BackendError> {
    for (i, chunk) in out.chunks_exact_mut(512).enumerate() {
        let sector: &mut [u8; 512] = chunk.try_into().map_err(|_| BackendError::Corrupt)?;
        disk.read_sector(
            region.first + bank as u64 * BANK_SECTORS + 1 + i as u64,
            sector,
        )?;
    }
    Ok(())
}
fn scan(disk: &mut impl SectorDevice, region: PreparedRegion, bank: usize) -> BankState {
    let mut h = [0; 512];
    if let Err(e) = disk.read_sector(region.first + bank as u64 * BANK_SECTORS, &mut h) {
        return BankState::ReadFailed(e);
    }
    if h.iter().all(|b| *b == 0) {
        return BankState::Empty;
    }
    if &h[..8] != b"ELCDSK01" || word(&h, 8) != 1 {
        return BankState::Unsupported;
    }
    if word(&h, 40) != region.identity.instance || word(&h, 48) != region.identity.generation {
        return BankState::IdentityMismatch;
    }
    if word(&h, 16) != CRASH_BYTES as u64
        || word(&h, 24) == 0
        || word(&h, 64) != 0xc011_17ed_5afe_cafe
        || h[72..508].iter().any(|byte| *byte != 0)
        || crc32(&h[..508]) != u32::from_le_bytes(h[508..].try_into().expect("header"))
    {
        return BankState::Corrupt;
    }
    let mut bytes = [0; CRASH_BYTES];
    if let Err(e) = read_payload(disk, region, bank, &mut bytes) {
        return BankState::ReadFailed(e);
    }
    if u64::from(crc32(&bytes)) != word(&h, 56) {
        return BankState::Corrupt;
    }
    match CrashRecord::decode(&bytes) {
        Ok(r) if r.sequence == word(&h, 24) && r.boot == word(&h, 32) => BankState::Committed {
            sequence: r.sequence,
            boot: r.boot,
        },
        _ => BankState::Corrupt,
    }
}
