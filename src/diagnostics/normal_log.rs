//! Normal-log logical clear ledger. Two fixed metadata sectors preserve the
//! clear floor and sequence high-water mark; cleared data is not secure-erased.
//! The platform owns the exclusive device and its nonblocking I/O gate.
use super::{crash::crc32, persistence::DeviceIdentity};
use crate::memory::{BackendError, SectorDevice};

pub const LEDGER_FIRST: u64 = 2;
pub const LEDGER_SECTORS: u64 = 2;
pub const LOG_FIRST: u64 = 64;
pub const CAPACITY: u64 = 128;
pub const MAX_SEQUENCE: u64 = i64::MAX as u64;
pub const COMMIT: u64 = 0xc1ea_17ed_5afe_cafe;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidRegion,
    Identity,
    Unsupported,
    Corrupt,
    Read(BackendError),
    Write(BackendError),
    Flush(BackendError),
    Stale,
    NotFound,
    InvalidSequence,
    Exhausted,
}
impl Error {
    /// Stable normal-backend status code, independent of syscall errno values.
    pub const fn code(self) -> u64 {
        match self {
            Self::InvalidRegion => 1,
            Self::Identity => 2,
            Self::Unsupported => 3,
            Self::Corrupt => 4,
            Self::Read(_) => 5,
            Self::Write(_) => 6,
            Self::Flush(_) => 7,
            Self::Stale => 8,
            Self::NotFound => 9,
            Self::InvalidSequence => 10,
            Self::Exhausted => 11,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    Ready,
    Quarantined(Error),
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClearCost {
    pub logical_bytes: u64,
    pub attempted_bytes: u64,
    pub confirmed_bytes: u64,
    pub flush_attempts: u64,
    pub failures: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    pub earliest: u64,
    pub latest: u64,
    pub capacity: u64,
    pub floor: u64,
    pub generation: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Header {
    generation: u64,
    floor: u64,
    high_water: u64,
}
enum Slot {
    Empty,
    Committed(Header),
}

fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("ledger word"))
}
fn put(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}
impl Header {
    fn decode(bytes: &[u8; 512], identity: DeviceIdentity, bank: usize) -> Result<Slot, Error> {
        if bytes.iter().all(|byte| *byte == 0) {
            return Ok(Slot::Empty);
        }
        if &bytes[..8] != b"ELDCLR01" {
            return Err(Error::Corrupt);
        }
        if word(bytes, 8) != 1 {
            return Err(Error::Unsupported);
        }
        if u32::from_le_bytes(bytes[508..].try_into().expect("ledger CRC")) != crc32(&bytes[..508])
        {
            return Err(Error::Corrupt);
        }
        if word(bytes, 16) != identity.instance || word(bytes, 24) != identity.generation {
            return Err(Error::Identity);
        }
        let header = Self {
            generation: word(bytes, 32),
            floor: word(bytes, 40),
            high_water: word(bytes, 48),
        };
        if header.generation == 0
            || header.generation > MAX_SEQUENCE
            || (header.generation - 1) % 2 != bank as u64
            || header.floor == 0
            || header.high_water > MAX_SEQUENCE
            || header.floor > header.high_water + 1
            || word(bytes, 56) != COMMIT
            || bytes[64..508].iter().any(|byte| *byte != 0)
        {
            return Err(Error::Corrupt);
        }
        Ok(Slot::Committed(header))
    }
    fn encode(self, identity: DeviceIdentity) -> [u8; 512] {
        let mut bytes = [0; 512];
        bytes[..8].copy_from_slice(b"ELDCLR01");
        for (at, value) in [
            (8, 1),
            (16, identity.instance),
            (24, identity.generation),
            (32, self.generation),
            (40, self.floor),
            (48, self.high_water),
            (56, COMMIT),
        ] {
            put(&mut bytes, at, value);
        }
        let crc = crc32(&bytes[..508]);
        bytes[508..].copy_from_slice(&crc.to_le_bytes());
        bytes
    }
}

pub struct Ledger {
    identity: DeviceIdentity,
    generation: u64,
    floor: u64,
    high_water: u64,
    availability: Availability,
    pub cost: ClearCost,
}
impl Ledger {
    /// Only two zero sectors are a legacy/fresh ledger. Any uncertain or invalid
    /// nonempty copy fails closed: an older floor must not resurrect cleared data.
    pub fn recover(disk: &mut impl SectorDevice, identity: DeviceIdentity) -> Result<Self, Error> {
        if identity.instance == 0 || identity.generation == 0 {
            return Err(Error::Identity);
        }
        if disk.sectors() < LOG_FIRST + CAPACITY {
            return Err(Error::InvalidRegion);
        }
        let mut slots = [Slot::Empty, Slot::Empty];
        for (bank, slot) in slots.iter_mut().enumerate() {
            let mut bytes = [0; 512];
            disk.read_sector(LEDGER_FIRST + bank as u64, &mut bytes)
                .map_err(Error::Read)?;
            *slot = Header::decode(&bytes, identity, bank)?;
        }
        let latest = match slots {
            [Slot::Empty, Slot::Empty] => Header {
                generation: 0,
                floor: 1,
                high_water: 0,
            },
            [Slot::Committed(header), Slot::Empty] if header.generation == 1 => header,
            [Slot::Committed(a), Slot::Committed(b)] => {
                let (older, newer) = if a.generation < b.generation {
                    (a, b)
                } else {
                    (b, a)
                };
                if newer.generation != older.generation + 1
                    || newer.floor < older.floor
                    || newer.high_water < older.high_water
                {
                    return Err(Error::Corrupt);
                }
                newer
            }
            _ => return Err(Error::Corrupt),
        };
        Ok(Self {
            identity,
            generation: latest.generation,
            floor: latest.floor,
            high_water: latest.high_water,
            availability: Availability::Ready,
            cost: ClearCost::default(),
        })
    }
    pub const fn availability(&self) -> Availability {
        self.availability
    }
    pub const fn sequence(&self) -> u64 {
        self.high_water
    }
    pub const fn generation(&self) -> u64 {
        self.generation
    }
    pub const fn floor(&self) -> u64 {
        self.floor
    }
    pub fn quarantine(&mut self, error: Error) {
        self.availability = Availability::Quarantined(error);
    }
    pub fn ready(&self) -> Result<(), Error> {
        match self.availability {
            Availability::Ready => Ok(()),
            Availability::Quarantined(error) => Err(error),
        }
    }
    /// Boot scanning merges validated old ring records without reducing the
    /// durable high-water mark. This is not permission to publish an append.
    pub fn recovered_sequence(&mut self, sequence: u64) -> Result<(), Error> {
        self.ready()?;
        if sequence == 0 || sequence > MAX_SEQUENCE {
            return Err(Error::InvalidSequence);
        }
        self.high_water = self.high_water.max(sequence);
        Ok(())
    }
    pub fn next_sequence(&self) -> Result<u64, Error> {
        self.ready()?;
        self.high_water
            .checked_add(1)
            .filter(|next| *next <= MAX_SEQUENCE)
            .ok_or(Error::Exhausted)
    }
    /// Caller invokes this only after the sector write AND normal flush confirm.
    pub fn confirm_append(&mut self, sequence: u64) -> Result<(), Error> {
        if sequence != self.next_sequence()? {
            return Err(Error::InvalidSequence);
        }
        self.high_water = sequence;
        Ok(())
    }
    pub fn bounds(&self) -> Result<Bounds, Error> {
        self.ready()?;
        Ok(Bounds {
            earliest: self
                .floor
                .max(self.high_water.saturating_sub(CAPACITY - 1).max(1)),
            latest: self.high_water,
            capacity: CAPACITY,
            floor: self.floor,
            generation: self.generation,
        })
    }
    pub fn cursor(&self, sequence: u64) -> Result<u64, Error> {
        let bounds = self.bounds()?;
        let requested = if sequence == 0 {
            bounds.earliest
        } else {
            sequence
        };
        if requested < bounds.earliest {
            return Err(Error::Stale);
        }
        if requested > bounds.latest {
            return Err(Error::NotFound);
        }
        Ok(requested)
    }
    /// A logical deletion, not media erasure. Only one 512B metadata write and
    /// one normal flush occur. No ring or crash-bank sector is changed here.
    pub fn clear(
        &mut self,
        disk: &mut impl SectorDevice,
        observed: DeviceIdentity,
        generation: u64,
        through: u64,
    ) -> Result<u64, Error> {
        self.ready()?;
        if observed != self.identity {
            return Err(Error::Identity);
        }
        if disk.sectors() < LOG_FIRST + CAPACITY {
            return Err(Error::InvalidRegion);
        }
        if generation != self.generation {
            return Err(Error::Stale);
        }
        if through > self.high_water {
            return Err(Error::InvalidSequence);
        }
        if through < self.floor - 1 {
            return Err(Error::Stale);
        }
        let next_generation = self
            .generation
            .checked_add(1)
            .filter(|next| *next <= MAX_SEQUENCE)
            .ok_or(Error::Exhausted)?;
        let floor = self.floor.max(through + 1);
        let deleted = floor.saturating_sub(self.bounds()?.earliest);
        let header = Header {
            generation: next_generation,
            floor,
            high_water: self.high_water,
        };
        let bytes = header.encode(self.identity);
        self.cost.logical_bytes = self.cost.logical_bytes.saturating_add(deleted * 256);
        self.cost.attempted_bytes = self.cost.attempted_bytes.saturating_add(512);
        if let Err(error) = disk.write_sector(LEDGER_FIRST + (next_generation - 1) % 2, &bytes) {
            self.cost.failures = self.cost.failures.saturating_add(1);
            self.quarantine(Error::Write(error));
            return Err(Error::Write(error));
        }
        self.cost.flush_attempts = self.cost.flush_attempts.saturating_add(1);
        if let Err(error) = disk.flush_normal() {
            self.cost.failures = self.cost.failures.saturating_add(1);
            self.quarantine(Error::Flush(error));
            return Err(Error::Flush(error));
        }
        self.generation = next_generation;
        self.floor = floor;
        self.cost.confirmed_bytes = self.cost.confirmed_bytes.saturating_add(512);
        Ok(next_generation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{assert, assert_eq, matches, vec, vec::Vec};
    const ID: DeviceIdentity = DeviceIdentity {
        instance: 19,
        generation: 1,
    };
    #[derive(Clone)]
    struct Disk {
        sectors: Vec<[u8; 512]>,
        writes: Vec<u64>,
        normal_flushes: usize,
        fail_read: bool,
        fail_write: bool,
        fail_flush: bool,
    }
    impl Disk {
        fn new() -> Self {
            Self {
                sectors: vec![[0; 512]; 192],
                writes: Vec::new(),
                normal_flushes: 0,
                fail_read: false,
                fail_write: false,
                fail_flush: false,
            }
        }
        fn install(&mut self, header: Header) {
            self.sectors[(LEDGER_FIRST + (header.generation - 1) % 2) as usize] = header.encode(ID);
        }
    }
    impl SectorDevice for Disk {
        fn sectors(&self) -> u64 {
            self.sectors.len() as u64
        }
        fn read_sector(&mut self, at: u64, bytes: &mut [u8; 512]) -> Result<(), BackendError> {
            if self.fail_read {
                return Err(BackendError::Io);
            }
            *bytes = *self
                .sectors
                .get(at as usize)
                .ok_or(BackendError::Capacity)?;
            Ok(())
        }
        fn write_sector(&mut self, at: u64, bytes: &[u8; 512]) -> Result<(), BackendError> {
            self.writes.push(at);
            if self.fail_write {
                return Err(BackendError::PartialIo { completed: 31 });
            }
            *self
                .sectors
                .get_mut(at as usize)
                .ok_or(BackendError::Capacity)? = *bytes;
            Ok(())
        }
        fn flush(&mut self) -> Result<(), BackendError> {
            Ok(())
        }
        fn flush_normal(&mut self) -> Result<(), BackendError> {
            self.normal_flushes += 1;
            if self.fail_flush {
                Err(BackendError::Io)
            } else {
                Ok(())
            }
        }
    }
    #[test]
    fn legacy_empty_and_capacity_have_explicit_bounds() {
        let mut disk = Disk::new();
        let ledger = Ledger::recover(&mut disk, ID).unwrap();
        assert_eq!(
            ledger.bounds(),
            Ok(Bounds {
                earliest: 1,
                latest: 0,
                capacity: 128,
                floor: 1,
                generation: 0
            })
        );
        assert_eq!(ledger.cursor(0), Err(Error::NotFound));
        assert!(disk.writes.is_empty());
        disk.sectors.truncate(191);
        assert!(matches!(
            Ledger::recover(&mut disk, ID),
            Err(Error::InvalidRegion)
        ));
    }
    #[test]
    fn clear_restart_preserves_highwater_and_rejects_old_cursor() {
        let mut disk = Disk::new();
        let mut ledger = Ledger::recover(&mut disk, ID).unwrap();
        ledger.recovered_sequence(9).unwrap();
        assert_eq!(ledger.clear(&mut disk, ID, 0, 9), Ok(1));
        assert_eq!(ledger.cursor(9), Err(Error::Stale));
        assert_eq!(ledger.cursor(0), Err(Error::NotFound));
        let mut recovered = Ledger::recover(&mut disk, ID).unwrap();
        assert_eq!(recovered.sequence(), 9);
        assert_eq!(recovered.bounds().unwrap().earliest, 10);
        assert_eq!(recovered.cursor(9), Err(Error::Stale));
        assert_eq!(recovered.next_sequence(), Ok(10));
        recovered.confirm_append(10).unwrap();
        assert_eq!(recovered.cursor(10), Ok(10));
        assert_eq!(disk.writes, vec![2]);
        assert_eq!(disk.normal_flushes, 1);
    }
    #[test]
    fn partial_clear_preserves_concurrent_newer_records_and_rotated_floor() {
        let mut disk = Disk::new();
        let mut ledger = Ledger::recover(&mut disk, ID).unwrap();
        ledger.recovered_sequence(150).unwrap();
        assert_eq!(ledger.clear(&mut disk, ID, 0, 145), Ok(1));
        assert_eq!(ledger.bounds().unwrap().earliest, 146);
        assert_eq!(ledger.cursor(145), Err(Error::Stale));
        assert_eq!(ledger.cursor(146), Ok(146));
        assert_eq!(ledger.cost.logical_bytes, 123 * 256);
        ledger.confirm_append(151).unwrap();
        assert_eq!(ledger.clear(&mut disk, ID, 1, 151), Ok(2));
        let recovered = Ledger::recover(&mut disk, ID).unwrap();
        assert_eq!(
            (
                recovered.floor(),
                recovered.sequence(),
                recovered.generation()
            ),
            (152, 151, 2)
        );
        assert_eq!(recovered.next_sequence(), Ok(152));
    }
    #[test]
    fn stale_identity_and_generation_have_no_disk_side_effect() {
        let mut disk = Disk::new();
        let mut ledger = Ledger::recover(&mut disk, ID).unwrap();
        ledger.recovered_sequence(8).unwrap();
        assert_eq!(
            ledger.clear(
                &mut disk,
                DeviceIdentity {
                    generation: 2,
                    ..ID
                },
                0,
                8
            ),
            Err(Error::Identity)
        );
        assert_eq!(ledger.clear(&mut disk, ID, 1, 8), Err(Error::Stale));
        assert_eq!(
            ledger.clear(&mut disk, ID, 0, 9),
            Err(Error::InvalidSequence)
        );
        assert!(disk.writes.is_empty());
        assert_eq!(ledger.cost, ClearCost::default());
        assert_eq!(ledger.clear(&mut disk, ID, 0, 5), Ok(1));
        let before = disk.writes.len();
        assert_eq!(ledger.clear(&mut disk, ID, 0, 8), Err(Error::Stale));
        assert_eq!(ledger.clear(&mut disk, ID, 1, 4), Err(Error::Stale));
        assert_eq!(disk.writes.len(), before);
    }
    #[test]
    fn flush_failure_quarantines_without_publishing_floor_or_confirmed_cost() {
        let mut disk = Disk::new();
        let mut ledger = Ledger::recover(&mut disk, ID).unwrap();
        ledger.recovered_sequence(5).unwrap();
        disk.fail_flush = true;
        assert_eq!(
            ledger.clear(&mut disk, ID, 0, 5),
            Err(Error::Flush(BackendError::Io))
        );
        assert_eq!((ledger.generation(), ledger.floor()), (0, 1));
        assert_eq!(
            ledger.cost,
            ClearCost {
                logical_bytes: 1280,
                attempted_bytes: 512,
                confirmed_bytes: 0,
                flush_attempts: 1,
                failures: 1
            }
        );
        assert_eq!(ledger.bounds(), Err(Error::Flush(BackendError::Io)));
        assert_eq!(ledger.next_sequence(), Err(Error::Flush(BackendError::Io)));
        assert_eq!(
            ledger.clear(&mut disk, ID, 0, 5),
            Err(Error::Flush(BackendError::Io))
        );
        assert_eq!(disk.writes.len(), 1);
        // A failed flush is uncertain: restart may see the complete new header.
        let restarted = Ledger::recover(&mut disk, ID).unwrap();
        assert_eq!(restarted.floor(), 6);
    }
    #[test]
    fn partial_write_quarantines_and_uses_no_flush() {
        let mut disk = Disk::new();
        let mut ledger = Ledger::recover(&mut disk, ID).unwrap();
        disk.fail_write = true;
        assert_eq!(
            ledger.clear(&mut disk, ID, 0, 0),
            Err(Error::Write(BackendError::PartialIo { completed: 31 }))
        );
        assert!(matches!(
            ledger.availability(),
            Availability::Quarantined(Error::Write(_))
        ));
        assert_eq!(disk.normal_flushes, 0);
        assert_eq!(ledger.cost.confirmed_bytes, 0);
    }
    #[test]
    fn corrupt_copy_never_falls_back_to_older_clear_floor() {
        let mut disk = Disk::new();
        let mut ledger = Ledger::recover(&mut disk, ID).unwrap();
        ledger.recovered_sequence(9).unwrap();
        ledger.clear(&mut disk, ID, 0, 3).unwrap();
        ledger.clear(&mut disk, ID, 1, 9).unwrap();
        // Floor 10 -> 8 remains structurally valid and monotonic; only CRC can
        // detect this damaged newer copy and prevent resurrection of 8..9.
        disk.sectors[3][40] ^= 2;
        assert!(matches!(
            Ledger::recover(&mut disk, ID),
            Err(Error::Corrupt)
        ));
    }
    #[test]
    fn checksummed_header_guards_identity_version_reserved_and_monotonicity() {
        let first = Header {
            generation: 1,
            floor: 4,
            high_water: 9,
        };
        for (offset, value) in [
            (8, 2),
            (16, 20),
            (24, 2),
            (32, 0),
            (40, 0),
            (48, MAX_SEQUENCE + 1),
            (56, 0),
            (64, 1),
        ] {
            let mut disk = Disk::new();
            disk.install(first);
            put(&mut disk.sectors[2], offset, value);
            let crc = crc32(&disk.sectors[2][..508]);
            disk.sectors[2][508..].copy_from_slice(&crc.to_le_bytes());
            assert!(Ledger::recover(&mut disk, ID).is_err(), "offset={offset}");
        }
        for second in [
            Header {
                generation: 4,
                floor: 5,
                high_water: 10,
            },
            Header {
                generation: 2,
                floor: 3,
                high_water: 10,
            },
            Header {
                generation: 2,
                floor: 5,
                high_water: 8,
            },
        ] {
            let mut disk = Disk::new();
            disk.install(first);
            disk.install(second);
            assert!(matches!(
                Ledger::recover(&mut disk, ID),
                Err(Error::Corrupt)
            ));
        }
    }
    #[test]
    fn read_uncertainty_and_missing_older_copy_fail_closed() {
        let mut disk = Disk::new();
        disk.fail_read = true;
        assert!(matches!(
            Ledger::recover(&mut disk, ID),
            Err(Error::Read(BackendError::Io))
        ));
        disk.fail_read = false;
        disk.install(Header {
            generation: 3,
            floor: 8,
            high_water: 9,
        });
        assert!(matches!(
            Ledger::recover(&mut disk, ID),
            Err(Error::Corrupt)
        ));
    }
    #[test]
    fn sequence_and_generation_exhaustion_never_wrap_or_write() {
        let mut disk = Disk::new();
        let mut ledger = Ledger::recover(&mut disk, ID).unwrap();
        ledger.recovered_sequence(MAX_SEQUENCE).unwrap();
        assert_eq!(ledger.next_sequence(), Err(Error::Exhausted));
        assert_eq!(ledger.recovered_sequence(0), Err(Error::InvalidSequence));
        assert_eq!(
            ledger.recovered_sequence(MAX_SEQUENCE + 1),
            Err(Error::InvalidSequence)
        );
        ledger.generation = MAX_SEQUENCE;
        assert_eq!(
            ledger.clear(&mut disk, ID, MAX_SEQUENCE, MAX_SEQUENCE),
            Err(Error::Exhausted)
        );
        assert!(disk.writes.is_empty());
    }
    #[test]
    fn clear_changes_only_reserved_metadata_and_preserves_crash_banks() {
        let mut disk = Disk::new();
        for sector in 16..34 {
            disk.sectors[sector].fill(sector as u8);
        }
        disk.sectors[64].fill(99);
        let before = disk.sectors.clone();
        let mut ledger = Ledger::recover(&mut disk, ID).unwrap();
        ledger.recovered_sequence(1).unwrap();
        ledger.clear(&mut disk, ID, 0, 1).unwrap();
        for (sector, (original, current)) in before.iter().zip(&disk.sectors).enumerate() {
            if sector != 2 {
                assert_eq!(original, current, "unexpected sector={sector}");
            }
        }
        assert_eq!(ledger.cost.confirmed_bytes, 512);
    }
}
