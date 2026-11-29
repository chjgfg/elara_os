//! Bounded, no-execute /data volume. Two checksummed copy-on-write snapshots.
//! A durable commit is payload -> flush -> header -> flush; errors quarantine
//! further operations until remount. No acknowledgement of an uncertain write.
use super::Errno;
use crate::memory::SectorDevice;
use core::array;

const FILES: usize = 8;
pub const FILE_BYTES: usize = 4096;
const RECORD: usize = 512 + FILE_BYTES;
const BYTES: usize = RECORD * FILES;
const BANK: u64 = 1 + BYTES as u64 / 512;
pub const DATA_SECTORS: u64 = BANK * 2;
pub const COMMIT_BYTES: u64 = BYTES as u64 + 512;
const MAGIC: &[u8; 8] = b"ELARAD03";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recovery {
    Empty,
    Committed {
        sequence: u64,
    },
    Previous {
        sequence: u64,
        discarded_bank: usize,
    },
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskCost {
    pub reads: u64,
    pub writes: u64,
    pub flushes: u64,
}
pub(super) struct Journal {
    first: u64,
    bank: usize,
    sequence: u64,
    bytes: [u8; BYTES],
    poisoned: bool,
    pub recovery: Recovery,
    pub cost: DiskCost,
}
fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("word"))
}
fn hash_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for b in bytes {
        hash = (hash ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3);
    }
    hash
}
fn hash(bytes: &[u8]) -> u64 {
    hash_update(0xcbf2_9ce4_8422_2325, bytes)
}
impl Journal {
    pub fn mount(disk: &mut impl SectorDevice, first: u64) -> Result<Self, Errno> {
        if first
            .checked_add(DATA_SECTORS)
            .is_none_or(|end| end > disk.sectors())
        {
            return Err(Errno::Invalid);
        }
        let mut r = Self {
            first,
            bank: 1,
            sequence: 0,
            bytes: [0; BYTES],
            poisoned: false,
            recovery: Recovery::Empty,
            cost: DiskCost::default(),
        };
        let mut valid: [Option<(u64, u64)>; 2] = array::from_fn(|_| None);
        let mut nonempty = [false; 2];
        for bank in 0..2 {
            let mut header = [0; 512];
            r.read(disk, bank as u64 * BANK, &mut header)?;
            let mut checksum = 0xcbf2_9ce4_8422_2325;
            nonempty[bank] = header != [0; 512];
            for sector in 1..BANK {
                let mut b = [0; 512];
                r.read(disk, bank as u64 * BANK + sector, &mut b)?;
                nonempty[bank] |= b != [0; 512];
                checksum = hash_update(checksum, &b);
            }
            if &header[..8] == MAGIC
                && word(&header, 8) > 0
                && word(&header, 16) == checksum
                && word(&header, 24) == hash(&header[..24])
                && header[32..].iter().all(|b| *b == 0)
            {
                valid[bank] = Some((word(&header, 8), checksum));
            }
        }
        let selected = match (valid[0], valid[1]) {
            (Some(a), Some(b)) if a.0 == b.0 => return Err(Errno::Invalid),
            (Some(a), Some(b)) => {
                if a.0 > b.0 {
                    Some((0, a.0))
                } else {
                    Some((1, b.0))
                }
            }
            (Some(a), None) => Some((0, a.0)),
            (None, Some(b)) => Some((1, b.0)),
            (None, None) if nonempty == [false; 2] => None,
            _ => return Err(Errno::Io),
        };
        if let Some((bank, sequence)) = selected {
            r.bank = bank;
            r.sequence = sequence;
            r.recovery = if nonempty[1 - bank] && valid[1 - bank].is_none() {
                Recovery::Previous {
                    sequence,
                    discarded_bank: 1 - bank,
                }
            } else {
                Recovery::Committed { sequence }
            };
            for i in 0..BYTES / 512 {
                let mut b = [0; 512];
                r.read(disk, bank as u64 * BANK + 1 + i as u64, &mut b)?;
                r.bytes[i * 512..(i + 1) * 512].copy_from_slice(&b);
            }
            r.validate()?;
        }
        Ok(r)
    }
    fn read(
        &mut self,
        disk: &mut impl SectorDevice,
        sector: u64,
        out: &mut [u8; 512],
    ) -> Result<(), Errno> {
        if sector >= DATA_SECTORS {
            return Err(Errno::Invalid);
        }
        self.cost.reads += 1;
        disk.read_sector(self.first + sector, out)
            .map_err(|_| Errno::Io)
    }
    fn live(&self) -> Result<(), Errno> {
        if self.poisoned {
            Err(Errno::Io)
        } else {
            Ok(())
        }
    }
    fn validate(&self) -> Result<(), Errno> {
        for i in 0..FILES {
            let record = &self.bytes[i * RECORD..(i + 1) * RECORD];
            let n = word(record, 0) as usize;
            if n == 0 {
                if record.iter().any(|b| *b != 0) {
                    return Err(Errno::Invalid);
                }
                continue;
            }
            if !(7..256).contains(&n) || word(record, 8) > FILE_BYTES as u64 {
                return Err(Errno::Invalid);
            }
            let path = super::services::validate_path(&record[16..16 + n])?;
            Self::path(path)?;
            if record[16 + n..512].iter().any(|b| *b != 0)
                || record[512 + word(record, 8) as usize..]
                    .iter()
                    .any(|b| *b != 0)
                || (0..i).any(|j| self.name(j) == path.as_bytes())
            {
                return Err(Errno::Invalid);
            }
        }
        Ok(())
    }
    fn path(path: &str) -> Result<(), Errno> {
        super::services::validate_path(path.as_bytes())?;
        if !path.starts_with("/data/") || path[6..].contains('/') {
            return Err(Errno::Permission);
        }
        Ok(())
    }
    fn name(&self, i: usize) -> &[u8] {
        let at = i * RECORD;
        let n = word(&self.bytes, at) as usize;
        &self.bytes[at + 16..at + 16 + n]
    }
    pub fn find(&self, path: &str) -> Result<usize, Errno> {
        self.live()?;
        Self::path(path)?;
        (0..FILES)
            .find(|i| self.name(*i) == path.as_bytes())
            .ok_or(Errno::NotFound)
    }
    fn commit(&mut self, disk: &mut impl SectorDevice, bytes: [u8; BYTES]) -> Result<(), Errno> {
        self.live()?;
        let sequence = self.sequence.checked_add(1).ok_or(Errno::Io)?;
        let bank = 1 - self.bank;
        let mut header = [0; 512];
        header[..8].copy_from_slice(MAGIC);
        header[8..16].copy_from_slice(&sequence.to_le_bytes());
        header[16..24].copy_from_slice(&hash(&bytes).to_le_bytes());
        let checksum = hash(&header[..24]);
        header[24..32].copy_from_slice(&checksum.to_le_bytes());
        let result = (|| {
            for i in 0..BYTES / 512 {
                let b = bytes[i * 512..(i + 1) * 512].try_into().expect("sector");
                self.cost.writes += 1;
                disk.write_sector(self.first + bank as u64 * BANK + 1 + i as u64, b)?;
            }
            self.cost.flushes += 1;
            disk.flush()?;
            self.cost.writes += 1;
            disk.write_sector(self.first + bank as u64 * BANK, &header)?;
            self.cost.flushes += 1;
            disk.flush()
        })();
        if result.is_err() {
            self.poisoned = true;
            return Err(Errno::Io);
        }
        self.bytes = bytes;
        self.bank = bank;
        self.sequence = sequence;
        self.recovery = Recovery::Committed { sequence };
        Ok(())
    }
    pub fn create(&mut self, disk: &mut impl SectorDevice, path: &str) -> Result<usize, Errno> {
        self.live()?;
        Self::path(path)?;
        let i = (0..FILES)
            .find(|i| self.name(*i).is_empty())
            .ok_or(Errno::TooManyFiles)?;
        let mut next = self.bytes;
        let at = i * RECORD;
        next[at..at + 8].copy_from_slice(&(path.len() as u64).to_le_bytes());
        next[at + 16..at + 16 + path.len()].copy_from_slice(path.as_bytes());
        self.commit(disk, next)?;
        Ok(i)
    }
    pub fn length(&self, i: usize) -> Result<u64, Errno> {
        self.live()?;
        if i >= FILES || self.name(i).is_empty() {
            return Err(Errno::BadHandle);
        }
        Ok(word(&self.bytes, i * RECORD + 8))
    }
    pub fn read_file(&self, i: usize, position: u64, out: &mut [u8]) -> Result<usize, Errno> {
        let size = self.length(i)?;
        let n = out.len().min(size.saturating_sub(position) as usize);
        if n > 0 {
            let at = i * RECORD + 512 + position as usize;
            out[..n].copy_from_slice(&self.bytes[at..at + n]);
        }
        Ok(n)
    }
    pub fn write_file(
        &mut self,
        disk: &mut impl SectorDevice,
        i: usize,
        position: u64,
        data: &[u8],
    ) -> Result<usize, Errno> {
        let size = self.length(i)?;
        let end = position
            .checked_add(data.len() as u64)
            .filter(|e| *e <= FILE_BYTES as u64)
            .ok_or(Errno::TooBig)?;
        if data.is_empty() {
            return Ok(0);
        }
        let mut next = self.bytes;
        let at = i * RECORD;
        next[at + 512 + position as usize..at + 512 + end as usize].copy_from_slice(data);
        next[at + 8..at + 16].copy_from_slice(&size.max(end).to_le_bytes());
        self.commit(disk, next)?;
        Ok(data.len())
    }
    pub fn truncate(
        &mut self,
        disk: &mut impl SectorDevice,
        i: usize,
        size: u64,
    ) -> Result<(), Errno> {
        let prior = self.length(i)?;
        if size > FILE_BYTES as u64 {
            return Err(Errno::TooBig);
        }
        if prior == size {
            return Ok(());
        }
        let mut next = self.bytes;
        let at = i * RECORD;
        next[at + 512 + size as usize..at + RECORD].fill(0);
        next[at + 8..at + 16].copy_from_slice(&size.to_le_bytes());
        self.commit(disk, next)
    }
    pub fn sync(&mut self, disk: &mut impl SectorDevice) -> Result<(), Errno> {
        self.live()?;
        self.cost.flushes += 1;
        if disk.flush().is_err() {
            self.poisoned = true;
            return Err(Errno::Io);
        }
        Ok(())
    }
}
