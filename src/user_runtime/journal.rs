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
const MAGIC: &[u8; 8] = b"ELARAD04";
const LEGACY_MAGIC: &[u8; 8] = b"ELARAD03";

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
        let mut legacy = [false; 2];
        for bank in 0..2 {
            let mut header = [0; 512];
            r.read(disk, bank as u64 * BANK, &mut header)?;
            let mut checksum = 0xcbf2_9ce4_8422_2325;
            nonempty[bank] = header != [0; 512];
            legacy[bank] = &header[..8] == LEGACY_MAGIC;
            for sector in 1..BANK {
                let mut b = [0; 512];
                r.read(disk, bank as u64 * BANK + sector, &mut b)?;
                nonempty[bank] |= b != [0; 512];
                checksum = hash_update(checksum, &b);
            }
            if (&header[..8] == MAGIC || &header[..8] == LEGACY_MAGIC)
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
            if legacy[bank] && (0..FILES).any(|i| r.bytes[i * RECORD + 511] != 0) {
                return Err(Errno::Invalid);
            }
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
            if !(7..256).contains(&n)
                || word(record, 8) > FILE_BYTES as u64
                || record[511] > 1
                || (record[511] == 1 && word(record, 8) != 0)
            {
                return Err(Errno::Invalid);
            }
            let path = super::services::validate_path(&record[16..16 + n])?;
            Self::path(path)?;
            if record[16 + n..511].iter().any(|b| *b != 0)
                || record[512 + word(record, 8) as usize..]
                    .iter()
                    .any(|b| *b != 0)
                || (0..i).any(|j| self.name(j) == path.as_bytes())
            {
                return Err(Errno::Invalid);
            }
            let parent = path.rsplit_once('/').expect("data path").0;
            if parent != "/data"
                && !((0..FILES).any(|j| {
                    self.name(j) == parent.as_bytes() && self.bytes[j * RECORD + 511] == 1
                }))
            {
                return Err(Errno::Invalid);
            }
        }
        Ok(())
    }
    fn path(path: &str) -> Result<(), Errno> {
        super::services::validate_path(path.as_bytes())?;
        if !path.starts_with("/data/") {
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
    // Borrow the transaction image: passing its 36 KiB array by value can
    // retain a second copy on the bounded kernel trap stack.
    #[inline(never)]
    fn commit(&mut self, disk: &mut impl SectorDevice, bytes: &[u8; BYTES]) -> Result<(), Errno> {
        self.live()?;
        let sequence = self.sequence.checked_add(1).ok_or(Errno::Io)?;
        let bank = 1 - self.bank;
        let mut header = [0; 512];
        header[..8].copy_from_slice(MAGIC);
        header[8..16].copy_from_slice(&sequence.to_le_bytes());
        header[16..24].copy_from_slice(&hash(bytes).to_le_bytes());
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
        self.bytes.copy_from_slice(bytes);
        self.bank = bank;
        self.sequence = sequence;
        self.recovery = Recovery::Committed { sequence };
        Ok(())
    }
    pub fn create(&mut self, disk: &mut impl SectorDevice, path: &str) -> Result<usize, Errno> {
        self.create_kind(disk, path, false)
    }
    #[inline(never)]
    pub fn create_kind(
        &mut self,
        disk: &mut impl SectorDevice,
        path: &str,
        directory: bool,
    ) -> Result<usize, Errno> {
        self.live()?;
        Self::path(path)?;
        if self.find(path).is_ok() {
            return Err(Errno::Exists);
        }
        self.parent_directory(path)?;
        let i = (0..FILES)
            .find(|i| self.name(*i).is_empty())
            .ok_or(Errno::TooManyFiles)?;
        let mut next = self.bytes;
        let at = i * RECORD;
        next[at..at + 8].copy_from_slice(&(path.len() as u64).to_le_bytes());
        next[at + 16..at + 16 + path.len()].copy_from_slice(path.as_bytes());
        next[at + 511] = u8::from(directory);
        self.commit(disk, &next)?;
        Ok(i)
    }
    pub fn length(&self, i: usize) -> Result<u64, Errno> {
        self.live()?;
        if i >= FILES || self.name(i).is_empty() {
            return Err(Errno::BadHandle);
        }
        if self.bytes[i * RECORD + 511] == 1 {
            return Err(Errno::IsDirectory);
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
    #[inline(never)]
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
        self.commit(disk, &next)?;
        Ok(data.len())
    }
    #[inline(never)]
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
        self.commit(disk, &next)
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
    fn parent_directory(&self, path: &str) -> Result<(), Errno> {
        let parent = path.rsplit_once('/').ok_or(Errno::Invalid)?.0;
        if parent == "/data" {
            return Ok(());
        }
        let i = self.find(parent)?;
        if self.bytes[i * RECORD + 511] != 1 {
            return Err(Errno::NotDirectory);
        }
        Ok(())
    }
    pub fn item(&self, i: usize) -> Option<(&str, bool)> {
        if i >= FILES || self.name(i).is_empty() {
            return None;
        }
        Some((
            core::str::from_utf8(self.name(i)).expect("validated journal path"),
            self.bytes[i * RECORD + 511] == 1,
        ))
    }
    pub fn info(&self, path: &str) -> Result<super::FileInfo, Errno> {
        self.live()?;
        if path == "/data" {
            return Ok(super::FileInfo {
                kind: 2,
                length: 0,
                mode: 0o700,
            });
        }
        let i = self.find(path)?;
        let directory = self.bytes[i * RECORD + 511] == 1;
        Ok(super::FileInfo {
            kind: if directory { 2 } else { 1 },
            length: word(&self.bytes, i * RECORD + 8),
            mode: if directory { 0o700 } else { 0o600 },
        })
    }
    #[inline(never)]
    pub fn remove(
        &mut self,
        disk: &mut impl SectorDevice,
        path: &str,
        directory: bool,
    ) -> Result<(), Errno> {
        let i = self.find(path)?;
        if (self.bytes[i * RECORD + 511] == 1) != directory {
            return Err(if directory {
                Errno::NotDirectory
            } else {
                Errno::IsDirectory
            });
        }
        if directory
            && (0..FILES).any(|j| {
                self.name(j)
                    .strip_prefix(path.as_bytes())
                    .is_some_and(|rest| rest.starts_with(b"/"))
            })
        {
            return Err(Errno::NotEmpty);
        }
        let mut next = self.bytes;
        next[i * RECORD..(i + 1) * RECORD].fill(0);
        self.commit(disk, &next)
    }
    #[inline(never)]
    pub fn rename(
        &mut self,
        disk: &mut impl SectorDevice,
        from: &str,
        to: &str,
    ) -> Result<(), Errno> {
        let i = self.find(from)?;
        Self::path(to)?;
        self.parent_directory(to)?;
        if from == to {
            return Ok(());
        }
        if self.find(to).is_ok() {
            return Err(Errno::Exists);
        }
        if to
            .strip_prefix(from)
            .is_some_and(|rest| rest.starts_with('/'))
        {
            return Err(Errno::Invalid);
        }
        let mut next = self.bytes;
        for j in 0..FILES {
            let old = self.name(j);
            let suffix = if j == i {
                Some(&b""[..])
            } else {
                old.strip_prefix(from.as_bytes())
                    .filter(|rest| rest.starts_with(b"/"))
            };
            if let Some(suffix) = suffix {
                let n = to.len() + suffix.len();
                if n >= 256 {
                    return Err(Errno::TooBig);
                }
                let at = j * RECORD;
                next[at..at + 8].copy_from_slice(&(n as u64).to_le_bytes());
                next[at + 16..at + 511].fill(0);
                next[at + 16..at + 16 + to.len()].copy_from_slice(to.as_bytes());
                next[at + 16 + to.len()..at + 16 + n].copy_from_slice(suffix);
            }
        }
        self.commit(disk, &next)
    }
}
