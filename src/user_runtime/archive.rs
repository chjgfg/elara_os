//! Read-only USTAR boot volume on an explicitly bounded sector window.
//! This is a boot-filesystem adapter, not a replacement for the host VFS.
use super::{DeviceIo, Errno, FileServices, IoResult, OpenOptions, Pid, ServiceKey, EXEC_BYTES};
use crate::memory::SectorDevice;
use core::array;
#[derive(Clone, Copy)]
struct Entry {
    name: [u8; 256],
    len: usize,
    first: u64,
    bytes: u64,
    mode: u64,
}
#[derive(Clone, Copy)]
struct Description {
    id: u64,
    entry: usize,
    position: u64,
    references: usize,
}
pub struct BootArchive<D: SectorDevice> {
    key: ServiceKey,
    disk: D,
    first: u64,
    sectors: u64,
    entries: [Option<Entry>; 32],
    descriptions: [Option<Description>; 128],
    actors: [Option<Pid>; 16],
    next: u64,
    image: [u8; EXEC_BYTES],
    libraries: [[u8; EXEC_BYTES]; super::LIBRARIES],
    lengths: [usize; super::LIBRARIES],
    names: [super::linker::Name; super::LIBRARIES],
}
fn octal(bytes: &[u8]) -> Result<u64, Errno> {
    let mut value = 0u64;
    let mut ended = false;
    let mut started = false;
    for &b in bytes {
        match b {
            0 => ended = true,
            b' ' => ended |= started,
            b'0'..=b'7' if !ended => {
                started = true;
                value = value
                    .checked_mul(8)
                    .and_then(|v| v.checked_add((b - b'0') as u64))
                    .ok_or(Errno::Invalid)?
            }
            _ => return Err(Errno::Invalid),
        }
    }
    Ok(value)
}
fn field(bytes: &[u8]) -> Result<&[u8], Errno> {
    let n = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    if bytes[n..].iter().any(|b| *b != 0) {
        return Err(Errno::Invalid);
    }
    Ok(&bytes[..n])
}
impl<D: SectorDevice> BootArchive<D> {
    pub fn mount(disk: D, first: u64, sectors: u64) -> Result<Self, Errno> {
        if sectors < 2
            || first
                .checked_add(sectors)
                .is_none_or(|e| e > disk.sectors())
        {
            return Err(Errno::Invalid);
        }
        let mut r = Self {
            key: ServiceKey::new()?,
            disk,
            first,
            sectors,
            entries: array::from_fn(|_| None),
            descriptions: [None; 128],
            actors: [None; 16],
            next: 1024,
            image: [0; EXEC_BYTES],
            libraries: [[0; EXEC_BYTES]; super::LIBRARIES],
            lengths: [0; super::LIBRARIES],
            names: [super::linker::Name::EMPTY; super::LIBRARIES],
        };
        let mut at = 0;
        let mut count = 0;
        loop {
            let mut header = [0; 512];
            r.sector(at, &mut header)?;
            if header == [0; 512] {
                r.sector(at + 1, &mut header)?;
                if header != [0; 512] {
                    return Err(Errno::Invalid);
                }
                return Ok(r);
            }
            if &header[257..263] != b"ustar\0" || &header[263..265] != b"00" {
                return Err(Errno::Invalid);
            }
            let sum: u64 = header
                .iter()
                .enumerate()
                .map(|(i, b)| {
                    if (148..156).contains(&i) {
                        32
                    } else {
                        *b as u64
                    }
                })
                .sum();
            if octal(&header[148..156])? != sum {
                return Err(Errno::Invalid);
            }
            let bytes = octal(&header[124..136])?;
            let mode = octal(&header[100..108])?;
            let end = at
                .checked_add(1)
                .and_then(|n| bytes.checked_add(511).and_then(|b| n.checked_add(b / 512)))
                .filter(|e| *e < sectors)
                .ok_or(Errno::Invalid)?;
            let mut name = [0; 256];
            name[0] = b'/';
            let mut len = 1;
            let prefix = field(&header[345..500])?;
            let basename = field(&header[..100])?;
            for component in [prefix, basename] {
                if component.is_empty() {
                    continue;
                }
                if len > 1 {
                    name[len] = b'/';
                    len += 1;
                }
                let next = len
                    .checked_add(component.len())
                    .filter(|e| *e < 256)
                    .ok_or(Errno::Invalid)?;
                name[len..next].copy_from_slice(component);
                len = next;
            }
            if header[156] == b'5' {
                if bytes != 0 {
                    return Err(Errno::Invalid);
                }
                if len > 1 && name[len - 1] == b'/' {
                    len -= 1;
                }
                super::services::validate_path(&name[..len])?;
            } else {
                if header[156] != b'0' && header[156] != 0 {
                    return Err(Errno::Permission);
                }
                super::services::validate_path(&name[..len])?;
                if mode & 0o6000 != 0
                    || r.entries
                        .iter()
                        .flatten()
                        .any(|e| e.name[..e.len] == name[..len])
                {
                    return Err(Errno::Permission);
                }
                if count >= r.entries.len() {
                    return Err(Errno::TooManyFiles);
                }
                r.entries[count] = Some(Entry {
                    name,
                    len,
                    first: at + 1,
                    bytes,
                    mode,
                });
                count += 1;
            }
            at = end;
        }
    }
    fn sector(&mut self, sector: u64, data: &mut [u8; 512]) -> Result<(), Errno> {
        if sector >= self.sectors {
            return Err(Errno::Invalid);
        }
        self.disk
            .read_sector(self.first + sector, data)
            .map_err(|_| Errno::Io)
    }
    pub fn bind(&mut self, pid: Pid) -> Result<(), Errno> {
        if self.actors.contains(&Some(pid)) {
            return Err(Errno::Permission);
        }
        let at = self
            .actors
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Again)?;
        self.actors[at] = Some(pid);
        Ok(())
    }
    pub fn open_descriptions(&self) -> usize {
        self.descriptions.iter().flatten().count()
    }
    pub fn bound_processes(&self) -> usize {
        self.actors.iter().flatten().count()
    }
    fn find(&self, pid: Pid, path: &str) -> Result<usize, Errno> {
        if !self.actors.contains(&Some(pid)) {
            return Err(Errno::Permission);
        }
        super::services::validate_path(path.as_bytes())?;
        self.entries
            .iter()
            .position(|e| e.is_some_and(|e| e.name[..e.len] == *path.as_bytes()))
            .ok_or(Errno::NotFound)
    }
    fn description(&self, id: u64) -> Result<usize, Errno> {
        self.descriptions
            .iter()
            .position(|d| d.is_some_and(|d| d.id == id))
            .ok_or(Errno::BadHandle)
    }
    fn read_entry(&mut self, e: Entry, position: u64, out: &mut [u8]) -> IoResult {
        let count = (out.len() as u64).min(e.bytes.saturating_sub(position)) as usize;
        let mut done = 0;
        while done < count {
            let at = position + done as u64;
            let mut sector = [0; 512];
            if let Err(error) = self.sector(e.first + at / 512, &mut sector) {
                return IoResult::Failed {
                    completed: done,
                    error,
                };
            }
            let offset = (at % 512) as usize;
            let n = (count - done).min(512 - offset);
            out[done..done + n].copy_from_slice(&sector[offset..offset + n]);
            done += n;
        }
        IoResult::Complete(done)
    }
}
impl<D: SectorDevice> FileServices for BootArchive<D> {
    fn key(&self) -> &ServiceKey {
        &self.key
    }
    fn open(&mut self, pid: Pid, path: &str, o: OpenOptions) -> Result<u64, Errno> {
        let o = OpenOptions::new(o.0)?;
        if o.write() {
            return Err(Errno::Permission);
        }
        let entry = self.find(pid, path)?;
        if self.entries[entry].expect("entry").mode & 0o444 == 0 {
            return Err(Errno::Permission);
        }
        let at = self
            .descriptions
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::TooManyFiles)?;
        let id = self.next;
        self.next = self
            .next
            .checked_add(1)
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or(Errno::TooManyFiles)?;
        self.descriptions[at] = Some(Description {
            id,
            entry,
            position: 0,
            references: 1,
        });
        Ok(id)
    }
    fn retain(&mut self, id: u64) -> Result<(), Errno> {
        let at = self.description(id)?;
        let d = self.descriptions[at].as_mut().expect("description");
        d.references = d.references.checked_add(1).ok_or(Errno::TooManyFiles)?;
        Ok(())
    }
    fn close(&mut self, id: u64) {
        let at = self.description(id).expect("owned description");
        let d = self.descriptions[at].as_mut().expect("description");
        d.references -= 1;
        if d.references == 0 {
            self.descriptions[at] = None;
        }
    }
    fn seek(&mut self, id: u64, offset: i64, whence: u64) -> Result<u64, Errno> {
        let at = self.description(id)?;
        let d = self.descriptions[at].as_mut().expect("description");
        let base = match whence {
            0 => 0,
            1 => d.position,
            2 => self.entries[d.entry].expect("entry").bytes,
            _ => return Err(Errno::Invalid),
        };
        let value = (base as i128) + (offset as i128);
        if !(0..=i64::MAX as i128).contains(&value) {
            return Err(Errno::Invalid);
        }
        d.position = value as u64;
        Ok(d.position)
    }
    fn length(&mut self, id: u64) -> Result<u64, Errno> {
        let at = self.description(id)?;
        Ok(
            self.entries[self.descriptions[at].expect("description").entry]
                .expect("entry")
                .bytes,
        )
    }
    fn sync(&mut self, id: u64) -> Result<(), Errno> {
        self.description(id).map(|_| ())
    }
    fn executable(&mut self, pid: Pid, path: &str, limit: usize) -> Result<&[u8], Errno> {
        let at = self.find(pid, path)?;
        let e = self.entries[at].expect("entry");
        if e.mode & 0o111 == 0 {
            return Err(Errno::Permission);
        }
        if e.bytes > limit.min(EXEC_BYTES) as u64 {
            return Err(Errno::TooBig);
        }
        let mut done = 0usize;
        while done < e.bytes as usize {
            let mut sector = [0; 512];
            self.sector(e.first + done as u64 / 512, &mut sector)?;
            let n = (e.bytes as usize - done).min(512);
            self.image[done..done + n].copy_from_slice(&sector[..n]);
            done += n;
        }
        Ok(&self.image[..done])
    }
    fn inherit(&mut self, parent: Pid, child: Pid) -> Result<(), Errno> {
        if !self.actors.contains(&Some(parent)) {
            return Err(Errno::Permission);
        }
        self.bind(child)
    }
    fn executable_set(
        &mut self,
        pid: Pid,
        path: &str,
        limit: usize,
    ) -> Result<super::ExecutableSet<'_>, Errno> {
        let main_len = self.executable(pid, path, limit.min(EXEC_BYTES))?.len();
        self.lengths = [0; super::LIBRARIES];
        self.names = [super::linker::Name::EMPTY; super::LIBRARIES];
        let mut count = 0;
        super::linker::dependencies(
            &super::Image::parse(&self.image[..main_len]).map_err(|_| Errno::Invalid)?,
            &mut self.names,
            &mut count,
        )
        .map_err(|_| Errno::Invalid)?;
        let mut at = 0;
        let mut used = main_len;
        while at < count {
            let (path, n) = self.names[at].path();
            let e = self.entries
                [self.find(pid, core::str::from_utf8(&path[..n]).expect("library path"))?]
            .expect("entry");
            if e.mode & 0o111 == 0 {
                return Err(Errno::Permission);
            }
            if e.bytes > EXEC_BYTES as u64 || e.bytes as usize > limit.saturating_sub(used) {
                return Err(Errno::TooBig);
            }
            let mut done = 0;
            while done < e.bytes as usize {
                let mut sector = [0; 512];
                self.sector(e.first + done as u64 / 512, &mut sector)?;
                let n = (e.bytes as usize - done).min(512);
                self.libraries[at][done..done + n].copy_from_slice(&sector[..n]);
                done += n;
            }
            let parsed = super::Image::parse_library(
                &self.libraries[at][..done],
                super::USER_BASE + (at as u64 + 1) * super::linker::LIBRARY_WINDOW,
            )
            .map_err(|_| Errno::Invalid)?;
            super::linker::dependencies(&parsed, &mut self.names, &mut count)
                .map_err(|_| Errno::Invalid)?;
            self.lengths[at] = done;
            used += done;
            at += 1;
        }
        Ok(super::ExecutableSet {
            main: &self.image[..main_len],
            libraries: array::from_fn(|i| {
                if i < count {
                    Some(super::Library {
                        name: self.names[i].as_str(),
                        bytes: &self.libraries[i][..self.lengths[i]],
                    })
                } else {
                    None
                }
            }),
        })
    }
    fn forget(&mut self, pid: Pid) {
        for p in &mut self.actors {
            if *p == Some(pid) {
                *p = None;
            }
        }
    }
}
impl<D: SectorDevice> DeviceIo for BootArchive<D> {
    fn files(&mut self) -> Option<&mut dyn FileServices> {
        Some(self)
    }
    fn read(&mut self, id: u64, out: &mut [u8]) -> IoResult {
        let at = match self.description(id) {
            Ok(at) => at,
            Err(error) => {
                return IoResult::Failed {
                    completed: 0,
                    error,
                }
            }
        };
        let d = self.descriptions[at].expect("description");
        let result = self.read_entry(self.entries[d.entry].expect("entry"), d.position, out);
        let n = match result {
            IoResult::Complete(n) | IoResult::Failed { completed: n, .. } => n,
        };
        self.descriptions[at]
            .as_mut()
            .expect("description")
            .position += n as u64;
        result
    }
    fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
        IoResult::Failed {
            completed: 0,
            error: Errno::Permission,
        }
    }
}
