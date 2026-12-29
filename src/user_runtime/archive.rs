//! Read-only USTAR boot image and optional durable no-execute /data volume.
//! This is a boot-filesystem adapter, not a replacement for the host VFS.
use super::{DeviceIo, Errno, FileServices, IoResult, OpenOptions, Pid, ServiceKey, EXEC_BYTES};
use crate::memory::SectorDevice;
use core::array;
const POLICY_PATH: &str = "/data/netd.policy";
const MANUAL_PATH: &str = "/data/netd.manual";
fn reserved_config(path: &str) -> bool {
    path == POLICY_PATH || path == MANUAL_PATH
}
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
    options: OpenOptions,
}
pub struct BootArchive<D: SectorDevice> {
    key: ServiceKey,
    disk: D,
    data: Option<super::journal::Journal>,
    first: u64,
    sectors: u64,
    entries: [Option<Entry>; 32],
    descriptions: [Option<Description>; 128],
    actors: [Option<Pid>; 16],
    policy_writers: [bool; 16],
    manual_writers: [bool; 16],
    next: u64,
    image: [u8; EXEC_BYTES],
    interpreter: [u8; EXEC_BYTES],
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
            data: None,
            first,
            sectors,
            entries: array::from_fn(|_| None),
            descriptions: [None; 128],
            actors: [None; 16],
            policy_writers: [false; 16],
            manual_writers: [false; 16],
            next: 1024,
            image: [0; EXEC_BYTES],
            interpreter: [0; EXEC_BYTES],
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
    /// Attach a distinct explicitly bounded data window; never overwrite the boot archive.
    pub fn mount_writable(
        disk: D,
        first: u64,
        sectors: u64,
        data_first: u64,
    ) -> Result<Self, Errno> {
        let data_end = data_first
            .checked_add(super::journal::DATA_SECTORS)
            .ok_or(Errno::Invalid)?;
        let boot_end = first.checked_add(sectors).ok_or(Errno::Invalid)?;
        if data_first < boot_end && first < data_end {
            return Err(Errno::Invalid);
        }
        let mut r = Self::mount(disk, first, sectors)?;
        r.data = Some(super::journal::Journal::mount(&mut r.disk, data_first)?);
        Ok(r)
    }
    pub fn data_recovery(&self) -> Option<super::journal::Recovery> {
        self.data.as_ref().map(|d| d.recovery)
    }
    pub fn disk_cost(&self) -> super::journal::DiskCost {
        self.data
            .as_ref()
            .map_or(super::journal::DiskCost::default(), |d| d.cost)
    }
    fn entry_length(&self, entry: usize) -> Result<u64, Errno> {
        if entry < 32 {
            Ok(self.entries[entry].ok_or(Errno::BadHandle)?.bytes)
        } else {
            self.data
                .as_ref()
                .ok_or(Errno::BadHandle)?
                .length(entry - 32)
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
    /// Only a trusted launch binding grants persistent network policy editing.
    /// Service children of init receive ordinary /data rights only.
    pub fn grant_policy_writer(&mut self, pid: Pid) -> Result<(), Errno> {
        let at = self
            .actors
            .iter()
            .position(|p| *p == Some(pid))
            .ok_or(Errno::Permission)?;
        self.policy_writers[at] = true;
        Ok(())
    }
    fn policy_writer(&self, pid: Pid) -> bool {
        self.actors
            .iter()
            .enumerate()
            .any(|(i, p)| *p == Some(pid) && self.policy_writers[i])
    }
    /// A separate capability for desired manual configuration. Ordinary /data
    /// access and the DHCP-policy writer grant do not authorize this file.
    pub fn grant_manual_writer(&mut self, pid: Pid) -> Result<(), Errno> {
        let at = self
            .actors
            .iter()
            .position(|p| *p == Some(pid))
            .ok_or(Errno::Permission)?;
        self.manual_writers[at] = true;
        Ok(())
    }
    fn manual_writer(&self, pid: Pid) -> bool {
        self.actors
            .iter()
            .enumerate()
            .any(|(i, p)| *p == Some(pid) && self.manual_writers[i])
    }
    fn config_writer(&self, pid: Pid, path: &str) -> bool {
        match path {
            POLICY_PATH => self.policy_writer(pid),
            MANUAL_PATH => self.manual_writer(pid),
            _ => true,
        }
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
    fn candidate(&self, index: usize) -> Option<(&str, bool)> {
        if index < 32 {
            self.entries[index].as_ref().map(|e| {
                (
                    core::str::from_utf8(&e.name[..e.len]).expect("archive path"),
                    false,
                )
            })
        } else if index < 40 {
            self.data.as_ref().and_then(|d| d.item(index - 32))
        } else if index == 40 && self.data.is_some() {
            Some(("/data", true))
        } else {
            None
        }
    }
}
fn child_name<'a>(parent: &str, path: &'a str) -> Option<(&'a str, bool)> {
    let suffix = if parent == "/" {
        path.strip_prefix('/')?
    } else {
        path.strip_prefix(parent)?.strip_prefix('/')?
    };
    if suffix.is_empty() {
        return None;
    }
    let end = suffix.find('/').unwrap_or(suffix.len());
    Some((&suffix[..end], end < suffix.len()))
}
impl<D: SectorDevice> FileServices for BootArchive<D> {
    fn key(&self) -> &ServiceKey {
        &self.key
    }
    fn stat(&mut self, pid: Pid, path: &str) -> Result<super::FileInfo, Errno> {
        if !self.actors.contains(&Some(pid)) {
            return Err(Errno::Permission);
        }
        if path == "/" {
            return Ok(super::FileInfo {
                kind: 2,
                length: 0,
                mode: 0o555,
            });
        }
        super::services::validate_path(path.as_bytes())?;
        if path == "/data" || path.starts_with("/data/") {
            return self.data.as_ref().ok_or(Errno::NotFound)?.info(path);
        }
        if let Ok(i) = self.find(pid, path) {
            let e = self.entries[i].expect("archive entry");
            return Ok(super::FileInfo {
                kind: 1,
                length: e.bytes,
                mode: e.mode,
            });
        }
        if (0..41).any(|i| {
            self.candidate(i)
                .is_some_and(|(p, _)| child_name(path, p).is_some())
        }) {
            return Ok(super::FileInfo {
                kind: 2,
                length: 0,
                mode: 0o555,
            });
        }
        Err(Errno::NotFound)
    }
    fn readdir(
        &mut self,
        pid: Pid,
        path: &str,
        index: usize,
    ) -> Result<Option<super::DirectoryItem>, Errno> {
        self.directory(pid, path)?;
        let mut at = 0;
        for i in 0..41 {
            let Some((full, directory)) = self.candidate(i) else {
                continue;
            };
            let Some((name, implicit)) = child_name(path, full) else {
                continue;
            };
            if (0..i).any(|j| {
                self.candidate(j)
                    .and_then(|(p, _)| child_name(path, p))
                    .is_some_and(|(n, _)| n == name)
            }) {
                continue;
            }
            if at == index {
                let mut bytes = [0; 256];
                bytes[..name.len()].copy_from_slice(name.as_bytes());
                return Ok(Some(super::DirectoryItem {
                    name: bytes,
                    length: name.len(),
                    kind: if directory || implicit { 2 } else { 1 },
                }));
            }
            at += 1;
        }
        Ok(None)
    }
    fn mkdir(&mut self, pid: Pid, path: &str) -> Result<(), Errno> {
        if reserved_config(path) {
            return Err(Errno::Permission);
        }
        if !self.actors.contains(&Some(pid)) {
            return Err(Errno::Permission);
        }
        self.data
            .as_mut()
            .ok_or(Errno::Permission)?
            .create_kind(&mut self.disk, path, true)
            .map(|_| ())
    }
    fn remove(&mut self, pid: Pid, path: &str, directory: bool) -> Result<(), Errno> {
        if reserved_config(path) {
            return Err(Errno::Permission);
        }
        if !self.actors.contains(&Some(pid)) {
            return Err(Errno::Permission);
        }
        let data = self.data.as_mut().ok_or(Errno::Permission)?;
        let i = data.find(path)?;
        if self
            .descriptions
            .iter()
            .flatten()
            .any(|d| d.entry == 32 + i)
        {
            return Err(Errno::Busy);
        }
        data.remove(&mut self.disk, path, directory)
    }
    fn rename(&mut self, pid: Pid, from: &str, to: &str) -> Result<(), Errno> {
        if reserved_config(from) || reserved_config(to) {
            return Err(Errno::Permission);
        }
        if !self.actors.contains(&Some(pid)) {
            return Err(Errno::Permission);
        }
        self.data
            .as_mut()
            .ok_or(Errno::Permission)?
            .rename(&mut self.disk, from, to)
    }
    fn reservation(&self, number: u64, _object: Option<u64>) -> u64 {
        if self.data.is_some()
            && (number == 11 || number == 14 || number == 15 || (104..=107).contains(&number))
        {
            super::journal::COMMIT_BYTES
        } else {
            1
        }
    }
    fn open(&mut self, pid: Pid, path: &str, o: OpenOptions) -> Result<u64, Errno> {
        let o = OpenOptions::new(o.0)?;
        super::services::validate_path(path.as_bytes())?;
        if o.write() && !self.config_writer(pid, path) {
            return Err(Errno::Permission);
        }
        if !self.actors.contains(&Some(pid)) {
            return Err(Errno::Permission);
        }
        let at = self
            .descriptions
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::TooManyFiles)?;
        if self.next >= i64::MAX as u64 {
            return Err(Errno::TooManyFiles);
        }
        let entry = if path.starts_with("/data/") {
            let data = self.data.as_mut().ok_or(Errno::NotFound)?;
            let index = match data.find(path) {
                Ok(_) if o.0 & super::OPEN_EXCLUSIVE != 0 => return Err(Errno::Exists),
                Ok(i) => i,
                Err(Errno::NotFound) if o.0 & super::OPEN_CREATE != 0 => {
                    data.create(&mut self.disk, path)?
                }
                Err(e) => return Err(e),
            };
            if data.info(path)?.kind == 2 {
                return Err(Errno::IsDirectory);
            }
            if o.0 & super::OPEN_TRUNCATE != 0 {
                data.truncate(&mut self.disk, index, 0)?;
            }
            32 + index
        } else {
            if o.write() {
                return Err(Errno::Permission);
            }
            let index = self.find(pid, path)?;
            if self.entries[index].expect("entry").mode & 0o444 == 0 {
                return Err(Errno::Permission);
            }
            index
        };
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
            options: o,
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
        let d = self.descriptions[at].expect("description");
        let base = match whence {
            0 => 0,
            1 => d.position,
            2 => self.entry_length(d.entry)?,
            _ => return Err(Errno::Invalid),
        };
        let value = (base as i128) + (offset as i128);
        if !(0..=i64::MAX as i128).contains(&value) {
            return Err(Errno::Invalid);
        }
        self.descriptions[at]
            .as_mut()
            .expect("description")
            .position = value as u64;
        Ok(value as u64)
    }
    fn length(&mut self, id: u64) -> Result<u64, Errno> {
        let at = self.description(id)?;
        self.entry_length(self.descriptions[at].expect("description").entry)
    }
    fn truncate(&mut self, id: u64, length: u64) -> Result<(), Errno> {
        let at = self.description(id)?;
        let d = self.descriptions[at].expect("description");
        if !d.options.write() || d.entry < 32 {
            return Err(Errno::Permission);
        }
        self.data
            .as_mut()
            .ok_or(Errno::BadHandle)?
            .truncate(&mut self.disk, d.entry - 32, length)
    }
    fn sync(&mut self, id: u64) -> Result<(), Errno> {
        let at = self.description(id)?;
        let d = self.descriptions[at].expect("description");
        if d.entry < 32 {
            return Ok(());
        }
        self.data
            .as_mut()
            .ok_or(Errno::BadHandle)?
            .sync(&mut self.disk)
    }
    #[cfg(feature = "large-exec")]
    fn large_executable_info(
        &mut self,
        pid: Pid,
        path: &str,
    ) -> Result<super::large_exec::ExecutableKind, Errno> {
        use super::large_exec::{ExecutableInfo, ExecutableKind};
        let e = self.entries[self.find(pid, path)?].expect("entry");
        if e.mode & 0o111 == 0 {
            return Err(Errno::Permission);
        }
        let bytes = usize::try_from(e.bytes).map_err(|_| Errno::TooBig)?;
        if bytes <= EXEC_BYTES {
            Ok(ExecutableKind::Small)
        } else {
            ExecutableInfo::new(bytes).map(ExecutableKind::Large)
        }
    }
    #[cfg(feature = "large-exec")]
    fn large_executable(
        &mut self,
        pid: Pid,
        path: &str,
        expected: super::large_exec::ExecutableInfo,
    ) -> super::large_exec::SnapshotRead {
        use super::large_exec::{ExecutableKind, SnapshotBuffer, SnapshotRead};
        let mut charged_bytes = 0;
        let outcome = (|| {
            // The immutable boot-entry actor/mode gate is repeated after sizing.
            // Ordinary read handles and /data never confer execute authority.
            if self.large_executable_info(pid, path)? != ExecutableKind::Large(expected) {
                return Err(Errno::Invalid);
            }
            let e = self.entries[self.find(pid, path)?].expect("entry");
            let mut snapshot = SnapshotBuffer::new(expected)?;
            let mut done = 0;
            while done < expected.bytes() {
                let mut sector = [0; 512];
                charged_bytes += 512;
                self.sector(e.first + done as u64 / 512, &mut sector)?;
                let n = (expected.bytes() - done).min(512);
                snapshot.copy_at(done, &sector[..n])?;
                done += n;
            }
            snapshot.seal()
        })();
        SnapshotRead {
            outcome,
            charged_bytes,
        }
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
        let writer = self.policy_writer(parent);
        let manual = self.manual_writer(parent);
        self.bind(child)?;
        if writer {
            self.grant_policy_writer(child)?;
        }
        if manual {
            self.grant_manual_writer(child)?;
        }
        Ok(())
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
            &super::Image::metadata(&self.image[..main_len]).map_err(|_| Errno::Invalid)?,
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
        let mut interpreter_len = 0;
        let mut path_buf = [0; super::PATH_BYTES];
        let path_len = if let Some(path) = super::Image::metadata(&self.image[..main_len])
            .map_err(|_| Errno::Invalid)?
            .interpreter
        {
            path_buf[..path.len()].copy_from_slice(path.as_bytes());
            path.len()
        } else {
            0
        };
        if path_len != 0 {
            let path = core::str::from_utf8(&path_buf[..path_len]).expect("interpreter path");
            let e = self.entries[self.find(pid, path)?].expect("entry");
            if e.mode & 0o111 == 0 {
                return Err(Errno::Permission);
            }
            if e.bytes > EXEC_BYTES as u64 || e.bytes as usize > limit.saturating_sub(used) {
                return Err(Errno::TooBig);
            }
            while interpreter_len < e.bytes as usize {
                let mut sector = [0; 512];
                self.sector(e.first + interpreter_len as u64 / 512, &mut sector)?;
                let n = (e.bytes as usize - interpreter_len).min(512);
                self.interpreter[interpreter_len..interpreter_len + n]
                    .copy_from_slice(&sector[..n]);
                interpreter_len += n;
            }
            super::Image::parse_interpreter(
                &self.interpreter[..interpreter_len],
                super::INTERPRETER_BASE,
            )
            .map_err(|_| Errno::Invalid)?;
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
            interpreter: if path_len == 0 {
                None
            } else {
                Some(super::Interpreter {
                    path: super::Image::metadata(&self.image[..main_len])
                        .map_err(|_| Errno::Invalid)?
                        .interpreter
                        .expect("requested interpreter"),
                    bytes: &self.interpreter[..interpreter_len],
                })
            },
        })
    }
    fn forget(&mut self, pid: Pid) {
        for (i, p) in self.actors.iter_mut().enumerate() {
            if *p == Some(pid) {
                self.policy_writers[i] = false;
                self.manual_writers[i] = false;
                *p = None;
            }
        }
    }
}
impl<D: SectorDevice> DeviceIo for BootArchive<D> {
    fn reservation(&self, id: u64, input: bool, bytes: usize) -> u64 {
        if !input
            && self
                .description(id)
                .is_ok_and(|at| self.descriptions[at].is_some_and(|d| d.entry >= 32))
        {
            super::journal::COMMIT_BYTES
        } else if input {
            (bytes as u64).div_ceil(512).saturating_add(1) * 512
        } else {
            bytes as u64
        }
    }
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
        if !d.options.read() {
            return IoResult::Failed {
                completed: 0,
                error: Errno::Permission,
            };
        }
        let result = if d.entry < 32 {
            self.read_entry(self.entries[d.entry].expect("entry"), d.position, out)
        } else {
            match self
                .data
                .as_ref()
                .ok_or(Errno::BadHandle)
                .and_then(|data| data.read_file(d.entry - 32, d.position, out))
            {
                Ok(n) => IoResult::Complete(n),
                Err(error) => IoResult::Failed {
                    completed: 0,
                    error,
                },
            }
        };
        let n = match result {
            IoResult::Complete(n) | IoResult::Failed { completed: n, .. } => n,
        };
        self.descriptions[at]
            .as_mut()
            .expect("description")
            .position += n as u64;
        result
    }
    fn write(&mut self, id: u64, bytes: &[u8]) -> IoResult {
        let result = (|| {
            let at = self.description(id)?;
            let d = self.descriptions[at].expect("description");
            if !d.options.write() || d.entry < 32 {
                return Err(Errno::Permission);
            }
            let data = self.data.as_mut().ok_or(Errno::BadHandle)?;
            let position = if d.options.0 & super::OPEN_APPEND != 0 {
                data.length(d.entry - 32)?
            } else {
                d.position
            };
            let n = data.write_file(&mut self.disk, d.entry - 32, position, bytes)?;
            self.descriptions[at]
                .as_mut()
                .expect("description")
                .position = position + n as u64;
            Ok(n)
        })();
        match result {
            Ok(n) => IoResult::Complete(n),
            Err(error) => IoResult::Failed {
                completed: 0,
                error,
            },
        }
    }
}
