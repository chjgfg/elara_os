//! Explicit host filesystem capability adapter. This is not host mmap and does
//! not redirect the host Shell allocator. Mapped writers must use this VM domain;
//! unrelated writers/truncate are outside its coherence contract.
use super::{Backend, BackendError, Permissions, SectorDevice, SpaceId, PAGE_BYTES, PAGE_SIZE};
use crate::filesystem::{FileAccess, FileBehavior, FsError, ObjectBinding, OpenFile};
use std::array;
#[derive(Debug)]
pub enum FileGrantError {
    Filesystem(FsError),
    Invalid,
    Full,
    Duplicate,
    IdentityUnconfirmed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileWindow {
    pub cookie: u64,
    pub pages: u64,
    pub writable: bool,
    pub bytes: u64,
}
struct Granted {
    window: FileWindow,
    file: OpenFile,
}
/// Exclusive swap window on an already-authorized descriptor. Other users of
/// descriptor aliases must not mutate this window; external resize fails closed.
pub struct FileSwap {
    file: OpenFile,
    first: u64,
    sectors: u64,
    bytes: u64,
}
impl FileSwap {
    pub fn grant(file: OpenFile, first: u64, sectors: u64) -> Result<Self, FileGrantError> {
        let info = file.info().map_err(FileGrantError::Filesystem)?;
        if info.mode.access() != FileAccess::ReadWrite
            || info.mode.behavior() != FileBehavior::Preserve
            || sectors == 0
            || first
                .checked_add(sectors)
                .and_then(|n| n.checked_mul(512))
                .is_none_or(|n| n > info.length)
        {
            return Err(FileGrantError::Invalid);
        }
        Ok(Self {
            file,
            first,
            sectors,
            bytes: info.length,
        })
    }
    fn offset(&self, sector: u64) -> Result<u64, BackendError> {
        if sector >= self.sectors
            || self.file.info().map_err(|_| BackendError::Io)?.length != self.bytes
        {
            return Err(BackendError::Io);
        }
        Ok((self.first + sector) * 512)
    }
}
impl SectorDevice for FileSwap {
    fn sectors(&self) -> u64 {
        self.sectors
    }
    fn read_sector(&mut self, sector: u64, data: &mut [u8; 512]) -> Result<(), BackendError> {
        let offset = self.offset(sector)?;
        let mut staged = [0; 512];
        let mut completed = 0;
        while completed < 512 {
            let bytes = self
                .file
                .read_at(offset + completed as u64, 512 - completed)
                .map_err(|_| BackendError::PartialIo { completed })?;
            if bytes.is_empty() {
                return Err(BackendError::PartialIo { completed });
            }
            staged[completed..completed + bytes.len()].copy_from_slice(&bytes);
            completed += bytes.len();
        }
        *data = staged;
        Ok(())
    }
    fn write_sector(&mut self, sector: u64, data: &[u8; 512]) -> Result<(), BackendError> {
        let offset = self.offset(sector)?;
        let mut completed = 0;
        while completed < 512 {
            let n = self
                .file
                .write_at(offset + completed as u64, &data[completed..])
                .map_err(|_| BackendError::PartialIo { completed })?;
            if n == 0 {
                return Err(BackendError::PartialIo { completed });
            }
            completed += n;
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BackendError> {
        self.offset(0)?;
        self.file.sync_data().map_err(|_| BackendError::Io)
    }
}
pub struct FileBackend<B: Backend, const N: usize> {
    inner: B,
    files: [Option<Granted>; N],
}
impl<B: Backend, const N: usize> FileBackend<B, N> {
    pub fn new(inner: B) -> Self {
        Self {
            inner,
            files: array::from_fn(|_| None),
        }
    }
    /// No ambient paths: the descriptor has already passed filesystem ownership,
    /// permissions and lease admission. Descriptor aliases share one cache key.
    pub fn grant(&mut self, cookie: u64, file: OpenFile) -> Result<FileWindow, FileGrantError> {
        let info = file.info().map_err(FileGrantError::Filesystem)?;
        if info.length == 0
            || info.mode.access() == FileAccess::WriteOnly
            || info.mode.behavior() != FileBehavior::Preserve
        {
            return Err(FileGrantError::Invalid);
        }
        for g in self.files.iter().flatten() {
            if g.window.cookie == cookie {
                return Err(FileGrantError::Duplicate);
            }
            match file
                .compare_identity(&g.file)
                .map_err(FileGrantError::Filesystem)?
            {
                ObjectBinding::SameObject => return Err(FileGrantError::Duplicate),
                ObjectBinding::DifferentObject => {}
                _ => return Err(FileGrantError::IdentityUnconfirmed),
            }
        }
        let at = self
            .files
            .iter()
            .position(Option::is_none)
            .ok_or(FileGrantError::Full)?;
        let window = FileWindow {
            cookie,
            pages: info.length.div_ceil(PAGE_SIZE),
            writable: info.mode.access() == FileAccess::ReadWrite,
            bytes: info.length,
        };
        self.files[at] = Some(Granted { window, file });
        Ok(window)
    }
    pub fn inner(&self) -> &B {
        &self.inner
    }
    fn file(&self, cookie: u64, page: u64) -> Result<(&Granted, u64, usize), BackendError> {
        let g = self
            .files
            .iter()
            .flatten()
            .find(|g| g.window.cookie == cookie)
            .ok_or(BackendError::Io)?;
        if page >= g.window.pages
            || g.file.info().map_err(|_| BackendError::Io)?.length != g.window.bytes
        {
            return Err(BackendError::Io);
        }
        let offset = page * PAGE_SIZE;
        let count = (g.window.bytes - offset).min(PAGE_SIZE) as usize;
        Ok((g, offset, count))
    }
}
impl<B: Backend, const N: usize> Backend for FileBackend<B, N> {
    fn create(&mut self, s: SpaceId) -> Result<(), BackendError> {
        self.inner.create(s)
    }
    fn destroy(&mut self, s: SpaceId) {
        self.inner.destroy(s);
    }
    fn activate(&mut self, s: Option<SpaceId>) {
        self.inner.activate(s);
    }
    fn is_active(&self, s: SpaceId) -> bool {
        self.inner.is_active(s)
    }
    fn prepare_huge(&mut self, s: SpaceId, v: u64) -> Result<(), BackendError> {
        self.inner.prepare_huge(s, v)
    }
    fn install_huge(&mut self, s: SpaceId, v: u64, p: u64, a: Permissions) {
        self.inner.install_huge(s, v, p, a);
    }
    fn swap_out(&mut self, d: &[u8; PAGE_BYTES]) -> Result<super::Stored, super::SwapFailure> {
        self.inner.swap_out(d)
    }
    fn swap_in(
        &mut self,
        p: &super::SwapPage,
        d: &mut [u8; PAGE_BYTES],
    ) -> Result<(), BackendError> {
        self.inner.swap_in(p, d)
    }
    fn swap_release(&mut self, p: super::SwapPage) {
        self.inner.swap_release(p);
    }
    fn prepare(&mut self, s: SpaceId, v: u64) -> Result<(), BackendError> {
        self.inner.prepare(s, v)
    }
    fn install(&mut self, s: SpaceId, v: u64, p: u64, permissions: Permissions) {
        self.inner.install(s, v, p, permissions);
    }
    fn remove(&mut self, s: SpaceId, v: u64) {
        self.inner.remove(s, v);
    }
    fn read(&self, p: u64, d: &mut [u8; PAGE_BYTES]) {
        self.inner.read(p, d);
    }
    fn write(&mut self, p: u64, d: &[u8; PAGE_BYTES]) {
        self.inner.write(p, d);
    }
    fn load(
        &mut self,
        cookie: u64,
        page: u64,
        data: &mut [u8; PAGE_BYTES],
    ) -> Result<(), BackendError> {
        let (g, offset, count) = self.file(cookie, page)?;
        data.fill(0);
        let mut completed = 0;
        while completed < count {
            let bytes = g
                .file
                .read_at(offset + completed as u64, count - completed)
                .map_err(|_| BackendError::PartialIo { completed })?;
            if bytes.is_empty() {
                return Err(BackendError::PartialIo { completed });
            }
            data[completed..completed + bytes.len()].copy_from_slice(&bytes);
            completed += bytes.len();
        }
        Ok(())
    }
    fn store(
        &mut self,
        cookie: u64,
        page: u64,
        data: &[u8; PAGE_BYTES],
    ) -> Result<(), BackendError> {
        let (g, offset, count) = self.file(cookie, page)?;
        if !g.window.writable {
            return Err(BackendError::Io);
        }
        let mut completed = 0;
        while completed < count {
            let n = g
                .file
                .write_at(offset + completed as u64, &data[completed..count])
                .map_err(|_| BackendError::PartialIo { completed })?;
            if n == 0 {
                return Err(BackendError::PartialIo { completed });
            }
            completed += n;
        }
        g.file
            .sync_data()
            .map_err(|_| BackendError::PartialIo { completed })
    }
}
