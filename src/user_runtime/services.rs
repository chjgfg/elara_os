//! Platform services behind the same process/capability and I/O authority.
use super::{Errno, Pid};
use core::sync::atomic::{AtomicU64, Ordering};
static SERVICES: AtomicU64 = AtomicU64::new(1);
/// Non-cloneable service identity. A Runtime never cleans resources in another instance.
pub struct ServiceKey(u64);
impl ServiceKey {
    pub fn new() -> Result<Self, Errno> {
        Ok(Self(
            SERVICES
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
                .map_err(|_| Errno::Again)?,
        ))
    }
    pub(super) fn raw(&self) -> u64 {
        self.0
    }
}

pub const PATH_BYTES: usize = 256;
pub const EXEC_BYTES: usize = 16 * 1024;
pub const EXEC_SET_BYTES: usize = EXEC_BYTES * (super::LIBRARIES + 1);
pub const OPEN_READ: u64 = 1;
pub const OPEN_WRITE: u64 = 2;
pub const OPEN_CREATE: u64 = 4;
pub const OPEN_EXCLUSIVE: u64 = 8;
pub const OPEN_TRUNCATE: u64 = 16;
pub const OPEN_APPEND: u64 = 32;
pub const OPEN_CLOEXEC: u64 = 64;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileInfo {
    pub kind: u64,
    pub length: u64,
    pub mode: u64,
}
#[derive(Clone, Copy)]
pub struct DirectoryItem {
    pub name: [u8; 256],
    pub length: usize,
    pub kind: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenOptions(pub u64);
impl OpenOptions {
    pub fn new(bits: u64) -> Result<Self, Errno> {
        if bits & !127 != 0
            || bits & 3 == 0
            || (bits & (OPEN_CREATE | OPEN_TRUNCATE | OPEN_APPEND) != 0 && bits & OPEN_WRITE == 0)
            || (bits & OPEN_EXCLUSIVE != 0 && bits & OPEN_CREATE == 0)
            || bits & (OPEN_TRUNCATE | OPEN_APPEND) == OPEN_TRUNCATE | OPEN_APPEND
        {
            return Err(Errno::Invalid);
        }
        Ok(Self(bits))
    }
    pub fn read(self) -> bool {
        self.0 & OPEN_READ != 0
    }
    pub fn write(self) -> bool {
        self.0 & OPEN_WRITE != 0
    }
    pub fn cloexec(self) -> bool {
        self.0 & OPEN_CLOEXEC != 0
    }
}

/// An owned open description, not a pathname or an ambient host descriptor.
/// Successful open/retain transfers one reference to Runtime; close consumes it.
/// Defaults fail closed so a read/write-only device never acquires filesystem power.
pub trait FileServices {
    fn key(&self) -> &ServiceKey;
    fn stat(&mut self, _caller: Pid, _path: &str) -> Result<FileInfo, Errno> {
        Err(Errno::NotImplemented)
    }
    fn directory(&mut self, caller: Pid, path: &str) -> Result<(), Errno> {
        if self.stat(caller, path)?.kind == 2 {
            Ok(())
        } else {
            Err(Errno::NotDirectory)
        }
    }
    fn readdir(
        &mut self,
        _caller: Pid,
        _path: &str,
        _index: usize,
    ) -> Result<Option<DirectoryItem>, Errno> {
        Err(Errno::NotImplemented)
    }
    fn mkdir(&mut self, _caller: Pid, _path: &str) -> Result<(), Errno> {
        Err(Errno::NotImplemented)
    }
    fn remove(&mut self, _caller: Pid, _path: &str, _directory: bool) -> Result<(), Errno> {
        Err(Errno::NotImplemented)
    }
    fn rename(&mut self, _caller: Pid, _from: &str, _to: &str) -> Result<(), Errno> {
        Err(Errno::NotImplemented)
    }
    /// Worst-case external cost for a metadata operation (e.g. journal commit).
    fn reservation(&self, _number: u64, _object: Option<u64>) -> u64 {
        1
    }
    fn open(&mut self, _caller: Pid, _path: &str, _options: OpenOptions) -> Result<u64, Errno> {
        Err(Errno::NotImplemented)
    }
    fn retain(&mut self, _object: u64) -> Result<(), Errno> {
        Err(Errno::NotImplemented)
    }
    fn close(&mut self, _object: u64) {}
    fn seek(&mut self, _object: u64, _offset: i64, _whence: u64) -> Result<u64, Errno> {
        Err(Errno::NotImplemented)
    }
    fn length(&mut self, _object: u64) -> Result<u64, Errno> {
        Err(Errno::NotImplemented)
    }
    fn truncate(&mut self, _object: u64, _length: u64) -> Result<(), Errno> {
        Err(Errno::NotImplemented)
    }
    fn sync(&mut self, _object: u64) -> Result<(), Errno> {
        Err(Errno::NotImplemented)
    }
    /// Immutable executable snapshot, execute-authorized as caller, <= limit.
    /// The runtime reserves limit bytes in its existing shaper BEFORE this call.
    fn executable(&mut self, _caller: Pid, _path: &str, _limit: usize) -> Result<&[u8], Errno> {
        Err(Errno::NotImplemented)
    }
    /// Execute-authorized sizing from resident metadata only; no payload I/O.
    /// Defaults retain the original small-image service behavior.
    #[cfg(feature = "large-exec")]
    fn large_executable_info(
        &mut self,
        _caller: Pid,
        _path: &str,
    ) -> Result<super::large_exec::ExecutableKind, Errno> {
        Ok(super::large_exec::ExecutableKind::Small)
    }
    /// Caller-reserved immutable owned snapshot. Repeat execute authorization.
    /// Failed or short reads preserve their already-issued I/O charge.
    #[cfg(feature = "large-exec")]
    fn large_executable(
        &mut self,
        _caller: Pid,
        _path: &str,
        _expected: super::large_exec::ExecutableInfo,
    ) -> super::large_exec::SnapshotRead {
        super::large_exec::SnapshotRead {
            outcome: Err(Errno::NotImplemented),
            charged_bytes: 0,
        }
    }
    fn executable_set(
        &mut self,
        caller: Pid,
        path: &str,
        limit: usize,
    ) -> Result<super::ExecutableSet<'_>, Errno> {
        self.executable(caller, path, limit.min(EXEC_BYTES))
            .map(super::ExecutableSet::single)
    }
    /// Bind the child to the parent's existing security domain. No privilege gain.
    fn inherit(&mut self, _parent: Pid, _child: Pid) -> Result<(), Errno> {
        Err(Errno::NotImplemented)
    }
    fn forget(&mut self, _pid: Pid) {}
}

/// Absolute UTF-8 namespace path; no host fallback, NUL, traversal or empty component.
pub fn validate_path(bytes: &[u8]) -> Result<&str, Errno> {
    let path = core::str::from_utf8(bytes).map_err(|_| Errno::Invalid)?;
    if path.len() < 2
        || path.len() >= PATH_BYTES
        || !path.starts_with('/')
        || path.bytes().any(|c| c == 0 || c == b'\\' || c < 32)
        || path[1..]
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Err(Errno::Invalid);
    }
    Ok(path)
}
