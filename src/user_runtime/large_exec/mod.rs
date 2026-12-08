//! Bounded single-image exec snapshots; a loader prerequisite, not TLS.
//! The original Runtime, execute authority and PhysicalMemory-backed kernel heap
//! remain the only owners. No file-name, test-image or ambient-host bypass exists.
extern crate alloc;
use self::alloc::vec::Vec;
use super::{Boot, Errno, Error, FileServices, Pid, Runtime, Spawn};
use crate::memory::{Backend, PAGE_SIZE};
use crate::task_runtime::policy::IoAdmission;

pub const MAX_BYTES: usize = 256 * PAGE_SIZE as usize;
/// One snapshot under the existing serialized Runtime, backed at boot by the
/// original PhysicalMemory kernel allocation, including allocator slack.
pub const HEAP_PAGES: usize = MAX_BYTES / PAGE_SIZE as usize + 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutableInfo {
    bytes: usize,
    pages: usize,
    io_bytes: usize,
}
impl ExecutableInfo {
    pub fn new(bytes: usize) -> Result<Self, Errno> {
        if bytes <= super::EXEC_BYTES || bytes > MAX_BYTES {
            return Err(Errno::TooBig);
        }
        Ok(Self {
            bytes,
            pages: bytes.div_ceil(PAGE_SIZE as usize),
            io_bytes: bytes.div_ceil(512) * 512,
        })
    }
    pub fn bytes(self) -> usize {
        self.bytes
    }
    pub fn pages(self) -> usize {
        self.pages
    }
    pub fn io_bytes(self) -> usize {
        self.io_bytes
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutableKind {
    Small,
    Large(ExecutableInfo),
}
/// Partial buffers have no executable view. Failure drops their allocation.
pub(super) struct SnapshotBuffer {
    bytes: Vec<u8>,
    copied: usize,
}
impl SnapshotBuffer {
    pub(super) fn new(info: ExecutableInfo) -> Result<Self, Errno> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(info.bytes())
            .map_err(|_| Errno::NoMemory)?;
        // Even a conforming allocator may return excess capacity. Do not
        // retain more pages than the caller has already committed.
        if bytes.capacity().div_ceil(PAGE_SIZE as usize) > info.pages() {
            return Err(Errno::NoMemory);
        }
        bytes.resize(info.bytes(), 0);
        Ok(Self { bytes, copied: 0 })
    }
    pub(super) fn copy_at(&mut self, offset: usize, data: &[u8]) -> Result<(), Errno> {
        if offset != self.copied {
            return Err(Errno::Invalid);
        }
        let end = offset.checked_add(data.len()).ok_or(Errno::TooBig)?;
        self.bytes
            .get_mut(offset..end)
            .ok_or(Errno::Invalid)?
            .copy_from_slice(data);
        self.copied = end;
        Ok(())
    }
    pub(super) fn seal(self) -> Result<ExecutableSnapshot, Errno> {
        if self.copied != self.bytes.len() {
            return Err(Errno::Io);
        }
        Ok(ExecutableSnapshot { bytes: self.bytes })
    }
}
/// Not Clone and no mutable bytes API. The unchanged parser borrows this owner.
pub struct ExecutableSnapshot {
    bytes: Vec<u8>,
}
impl ExecutableSnapshot {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}
pub struct SnapshotRead {
    pub outcome: Result<ExecutableSnapshot, Errno>,
    /// Whole-sector issued I/O cost, including a failed sector read.
    pub charged_bytes: usize,
}

impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    Runtime<B, F, V, M, C>
{
    #[inline(never)]
    pub(super) fn load_large_authorized(
        &mut self,
        parent: Pid,
        path: &str,
        args: &[&[u8]],
        env: &[&[u8]],
        files: &mut dyn FileServices,
        info: ExecutableInfo,
    ) -> Result<Boot, Errno> {
        let p = self.process(parent).map_err(super::program::as_errno)?;
        // Physical backing belongs to the original boot heap; commitment belongs
        // to this exact caller/space. No second physical pool or user VMA exists.
        let charge = self
            .memory
            .reserve_kernel_backed(p.space, info.pages())
            .map_err(|e| super::program::as_errno(Error::Memory(e)))?;
        let result = (|| {
            let permit = match self.io.admit(p.task, info.io_bytes() as u64, self.now()) {
                IoAdmission::Permit(permit) => permit,
                IoAdmission::Wait { .. } => return Err(Errno::Again),
                _ => return Err(Errno::Invalid),
            };
            // No early return between admission and settlement; errors pay too.
            let read = files.large_executable(parent, path, info);
            assert!(
                read.charged_bytes <= info.io_bytes(),
                "execute service exceeded I/O permit"
            );
            self.io
                .complete(permit, read.charged_bytes as u64)
                .expect("large image permit");
            let snapshot = read.outcome?;
            if snapshot.bytes().len() != info.bytes() {
                return Err(Errno::Invalid);
            }
            let set = super::ExecutableSet::single(snapshot.bytes());
            let image = super::linker::LinkPlan::large_single(&set, info.pages(), p.limit)
                .map_err(|e| super::program::as_errno(Error::Elf(e)))?;
            let loaded = self
                .spawn_plan(
                    &image,
                    Spawn {
                        parent: Some(parent),
                        priority: p.priority,
                        pages: p.limit,
                        bandwidth: p.bandwidth,
                        args,
                        env,
                        realtime: None,
                    },
                )
                .map_err(super::program::as_errno);
            // spawn_plan has consumed its borrowing plan before the owner drops.
            drop(snapshot);
            loaded
        })();
        // Every success/error path drops the owner BEFORE removing its charge.
        self.memory
            .release_kernel_backed(charge)
            .expect("owned exec snapshot charge");
        result
    }
}
