use super::compression::Compressed;
use super::{
    instance, Backend, BackendError, OfflineRegion, Page, PageError, PageRun, PhysicalMemory,
    PhysicalStats, Placement, PlacementCost, Span, SwapPage, PAGE_BYTES, PAGE_SIZE,
};
use crate::task_runtime::policy::{StoppedTask, TaskKey, TASKS};
use core::{array, matches};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpaceId {
    namespace: u64,
    slot: usize,
    generation: u64,
}
impl SpaceId {
    pub const fn namespace(self) -> u64 {
        self.namespace
    }
    pub const fn slot(self) -> usize {
        self.slot
    }
    pub const fn generation(self) -> u64 {
        self.generation
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectId {
    namespace: u64,
    slot: usize,
    generation: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Permissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}
impl Permissions {
    pub const READ: Self = Self {
        read: true,
        write: false,
        execute: false,
    };
    pub const WRITE: Self = Self {
        read: true,
        write: true,
        execute: false,
    };
    pub const EXECUTE: Self = Self {
        read: true,
        write: false,
        execute: true,
    };
    fn valid(self) -> bool {
        self.read && !(self.write && self.execute)
    }
    fn allows(self, access: Access) -> bool {
        match access {
            Access::Read => self.read,
            Access::Write => self.write,
            Access::Execute => self.execute,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Execute,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapMode {
    Private,
    Shared,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Anonymous,
    Object {
        id: ObjectId,
        first: u64,
        mode: MapMode,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit {
    pub pages: usize,
    pub priority: u8,
    pub killable: bool,
    pub protected: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmError {
    Invalid,
    Stale,
    Overlap,
    Missing,
    Permission,
    Quota,
    MetadataFull,
    Active,
    Busy,
    Pinned,
    Backend(BackendError),
    Physical(PageError),
    Evict { victim: TaskKey },
}
impl From<BackendError> for VmError {
    fn from(e: BackendError) -> Self {
        Self::Backend(e)
    }
}
impl From<PageError> for VmError {
    fn from(e: PageError) -> Self {
        Self::Physical(e)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Mapped,
    Present,
    Copied,
    Restored,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reclaim {
    NotAttempted,
    Cache {
        dirty: bool,
    },
    Compressed {
        bytes: usize,
    },
    Blocked {
        pinned: usize,
        shared: usize,
        incompressible: usize,
        store_full: bool,
    },
    WritebackFailed(BackendError),
    Swapped {
        written_bytes: usize,
        flushes: usize,
    },
    SwapFailed(super::SwapFailure),
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PressureCost {
    pub reclaimed_pages: usize,
    pub compressed_bytes: usize,
    pub written_pages: usize,
    pub swap_written_bytes: usize,
    pub swap_flushes: usize,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resolution {
    pub fault: Fault,
    pub cost: PressureCost,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolveError {
    pub error: VmError,
    pub cost: PressureCost,
    pub reclaim: Reclaim,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    pub committed: usize,
    /// Commitment backed by the original kernel heap, not extra user mappings.
    pub kernel_backed: usize,
    pub resident: usize,
    pub compressed: usize,
    pub swapped: usize,
    pub limit: usize,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferError {
    pub completed: usize,
    pub error: VmError,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncError {
    pub completed_pages: usize,
    pub error: VmError,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmStats {
    pub physical: PhysicalStats,
    pub spaces: usize,
    pub regions: usize,
    pub mappings: usize,
    pub cache_pages: usize,
    pub compressed_pages: usize,
    pub compressed_bytes: usize,
    pub swapped_pages: usize,
}
/// Non-cloneable instance/generation-bound transient commitment.
#[must_use = "drop the owned buffer before releasing its charge"]
#[derive(Debug)]
#[allow(dead_code)] // consumed only by the explicit large-exec profile
pub(crate) struct KernelBackedCharge {
    space: SpaceId,
    generation: u64,
    pages: usize,
}
#[derive(Clone, Copy)]
struct Space {
    id: SpaceId,
    task: TaskKey,
    limit: Limit,
    committed: usize,
    kernel_backed: Option<(u64, usize)>,
    placement: Placement,
    cursor: u64,
    placement_cost: Option<PlacementCost>,
}
#[derive(Clone, Copy)]
struct Region {
    space: SpaceId,
    start: u64,
    end: u64,
    permissions: Permissions,
    source: Source,
}
#[derive(Clone, Copy)]
enum ObjectKind {
    Shared,
    File { cookie: u64, writable: bool },
}
#[derive(Clone, Copy)]
struct Object {
    id: ObjectId,
    pages: u64,
    kind: ObjectKind,
}
struct Cache {
    object: ObjectId,
    index: u64,
    page: Page,
    dirty: bool,
}
enum Backing {
    Resident(Page),
    Compressed(usize),
    Swapped(SwapPage),
}
struct Mapping {
    space: SpaceId,
    address: u64,
    backing: Backing,
    cow: bool,
    locked: Option<super::PagePin>,
}

/// Exclusive memory authority: physical pages, VMAs, cache, compression and
/// task quotas share one pool. Fixed capacities bound all metadata and scanning.
/// Address spaces are lower-half, 4-KiB, W^X. Page zero is a permanent guard.
pub struct MemoryManager<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
{
    namespace: u64,
    sequence: u64,
    pool: PhysicalMemory<F>,
    backend: B,
    spaces: [Option<Space>; TASKS],
    regions: [Option<Region>; V],
    objects: [Option<Object>; V],
    cache: [Option<Cache>; M],
    mappings: [Option<Mapping>; M],
    compressed: [Option<Compressed>; C],
    active: Option<SpaceId>,
}
impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    MemoryManager<B, F, V, M, C>
{
    pub fn new(pool: PhysicalMemory<F>, backend: B) -> Self {
        Self {
            namespace: instance(),
            sequence: 0,
            pool,
            backend,
            spaces: [None; TASKS],
            regions: [None; V],
            objects: [None; V],
            cache: array::from_fn(|_| None),
            mappings: array::from_fn(|_| None),
            compressed: array::from_fn(|_| None),
            active: None,
        }
    }
    fn next(&mut self) -> Result<u64, VmError> {
        self.sequence = self.sequence.checked_add(1).ok_or(VmError::MetadataFull)?;
        Ok(self.sequence)
    }
    fn space(&self, id: SpaceId) -> Result<Space, VmError> {
        self.spaces
            .get(id.slot)
            .and_then(|s| *s)
            .filter(|s| s.id == id)
            .ok_or(VmError::Stale)
    }
    fn object(&self, id: ObjectId) -> Result<Object, VmError> {
        self.objects
            .get(id.slot)
            .and_then(|o| *o)
            .filter(|o| o.id == id)
            .ok_or(VmError::Stale)
    }
    pub fn backend(&self) -> &B {
        &self.backend
    }
    /// Return the stable task identity currently authorized for this address
    /// space. The generation check is performed by `space` before exposing it.
    pub fn owner(&self, id: SpaceId) -> Result<TaskKey, VmError> {
        Ok(self.space(id)?.task)
    }
    /// Transfers consume the manager, so an external caller cannot mutate the
    /// backend or pool while its mapping ledger remains live.
    pub fn into_parts(self) -> (PhysicalMemory<F>, B) {
        (self.pool, self.backend)
    }
    pub fn create(&mut self, task: TaskKey, limit: Limit) -> Result<SpaceId, VmError> {
        if limit.pages == 0 || self.spaces.iter().flatten().any(|s| s.task == task) {
            return Err(VmError::Invalid);
        }
        let slot = self
            .spaces
            .iter()
            .position(Option::is_none)
            .ok_or(VmError::MetadataFull)?;
        let id = SpaceId {
            namespace: self.namespace,
            slot,
            generation: self.next()?,
        };
        self.backend.create(id)?;
        self.spaces[slot] = Some(Space {
            id,
            task,
            limit,
            committed: 0,
            kernel_backed: None,
            placement: Placement::Any,
            cursor: 0,
            placement_cost: None,
        });
        Ok(id)
    }
    /// Account a buffer allocated from our already-owned kernel physical arena.
    /// This does not allocate another physical pool or a user VMA.
    #[allow(dead_code)] // used by large-exec; default builds preserve the API
    pub(crate) fn reserve_kernel_backed(
        &mut self,
        id: SpaceId,
        pages: usize,
    ) -> Result<KernelBackedCharge, VmError> {
        let s = self.space(id)?;
        if pages == 0 {
            return Err(VmError::Invalid);
        }
        if s.kernel_backed.is_some() {
            return Err(VmError::Busy);
        }
        let committed = s.committed.checked_add(pages).ok_or(VmError::Quota)?;
        if committed > s.limit.pages {
            return Err(VmError::Quota);
        }
        let generation = self.next()?;
        let s = self.spaces[id.slot].as_mut().expect("validated space");
        s.committed = committed;
        s.kernel_backed = Some((generation, pages));
        Ok(KernelBackedCharge {
            space: id,
            generation,
            pages,
        })
    }
    #[allow(dead_code)] // used by large-exec; default builds preserve the API
    pub(crate) fn release_kernel_backed(
        &mut self,
        charge: KernelBackedCharge,
    ) -> Result<(), (VmError, KernelBackedCharge)> {
        let valid = self
            .space(charge.space)
            .is_ok_and(|s| s.kernel_backed == Some((charge.generation, charge.pages)));
        if !valid {
            return Err((VmError::Stale, charge));
        }
        let s = self.spaces[charge.space.slot]
            .as_mut()
            .expect("validated charge");
        s.committed -= charge.pages;
        s.kernel_backed = None;
        Ok(())
    }
    pub fn activate(&mut self, id: Option<SpaceId>) -> Result<(), VmError> {
        if let Some(id) = id {
            self.space(id)?;
        }
        self.backend.activate(id);
        self.active = id;
        Ok(())
    }
    pub fn shared_object(&mut self, pages: u64) -> Result<ObjectId, VmError> {
        self.add_object(pages, ObjectKind::Shared)
    }
    /// File cookies are supplied by a capability-owning adapter, not path names.
    /// Duplicate registration of a live cookie is refused to prevent aliases
    /// bypassing the common page cache and dirty/writeback ledger.
    pub fn file_object(
        &mut self,
        cookie: u64,
        pages: u64,
        writable: bool,
    ) -> Result<ObjectId, VmError> {
        if self
            .objects
            .iter()
            .flatten()
            .any(|o| matches!(o.kind,ObjectKind::File {cookie:c,..} if c==cookie))
        {
            return Err(VmError::Busy);
        }
        self.add_object(pages, ObjectKind::File { cookie, writable })
    }
    fn add_object(&mut self, pages: u64, kind: ObjectKind) -> Result<ObjectId, VmError> {
        if pages == 0 || pages.checked_mul(PAGE_SIZE).is_none() {
            return Err(VmError::Invalid);
        }
        let slot = self
            .objects
            .iter()
            .position(Option::is_none)
            .ok_or(VmError::MetadataFull)?;
        let id = ObjectId {
            namespace: self.namespace,
            slot,
            generation: self.next()?,
        };
        self.objects[slot] = Some(Object { id, pages, kind });
        Ok(id)
    }
    fn range(start: u64, pages: usize) -> Result<u64, VmError> {
        let end = start
            .checked_add(
                (pages as u64)
                    .checked_mul(PAGE_SIZE)
                    .ok_or(VmError::Invalid)?,
            )
            .ok_or(VmError::Invalid)?;
        if pages == 0
            || start < PAGE_SIZE
            || !start.is_multiple_of(PAGE_SIZE)
            || end > 0x0000_8000_0000_0000
        {
            return Err(VmError::Invalid);
        }
        Ok(end)
    }
    pub fn map(
        &mut self,
        id: SpaceId,
        start: u64,
        pages: usize,
        permissions: Permissions,
        source: Source,
    ) -> Result<(), VmError> {
        let s = self.space(id)?;
        let end = Self::range(start, pages)?;
        if !permissions.valid() {
            return Err(VmError::Permission);
        }
        if let Source::Object { id, first, mode } = source {
            let o = self.object(id)?;
            if matches!(o.kind, ObjectKind::Shared) && mode == MapMode::Private {
                return Err(VmError::Invalid);
            }
            if first
                .checked_add(pages as u64)
                .is_none_or(|end| end > o.pages)
            {
                return Err(VmError::Invalid);
            }
            if permissions.write
                && mode == MapMode::Shared
                && matches!(
                    o.kind,
                    ObjectKind::File {
                        writable: false,
                        ..
                    }
                )
            {
                return Err(VmError::Permission);
            }
        }
        if self
            .regions
            .iter()
            .flatten()
            .any(|r| r.space == id && r.start < end && start < r.end)
        {
            return Err(VmError::Overlap);
        }
        if s.committed
            .checked_add(pages)
            .is_none_or(|n| n > s.limit.pages)
        {
            return Err(VmError::Quota);
        }
        let at = self
            .regions
            .iter()
            .position(Option::is_none)
            .ok_or(VmError::MetadataFull)?;
        self.regions[at] = Some(Region {
            space: id,
            start,
            end,
            permissions,
            source,
        });
        self.spaces[id.slot].as_mut().expect("live space").committed += pages;
        Ok(())
    }
    fn region(&self, id: SpaceId, address: u64) -> Result<Region, VmError> {
        self.space(id)?;
        self.regions
            .iter()
            .flatten()
            .find(|r| r.space == id && r.start <= address && address < r.end)
            .copied()
            .ok_or(VmError::Missing)
    }
    /// Validate the entire buffer before a device is allowed to consume input.
    /// This checks VMAs, not residency; callers must still handle copy faults.
    pub fn check_access(
        &self,
        id: SpaceId,
        address: u64,
        bytes: usize,
        access: Access,
    ) -> Result<(), VmError> {
        self.space(id)?;
        let end = address.checked_add(bytes as u64).ok_or(VmError::Invalid)?;
        if address < PAGE_SIZE || end > 0x0000_8000_0000_0000 {
            return Err(VmError::Invalid);
        }
        let mut cursor = address;
        while cursor < end {
            let region = self.region(id, cursor)?;
            if !region.permissions.allows(access) {
                return Err(VmError::Permission);
            }
            cursor = region.end.min(end);
        }
        Ok(())
    }
    fn mapped(&self, id: SpaceId, address: u64) -> Option<usize> {
        self.mappings.iter().position(|m| {
            m.as_ref()
                .is_some_and(|m| m.space == id && m.address == address)
        })
    }
    fn key(region: Region, address: u64) -> Option<(ObjectId, u64, MapMode)> {
        match region.source {
            Source::Anonymous => None,
            Source::Object { id, first, mode } => {
                Some((id, first + (address - region.start) / PAGE_SIZE, mode))
            }
        }
    }
    fn cache_at(&self, id: ObjectId, index: u64) -> Option<usize> {
        self.cache.iter().position(|c| {
            c.as_ref()
                .is_some_and(|c| c.object == id && c.index == index)
        })
    }
    fn permissions(&self, m: &Mapping) -> Permissions {
        let r = self.region(m.space, m.address).expect("mapped region");
        let mut p = r.permissions;
        if m.cow {
            p.write = false;
        }
        if let Some((id, index, MapMode::Shared)) = Self::key(r, m.address) {
            if matches!(
                self.object(id).expect("live object").kind,
                ObjectKind::File { .. }
            ) && self
                .cache_at(id, index)
                .is_some_and(|at| !self.cache[at].as_ref().expect("cache").dirty)
            {
                p.write = false;
            }
        }
        p
    }
    fn install(&mut self, at: usize) {
        let m = self.mappings[at].as_ref().expect("mapping");
        if let Backing::Resident(page) = &m.backing {
            self.backend.install(
                m.space,
                m.address,
                self.pool.address(page).expect("live page"),
                self.permissions(m),
            );
        }
    }
    fn allocate(&mut self, id: SpaceId) -> Result<Page, VmError> {
        let client = self.space(id)?;
        let next = client.cursor.checked_add(1).ok_or(VmError::MetadataFull)?;
        let result = self
            .pool
            .allocate_on(client.limit.protected, client.placement, client.cursor);
        if let Ok(placed) = result {
            let s = self.spaces[id.slot].as_mut().expect("space");
            s.cursor = next;
            s.placement_cost = Some(placed.cost);
            return Ok(placed.value);
        }
        result.map(|p| p.value).map_err(|e| {
            if matches!(e, PageError::Exhausted | PageError::Reserved) {
                if let Some(victim) = self
                    .spaces
                    .iter()
                    .flatten()
                    .filter(|s| {
                        s.id != id
                            && s.limit.killable
                            && !s.limit.protected
                            && s.limit.priority > client.limit.priority
                            && self.usage(s.id).is_ok_and(|u| u.resident > 0)
                    })
                    .max_by_key(|s| (s.limit.priority, self.usage(s.id).expect("space").resident))
                {
                    return VmError::Evict {
                        victim: victim.task,
                    };
                }
            }
            e.into()
        })
    }
    /// Reclaim cache/compress before returning the OOM decision. All completed
    /// reclamation/writeback costs stay visible even when resolution fails.
    pub fn resolve(
        &mut self,
        id: SpaceId,
        address: u64,
        access: Access,
    ) -> Result<Resolution, ResolveError> {
        let mut cost = PressureCost::default();
        loop {
            let error = match self.fault(id, address, access) {
                Ok(fault) => return Ok(Resolution { fault, cost }),
                Err(error) => error,
            };
            if !matches!(
                error,
                VmError::Physical(PageError::Exhausted | PageError::Reserved)
                    | VmError::Evict { .. }
            ) {
                return Err(ResolveError {
                    error,
                    cost,
                    reclaim: Reclaim::NotAttempted,
                });
            }
            let reclaim = match self.reclaim_one() {
                Reclaim::Blocked { .. } => self.swap_one(),
                result => result,
            };
            match reclaim {
                Reclaim::Cache { dirty } => {
                    cost.reclaimed_pages += 1;
                    cost.written_pages += usize::from(dirty);
                }
                Reclaim::Compressed { bytes } => {
                    cost.reclaimed_pages += 1;
                    cost.compressed_bytes += bytes;
                }
                Reclaim::Swapped {
                    written_bytes,
                    flushes,
                } => {
                    cost.reclaimed_pages += 1;
                    cost.swap_written_bytes += written_bytes;
                    cost.swap_flushes += flushes;
                }
                Reclaim::SwapFailed(failure) => {
                    cost.swap_written_bytes += failure.io.written_bytes;
                    cost.swap_flushes += failure.io.flushes;
                    return Err(ResolveError {
                        error,
                        cost,
                        reclaim,
                    });
                }
                _ => {
                    return Err(ResolveError {
                        error,
                        cost,
                        reclaim,
                    })
                }
            }
            // No other task runs here. Every successful reclaim removes one
            // resident frame, so there can be at most F commits in this call.
            assert!(
                cost.reclaimed_pages <= F,
                "reclaim failed to reduce residency"
            );
        }
    }
    pub fn fault(&mut self, id: SpaceId, address: u64, access: Access) -> Result<Fault, VmError> {
        let r = self.region(id, address)?;
        if !r.permissions.allows(access) {
            return Err(VmError::Permission);
        }
        let address = address & !(PAGE_SIZE - 1);
        if let Some(at) = self.mapped(id, address) {
            if matches!(
                self.mappings[at].as_ref().expect("mapping").backing,
                Backing::Swapped(_)
            ) {
                let page = self.allocate(id)?;
                let mut data = [0; PAGE_BYTES];
                let Backing::Swapped(slot) = &self.mappings[at].as_ref().expect("mapping").backing
                else {
                    unreachable!()
                };
                if let Err(e) = self.backend.swap_in(slot, &mut data) {
                    self.pool.release(page).expect("swap-in rollback");
                    return Err(e.into());
                }
                self.backend.write(self.pool.address(&page)?, &data);
                let old = core::mem::replace(
                    &mut self.mappings[at].as_mut().expect("mapping").backing,
                    Backing::Resident(page),
                );
                self.install(at);
                if let Backing::Swapped(slot) = old {
                    self.backend.swap_release(slot);
                }
                return Ok(Fault::Restored);
            }
            if let Backing::Compressed(slot) = self.mappings[at].as_ref().expect("mapping").backing
            {
                let page = self.allocate(id)?;
                let mut data = [0; PAGE_BYTES];
                self.compressed[slot]
                    .as_ref()
                    .expect("compressed")
                    .decode(&mut data);
                self.backend.write(self.pool.address(&page)?, &data);
                self.mappings[at].as_mut().expect("mapping").backing = Backing::Resident(page);
                self.compressed[slot] = None;
                self.install(at);
                return Ok(Fault::Restored);
            }
            if access == Access::Write && self.mappings[at].as_ref().expect("mapping").cow {
                if self.mappings[at]
                    .as_ref()
                    .expect("mapping")
                    .locked
                    .is_some()
                {
                    return Err(VmError::Pinned);
                }
                let old = match &self.mappings[at].as_ref().expect("mapping").backing {
                    Backing::Resident(p) => p,
                    _ => unreachable!(),
                };
                if self.pool.references(old)? > 1 {
                    let old_address = self.pool.address(old)?;
                    let page = self.allocate(id)?;
                    let mut data = [0; PAGE_BYTES];
                    self.backend.read(old_address, &mut data);
                    self.backend.write(self.pool.address(&page)?, &data);
                    let old = core::mem::replace(
                        &mut self.mappings[at].as_mut().expect("mapping").backing,
                        Backing::Resident(page),
                    );
                    self.mappings[at].as_mut().expect("mapping").cow = false;
                    self.install(at);
                    if let Backing::Resident(p) = old {
                        self.pool.release(p).expect("old COW reference");
                    }
                } else {
                    self.mappings[at].as_mut().expect("mapping").cow = false;
                    self.install(at);
                }
                return Ok(Fault::Copied);
            }
            if access == Access::Write {
                self.dirty(r, address);
                self.install(at);
            }
            return Ok(Fault::Present);
        }
        let at = self
            .mappings
            .iter()
            .position(Option::is_none)
            .ok_or(VmError::MetadataFull)?;
        self.backend.prepare(id, address)?;
        let page = if let Some((object, index, MapMode::Shared)) = Self::key(r, address) {
            if let Some(c) = self.cache_at(object, index) {
                self.pool
                    .retain(&self.cache[c].as_ref().expect("cache").page)?
            } else {
                let c = self
                    .cache
                    .iter()
                    .position(Option::is_none)
                    .ok_or(VmError::MetadataFull)?;
                let page = self.load_page(id, Some((object, index)))?;
                let reference = self.pool.retain(&page)?;
                self.cache[c] = Some(Cache {
                    object,
                    index,
                    page,
                    dirty: false,
                });
                reference
            }
        } else {
            self.load_page(id, Self::key(r, address).map(|(id, index, _)| (id, index)))?
        };
        self.mappings[at] = Some(Mapping {
            space: id,
            address,
            backing: Backing::Resident(page),
            cow: false,
            locked: None,
        });
        if access == Access::Write {
            self.dirty(r, address);
        }
        self.install(at);
        Ok(Fault::Mapped)
    }
    fn load_page(&mut self, id: SpaceId, object: Option<(ObjectId, u64)>) -> Result<Page, VmError> {
        let page = self.allocate(id)?;
        let mut data = [0; PAGE_BYTES];
        if let Some((object, index)) = object {
            if let Some(at) = self.cache_at(object, index) {
                self.backend.read(
                    self.pool
                        .address(&self.cache[at].as_ref().expect("cache").page)?,
                    &mut data,
                );
                self.backend.write(self.pool.address(&page)?, &data);
                return Ok(page);
            }
            if let ObjectKind::File { cookie, .. } = self.object(object)?.kind {
                if let Err(e) = self.backend.load(cookie, index, &mut data) {
                    self.pool.release(page).expect("load rollback");
                    return Err(e.into());
                }
            }
        }
        self.backend.write(self.pool.address(&page)?, &data);
        Ok(page)
    }
    fn dirty(&mut self, r: Region, address: u64) {
        if let Some((id, index, MapMode::Shared)) = Self::key(r, address) {
            let c = self.cache_at(id, index).expect("shared cache");
            self.cache[c].as_mut().expect("cache").dirty = true;
        }
    }
    /// Whole-region permission changes; partial VMA splitting is explicit caller
    /// work. No writable+executable interval can ever be installed.
    pub fn protect(
        &mut self,
        id: SpaceId,
        start: u64,
        permissions: Permissions,
    ) -> Result<(), VmError> {
        if !permissions.valid() {
            return Err(VmError::Permission);
        }
        let r = self.region(id, start)?;
        if r.start != start {
            return Err(VmError::Invalid);
        }
        if self.mappings.iter().flatten().any(|m| {
            m.space == id && r.start <= m.address && m.address < r.end && m.locked.is_some()
        }) {
            return Err(VmError::Pinned);
        }
        if let Source::Object {
            id,
            mode: MapMode::Shared,
            ..
        } = r.source
        {
            if permissions.write
                && matches!(
                    self.object(id)?.kind,
                    ObjectKind::File {
                        writable: false,
                        ..
                    }
                )
            {
                return Err(VmError::Permission);
            }
        }
        let at = self
            .regions
            .iter()
            .position(|v| v.is_some_and(|v| v.space == id && v.start == start))
            .expect("region");
        // A read-only fork may be made writable later: shared private frames
        // must still COW even if they were read-only at fork time.
        for i in 0..M {
            if let Some(m) = self.mappings[i]
                .as_mut()
                .filter(|m| m.space == id && r.start <= m.address && m.address < r.end)
            {
                if !matches!(
                    r.source,
                    Source::Object {
                        mode: MapMode::Shared,
                        ..
                    }
                ) {
                    if let Backing::Resident(p) = &m.backing {
                        if self.pool.references(p)? > 1 {
                            m.cow = true;
                        }
                    }
                }
            }
        }
        self.regions[at].as_mut().expect("region").permissions = permissions;
        for i in 0..M {
            if self.mappings[i]
                .as_ref()
                .is_some_and(|m| m.space == id && r.start <= m.address && m.address < r.end)
            {
                self.install(i);
            }
        }
        Ok(())
    }
    pub fn fork(
        &mut self,
        parent: SpaceId,
        task: TaskKey,
        limit: Limit,
    ) -> Result<SpaceId, VmError> {
        let p = self.space(parent)?;
        if p.kernel_backed.is_some() {
            return Err(VmError::Busy);
        }
        if p.committed > limit.pages {
            return Err(VmError::Quota);
        }
        let regions = self
            .regions
            .iter()
            .flatten()
            .filter(|r| r.space == parent)
            .count();
        let mappings = self
            .mappings
            .iter()
            .flatten()
            .filter(|m| m.space == parent)
            .count();
        if regions > self.regions.iter().filter(|r| r.is_none()).count()
            || mappings > self.mappings.iter().filter(|m| m.is_none()).count()
        {
            return Err(VmError::MetadataFull);
        }
        if self.mappings.iter().flatten().any(|m| {
            m.space == parent && (m.locked.is_some() || !matches!(m.backing, Backing::Resident(_)))
        }) {
            return Err(VmError::Busy);
        }
        let child = self.create(task, limit)?;
        // All fallible architecture preparation precedes parent protection.
        for m in self.mappings.iter().flatten().filter(|m| m.space == parent) {
            if let Err(e) = self.backend.prepare(child, m.address) {
                self.backend.destroy(child);
                self.spaces[child.slot] = None;
                return Err(e.into());
            }
            if let Backing::Resident(page) = &m.backing {
                let address = self.pool.address(page).expect("live page");
                let extra=self.mappings.iter().flatten().filter(|m|m.space==parent && matches!(&m.backing,Backing::Resident(p) if self.pool.address(p)==Ok(address))).count();
                if self.pool.references(page).expect("live page") as usize + extra
                    > u16::MAX as usize
                {
                    self.backend.destroy(child);
                    self.spaces[child.slot] = None;
                    return Err(PageError::RefOverflow.into());
                }
            }
        }
        for i in 0..V {
            if let Some(mut r) = self.regions[i].filter(|r| r.space == parent) {
                r.space = child;
                let at = self
                    .regions
                    .iter()
                    .position(Option::is_none)
                    .expect("preflight");
                self.regions[at] = Some(r);
            }
        }
        self.spaces[child.slot].as_mut().expect("child").committed = p.committed;
        for i in 0..M {
            if self.mappings[i].as_ref().is_some_and(|m| m.space == parent) {
                let m = self.mappings[i].as_ref().expect("mapping");
                let r = self.region(parent, m.address)?;
                let shared = matches!(
                    r.source,
                    Source::Object {
                        mode: MapMode::Shared,
                        ..
                    }
                );
                let page = match &m.backing {
                    Backing::Resident(page) => self.pool.retain(page).expect("preflight"),
                    _ => unreachable!(),
                };
                let address = m.address;
                if !shared {
                    self.mappings[i].as_mut().expect("mapping").cow = true;
                    self.install(i);
                }
                let at = self
                    .mappings
                    .iter()
                    .position(Option::is_none)
                    .expect("preflight");
                self.mappings[at] = Some(Mapping {
                    space: child,
                    address,
                    backing: Backing::Resident(page),
                    cow: !shared,
                    locked: None,
                });
                self.install(at);
            }
        }
        Ok(child)
    }
    pub fn pin(&mut self, id: SpaceId, address: u64) -> Result<(), VmError> {
        self.pin_inner(id, address, false)
    }
    /// User-copy pin: resolve writes through COW, but a read may safely retain
    /// a shared private frame. Fork/protect/unmap still reject the locked mapping.
    pub fn pin_access(&mut self, id: SpaceId, address: u64, access: Access) -> Result<(), VmError> {
        if access == Access::Execute {
            return Err(VmError::Permission);
        }
        self.fault(id, address, access)?;
        self.pin_inner(id, address, access == Access::Read)
    }
    fn pin_inner(&mut self, id: SpaceId, address: u64, read_only: bool) -> Result<(), VmError> {
        self.space(id)?;
        let at = self
            .mapped(id, address & !(PAGE_SIZE - 1))
            .ok_or(VmError::Missing)?;
        let m = self.mappings[at].as_mut().expect("mapping");
        if m.locked.is_some() || (m.cow && !read_only) {
            return Err(VmError::Busy);
        }
        match &m.backing {
            Backing::Resident(page) => m.locked = Some(self.pool.pin(page)?),
            _ => return Err(VmError::Missing),
        };
        Ok(())
    }
    pub fn unpin(&mut self, id: SpaceId, address: u64) -> Result<(), VmError> {
        self.space(id)?;
        let at = self
            .mapped(id, address & !(PAGE_SIZE - 1))
            .ok_or(VmError::Missing)?;
        let pin = self.mappings[at]
            .as_mut()
            .expect("mapping")
            .locked
            .take()
            .ok_or(VmError::Missing)?;
        self.pool.unpin(pin).expect("pin owned");
        Ok(())
    }
    fn remove_mapping(&mut self, at: usize) {
        let m = self.mappings[at].take().expect("mapping");
        self.backend.remove(m.space, m.address);
        if let Some(pin) = m.locked {
            self.pool.unpin(pin).expect("pin owned");
        }
        match m.backing {
            Backing::Resident(p) => self.pool.release(p).expect("mapping owned"),
            Backing::Compressed(slot) => self.compressed[slot] = None,
            Backing::Swapped(slot) => self.backend.swap_release(slot),
        }
    }
    pub fn unmap(&mut self, id: SpaceId, start: u64) -> Result<(), VmError> {
        let r = self.region(id, start)?;
        if start != r.start {
            return Err(VmError::Invalid);
        }
        if self.mappings.iter().flatten().any(|m| {
            m.space == id && r.start <= m.address && m.address < r.end && m.locked.is_some()
        }) {
            return Err(VmError::Pinned);
        }
        for i in 0..M {
            if self.mappings[i]
                .as_ref()
                .is_some_and(|m| m.space == id && r.start <= m.address && m.address < r.end)
            {
                self.remove_mapping(i);
            }
        }
        let at = self
            .regions
            .iter()
            .position(|v| v.is_some_and(|v| v.space == id && v.start == start))
            .expect("region");
        self.regions[at] = None;
        self.spaces[id.slot].as_mut().expect("space").committed -=
            ((r.end - r.start) / PAGE_SIZE) as usize;
        Ok(())
    }
    /// No externally supplied booleans stand in for a scheduler stop proof.
    /// A stopped-but-still-active CR3 is independently refused.
    /// Commit an exec image staged under a stopped, off-CPU task. Both address
    /// spaces must be inactive on EVERY CPU before their ownership can change.
    /// No fallible operation follows validation; the stopped proof then owns
    /// the old image and must be passed to destroy before its task is reaped.
    pub fn replace_image(
        &mut self,
        target: SpaceId,
        staged: &StoppedTask,
    ) -> Result<SpaceId, VmError> {
        self.check_image_replacement(target, staged)?;
        let old = self.space(target)?;
        let replacement = self
            .spaces
            .iter()
            .flatten()
            .find(|s| s.task == staged.key())
            .copied()
            .ok_or(VmError::Stale)?;
        if old.task == replacement.task {
            #[cfg(feature = "memory-host")]
            self.record_same_image_owner_failure(old.task, replacement.task, 8);
            return Err(VmError::Invalid);
        }
        if self.active == Some(target)
            || self.active == Some(replacement.id)
            || self.backend.is_active(target)
            || self.backend.is_active(replacement.id)
        {
            return Err(VmError::Active);
        }
        self.spaces[target.slot].as_mut().expect("target").task = replacement.task;
        let new = self.spaces[replacement.id.slot].as_mut().expect("staged");
        new.task = old.task;
        new.limit = old.limit;
        Ok(replacement.id)
    }
    #[cfg(feature = "memory-host")]
    fn record_image_replacement_failure(&self, task: TaskKey, target: SpaceId, phase: u64) {
        let mut event =
            crate::diagnostics::Event::new(crate::diagnostics::Kind::Task, 0xffff_0002, 0);
        event.severity = crate::diagnostics::Severity::Error;
        event.module = 1;
        // The VM only has TaskKey authority here, not the user-visible PID
        // required by TASK_VALID. Keep the full TaskKey in identity fields.
        event.identity = crate::diagnostics::Identity {
            namespace: task.namespace(),
            slot: task.slot() as u32,
            generation: task.generation(),
            pid: 0,
            tid: 0,
        };
        // Phases 4 and 5 distinguish the target SpaceId and staging TaskKey
        // lookup failures; the trailing values retain the target's stable ID.
        event.values = [phase, 2, target.slot as u64, target.generation];
        let _ = crate::diagnostics::EVENTS.emit(event);
    }
    #[cfg(feature = "memory-host")]
    fn record_same_image_owner_failure(
        &self,
        target_task: TaskKey,
        staged_task: TaskKey,
        phase: u64,
    ) {
        let mut event =
            crate::diagnostics::Event::new(crate::diagnostics::Kind::Task, 0xffff_0002, 0);
        event.severity = crate::diagnostics::Severity::Error;
        event.module = 1;
        // The VM only has TaskKey authority here, not the user-visible PID
        // required by TASK_VALID. Keep the full TaskKey in identity fields.
        // The namespace is shared by both keys on this rejection path. The
        // identity carries the target key; values carry phase, VmError::Invalid
        // (1), and the staged key's slot/generation.
        event.identity = crate::diagnostics::Identity {
            namespace: target_task.namespace(),
            slot: target_task.slot() as u32,
            generation: target_task.generation(),
            pid: 0,
            tid: 0,
        };
        event.values = [
            phase,
            1,
            staged_task.slot() as u64,
            u64::from(staged_task.generation()),
        ];
        let _ = crate::diagnostics::EVENTS.emit(event);
    }
    /// Preflight only: checks ownership, quota and pins without authorizing an
    /// exchange or requiring active CPUs to have detached yet. replace_image
    /// repeats these checks and independently enforces the all-CPU activity gate.
    pub fn check_image_replacement(
        &self,
        target: SpaceId,
        staged: &StoppedTask,
    ) -> Result<(), VmError> {
        let old = match self.space(target) {
            Ok(old) => old,
            Err(error) => {
                if error == VmError::Stale {
                    #[cfg(feature = "memory-host")]
                    self.record_image_replacement_failure(staged.key(), target, 4);
                }
                return Err(error);
            }
        };
        let Some(replacement) = self
            .spaces
            .iter()
            .flatten()
            .find(|s| s.task == staged.key())
        else {
            #[cfg(feature = "memory-host")]
            self.record_image_replacement_failure(staged.key(), target, 5);
            return Err(VmError::Stale);
        };
        if old.task == replacement.task {
            #[cfg(feature = "memory-host")]
            self.record_same_image_owner_failure(old.task, replacement.task, 7);
            return Err(VmError::Invalid);
        }
        if old.kernel_backed.is_some() || replacement.kernel_backed.is_some() {
            return Err(VmError::Busy);
        }
        if replacement.committed > old.limit.pages {
            return Err(VmError::Quota);
        }
        if self
            .mappings
            .iter()
            .flatten()
            .any(|m| (m.space == target || m.space == replacement.id) && m.locked.is_some())
        {
            return Err(VmError::Pinned);
        }
        Ok(())
    }
    pub fn destroy(&mut self, proof: StoppedTask) -> Result<usize, VmError> {
        let id = self
            .spaces
            .iter()
            .flatten()
            .find(|s| s.task == proof.key())
            .map(|s| s.id)
            .ok_or(VmError::Stale)?;
        if self.active == Some(id) || self.backend.is_active(id) {
            return Err(VmError::Active);
        }
        if self.space(id)?.kernel_backed.is_some() {
            return Err(VmError::Busy);
        }
        let count = self.usage(id)?.resident;
        for i in 0..M {
            if self.mappings[i].as_ref().is_some_and(|m| m.space == id) {
                self.remove_mapping(i);
            }
        }
        for r in &mut self.regions {
            if r.is_some_and(|r| r.space == id) {
                *r = None;
            }
        }
        self.backend.destroy(id);
        self.spaces[id.slot] = None;
        Ok(count)
    }
    fn flush_cache(&mut self, at: usize) -> Result<bool, BackendError> {
        let c = self.cache[at].as_ref().expect("cache");
        if !c.dirty {
            return Ok(false);
        }
        let ObjectKind::File { cookie, .. } = self.object(c.object).expect("object").kind else {
            return Ok(false);
        };
        let (object, index, physical) = (
            c.object,
            c.index,
            self.pool.address(&c.page).expect("cache page"),
        );
        // Revoke writes in every alias before taking the page snapshot. Keep
        // dirty on I/O failure; an explicit retry carries the whole-page cost.
        for m in self.mappings.iter().flatten() {
            if let Ok(r) = self.region(m.space, m.address) {
                if Self::key(r, m.address) == Some((object, index, MapMode::Shared)) {
                    let mut permissions = self.permissions(m);
                    permissions.write = false;
                    self.backend
                        .install(m.space, m.address, physical, permissions);
                }
            }
        }
        let mut data = [0; PAGE_BYTES];
        self.backend.read(physical, &mut data);
        self.backend.store(cookie, index, &data)?;
        self.cache[at].as_mut().expect("cache").dirty = false;
        Ok(true)
    }
    pub fn sync(&mut self, id: ObjectId) -> Result<usize, SyncError> {
        let object = self.object(id).map_err(|error| SyncError {
            completed_pages: 0,
            error,
        })?;
        if !matches!(object.kind, ObjectKind::File { .. }) {
            return Err(SyncError {
                completed_pages: 0,
                error: VmError::Invalid,
            });
        }
        let mut pages = 0;
        for i in 0..M {
            if self.cache[i].as_ref().is_some_and(|c| c.object == id) {
                pages += usize::from(self.flush_cache(i).map_err(|error| SyncError {
                    completed_pages: pages,
                    error: error.into(),
                })?);
            }
        }
        Ok(pages)
    }
    pub fn close_object(&mut self, id: ObjectId) -> Result<(), VmError> {
        self.object(id)?;
        if self
            .regions
            .iter()
            .flatten()
            .any(|r| matches!(r.source,Source::Object {id:i,..} if i==id))
        {
            return Err(VmError::Busy);
        }
        for i in 0..M {
            if self.cache[i].as_ref().is_some_and(|c| c.object == id) {
                self.flush_cache(i)?;
                let c = self.cache[i].take().expect("cache");
                self.pool.release(c.page).expect("cache owned");
            }
        }
        self.objects[id.slot] = None;
        Ok(())
    }
    /// Try unmapped file cache, then anonymous/private compression. resolve()
    /// attempts the configured swap device only after this returns Blocked.
    pub fn reclaim_one(&mut self) -> Reclaim {
        for i in 0..M {
            if let Some(c) = &self.cache[i] {
                if self.pool.references(&c.page) == Ok(1)
                    && self.pool.is_pinned(&c.page) == Ok(false)
                {
                    // Shared anonymous pages carry user state even without mappings.
                    // They are released only by explicit object destruction.
                    if !matches!(
                        self.object(c.object).expect("object").kind,
                        ObjectKind::File { .. }
                    ) {
                        continue;
                    }
                    let dirty = match self.flush_cache(i) {
                        Ok(v) => v,
                        Err(e) => return Reclaim::WritebackFailed(e),
                    };
                    let c = self.cache[i].take().expect("cache");
                    self.pool.release(c.page).expect("cache owned");
                    return Reclaim::Cache { dirty };
                }
            }
        }
        let mut pinned = 0;
        let mut shared = 0;
        let mut incompressible = 0;
        let slot = self.compressed.iter().position(Option::is_none);
        for i in 0..M {
            if let Some(m) = &self.mappings[i] {
                if let Backing::Resident(page) = &m.backing {
                    if self.pool.is_pinned(page) == Ok(true) {
                        pinned += 1;
                        continue;
                    }
                    if self.pool.references(page) != Ok(1) {
                        shared += 1;
                        continue;
                    }
                    let Some(slot) = slot else {
                        continue;
                    };
                    let mut data = [0; PAGE_BYTES];
                    // Revoke every writable translation before copying bytes.
                    // A remote fault waits for the manager, while IPIs remain serviceable.
                    self.backend.remove(m.space, m.address);
                    self.backend
                        .read(self.pool.address(page).expect("page"), &mut data);
                    let Some(encoded) = Compressed::encode(&data) else {
                        incompressible += 1;
                        self.install(i);
                        continue;
                    };
                    let bytes = encoded.len;
                    self.compressed[slot] = Some(encoded);
                    let old = core::mem::replace(
                        &mut self.mappings[i].as_mut().expect("mapping").backing,
                        Backing::Compressed(slot),
                    );
                    if let Backing::Resident(page) = old {
                        self.pool.release(page).expect("compressed owner");
                    }
                    // Exclusive COW page becomes private after restoration.
                    self.mappings[i].as_mut().expect("mapping").cow = false;
                    return Reclaim::Compressed { bytes };
                }
            }
        }
        Reclaim::Blocked {
            pinned,
            shared,
            incompressible,
            store_full: slot.is_none(),
        }
    }
    /// Kernel allocations draw from this same physical pool. The returned run
    /// keeps its ownership until the caller tears down all hardware references.
    pub fn kernel_allocate(
        &mut self,
        pages: usize,
        alignment: usize,
    ) -> Result<PageRun, PageError> {
        self.pool.allocate_run(pages, alignment, true)
    }
    pub fn kernel_address(&self, run: &PageRun) -> Result<u64, PageError> {
        self.pool.run_address(run)
    }
    pub fn kernel_release(&mut self, run: PageRun) -> Result<(), (PageError, PageRun)> {
        self.pool.release_run(run)
    }
    pub fn read(
        &mut self,
        id: SpaceId,
        address: u64,
        data: &mut [u8],
    ) -> Result<usize, TransferError> {
        self.transfer(id, address, data, None)
    }
    pub fn write(
        &mut self,
        id: SpaceId,
        address: u64,
        data: &[u8],
    ) -> Result<usize, TransferError> {
        self.transfer(id, address, &mut [], Some(data))
    }
    fn transfer(
        &mut self,
        id: SpaceId,
        address: u64,
        output: &mut [u8],
        input: Option<&[u8]>,
    ) -> Result<usize, TransferError> {
        self.space(id).map_err(|error| TransferError {
            completed: 0,
            error,
        })?;
        let len = input.map_or(output.len(), |v| v.len());
        let mut completed = 0;
        while completed < len {
            let result = (|| {
                let address = address
                    .checked_add(completed as u64)
                    .ok_or(VmError::Invalid)?;
                self.fault(
                    id,
                    address,
                    if input.is_some() {
                        Access::Write
                    } else {
                        Access::Read
                    },
                )?;
                let at = self
                    .mapped(id, address & !(PAGE_SIZE - 1))
                    .expect("fault mapped");
                let physical = match &self.mappings[at].as_ref().expect("mapping").backing {
                    Backing::Resident(p) => self.pool.address(p)?,
                    _ => unreachable!(),
                };
                let offset = (address % PAGE_SIZE) as usize;
                let count = (PAGE_BYTES - offset).min(len - completed);
                let mut page = [0; PAGE_BYTES];
                self.backend.read(physical, &mut page);
                if let Some(input) = input {
                    page[offset..offset + count]
                        .copy_from_slice(&input[completed..completed + count]);
                    self.backend.write(physical, &page);
                } else {
                    output[completed..completed + count]
                        .copy_from_slice(&page[offset..offset + count]);
                }
                Ok(count)
            })();
            match result {
                Ok(count) => completed += count,
                Err(error) => return Err(TransferError { completed, error }),
            }
        }
        Ok(completed)
    }
    pub fn usage(&self, id: SpaceId) -> Result<Usage, VmError> {
        let s = self.space(id)?;
        let mut u = Usage {
            committed: s.committed,
            kernel_backed: s.kernel_backed.map_or(0, |(_, pages)| pages),
            resident: 0,
            compressed: 0,
            swapped: 0,
            limit: s.limit.pages,
        };
        for m in self.mappings.iter().flatten().filter(|m| m.space == id) {
            match m.backing {
                Backing::Resident(_) => u.resident += 1,
                Backing::Compressed(_) => u.compressed += 1,
                Backing::Swapped(_) => u.swapped += 1,
            }
        }
        Ok(u)
    }
    pub fn stats(&self) -> VmStats {
        VmStats {
            physical: self.pool.stats(),
            spaces: self.spaces.iter().flatten().count(),
            regions: self.regions.iter().flatten().count(),
            mappings: self.mappings.iter().flatten().count(),
            cache_pages: self.cache.iter().flatten().count(),
            compressed_pages: self.compressed.iter().flatten().count(),
            compressed_bytes: self.compressed.iter().flatten().map(|c| c.len).sum(),
            swapped_pages: self
                .mappings
                .iter()
                .flatten()
                .filter(|m| matches!(m.backing, Backing::Swapped(_)))
                .count(),
        }
    }
}

#[path = "extensions.rs"]
mod extensions;

impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize> super::DmaMemory
    for MemoryManager<B, F, V, M, C>
{
    fn allocate_run(
        &mut self,
        pages: usize,
        alignment: usize,
        pinned: bool,
    ) -> Result<PageRun, PageError> {
        self.pool.allocate_run(pages, alignment, pinned)
    }
    fn run_address(&self, run: &PageRun) -> Result<u64, PageError> {
        self.pool.run_address(run)
    }
    fn release_run(&mut self, run: PageRun) -> Result<(), (PageError, PageRun)> {
        self.pool.release_run(run)
    }
    fn split_run(&self, run: PageRun) -> Result<super::RunPages, (PageError, PageRun)> {
        self.pool.split_run(run)
    }
    fn address(&self, page: &Page) -> Result<u64, PageError> {
        self.pool.address(page)
    }
    fn pin(&mut self, page: &Page) -> Result<super::PagePin, PageError> {
        self.pool.pin(page)
    }
    fn unpin(&mut self, pin: super::PagePin) -> Result<(), (PageError, super::PagePin)> {
        self.pool.unpin(pin)
    }
    fn release(&mut self, page: Page) -> Result<(), (PageError, Page)> {
        self.pool.release(page)
    }
}
