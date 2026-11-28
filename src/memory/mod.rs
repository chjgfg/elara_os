//! Explicit, allocation-free memory policy shared by host and hardware backends.
//! Physical RAM, heap extents and address spaces have separate ownership ledgers.
mod backend;
mod compression;
#[cfg(feature = "memory-host")]
mod file_backend;
mod heap;
mod physical;
mod virtual_memory;
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "memory-host")]
pub use file_backend::{FileBackend, FileGrantError, FileWindow};
static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(1);
fn instance() -> u64 {
    NEXT_INSTANCE
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        .expect("memory instance namespace exhausted")
}
pub use backend::{Backend, BackendError, PAGE_BYTES};
pub use heap::{Heap, HeapBlock, HeapError, HeapStats};
pub use physical::{
    MemoryKind, MemoryRegion, Page, PageError, PagePin, PageRun, PhysicalMemory, PhysicalStats,
    Span, PAGE_SIZE,
};
pub use virtual_memory::SyncError;
pub use virtual_memory::{
    Access, Fault, Limit, MapMode, MemoryManager, ObjectId, Permissions, PressureCost, Reclaim,
    Resolution, ResolveError, Source, SpaceId, TransferError, Usage, VmError, VmStats,
};
#[cfg(all(test, feature = "memory-host"))]
mod file_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod virtual_tests;
