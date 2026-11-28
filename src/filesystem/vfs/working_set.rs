//! Process-wide reservations for decoded shared/domain Store workspaces.
//! These conservative work units are not OS RSS or the live-volume page cache.
use super::{block_store::Records, shared_store::Error};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, OnceLock,
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolMemoryUsage {
    pub reserved_bytes: usize,
    pub limit_bytes: usize,
}
pub struct PoolMemoryBudget {
    used: AtomicUsize,
    limit: usize,
}
impl PoolMemoryBudget {
    pub fn new(limit_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            used: AtomicUsize::new(0),
            limit: limit_bytes,
        })
    }
    pub fn usage(&self) -> PoolMemoryUsage {
        PoolMemoryUsage {
            reserved_bytes: self.used.load(Ordering::Acquire),
            limit_bytes: self.limit,
        }
    }
    fn acquire(&self, bytes: usize) -> Result<(), Error> {
        self.used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes).filter(|n| *n <= self.limit)
            })
            .map(|_| ())
            .map_err(|reserved| Error::WorkingSet {
                requested: bytes,
                reserved,
                limit: self.limit,
            })
    }
    pub(crate) fn reserve(self: &Arc<Self>, bytes: usize) -> Result<Reservation, Error> {
        self.acquire(bytes)?;
        Ok(Reservation {
            budget: self.clone(),
            bytes,
        })
    }
}
pub fn pool_memory_usage() -> PoolMemoryUsage {
    default_budget().usage()
}
pub(crate) fn default_budget() -> Arc<PoolMemoryBudget> {
    static BUDGET: OnceLock<Arc<PoolMemoryBudget>> = OnceLock::new();
    BUDGET
        .get_or_init(|| PoolMemoryBudget::new(crate::config::POOL_WORKING_SET_BYTES))
        .clone()
}
pub(crate) struct Reservation {
    budget: Arc<PoolMemoryBudget>,
    bytes: usize,
}
impl Reservation {
    pub(crate) fn grow(&mut self, bytes: usize) -> Result<(), Error> {
        if bytes > self.bytes {
            self.budget.acquire(bytes - self.bytes)?;
            self.bytes = bytes;
        }
        Ok(())
    }
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}
pub(crate) fn estimate(payload: usize, entries: usize) -> Result<usize, Error> {
    // Catalog parsing, canonical encoding, COW candidates, maps, and cache pages
    // all have a reservation; do not equate cache_pages with total workspace.
    payload
        .checked_mul(8)
        .and_then(|n| entries.checked_mul(512).and_then(|m| n.checked_add(m)))
        .and_then(|n| n.checked_add(32 * 1024 * 1024))
        .ok_or(Error::Bounds)
}
pub(crate) fn records_cost(records: &Records) -> Result<usize, Error> {
    let bytes = records
        .values()
        .try_fold(0usize, |n, b| n.checked_add(b.len()))
        .ok_or(Error::Bounds)?;
    estimate(bytes, records.len())
}
pub(crate) fn candidate_cost(
    blobs: &std::collections::BTreeMap<u64, Vec<u8>>,
    references: usize,
    records: &Records,
) -> Result<usize, Error> {
    let payload = blobs
        .values()
        .chain(records.values())
        .try_fold(0usize, |n, b| n.checked_add(b.len()))
        .ok_or(Error::Bounds)?;
    let entries = references
        .checked_add(blobs.len())
        .and_then(|n| n.checked_add(records.len()))
        .ok_or(Error::Bounds)?;
    estimate(payload, entries)
}
