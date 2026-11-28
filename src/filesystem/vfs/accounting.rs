//! Mounted-volume samples. Short-lived Weak references reserve allocation
//! identities without increasing the strong counts used by sharing diagnostics.
use super::{data::PAGE, Error, MountInfo, Stats};
use std::collections::BTreeMap;
use std::sync::Weak;

pub(super) type SampledPages = BTreeMap<usize, Weak<[u8; PAGE]>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountSampleScope {
    /// Includes only currently mounted volumes, sampled separately while mount
    /// membership is pinned. Unmounted snapshots and metadata are excluded.
    CurrentMountsSampled,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeAccounting {
    pub mount: MountInfo,
    pub volume_id: u64,
    /// Native counters retain their existing per-volume lifetime/meaning.
    pub stats: Stats,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountAccounting {
    pub scope: MountSampleScope,
    pub volumes: Vec<VolumeAccounting>,
    /// Unique allocations observed in the sample, never host physical bytes
    /// or exclusive process memory. Shared pages count once across volumes.
    pub observed_unique_data_bytes: u64,
    /// Allocated page references, including repeated sharing across volumes.
    pub referenced_data_bytes: u64,
}

pub(super) fn sampled_bytes(pages: &SampledPages) -> Result<u64, Error> {
    (pages.len() as u64)
        .checked_mul(PAGE as u64)
        .ok_or(Error::Overflow)
}
