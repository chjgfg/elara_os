//! Explicit image-set inspection, never automatic discovery or resident cache.
use super::{vfs::block_store, DataRoot, FsError, ObjectId};
use crate::users::Account;
use std::collections::BTreeSet;

#[cfg(test)]
#[path = "../../tests/filesystem/accounting_blocks.rs"]
mod tests;

pub const MAX_ACCOUNTING_BLOCK_IMAGES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockImageSpaceScope {
    /// Only explicitly supplied managed image generations; aliases count once.
    ExplicitManagedImageGenerations,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockImageCacheScope {
    /// Each bounded inspection Store is dropped before the report is returned.
    /// This says nothing about external Store instances or OS cache residency.
    TransientInspectionsClosed,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockImageSpace {
    pub images: u64,
    pub capacity_bytes: u64,
    /// Union of both verified roots, including the two reserved header slots.
    pub verified_used_bytes: u64,
    pub writable_free_bytes: u64,
    /// Remaining slots of a recovered read-only image are not writable space.
    pub read_only_unclassified_bytes: u64,
}
impl BlockImageSpace {
    pub(super) fn from_stats(stats: &block_store::Stats, recovery: block_store::Recovery) -> Self {
        let used = u64::from(stats.allocated_slots) * block_store::BLOCK as u64;
        let remaining = u64::from(stats.free_slots) * block_store::BLOCK as u64;
        let (writable, unclassified) = match recovery {
            block_store::Recovery::Clean => (remaining, 0),
            block_store::Recovery::RecoveredReadOnly { .. } => (0, remaining),
        };
        Self {
            images: 1,
            capacity_bytes: used + remaining,
            verified_used_bytes: used,
            writable_free_bytes: writable,
            read_only_unclassified_bytes: unclassified,
        }
    }
    pub(super) fn add(&mut self, other: Self) -> Result<(), FsError> {
        fn sum(a: u64, b: u64) -> Result<u64, FsError> {
            a.checked_add(b).ok_or(FsError::UsageOverflow)
        }
        *self = Self {
            images: sum(self.images, other.images)?,
            capacity_bytes: sum(self.capacity_bytes, other.capacity_bytes)?,
            verified_used_bytes: sum(self.verified_used_bytes, other.verified_used_bytes)?,
            writable_free_bytes: sum(self.writable_free_bytes, other.writable_free_bytes)?,
            read_only_unclassified_bytes: sum(
                self.read_only_unclassified_bytes,
                other.read_only_unclassified_bytes,
            )?,
        };
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockImageAccounting {
    /// First supplied name for this generation; not a durable image registry.
    pub path: String,
    pub object: ObjectId,
    pub storage_generation: u64,
    pub recovery: block_store::Recovery,
    pub block_generation: u64,
    pub space: BlockImageSpace,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedBlockImages {
    pub scope: BlockImageSpaceScope,
    pub cache_scope: BlockImageCacheScope,
    pub images: Vec<BlockImageAccounting>,
    /// Partitions the selected images' logical slot capacity. Overlaps the Host
    /// managed payload view; never add these values to Host payload space.
    pub total: BlockImageSpace,
}
impl DataRoot {
    pub(super) fn selected_block_images_locked(
        &self,
        actor: &Account,
        paths: &[&str],
        guard: &super::transaction::NamespaceGuard<'_>,
    ) -> Result<SelectedBlockImages, FsError> {
        guard.require_root(self)?;
        let mut seen = BTreeSet::new();
        let mut images = Vec::new();
        let mut total = BlockImageSpace::default();
        for path in paths {
            // Every supplied alias must pass authorization, binding and lock
            // gates, including aliases of an already-counted generation.
            let (info, file) = self.block_image_file_locked(actor, path, false, guard)?;
            if !seen.insert((info.id, info.storage_generation)) {
                continue;
            }
            let disk = block_store::Store::open(file, 2).map_err(super::block_images::error)?;
            let recovery = disk.recovery();
            let stats = disk.stats();
            let space = BlockImageSpace::from_stats(&stats, recovery);
            total.add(space)?;
            images.push(BlockImageAccounting {
                path: (*path).into(),
                object: info.id,
                storage_generation: info.storage_generation,
                recovery,
                block_generation: stats.generation,
                space,
            });
        }
        Ok(SelectedBlockImages {
            scope: BlockImageSpaceScope::ExplicitManagedImageGenerations,
            cache_scope: BlockImageCacheScope::TransientInspectionsClosed,
            images,
            total,
        })
    }
}
