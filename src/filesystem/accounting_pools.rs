//! Discover all current managed UserData image generations, not a caller list.
//! Native inventory accounts for every file, including unrecognized/corrupt
//! objects. This separate semantic view opens only authorized managed objects.
use super::{vfs::block_store, *};
use std::collections::BTreeSet;
use std::io::{Read, Seek, SeekFrom};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockPoolScope {
    AllCurrentManagedUserDataImageSignatures,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockPoolCacheScope {
    /// All DataRoot block operations hold the namespace gate for their Store's
    /// entire lifetime. Stores are closed before this sample can take that gate.
    /// External ambient Store<File> and OS page caches are outside this scope.
    AllDataRootBlockApiStoresClosedAtNamespaceGate,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockPoolAccounting {
    pub scope: BlockPoolScope,
    pub cache_scope: BlockPoolCacheScope,
    pub probed_generations: u64,
    pub non_image_generations: u64,
    pub images: Vec<BlockImageAccounting>,
    pub total: BlockImageSpace,
}
impl DataRoot {
    pub fn block_pool_accounting_as(
        &self,
        actor: &crate::users::Account,
    ) -> Result<BlockPoolAccounting, FsError> {
        if !actor.is_admin() {
            return Err(FsError::OwnershipDenied);
        }
        let guard = self.namespace_guard()?;
        let mut result = BlockPoolAccounting {
            scope: BlockPoolScope::AllCurrentManagedUserDataImageSignatures,
            cache_scope: BlockPoolCacheScope::AllDataRootBlockApiStoresClosedAtNamespaceGate,
            probed_generations: 0,
            non_image_generations: 0,
            images: Vec::new(),
            total: BlockImageSpace::default(),
        };
        let Some(store) = self.existing_owner_store()? else {
            return Ok(result);
        };
        let catalog = self.load_owner_catalog(&store)?;
        let mut seen = BTreeSet::new();
        for info in catalog.entries.values() {
            if info.storage_class != OwnedStorageClass::UserData
                || info.delete_condition != DeleteCondition::OwnerRequest
                || !seen.insert((info.id, info.storage_generation))
            {
                continue;
            }
            if result.probed_generations >= crate::config::ROOTFS_DEFAULTS.max_walk_entries as u64 {
                return Err(FsError::WalkLimitExceeded);
            }
            let (_, mut file) = self.block_image_file_locked(actor, &info.path, false, &guard)?;
            result.probed_generations += 1;
            let mut signature = Vec::new();
            file.by_ref().take(8).read_to_end(&mut signature)?;
            if signature != b"ELARABK1" {
                // Either reserved header can be the surviving verified root.
                // Do not miss a recoverable image when slot zero lost its magic.
                signature.clear();
                file.seek(SeekFrom::Start(block_store::BLOCK as u64))?;
                file.by_ref().take(8).read_to_end(&mut signature)?;
                if signature != b"ELARABK1" {
                    result.non_image_generations += 1;
                    continue;
                }
            }
            file.seek(SeekFrom::Start(0))?;
            let disk = block_store::Store::open(file, 2).map_err(super::block_images::error)?;
            let recovery = disk.recovery();
            let stats = disk.stats();
            let space = BlockImageSpace::from_stats(&stats, recovery);
            result.total.add(space)?;
            result.images.push(BlockImageAccounting {
                path: info.path.clone(),
                object: info.id,
                storage_generation: info.storage_generation,
                recovery,
                block_generation: stats.generation,
                space,
            });
            // Explicit drop before releasing guard: the cache scope depends on it.
            drop(disk);
        }
        Ok(result)
    }
}
#[cfg(test)]
#[path = "../../tests/filesystem/accounting_pools.rs"]
mod tests;
