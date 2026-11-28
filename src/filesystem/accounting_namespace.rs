//! Current namespace control records, not all private data or host allocation.
use super::access::directory_owner;
use super::access_model::AccessCatalog;
use super::ownership::marker;
use super::ownership_model::Catalog;
use super::{DataRoot, FsError};
use std::collections::BTreeSet;

#[cfg(test)]
#[path = "../../tests/filesystem/accounting_namespace.rs"]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamespaceControlSpaceScope {
    /// Active V1/V2 catalogs and current catalog-referenced identity markers.
    /// Each protocol record is counted once; public hard-link names add no record.
    /// Excludes retired/unregistered records and every other private protocol.
    CurrentNamespaceControlRecords,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProtocolSpace {
    pub records: u64,
    pub logical_bytes: u64,
}
impl ProtocolSpace {
    pub(super) fn add(&mut self, bytes: u64) -> Result<(), FsError> {
        *self = self.combine(Self {
            records: 1,
            logical_bytes: bytes,
        })?;
        Ok(())
    }
    pub(super) fn combine(self, other: Self) -> Result<Self, FsError> {
        Ok(Self {
            records: self
                .records
                .checked_add(other.records)
                .ok_or(FsError::UsageOverflow)?,
            logical_bytes: self
                .logical_bytes
                .checked_add(other.logical_bytes)
                .ok_or(FsError::UsageOverflow)?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamespaceControlSpace {
    pub scope: NamespaceControlSpaceScope,
    pub catalogs: ProtocolSpace,
    pub file_markers: ProtocolSpace,
    pub directory_markers: ProtocolSpace,
    /// A sum of disjoint protocol record roles, not a physical inode union.
    /// Resource/application usage overlaps other accounting views.
    pub total: ProtocolSpace,
}

impl DataRoot {
    pub(super) fn namespace_control_space_locked(
        &self,
        guard: &super::transaction::NamespaceGuard<'_>,
    ) -> Result<NamespaceControlSpace, FsError> {
        guard.require_root(self)?;
        let mut catalogs = ProtocolSpace::default();
        let mut file_markers = ProtocolSpace::default();
        let mut directory_markers = ProtocolSpace::default();
        if let Some(store) = self.owner_store_state()? {
            let (files, access, sampled) = self.namespace_catalog_space(&store)?;
            catalogs = sampled;
            let mut counted = BTreeSet::new();
            for info in files.entries.values() {
                // Every alias must pass binding, including already-counted generations.
                self.verify_public_binding(&info, guard)?;
                if counted.insert((info.id, info.storage_generation)) {
                    file_markers.add(self.dir.metadata(marker(&info))?.len())?;
                }
            }
            for info in access.directories.values() {
                // Reuse the production type/content/OS identity gate for both names.
                self.verify_directory_unlocked(&info)?;
                directory_markers.add(self.dir.metadata(directory_owner(info.id))?.len())?;
            }
        }
        Ok(NamespaceControlSpace {
            scope: NamespaceControlSpaceScope::CurrentNamespaceControlRecords,
            catalogs,
            file_markers,
            directory_markers,
            total: catalogs.combine(file_markers)?.combine(directory_markers)?,
        })
    }
}

// Kept as a concrete result: an absent store is handled above, while invalid
// records propagate errors instead of becoming an unavailable/zero fallback.
pub(super) type CatalogSpaceSample = (Catalog, AccessCatalog, ProtocolSpace);
