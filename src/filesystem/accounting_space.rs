//! Logical payload generations, not host allocation or a namespace-name sum.
//! Weak file observations never retain FileObject or its reentrant lease Drop.
use super::{DataRoot, FsError, ObjectId, OwnedFileInfo};
use cap_std::fs::File;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, Weak};

#[cfg(test)]
#[path = "../../tests/filesystem/accounting_space.rs"]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostPayloadSpaceScope {
    /// All current managed catalog generations, plus catalog-absent generations
    /// observed through this DataRoot::open family's managed file descriptions.
    /// Excludes other families' retained descriptors and uncataloged protocols.
    CurrentCatalogAndFamilyRetainedGenerations,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PayloadSpace {
    pub generations: u64,
    pub logical_bytes: u64,
}
impl PayloadSpace {
    fn add(&mut self, bytes: u64) -> Result<(), FsError> {
        self.generations = self
            .generations
            .checked_add(1)
            .ok_or(FsError::UsageOverflow)?;
        self.logical_bytes = self
            .logical_bytes
            .checked_add(bytes)
            .ok_or(FsError::UsageOverflow)?;
        Ok(())
    }
    fn combine(self, other: Self) -> Result<Self, FsError> {
        Ok(Self {
            generations: self
                .generations
                .checked_add(other.generations)
                .ok_or(FsError::UsageOverflow)?,
            logical_bytes: self
                .logical_bytes
                .checked_add(other.logical_bytes)
                .ok_or(FsError::UsageOverflow)?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostPayloadSpace {
    pub scope: HostPayloadSpaceScope,
    pub catalog: PayloadSpace,
    pub family_retained: PayloadSpace,
    /// The two generation sets above are disjoint. Resource/application views
    /// overlap this view and must not be added to this total.
    pub total: PayloadSpace,
}

type Generation = (ObjectId, u64);
#[derive(Default)]
pub(super) struct HostPayloads(Mutex<Vec<(Generation, Weak<File>)>>);
impl HostPayloads {
    pub(super) fn observe(&self, info: &OwnedFileInfo, file: &Arc<File>) {
        let mut files = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Reap on insertion as well as sampling, so repeated open/close cannot
        // grow the observation list without bound between accounting queries.
        files.retain(|(_, file)| file.strong_count() != 0);
        files.push(((info.id, info.storage_generation), Arc::downgrade(file)));
    }
    fn sample(&self) -> Vec<(Generation, Arc<File>)> {
        let mut files = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut live = Vec::new();
        files.retain(|(generation, file)| {
            if let Some(file) = file.upgrade() {
                live.push((*generation, file));
                true
            } else {
                false
            }
        });
        live
    }
}

impl DataRoot {
    pub(super) fn host_payload_space_locked(
        &self,
        guard: &super::transaction::NamespaceGuard<'_>,
    ) -> Result<HostPayloadSpace, FsError> {
        guard.require_root(self)?;
        let mut catalog = PayloadSpace::default();
        let mut family_retained = PayloadSpace::default();
        let mut counted = BTreeSet::new();
        if let Some(store) = self.existing_owner_store()? {
            for info in self.load_owner_catalog(&store)?.entries.values() {
                // Check every public alias, even when its generation was counted.
                self.verify_public_binding(&info, guard)?;
                if counted.insert((info.id, info.storage_generation)) {
                    catalog.add(self.dir.metadata(super::ownership::payload(&info))?.len())?;
                }
            }
        }
        // Only File capabilities are upgraded here. Dropping a last FileObject
        // under this namespace guard would run OpenLease::drop reentrantly.
        for (generation, file) in self.host_payloads.sample() {
            if counted.insert(generation) {
                family_retained.add(file.metadata()?.len())?;
            }
        }
        Ok(HostPayloadSpace {
            scope: HostPayloadSpaceScope::CurrentCatalogAndFamilyRetainedGenerations,
            catalog,
            family_retained,
            total: catalog.combine(family_retained)?,
        })
    }
}
