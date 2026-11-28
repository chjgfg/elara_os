//! Canonical ID-bound intent. Recovery never deletes by target pathname alone.
use super::*;
use crate::filesystem::backend::linked;
use serde::{Deserialize, Serialize};
use std::{io, path::Path};

pub(super) const PENDING: &str = "install.pending";
const MAGIC: &str = "ELARA_APPLICATION_INSTALL_V1";
#[cfg(test)]
#[path = "../../../tests/filesystem/accounting_install_intents.rs"]
mod accounting_tests;
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Intent {
    magic: String,
    pub resource: ResourceId,
    pub target: String,
    pub limits: ResourceLimits,
}
impl Intent {
    pub fn new(resource: ResourceId, target: String, limits: ResourceLimits) -> Self {
        Self {
            magic: MAGIC.into(),
            resource,
            target,
            limits,
        }
    }
    pub fn encode(&self) -> Result<Vec<u8>, FsError> {
        self.limits.validate()?;
        if self.magic != MAGIC
            || self.resource.value() == 0
            || key(&self.target)? != self.target
            || kind_at(&self.target) != Some(ResourceKind::Application)
            || !self.target.trim_start_matches('/').contains('/')
        {
            return Err(FsError::InvalidOwnershipRecord);
        }
        let bytes = serde_json::to_vec(self).map_err(|_| FsError::InvalidOwnershipRecord)?;
        if bytes.len() > 8192 {
            return Err(FsError::OwnershipCapacity);
        }
        Ok(bytes)
    }
    pub fn read(root: &DataRoot, store: &cap_std::fs::Dir) -> Result<Option<Self>, FsError> {
        match store.symlink_metadata(PENDING) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
            Ok(meta) if linked(&meta) || !meta.is_file() => {
                return Err(FsError::InvalidOwnershipRecord)
            }
            Ok(_) => {}
        }
        let bytes = root.read_operation_intent(store, Path::new(PENDING), 8192)?;
        let intent: Self =
            serde_json::from_slice(&bytes).map_err(|_| FsError::InvalidOwnershipRecord)?;
        if intent.encode()? != bytes {
            return Err(FsError::InvalidOwnershipRecord);
        }
        Ok(Some(intent))
    }
}
impl DataRoot {
    pub(in crate::filesystem) fn recover_install_locked(
        &self,
        guard: &NamespaceGuard<'_>,
    ) -> Result<(), FsError> {
        guard.require_root(self)?;
        let Some(store) = self.existing_owner_store()? else {
            return Ok(());
        };
        let Some(intent) = Intent::read(self, &store)? else {
            return Ok(());
        };
        let old = self.load_access_catalog()?;
        if let Some(record) = old.resources.get(&intent.resource) {
            if record.path != intent.target
                || record.kind != ResourceKind::Application
                || record.owner != 0
                || record.limits != intent.limits
                || !record.association.is_independent()
                || old
                    .resources
                    .values()
                    .any(|r| r.association == ResourceAssociation::Application(record.id))
            {
                return Err(FsError::OwnershipRecoveryBlocked);
            }
            let reaper = Account {
                identity: Default::default(),
                uid: 0,
                name: "installer".into(),
                home: "/root".into(),
            };
            if let Some(dir) = old.directories.get(&record.path) {
                if dir.id != record.id.value() {
                    return Err(FsError::OwnershipRecoveryBlocked);
                }
                self.directory_access_locked(&reaper, &dir, 1, &old)?;
            } else if record.state != ResourceState::Removing {
                return Err(FsError::OwnershipRecoveryBlocked);
            }
            if record.state != ResourceState::Removing {
                let mut new = old.clone();
                new.resources
                    .get_mut(&intent.resource)
                    .ok_or(FsError::InvalidOwnershipRecord)?
                    .state = ResourceState::Removing;
                new.bump()?;
                self.commit_policy_locked(old, new, None, guard)?;
            }
            let report = self.reap_resource_group_locked(intent.resource, guard)?;
            if report.deferred != 0 {
                return Err(FsError::OwnershipRecoveryBlocked);
            }
        } else if old.resources.values().any(|r| r.path == intent.target)
            || old.directories.get(&intent.target).is_some()
            || old.next_dir < intent.resource.value()
        {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
        // Pre-registration interruption or completed rollback. Unknown public
        // contents are never adopted, enumerated or removed here.
        store.remove_file(PENDING)?;
        crate::filesystem::metadata::sync_relative_directory(self, &store_path());
        Ok(())
    }
}
