//! Managed Host-tree installation. One namespace guard covers source capture,
//! nested transactions, commit and rollback. Host observers are not sandboxed.
use super::ownership::{store_path, OwnershipFault};
use super::ownership_model::key;
use super::resource_model::{kind_at, within};
use super::transaction::NamespaceGuard;
use super::*;
use crate::{permissions::Access, users::Account};
use std::{format, matches};
pub(super) mod capture;
mod protocol;
use capture::{Content, Package};
use protocol::Intent;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstallReceipt {
    pub resource: ResourceId,
    pub bytes: u64,
    pub objects: u64,
    pub directory_durability: DirectoryDurability,
    pub cleanup: CleanupStatus,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum InstallFault {
    None,
    #[cfg(test)]
    AfterIntent,
    #[cfg(test)]
    AfterRegistration,
    #[cfg(test)]
    AfterFirstFile,
    #[cfg(test)]
    BeforeCommit,
    #[cfg(test)]
    CopyError,
}
impl DataRoot {
    /// Copy a managed source tree to a NEW application root. Does not download
    /// or execute native code; source ACLs and special permission bits refused.
    pub fn install_application_as(
        &self,
        actor: &Account,
        source: &str,
        target: &str,
        limits: ResourceLimits,
    ) -> Result<InstallReceipt, FsError> {
        self.install_application_with_fault(actor, source, target, limits, InstallFault::None)
    }
    pub(super) fn install_application_with_fault(
        &self,
        actor: &Account,
        source: &str,
        target: &str,
        limits: ResourceLimits,
        fault: InstallFault,
    ) -> Result<InstallReceipt, FsError> {
        if !actor.is_admin() {
            return Err(FsError::OwnershipDenied);
        }
        limits.validate()?;
        let guard = self.namespace_guard()?;
        let source = key(&self.resolve_host_locked(actor, source, Access::Read, false, &guard)?)?;
        let target =
            key(&self.resolve_host_locked(actor, target, Access::Write, false, &guard)?)?;
        if kind_at(&target) != Some(ResourceKind::Application) {
            return Err(FsError::OwnershipClassMismatch);
        }
        if within(&source, &target) || within(&target, &source) {
            return Err(FsError::InvalidPath);
        }
        self.resolve_new(&target)?;
        self.parent_mutation_locked(actor, &target)?;
        let access = self.load_access_catalog()?;
        if access.resources.len() >= 64 {
            return Err(FsError::OwnershipCapacity);
        }
        if access
            .resources
            .values()
            .any(|r| within(&target, &r.path) || within(&r.path, &target))
        {
            return Err(FsError::OwnershipClassMismatch);
        }
        for point in self.vfs.mounts()? {
            if within(&point, &source) || within(&point, &target) {
                return Err(vfs::Error::Unsupported.into());
            }
        }
        let package = self.capture_install_tree_locked(actor, &source, limits, &access, &guard)?;
        let package = match bundle::prepare_bundle(package, limits) {
            Ok(bundle::PreparedBundle::Legacy(package)) => package,
            Ok(bundle::PreparedBundle::Locked { package, lock }) => {
                drop(lock);
                package
            }
            Err(bundle::BundleError::Package(error)) => return Err(error),
            Err(error) => return Err(FsError::ApplicationDependency(Box::new(error))),
        };
        let intent = Intent::new(ResourceId(access.next_dir), target, limits);
        self.ensure_owner_store(&guard)?;
        let intent_receipt = self.publish_protocol_locked(
            &store_path().join(protocol::PENDING),
            &intent.encode()?,
            true,
            &guard,
        )?;
        #[cfg(test)]
        if fault == InstallFault::AfterIntent {
            return Err(interrupted());
        }
        match self.apply_install_locked(actor, &intent, &package, fault, &guard) {
            Ok((mut directory_durability, mut cleanup)) => {
                if let DirectoryDurability::Unconfirmed(_) = intent_receipt.directory_durability {
                    directory_durability = intent_receipt.directory_durability;
                }
                if let CleanupStatus::Deferred(_) = intent_receipt.cleanup {
                    cleanup = intent_receipt.cleanup;
                }
                Ok(InstallReceipt {
                    resource: intent.resource,
                    bytes: package.bytes,
                    objects: package.entries.len() as u64,
                    directory_durability,
                    cleanup,
                })
            }
            Err(error) => {
                #[cfg(test)]
                if matches!(
                    fault,
                    InstallFault::AfterRegistration
                        | InstallFault::AfterFirstFile
                        | InstallFault::BeforeCommit
                ) {
                    return Err(error);
                }
                // Resolve any nested pending mutation before rolling back the
                // outer transaction. Never acquire the namespace lock again.
                match self.recover_namespace_catalogs_locked(&guard) {
                    Ok(()) => Err(FsError::InstallRolledBack(Box::new(error))),
                    Err(recovery) => Err(FsError::InstallRecoveryPending(Box::new(recovery))),
                }
            }
        }
    }
    fn apply_install_locked(
        &self,
        actor: &Account,
        intent: &Intent,
        package: &Package,
        _fault: InstallFault,
        guard: &NamespaceGuard<'_>,
    ) -> Result<(DirectoryDurability, CleanupStatus), FsError> {
        let mut durability = DirectoryDurability::Synced;
        let mut cleanup = CleanupStatus::Complete;
        for entry in &package.entries {
            let path = format!("{}{}", intent.target, entry.suffix);
            let (sync, retired) = match &entry.content {
                Content::Directory => {
                    let registration = if entry.suffix.is_empty() {
                        Some((ResourceKind::Application, intent.limits, None))
                    } else {
                        None
                    };
                    let receipt = self.create_directory_registered_locked(
                        actor,
                        &path,
                        CreationOptions::default(),
                        registration,
                        guard,
                    )?;
                    // Inherited ACLs must not alter package file modes. Keep
                    // construction private; restore source directory modes last.
                    let old = self.load_access_catalog()?;
                    let mut new = old.clone();
                    let mut dir = new
                        .directories
                        .get(&key(&path)?)
                        .ok_or(FsError::InvalidOwnershipRecord)?;
                    dir.mode = VirtualMode::new(0o700)?;
                    dir.acl = Acl::default();
                    new.default_acl.remove(&dir.id);
                    new.directories.insert(dir.path.clone(), dir)?;
                    if new != old {
                        new.bump()?;
                        let policy = self.commit_policy_locked(old, new, None, guard)?;
                        if let DirectoryDurability::Unconfirmed(_) = policy.directory_durability {
                            durability = policy.directory_durability;
                        }
                        if let CleanupStatus::Deferred(_) = policy.cleanup {
                            cleanup = policy.cleanup;
                        }
                    }
                    (receipt.directory_durability, receipt.cleanup)
                }
                Content::File(bytes) => {
                    let receipt = self.create_owned_file_locked(
                        actor,
                        &path,
                        bytes,
                        entry.mode,
                        OwnershipFault::None,
                        guard,
                    )?;
                    (receipt.directory_durability, receipt.cleanup)
                }
            };
            if let DirectoryDurability::Unconfirmed(_) = sync {
                durability = sync;
            }
            if let CleanupStatus::Deferred(_) = retired {
                cleanup = retired;
            }
            #[cfg(test)]
            if (_fault == InstallFault::AfterRegistration && entry.suffix.is_empty())
                || (_fault == InstallFault::AfterFirstFile
                    && matches!(entry.content, Content::File(_)))
            {
                return Err(interrupted());
            }
            #[cfg(test)]
            if _fault == InstallFault::CopyError && matches!(entry.content, Content::File(_)) {
                return Err(std::io::Error::other("injected install copy error").into());
            }
        }
        // Ownership is assigned by the destination policy. Preserve ordinary
        // modes; do not accidentally inherit destination ACLs into a package.
        let old = self.load_access_catalog()?;
        let mut new = old.clone();
        let store = self
            .existing_owner_store()?
            .ok_or(FsError::UnownedOwnershipStore)?;
        let files = self.load_owner_catalog(&store)?;
        for entry in &package.entries {
            let path = key(&format!("{}{}", intent.target, entry.suffix))?;
            if matches!(entry.content, Content::Directory) {
                let mut dir = new
                    .directories
                    .get(&path)
                    .ok_or(FsError::InvalidOwnershipRecord)?;
                dir.mode = entry.mode;
                dir.acl = Acl::default();
                new.default_acl.remove(&dir.id);
                new.directories.insert(path, dir)?;
            } else {
                let info = files
                    .entries
                    .get(&path)
                    .ok_or(FsError::InvalidOwnershipRecord)?;
                if info.mode != entry.mode {
                    return Err(FsError::OwnershipDenied);
                }
                new.file_acl.remove(&info.id.value());
            }
        }
        if new != old {
            new.bump()?;
            let receipt = self.commit_policy_locked(old, new, None, guard)?;
            if let DirectoryDurability::Unconfirmed(_) = receipt.directory_durability {
                durability = receipt.directory_durability;
            }
            if let CleanupStatus::Deferred(_) = receipt.cleanup {
                cleanup = receipt.cleanup;
            }
        }
        #[cfg(test)]
        if _fault == InstallFault::BeforeCommit {
            return Err(interrupted());
        }
        if Intent::read(self, &store)?.as_ref() != Some(intent) {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
        store.remove_file(protocol::PENDING)?;
        let sync = super::metadata::sync_relative_directory(self, &store_path());
        if let DirectoryDurability::Unconfirmed(_) = sync {
            durability = sync;
        }
        Ok((durability, cleanup))
    }
}
#[cfg(test)]
fn interrupted() -> FsError {
    if std::env::var_os("ELARA_TEST_INSTALL_CRASH_ROOT").is_some() {
        std::process::exit(86);
    }
    std::io::Error::other("injected install interruption").into()
}

pub(super) mod bundle;
pub(super) mod package_digest;
