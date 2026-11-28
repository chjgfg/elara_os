//! Private complete trees; the atomic joint-catalog publication is the decision.
//! The two directory renames are recovered under the namespace guard, not
//! advertised as a host-observable atomic exchange or as power-loss durability.
use super::commit::{self, Status, Step};
use super::maintenance::{self, MaintenanceStatus, SourceTag};
use super::*;
use crate::filesystem::access_model::{directory_magic, AccessCatalog};
use crate::filesystem::ownership::{marker, object_magic, payload};
use crate::filesystem::ownership_model::Catalog;
use crate::filesystem::{DeleteCondition, DirectoryDurability, DirectoryInfo};
use std::collections::BTreeSet;
#[cfg(test)]
#[path = "../../../tests/filesystem/accounting_update_markers.rs"]
mod accounting_marker_tests;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    files: String,
    access: String,
}
impl Snapshot {
    fn new(files: &Catalog, access: &AccessCatalog) -> Result<Self, FsError> {
        Ok(Self {
            files: String::from_utf8(files.encode()?)
                .map_err(|_| FsError::InvalidOwnershipRecord)?,
            access: String::from_utf8(access.encode()?)
                .map_err(|_| FsError::InvalidOwnershipRecord)?,
        })
    }
    fn catalogs(&self) -> Result<(Catalog, AccessCatalog), FsError> {
        Ok((
            Catalog::decode(self.files.as_bytes())?,
            AccessCatalog::decode(self.access.as_bytes())?,
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RecoveryDecision {
    KeepOld,
    KeepNew,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TreePlan {
    before: Snapshot,
    after: Snapshot,
}
fn candidate(
    before: &Snapshot,
    target: &str,
    id: ResourceId,
    package: &Package,
) -> Result<Snapshot, FsError> {
    validate_package(package)?;
    let (mut files, mut access) = before.catalogs()?;
    let root_info = access
        .directories
        .get(target)
        .ok_or(FsError::InvalidOwnershipRecord)?;
    if root_info.id != id.value() {
        return Err(FsError::InvalidOwnershipRecord);
    }
    let record = access.resources.get(&id).ok_or(FsError::ResourceInactive)?;
    if package.bytes > record.limits.bytes || package.entries.len() as u64 > record.limits.objects {
        return Err(FsError::ResourceQuota);
    }
    let removed = files
        .entries
        .keys()
        .filter(|path| within(path, target))
        .cloned()
        .collect::<Vec<_>>();
    for path in removed {
        let info = files
            .entries
            .remove(&path)
            .ok_or(FsError::InvalidOwnershipRecord)?;
        access.file_acl.remove(&info.id.value());
    }
    let removed = access
        .directories
        .keys()
        .filter(|path| within(path, target))
        .cloned()
        .collect::<Vec<_>>();
    for path in removed {
        let info = access
            .directories
            .remove(&path)
            .ok_or(FsError::InvalidOwnershipRecord)?;
        access.default_acl.remove(&info.id);
    }
    for entry in &package.entries {
        let path = super::super::ownership_model::key(&format!("{target}{}", entry.suffix))?;
        match &entry.content {
            Content::Directory => {
                let directory_id = if entry.suffix.is_empty() {
                    root_info.id
                } else {
                    let next = access.next_dir;
                    access.next_dir = next
                        .checked_add(1)
                        .ok_or(FsError::OwnershipIdentityExhausted)?;
                    next
                };
                access.directories.insert(
                    path.clone(),
                    DirectoryInfo {
                        id: directory_id,
                        path,
                        owner: root_info.owner,
                        mode: entry.mode,
                        acl: Acl::default(),
                        delete_condition: DeleteCondition::ResourceDelete(id),
                    },
                )?;
            }
            Content::File(_) => {
                let mut info = files.allocate(
                    &path,
                    root_info.owner,
                    entry.mode,
                    super::super::ownership::storage_class(&path)?,
                )?;
                info.delete_condition = DeleteCondition::ResourceDelete(id);
                files.entries.insert(path, info)?;
            }
        }
    }
    files.revision = files
        .revision
        .checked_add(1)
        .ok_or(FsError::OwnershipIdentityExhausted)?;
    let record = access
        .resources
        .get_mut(&id)
        .ok_or(FsError::ResourceInactive)?;
    record.generation = record
        .generation
        .checked_add(1)
        .ok_or(FsError::OwnershipIdentityExhausted)?;
    access.bump()?;
    Snapshot::new(&files, &access)
}
impl TreePlan {
    pub(super) fn quota_retained_usage(
        &self,
        root: &DataRoot,
        target: &str,
    ) -> Result<super::super::ResourceUsage, FsError> {
        let (files, access) = self.before.catalogs()?;
        let id = ResourceId(
            access
                .directories
                .get(target)
                .ok_or(FsError::ResourceDetached)?
                .id,
        );
        let backup = self.backup(id)?;
        let mut usage = super::super::ResourceUsage::default();
        let mut counted = BTreeSet::new();
        for info in files
            .entries
            .values()
            .filter(|info| within(&info.path, target))
        {
            if !counted.insert(info.id) {
                continue;
            }
            match root.dir.symlink_metadata(payload(&info)) {
                Ok(metadata) => {
                    root.verify_storage(&info)?;
                    if super::super::backend::linked(&metadata) || !metadata.is_file() {
                        return Err(FsError::ResourceDetached);
                    }
                    // The snapshot authorizes an object, not a reusable name.
                    // Without a surviving old-tree binding its bytes are unknown
                    // and cannot be adopted merely because its marker matches.
                    let relative = entry_path(
                        &backup,
                        info.path.strip_prefix(target).ok_or(FsError::InvalidPath)?,
                    );
                    super::super::binding::same_marker(root, &relative, &payload(&info))?;
                    usage = usage.checked_add(super::super::ResourceUsage {
                        bytes: metadata.len(),
                        objects: 1,
                    })?;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    let relative = entry_path(
                        &backup,
                        info.path.strip_prefix(target).ok_or(FsError::InvalidPath)?,
                    );
                    if exists(root, &relative)? {
                        return Err(FsError::ResourceDetached);
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
        // Directory reservations remain until the complete retirement is proved.
        usage.objects = usage
            .objects
            .checked_add(
                access
                    .directories
                    .values()
                    .filter(|info| within(&info.path, target))
                    .count() as u64,
            )
            .ok_or(FsError::ResourceQuota)?;
        Ok(usage)
    }
    pub(super) fn prepare(
        root: &DataRoot,
        target: &str,
        id: ResourceId,
        package: &Package,
    ) -> Result<Self, FsError> {
        let store = root
            .existing_owner_store()?
            .ok_or(FsError::UnownedOwnershipStore)?;
        if !root.joint_store(&store)? {
            return Err(FsError::ApplicationUpdateRequiresJointCatalog);
        }
        let (files, access) = root.joint_catalogs(&store)?;
        let before = Snapshot::new(&files, &access)?;
        let after = candidate(&before, target, id, package)?;
        let plan = Self { before, after };
        for path in [plan.stage(id)?, plan.backup(id)?] {
            require_absent(root, &path)?;
        }
        let (files, access) = plan.after.catalogs()?;
        let (old_files, old_access) = plan.before.catalogs()?;
        for info in files
            .entries
            .values()
            .filter(|info| within(&info.path, target))
        {
            if info.id.value() < old_files.next_id {
                return Err(FsError::InvalidOwnershipRecord);
            }
            require_absent(root, &payload(&info))?;
            require_absent(root, &marker(&info))?;
        }
        for info in access
            .directories
            .values()
            .filter(|info| within(&info.path, target) && info.id != id.value())
        {
            if info.id < old_access.next_dir {
                return Err(FsError::InvalidOwnershipRecord);
            }
            require_absent(root, &super::super::access::directory_owner(info.id))?;
        }
        Ok(plan)
    }
    fn epoch(&self, id: ResourceId) -> Result<u64, FsError> {
        Ok(self
            .after
            .catalogs()?
            .1
            .resources
            .get(&id)
            .ok_or(FsError::ResourceInactive)?
            .generation)
    }
    fn stage(&self, id: ResourceId) -> Result<PathBuf, FsError> {
        Ok(store_path().join(format!("tree-app-{}-{}-new", id.value(), self.epoch(id)?)))
    }
    fn backup(&self, id: ResourceId) -> Result<PathBuf, FsError> {
        Ok(store_path().join(format!("tree-app-{}-{}-old", id.value(), self.epoch(id)?)))
    }
    fn burned(&self) -> Result<Snapshot, FsError> {
        let (mut files, mut access) = self.before.catalogs()?;
        let (new_files, new_access) = self.after.catalogs()?;
        files.next_id = new_files.next_id;
        files.revision = new_files.revision;
        access.next_dir = new_access.next_dir;
        access.revision = new_access.revision;
        Snapshot::new(&files, &access)
    }
    pub(super) fn reserve(
        &self,
        root: &DataRoot,
        guard: &NamespaceGuard<'_>,
    ) -> Result<Status, FsError> {
        let (files, access) = self.burned()?.catalogs()?;
        Ok(commit::observed(
            Step::TreeReserve,
            root.publish_joint_catalogs_locked(&files, &access, guard)?,
        ))
    }
    pub(super) fn build(
        &self,
        root: &DataRoot,
        target: &str,
        id: ResourceId,
        package: &Package,
        fault: super::UpdateFault,
        guard: &NamespaceGuard<'_>,
    ) -> Result<Status, FsError> {
        #[cfg(not(test))]
        let _ = fault;
        if candidate(&self.before, target, id, package)? != self.after {
            return Err(FsError::InvalidOwnershipRecord);
        }
        let (files, access) = self.after.catalogs()?;
        let stage = self.stage(id)?;
        require_absent(root, &stage)?;
        root.dir.create_dir(&stage)?;
        root.dir.hard_link(
            super::super::access::directory_owner(id.value()),
            &root.dir,
            stage.join(super::super::access::DIRECTORY_MARKER),
        )?;
        let mut status = Status::default();
        #[cfg(test)]
        let mut first_payload = true;
        for entry in &package.entries {
            let path = super::super::ownership_model::key(&format!("{target}{}", entry.suffix))?;
            let physical = entry_path(&stage, &entry.suffix);
            match &entry.content {
                Content::Directory => {
                    if !entry.suffix.is_empty() {
                        root.dir.create_dir(&physical)?;
                    }
                    let info = access
                        .directories
                        .get(&path)
                        .ok_or(FsError::InvalidOwnershipRecord)?;
                    let private = super::super::access::directory_owner(info.id);
                    if !entry.suffix.is_empty() {
                        if info.id != id.value() {
                            status = status.combine(commit::observed(
                                Step::TreeBuild,
                                root.publish_protocol_locked(
                                    &private,
                                    &directory_magic(info.id),
                                    true,
                                    guard,
                                )?,
                            ));
                        }
                        root.dir.hard_link(
                            &private,
                            &root.dir,
                            physical.join(super::super::access::DIRECTORY_MARKER),
                        )?;
                    }
                }
                Content::File(bytes) => {
                    let info = files
                        .entries
                        .get(&path)
                        .ok_or(FsError::InvalidOwnershipRecord)?;
                    status = status.combine(commit::observed(
                        Step::TreeBuild,
                        root.publish_protocol_locked(
                            &marker(&info),
                            &object_magic(&info),
                            true,
                            guard,
                        )?,
                    ));
                    status = status.combine(commit::observed(
                        Step::TreeBuild,
                        root.publish_protocol_locked(&payload(&info), bytes, true, guard)?,
                    ));
                    root.dir.hard_link(payload(&info), &root.dir, &physical)?;
                    #[cfg(test)]
                    {
                        if first_payload && fault == super::UpdateFault::AfterFirstTreePayload {
                            return Err(FsError::InvalidOwnershipRecord);
                        }
                        first_payload = false;
                    }
                }
            }
        }
        verify_tree(root, target, &stage, &self.after, false, guard)?;
        for info in access
            .directories
            .values()
            .filter(|info| within(&info.path, target))
        {
            status = status.combine(commit::observed(
                Step::TreeBuild,
                super::super::metadata::sync_relative_directory(
                    root,
                    &entry_path(
                        &stage,
                        info.path.strip_prefix(target).ok_or(FsError::InvalidPath)?,
                    ),
                ),
            ));
        }
        status = status.combine(commit::observed(
            Step::TreeBuild,
            super::super::metadata::sync_relative_directory(root, &store_path()),
        ));
        Ok(status)
    }
    pub(super) fn detach(
        &self,
        root: &DataRoot,
        target: &str,
        id: ResourceId,
        fault: super::UpdateFault,
        guard: &NamespaceGuard<'_>,
    ) -> Result<Status, FsError> {
        #[cfg(not(test))]
        let _ = fault;
        let active = super::super::backend::virtual_relative(target)?;
        verify_tree(root, target, &active, &self.before, false, guard)?;
        verify_tree(root, target, &self.stage(id)?, &self.after, false, guard)?;
        let backup = self.backup(id)?;
        require_absent(root, &backup)?;
        root.dir.create_dir(&backup)?;
        // Keep the application root directory and its marker stable. This is
        // required on Windows while an old DirectoryCursor is still open.
        root.dir.hard_link(
            active.join(super::super::access::DIRECTORY_MARKER),
            &root.dir,
            backup.join(super::super::access::DIRECTORY_MARKER),
        )?;
        for (index, name) in immediate_children(&self.before, target)?
            .into_iter()
            .enumerate()
        {
            root.dir
                .rename(active.join(&name), &root.dir, backup.join(&name))
                .map_err(FsError::AtomicRenameUnavailable)?;
            #[cfg(test)]
            if index == 0 && fault == super::UpdateFault::AfterFirstDetachChild {
                return Err(FsError::InvalidOwnershipRecord);
            }
            #[cfg(not(test))]
            let _ = index;
        }
        Ok(commit::observed(
            Step::TreeDetach,
            sync_move(root, &active, &backup),
        ))
    }
    pub(super) fn activate(
        &self,
        root: &DataRoot,
        target: &str,
        id: ResourceId,
        fault: super::UpdateFault,
        guard: &NamespaceGuard<'_>,
    ) -> Result<Status, FsError> {
        #[cfg(not(test))]
        let _ = fault;
        let active = super::super::backend::virtual_relative(target)?;
        let stage = self.stage(id)?;
        verify_tree(root, target, &stage, &self.after, false, guard)?;
        // The old root is deliberately retained by detach; only its children
        // are exchanged. The commit point remains the joint catalog publish.
        for (index, name) in immediate_children(&self.after, target)?
            .into_iter()
            .enumerate()
        {
            root.dir
                .rename(stage.join(&name), &root.dir, active.join(&name))
                .map_err(FsError::AtomicRenameUnavailable)?;
            #[cfg(test)]
            if index == 0 && fault == super::UpdateFault::AfterFirstActivateChild {
                return Err(FsError::InvalidOwnershipRecord);
            }
            #[cfg(not(test))]
            let _ = index;
        }
        let mut durability = sync_move(root, &active, &stage);
        root.dir
            .remove_file(stage.join(super::super::access::DIRECTORY_MARKER))?;
        root.dir.remove_dir(&stage)?;
        durability = combine(
            durability,
            super::super::metadata::sync_relative_directory(root, &store_path()),
        );
        Ok(commit::observed(Step::TreeActivate, durability))
    }
    pub(super) fn commit(
        &self,
        root: &DataRoot,
        guard: &NamespaceGuard<'_>,
    ) -> Result<Status, FsError> {
        let (files, access) = self.after.catalogs()?;
        Ok(commit::observed(
            Step::TreeCatalog,
            root.publish_joint_catalogs_locked(&files, &access, guard)?,
        ))
    }
    pub(super) fn cleanup_retired(
        &self,
        root: &DataRoot,
        target: &str,
        id: ResourceId,
        guard: &NamespaceGuard<'_>,
        maintenance: &mut MaintenanceStatus,
    ) -> Result<(), FsError> {
        let (files, access) = self.before.catalogs()?;
        let generations = files
            .entries
            .values()
            .filter(|info| within(&info.path, target))
            .map(|info| (info.id.value(), info.storage_generation))
            .collect();
        // A shared descriptor may survive the switch. On Windows unlinking
        // its old name can leave a delete-pending child and a markerless backup.
        // Defer before removing any witnessed name, not after a partial reap.
        root.check_host_files_unpinned_locked(&generations, guard)?;
        let backup = self.backup(id)?;
        if exists(root, &backup)? {
            verify_tree(root, target, &backup, &self.before, true, guard)?;
            cleanup_tree(root, target, &backup, &self.before, id, guard, maintenance)?;
        }
        // Absence of the public container is not evidence that its private
        // generations were retired. After a torn cleanup their surviving names
        // have no independent binding proof, so retain the ledger, never guess
        // ownership from marker bytes or erase an unknown same-byte replacement.
        for info in files
            .entries
            .values()
            .filter(|info| within(&info.path, target))
        {
            require_absent(root, &payload(&info))?;
            require_absent(root, &marker(&info))?;
        }
        for info in access
            .directories
            .values()
            .filter(|info| within(&info.path, target) && info.id != id.value())
        {
            require_absent(root, &super::super::access::directory_owner(info.id))?;
        }
        Ok(())
    }

    pub(super) fn recovery_decision(
        &self,
        root: &DataRoot,
        guard: &NamespaceGuard<'_>,
    ) -> Result<RecoveryDecision, FsError> {
        guard.require_root(root)?;
        let store = root
            .existing_owner_store()?
            .ok_or(FsError::UnownedOwnershipStore)?;
        let (files, access) = root.joint_catalogs(&store)?;
        let current = Snapshot::new(&files, &access)?;
        if current == self.after {
            Ok(RecoveryDecision::KeepNew)
        } else if current == self.before || current == self.burned()? {
            Ok(RecoveryDecision::KeepOld)
        } else {
            Err(FsError::OwnershipRecoveryBlocked)
        }
    }
    /// Repeated recovery never re-materializes the active tree or increments an
    /// authorization epoch. The joint snapshot selects the committed version.
    pub(super) fn recover(
        &self,
        root: &DataRoot,
        target: &str,
        id: ResourceId,
        guard: &NamespaceGuard<'_>,
    ) -> Result<bool, FsError> {
        let committed = self.recovery_decision(root, guard)? == RecoveryDecision::KeepNew;
        let active = super::super::backend::virtual_relative(target)?;
        let stage = self.stage(id)?;
        let backup = self.backup(id)?;
        // Validate every private container before moving even one known child.
        // Matching child identities do not grant ownership of a replaced root
        // marker or permission to partially restore a tree with foreign names.
        for (physical, snapshot) in [(&stage, &self.after), (&backup, &self.before)] {
            if exists(root, physical)? {
                verify_tree(root, target, physical, snapshot, true, guard)?;
            }
        }
        if committed {
            verify_tree(root, target, &active, &self.after, false, guard)?;
            require_absent(root, &stage)?;
            verify_tree(root, target, &backup, &self.before, true, guard)?;
        } else {
            let old_names = immediate_children(&self.before, target)?;
            let new_names = immediate_children(&self.after, target)?;
            for name in old_names.union(&new_names) {
                let from = backup.join(name);
                let to = active.join(name);
                let old_in_backup = exists(root, &from)?;
                let active_exists = exists(root, &to)?;
                let old_expected = old_names.contains(name);
                if old_in_backup {
                    verify_child(root, target, &backup, &self.before, name, guard)?;
                }
                if active_exists {
                    // No backup for a registered old name means it has not
                    // moved (or was already restored). Do not probe candidate
                    // payloads: at Preparing they may legitimately not exist.
                    if old_expected && !old_in_backup {
                        verify_child(root, target, &active, &self.before, name, guard)?;
                    } else {
                        verify_child(root, target, &active, &self.after, name, guard)?;
                        cleanup_child(root, target, &active, &self.after, name, id)?;
                    }
                }
                if old_in_backup {
                    if exists(root, &to)? {
                        return Err(FsError::OwnershipRecoveryBlocked);
                    }
                    root.dir
                        .rename(&from, &root.dir, &to)
                        .map_err(FsError::AtomicRenameUnavailable)?;
                } else if old_names.contains(name) && !exists(root, &to)? {
                    return Err(FsError::OwnershipRecoveryBlocked);
                }
            }
            let marker = backup.join(super::super::access::DIRECTORY_MARKER);
            if exists(root, &marker)? {
                root.dir.remove_file(&marker)?;
            }
            if exists(root, &backup)? {
                root.dir.remove_dir(&backup)?;
            }
            verify_tree(root, target, &active, &self.before, false, guard)?;
            self.reserve(root, guard)?;
            cleanup_tree(
                root,
                target,
                &stage,
                &self.after,
                id,
                guard,
                &mut MaintenanceStatus::default(),
            )?;
        }
        Ok(committed)
    }
}
fn immediate_children(snapshot: &Snapshot, target: &str) -> Result<BTreeSet<String>, FsError> {
    let (files, access) = snapshot.catalogs()?;
    let prefix = format!("{target}/");
    Ok(access
        .directories
        .keys()
        .chain(files.entries.keys())
        .filter_map(|path| {
            path.strip_prefix(&prefix)
                .filter(|suffix| !suffix.contains('/'))
                .map(str::to_owned)
        })
        .collect())
}
fn verify_child(
    root: &DataRoot,
    target: &str,
    physical: &Path,
    snapshot: &Snapshot,
    name: &str,
    guard: &NamespaceGuard<'_>,
) -> Result<(), FsError> {
    let virtual_path = format!("{target}/{name}");
    verify_subtree(root, &virtual_path, &physical.join(name), snapshot, guard)
}
fn verify_subtree(
    root: &DataRoot,
    virtual_path: &str,
    physical: &Path,
    snapshot: &Snapshot,
    guard: &NamespaceGuard<'_>,
) -> Result<(), FsError> {
    let (files, access) = snapshot.catalogs()?;
    let path = super::super::ownership_model::key(virtual_path)?;
    if let Some(info) = access.directories.get(&path) {
        let dir =
            open_protocol_directory(root, physical)?.ok_or(FsError::OwnershipRecoveryBlocked)?;
        let public = physical.join(super::super::access::DIRECTORY_MARKER);
        if root.read_namespace_marker(&public)? != directory_magic(info.id) {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
        super::super::binding::same_marker(
            root,
            &public,
            &super::super::access::directory_owner(info.id),
        )?;
        let expected = immediate_children(snapshot, &path)?;
        let actual = dir
            .entries()?
            .map(|entry| {
                entry?
                    .file_name()
                    .into_string()
                    .map_err(|_| FsError::OwnershipRecoveryBlocked)
            })
            .collect::<Result<BTreeSet<_>, FsError>>()?;
        let expected = expected
            .into_iter()
            .chain(std::iter::once(
                super::super::access::DIRECTORY_MARKER.to_owned(),
            ))
            .collect::<BTreeSet<_>>();
        if actual != expected {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
        for child in expected {
            if child != super::super::access::DIRECTORY_MARKER {
                verify_subtree(
                    root,
                    &format!("{path}/{child}"),
                    &physical.join(&child),
                    snapshot,
                    guard,
                )?;
            }
        }
        Ok(())
    } else if let Some(info) = files.entries.get(&path) {
        root.verify_storage(&info)?;
        if root.compare_relative_objects(physical, &payload(&info), guard)?
            != super::super::ObjectBinding::SameObject
        {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
        Ok(())
    } else {
        Err(FsError::OwnershipRecoveryBlocked)
    }
}
fn cleanup_child(
    root: &DataRoot,
    target: &str,
    physical: &Path,
    snapshot: &Snapshot,
    name: &str,
    id: ResourceId,
) -> Result<(), FsError> {
    let virtual_path = format!("{target}/{name}");
    let path = super::super::ownership_model::key(&virtual_path)?;
    let (files, access) = snapshot.catalogs()?;
    if let Some(info) = files.entries.get(&path) {
        root.dir.remove_file(physical.join(name))?;
        let marker_path = marker(&info);
        if exists(root, &marker_path)? {
            if root.read_namespace_marker(&marker_path)? != object_magic(&info) {
                return Err(FsError::OwnershipRecoveryBlocked);
            }
            if exists(root, &payload(&info))? {
                root.dir.remove_file(payload(&info))?;
            }
            root.dir.remove_file(marker_path)?;
        } else if exists(root, &payload(&info))? {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
        return Ok(());
    }
    let info = access
        .directories
        .get(&path)
        .ok_or(FsError::OwnershipRecoveryBlocked)?;
    for child in immediate_children(snapshot, &path)? {
        cleanup_child(root, &path, &physical.join(name), snapshot, &child, id)?;
    }
    root.dir.remove_file(
        physical
            .join(name)
            .join(super::super::access::DIRECTORY_MARKER),
    )?;
    root.dir.remove_dir(physical.join(name))?;
    if info.id != id.value() {
        let private = super::super::access::directory_owner(info.id);
        if exists(root, &private)? {
            if root.read_namespace_marker(&private)? != directory_magic(info.id) {
                return Err(FsError::OwnershipRecoveryBlocked);
            }
            root.dir.remove_file(private)?;
        }
    }
    Ok(())
}

fn entry_path(root: &Path, suffix: &str) -> PathBuf {
    // Do not spell the directory itself with a trailing separator. On
    // Windows that is not equivalent for capability-relative removal.
    if suffix.is_empty() {
        root.to_owned()
    } else {
        root.join(suffix.trim_start_matches('/'))
    }
}
fn require_absent(root: &DataRoot, path: &Path) -> Result<(), FsError> {
    if exists(root, path)? {
        Err(FsError::OwnershipRecoveryBlocked)
    } else {
        Ok(())
    }
}
fn exists(root: &DataRoot, path: &Path) -> Result<bool, FsError> {
    match root.dir.symlink_metadata(path) {
        Ok(metadata) if super::super::backend::linked(&metadata) => {
            Err(FsError::OwnershipRecoveryBlocked)
        }
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}
pub(super) fn combine(a: DirectoryDurability, b: DirectoryDurability) -> DirectoryDurability {
    match (a, b) {
        (DirectoryDurability::Unconfirmed(error), _)
        | (_, DirectoryDurability::Unconfirmed(error)) => DirectoryDurability::Unconfirmed(error),
        _ => DirectoryDurability::Synced,
    }
}
fn sync_move(root: &DataRoot, active: &Path, container: &Path) -> DirectoryDurability {
    let mut status = combine(
        super::super::metadata::sync_relative_directory(root, active),
        super::super::metadata::sync_relative_directory(root, &store_path()),
    );
    status = combine(
        status,
        super::super::metadata::sync_relative_directory(
            root,
            active.parent().unwrap_or(Path::new("")),
        ),
    );
    status = combine(
        status,
        super::super::metadata::sync_relative_directory(root, container),
    );
    for relative in [active, container] {
        if let Some(parent) = relative.parent() {
            status = combine(
                status,
                super::super::metadata::sync_relative_directory(root, parent),
            );
        }
    }
    status
}
fn verify_tree(
    root: &DataRoot,
    target: &str,
    physical: &Path,
    snapshot: &Snapshot,
    partial: bool,
    guard: &NamespaceGuard<'_>,
) -> Result<(), FsError> {
    let (files, access) = snapshot.catalogs()?;
    root.inspect_relative(physical)?;
    for info in access
        .directories
        .values()
        .filter(|info| within(&info.path, target))
    {
        let relative = entry_path(
            physical,
            info.path.strip_prefix(target).ok_or(FsError::InvalidPath)?,
        );
        if partial && !exists(root, &relative)? {
            continue;
        }
        let dir =
            open_protocol_directory(root, &relative)?.ok_or(FsError::OwnershipRecoveryBlocked)?;
        let public = relative.join(super::super::access::DIRECTORY_MARKER);
        if root.read_namespace_marker(&public)? != directory_magic(info.id) {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
        super::super::binding::same_marker(
            root,
            &public,
            &super::super::access::directory_owner(info.id),
        )?;
        let prefix = format!("{}/", info.path);
        let expected = access
            .directories
            .keys()
            .chain(files.entries.keys())
            .filter_map(|path| {
                path.strip_prefix(&prefix)
                    .filter(|suffix| !suffix.contains('/'))
                    .map(str::to_owned)
            })
            .chain(std::iter::once(
                super::super::access::DIRECTORY_MARKER.to_owned(),
            ))
            .collect::<BTreeSet<_>>();
        let actual = dir
            .entries()?
            .map(|entry| {
                entry?
                    .file_name()
                    .into_string()
                    .map_err(|_| FsError::OwnershipRecoveryBlocked)
            })
            .collect::<Result<BTreeSet<_>, FsError>>()?;
        if (!partial && actual != expected) || !actual.is_subset(&expected) {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
    }
    for info in files
        .entries
        .values()
        .filter(|info| within(&info.path, target))
    {
        let relative = entry_path(
            physical,
            info.path.strip_prefix(target).ok_or(FsError::InvalidPath)?,
        );
        if partial && !exists(root, &relative)? {
            continue;
        }
        root.verify_storage(&info)?;
        root.inspect_relative(&relative)?;
        if root.compare_relative_objects(&relative, &payload(&info), guard)?
            != super::super::ObjectBinding::SameObject
        {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
    }
    Ok(())
}
fn cleanup_tree(
    root: &DataRoot,
    target: &str,
    physical: &Path,
    snapshot: &Snapshot,
    id: ResourceId,
    guard: &NamespaceGuard<'_>,
    maintenance: &mut MaintenanceStatus,
) -> Result<(), FsError> {
    let result = cleanup_tree_objects(root, target, physical, snapshot, id, guard);
    // A failed deletion can follow successful unlinks: sync and report those
    // writes as well, without treating the remaining names as ours to erase.
    maintenance::observed(
        SourceTag::TreeCleanup,
        maintenance,
        super::super::metadata::sync_relative_directory(root, &store_path()),
        super::super::CleanupStatus::Complete,
    );
    if let Err(error) = &result {
        maintenance.defer(maintenance::error_kind(error));
    }
    result
}
fn cleanup_tree_objects(
    root: &DataRoot,
    target: &str,
    physical: &Path,
    snapshot: &Snapshot,
    id: ResourceId,
    guard: &NamespaceGuard<'_>,
) -> Result<(), FsError> {
    let (files, access) = snapshot.catalogs()?;
    if exists(root, physical)? {
        // A missing marker, even on an empty replacement, is NOT ownership.
        // Preserve it and leave the intent pending instead of guessing.
        verify_tree(root, target, physical, snapshot, true, guard)?;
        for info in files
            .entries
            .values()
            .filter(|info| within(&info.path, target))
        {
            let path = entry_path(
                physical,
                info.path.strip_prefix(target).ok_or(FsError::InvalidPath)?,
            );
            if exists(root, &path)? {
                root.dir.remove_file(&path)?;
            }
        }
        let mut directories = access
            .directories
            .values()
            .filter(|info| within(&info.path, target))
            .collect::<Vec<_>>();
        directories.sort_by_key(|info| std::cmp::Reverse(info.path.len()));
        for info in directories {
            let path = entry_path(
                physical,
                info.path.strip_prefix(target).ok_or(FsError::InvalidPath)?,
            );
            if exists(root, &path)? {
                root.dir
                    .remove_file(path.join(super::super::access::DIRECTORY_MARKER))?;
                root.dir.remove_dir(&path)?;
            }
        }
    }
    // Only precisely enumerated objects are eligible. No prefix-based reaping.
    for info in files
        .entries
        .values()
        .filter(|info| within(&info.path, target))
    {
        let marker_path = marker(&info);
        if exists(root, &marker_path)? {
            if root.read_namespace_marker(&marker_path)? != object_magic(&info) {
                return Err(FsError::OwnershipRecoveryBlocked);
            }
            if exists(root, &payload(&info))? {
                root.dir.remove_file(payload(&info))?;
            }
            root.dir.remove_file(marker_path)?;
        } else if exists(root, &payload(&info))? {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
    }
    for info in access
        .directories
        .values()
        .filter(|info| within(&info.path, target) && info.id != id.value())
    {
        let path = super::super::access::directory_owner(info.id);
        if exists(root, &path)? {
            if root.read_namespace_marker(&path)? != directory_magic(info.id) {
                return Err(FsError::OwnershipRecoveryBlocked);
            }
            root.dir.remove_file(path)?;
        }
    }
    Ok(())
}
