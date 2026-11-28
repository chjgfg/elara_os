//! Ledger-authorized archive records, not all version storage or host allocation.
use super::*;
use crate::filesystem::ProtocolSpace;

#[cfg(test)]
#[path = "../../tests/filesystem/accounting_version_space.rs"]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplicationVersionSpaceScope {
    /// Access-catalog applications, their ledgers and registered witnessed archives.
    /// Excludes retired trees, stages, intents, orphan records and witness aliases.
    RegisteredApplicationVersionRecords,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplicationVersionSpaceAccounting {
    NotSelected,
    Registered(RegisteredApplicationVersionSpace),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredApplicationVersionSpace {
    pub scope: ApplicationVersionSpaceScope,
    pub applications: Vec<ApplicationVersionRecordSpace>,
    /// Checked sum of protocol roles, not physical allocation or an inode union.
    pub total: ProtocolSpace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApplicationVersionRecordSpace {
    pub resource: ResourceId,
    pub active_version: u64,
    pub previous_version: Option<u64>,
    /// No persisted ledger exists; the production implicit version is used.
    pub implicit_ledger: bool,
    /// Explicitly excluded retained-tree registrations, not their size.
    pub excluded_retired_tree_registrations: u64,
    pub archives: u64,
    pub ledgers: ProtocolSpace,
    pub archive_owners: ProtocolSpace,
    pub archive_manifests: ProtocolSpace,
    pub archive_payloads: ProtocolSpace,
    pub total: ProtocolSpace,
}

pub(super) fn sample(
    root: &DataRoot,
    id: ResourceId,
    guard: &NamespaceGuard<'_>,
) -> Result<ApplicationVersionRecordSpace, FsError> {
    guard.require_root(root)?;
    let ledger = read_ledger_readonly(root, id)?;
    if ledger.previous.is_some() && ledger.archive_format.is_none() {
        return Err(FsError::OwnershipBindingUnconfirmed);
    }
    let mut ledgers = ProtocolSpace::default();
    let implicit_ledger = match root.dir.symlink_metadata(ledger_path(id)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => true,
        Err(error) => return Err(error.into()),
        Ok(_) => {
            ledgers.add(open_record(root, &ledger_path(id))?.metadata()?.len())?;
            false
        }
    };
    let mut archive_owners = ProtocolSpace::default();
    let mut archive_manifests = ProtocolSpace::default();
    let mut archive_payloads = ProtocolSpace::default();
    for &version in &ledger.archive_versions {
        let path = archive_path(id, version);
        // A V2 ledger does not authorize silently adopting a legacy archive.
        archives::require_witnessed(root, &path, id, version)?;
        let manifest = parse_manifest(root, id, version)?;
        archive_owners.add(open_record(root, &path.join(OWNER))?.metadata()?.len())?;
        archive_manifests.add(open_record(root, &path.join(MANIFEST))?.metadata()?.len())?;
        for entry in manifest.entries {
            if let Some(name) = entry.payload {
                archive_payloads.add(open_record(root, &path.join(name))?.metadata()?.len())?;
            }
        }
    }
    Ok(ApplicationVersionRecordSpace {
        resource: id,
        active_version: ledger.active,
        previous_version: ledger.previous,
        implicit_ledger,
        excluded_retired_tree_registrations: ledger.retired_trees.len() as u64,
        archives: ledger.archive_versions.len() as u64,
        ledgers,
        archive_owners,
        archive_manifests,
        archive_payloads,
        total: ledgers
            .combine(archive_owners)?
            .combine(archive_manifests)?
            .combine(archive_payloads)?,
    })
}

pub(in crate::filesystem) fn collect(
    root: &DataRoot,
    access: &super::super::access_model::AccessCatalog,
    guard: &NamespaceGuard<'_>,
) -> Result<ApplicationVersionSpaceAccounting, FsError> {
    guard.require_root(root)?;
    let mut applications = Vec::new();
    let mut total = ProtocolSpace::default();
    for resource in access.resources.values() {
        if resource.kind == ResourceKind::Application {
            let space = sample(root, resource.id, guard)?;
            total = total.combine(space.total)?;
            applications.push(space);
        }
    }
    Ok(ApplicationVersionSpaceAccounting::Registered(
        RegisteredApplicationVersionSpace {
            scope: ApplicationVersionSpaceScope::RegisteredApplicationVersionRecords,
            applications,
            total,
        },
    ))
}
