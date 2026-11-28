//! Registered open-lease control records; payload/witness space is unvalidated.
use super::*;
use crate::filesystem::ProtocolSpace;

#[cfg(test)]
#[path = "../../tests/filesystem/accounting_lease_space.rs"]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenLeaseControlSpaceScope {
    /// Current open.catalog and owners of only its registered containers.
    /// Excludes payload/witness, task leases, unregistered names and directories.
    RegisteredOpenLeaseControlRecords,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenLeaseCatalogSpace {
    NotPublished,
    Published(ProtocolSpace),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpenLeaseRowCounts {
    pub pending: u64,
    pub held: u64,
    pub retiring: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenLeasePayloadSpace {
    /// Registration is not proof of readable contents or payload/witness identity.
    /// This sampler performs no payload lock probes and no payload content IO.
    Unvalidated { registered_rows: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenLeaseControlSpace {
    pub scope: OpenLeaseControlSpaceScope,
    pub catalog: OpenLeaseCatalogSpace,
    pub container_owners: ProtocolSpace,
    pub rows: OpenLeaseRowCounts,
    /// Pending/Retiring may legitimately lack a container or its owner.
    pub missing_containers: u64,
    pub ownerless_containers: u64,
    pub payload_space: OpenLeasePayloadSpace,
    /// Checked sum of the validated catalog and owner roles only.
    pub total: ProtocolSpace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenLeaseControlSpaceAccounting {
    NotSelected,
    Current(OpenLeaseControlSpace),
}

pub(in crate::filesystem) fn collect(
    root: &DataRoot,
    guard: &NamespaceGuard<'_>,
) -> Result<OpenLeaseControlSpaceAccounting, FsError> {
    guard.require_root(root)?;
    let catalog = root.load_open_catalog()?;
    let catalog_space = match root.dir.symlink_metadata(catalog_path()) {
        Ok(metadata) => {
            let mut space = ProtocolSpace::default();
            space.add(metadata.len())?;
            OpenLeaseCatalogSpace::Published(space)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            OpenLeaseCatalogSpace::NotPublished
        }
        Err(error) => return Err(error.into()),
    };
    let mut container_owners = ProtocolSpace::default();
    let mut rows = OpenLeaseRowCounts::default();
    let mut missing_containers = 0;
    let mut ownerless_containers = 0;
    // The production catalog parser bounds this map by MAX_OPENS (256).
    for (id, row) in &catalog.rows {
        match row.phase {
            Phase::Pending => rows.pending += 1,
            Phase::Held => rows.held += 1,
            Phase::Retiring => rows.retiring += 1,
        }
        match root.inspect_open_lease_container(*id, row)? {
            OpenLeaseContainer::Absent => missing_containers += 1,
            OpenLeaseContainer::Present(checked) => {
                if checked
                    .names
                    .iter()
                    .any(|name| name == transaction::TX_OWNER)
                {
                    container_owners
                        .add(checked.dir.symlink_metadata(transaction::TX_OWNER)?.len())?;
                } else {
                    ownerless_containers += 1;
                }
            }
        }
    }
    let total = match catalog_space {
        OpenLeaseCatalogSpace::NotPublished => container_owners,
        OpenLeaseCatalogSpace::Published(space) => space.combine(container_owners)?,
    };
    Ok(OpenLeaseControlSpaceAccounting::Current(
        OpenLeaseControlSpace {
            scope: OpenLeaseControlSpaceScope::RegisteredOpenLeaseControlRecords,
            catalog: catalog_space,
            container_owners,
            rows,
            missing_containers,
            ownerless_containers,
            payload_space: OpenLeasePayloadSpace::Unvalidated {
                registered_rows: catalog.rows.len() as u64,
            },
            total,
        },
    ))
}
