//! Registered task leases: validated bytes and held, unread contents stay separate.
use super::access_model::AccessCatalog;
use super::task_status::TaskLeaseInspection;
use super::transaction::NamespaceGuard;
use super::{DataRoot, FsError, ProtocolSpace};

#[cfg(test)]
#[path = "../../tests/filesystem/accounting_task_space.rs"]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskLeaseSpaceScope {
    /// Only task IDs in the current access catalog; no discovery or retirement.
    RegisteredTaskLeaseRecords,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskLeaseSpace {
    pub scope: TaskLeaseSpaceScope,
    pub registered_rows: u64,
    /// Exact protocol contents were validated under a successful lock probe.
    pub validated_recoverable: ProtocolSpace,
    /// Length from the inspected handle; contention prevents content validation.
    pub held_content_unvalidated: ProtocolSpace,
    pub missing: u64,
    /// Wrong type, invalid contents or failed inspection; never treated as zero.
    pub unconfirmed: u64,
    /// Sum of observed lengths only; excludes missing/unconfirmed records.
    /// Includes held, unvalidated contents and is not physical allocation.
    pub observed_total: ProtocolSpace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskLeaseSpaceAccounting {
    NotSelected,
    Registered(TaskLeaseSpace),
}

pub(super) fn collect(
    root: &DataRoot,
    access: &AccessCatalog,
    guard: &NamespaceGuard<'_>,
) -> Result<TaskLeaseSpaceAccounting, FsError> {
    guard.require_root(root)?;
    let mut validated_recoverable = ProtocolSpace::default();
    let mut held_content_unvalidated = ProtocolSpace::default();
    let mut missing = 0;
    let mut unconfirmed = 0;
    for (id, uid) in &access.tasks {
        match root.inspect_task_lease(*id, *uid) {
            TaskLeaseInspection::Recoverable { logical_bytes } => {
                validated_recoverable.add(logical_bytes)?;
            }
            TaskLeaseInspection::Held(file) => match file.metadata() {
                Ok(metadata) if metadata.is_file() => {
                    held_content_unvalidated.add(metadata.len())?;
                }
                _ => unconfirmed += 1,
            },
            TaskLeaseInspection::Missing => missing += 1,
            TaskLeaseInspection::Unconfirmed => unconfirmed += 1,
        }
    }
    Ok(TaskLeaseSpaceAccounting::Registered(TaskLeaseSpace {
        scope: TaskLeaseSpaceScope::RegisteredTaskLeaseRecords,
        registered_rows: access.tasks.len() as u64,
        validated_recoverable,
        held_content_unvalidated,
        missing,
        unconfirmed,
        observed_total: validated_recoverable.combine(held_content_unvalidated)?,
    }))
}
