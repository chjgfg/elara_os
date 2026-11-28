//! Read-only lease observations. Never invokes recovery or host process APIs.
use super::{scope, DataRoot, FsError, TaskScopeId};
use cap_std::fs::OpenOptions;
use std::fs::TryLockError;
use std::io::{self, Read};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskLeaseState {
    /// A cooperative lease lock is held; not evidence of interpreter Running.
    LeaseHeld,
    Recoverable,
    MissingLease,
    Unconfirmed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskLeaseStatus {
    pub id: TaskScopeId,
    pub owner_uid: u32,
    pub state: TaskLeaseState,
}
/// Retains the inspected handle for space sampling without reading a held lease.
pub(super) enum TaskLeaseInspection {
    Held(std::fs::File),
    Recoverable { logical_bytes: u64 },
    Missing,
    Unconfirmed,
}
impl DataRoot {
    pub(super) fn refresh_proc_tasks_locked(&self, guard: &super::transaction::NamespaceGuard<'_>) -> Result<(), FsError> {
        // Serialize observation and publication together, not two independent
        // snapshots that could publish in reversed order.
        guard.require_root(self)?;
        let catalog = self.load_access_catalog()?;
        let mut rows = Vec::with_capacity(catalog.tasks.len());
        for (id, uid) in catalog.tasks {
            rows.push(TaskLeaseStatus {
                id,
                owner_uid: uid,
                state: self.task_lease_state(id, uid),
            });
        }
        let super::vfs::Route::Mounted { volume, .. } = self.vfs.route("/proc")? else {
            return Err(super::vfs::Error::Unsupported.into());
        };
        Ok(volume.publish_tasks(&rows)?)
    }
    pub(super) fn task_lease_state(&self, id: TaskScopeId, uid: u32) -> TaskLeaseState {
        match self.inspect_task_lease(id, uid) {
            TaskLeaseInspection::Held(_) => TaskLeaseState::LeaseHeld,
            TaskLeaseInspection::Recoverable { .. } => TaskLeaseState::Recoverable,
            TaskLeaseInspection::Missing => TaskLeaseState::MissingLease,
            TaskLeaseInspection::Unconfirmed => TaskLeaseState::Unconfirmed,
        }
    }
    pub(super) fn inspect_task_lease(&self, id: TaskScopeId, uid: u32) -> TaskLeaseInspection {
        let path = scope::lock_path(id);
        match self.dir.symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return TaskLeaseInspection::Missing,
            Err(_) => return TaskLeaseInspection::Unconfirmed,
            Ok(_) => {}
        }
        if self.inspect_relative(&path).is_err()
            || !self.dir.metadata(&path).is_ok_and(|m| m.is_file())
        {
            return TaskLeaseInspection::Unconfirmed;
        }
        let Ok(file) = self
            .dir
            .open_with(&path, OpenOptions::new().read(true).write(true))
        else {
            return TaskLeaseInspection::Unconfirmed;
        };
        let mut file = file.into_std();
        match file.try_lock() {
            Err(TryLockError::WouldBlock) => TaskLeaseInspection::Held(file),
            Err(TryLockError::Error(_)) => TaskLeaseInspection::Unconfirmed,
            Ok(()) => {
                let mut bytes = Vec::new();
                let valid = self
                    .lease_io
                    .meter(&mut file)
                    .take(129)
                    .read_to_end(&mut bytes)
                    .is_ok()
                    && bytes == scope::lock_magic(id, uid);
                if file.unlock().is_err() || !valid {
                    TaskLeaseInspection::Unconfirmed
                } else {
                    TaskLeaseInspection::Recoverable {
                        logical_bytes: bytes.len() as u64,
                    }
                }
            }
        }
    }
}
