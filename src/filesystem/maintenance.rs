//! Typed evidence for best-effort cleanup after a durable namespace decision.
use crate::filesystem::{CleanupStatus, DirectoryDurability, FsError};

pub(crate) fn error_kind(error: &FsError) -> std::io::ErrorKind {
    use std::io::ErrorKind;
    match error {
        FsError::Io(error)
        | FsError::BusyPath(error)
        | FsError::AtomicRenameUnavailable(error)
        | FsError::AtomicReplaceUnavailable(error)
        | FsError::AtomicPublishUnavailable(error)
        | FsError::TransactionLockUnavailable(error) => error.kind(),
        FsError::Vfs(super::vfs::Error::Busy) => ErrorKind::WouldBlock,
        _ => ErrorKind::InvalidData,
    }
}

/// Distinguishes an operation that did not run from one that ran successfully.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MaintenanceStatus {
    #[default]
    NotAttempted,
    Observed {
        directory_durability: DirectoryDurability,
        cleanup: CleanupStatus,
    },
}
impl MaintenanceStatus {
    pub(crate) fn observe(
        &mut self,
        directory_durability: DirectoryDurability,
        cleanup: CleanupStatus,
    ) {
        let (durability, cleanup) = match *self {
            Self::NotAttempted => (directory_durability, cleanup),
            Self::Observed {
                directory_durability: old_durability,
                cleanup: old_cleanup,
            } => (
                combine_durability(old_durability, directory_durability),
                combine_cleanup(old_cleanup, cleanup),
            ),
        };
        *self = Self::Observed {
            directory_durability: durability,
            cleanup,
        };
    }
    pub(crate) fn defer(&mut self, error: std::io::ErrorKind) {
        self.observe(
            DirectoryDurability::Unconfirmed(error),
            CleanupStatus::Deferred(error),
        );
    }
    pub(crate) fn merge(&mut self, other: Self) {
        if let Self::Observed {
            directory_durability,
            cleanup,
        } = other
        {
            self.observe(directory_durability, cleanup);
        }
    }
}

fn combine_durability(
    left: DirectoryDurability,
    right: DirectoryDurability,
) -> DirectoryDurability {
    match (left, right) {
        (DirectoryDurability::Unconfirmed(error), _)
        | (_, DirectoryDurability::Unconfirmed(error)) => DirectoryDurability::Unconfirmed(error),
        _ => DirectoryDurability::Synced,
    }
}
fn combine_cleanup(left: CleanupStatus, right: CleanupStatus) -> CleanupStatus {
    match (left, right) {
        (CleanupStatus::Deferred(error), _) | (_, CleanupStatus::Deferred(error)) => {
            CleanupStatus::Deferred(error)
        }
        _ => CleanupStatus::Complete,
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    TreeCleanup,
    ArchiveRename,
    ArchiveDirectory,
    ArchiveLedger,
    UninstallLedger,
    UninstallFile,
    UninstallDirectory,
    UninstallState,
    UninstallCatalog,
}

#[cfg(test)]
std::thread_local! {
    #[allow(clippy::missing_const_for_thread_local)]
    static INJECTION: std::cell::Cell<Option<(Source, usize)>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn with_degraded<T>(source: Source, work: impl FnOnce() -> T) -> (T, usize) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            INJECTION.with(|slot| slot.set(None));
        }
    }
    INJECTION.with(|slot| {
        assert!(slot.replace(Some((source, 0))).is_none());
    });
    let _reset = Reset;
    let value = work();
    let hits = INJECTION.with(|slot| slot.get().expect("maintenance injection scope").1);
    (value, hits)
}

pub(crate) fn observed(
    source: SourceTag,
    status: &mut MaintenanceStatus,
    directory_durability: DirectoryDurability,
    cleanup: CleanupStatus,
) {
    #[cfg(test)]
    let (directory_durability, cleanup) = {
        use std::io;
        INJECTION.with(|slot| {
            let Some((selected, mut hits)) = slot.get() else {
                return (directory_durability, cleanup);
            };
            let matched = selected == source.test_source();
            if matched {
                hits += 1;
            }
            slot.set(Some((selected, hits)));
            // Degrade only the first matching observation. Later successful
            // receipts must not erase it, including child/group report merges.
            if matched && hits == 1 {
                (
                    DirectoryDurability::Unconfirmed(io::ErrorKind::Unsupported),
                    CleanupStatus::Deferred(io::ErrorKind::WouldBlock),
                )
            } else {
                (DirectoryDurability::Synced, CleanupStatus::Complete)
            }
        })
    };
    #[cfg(not(test))]
    let _ = source;
    status.observe(directory_durability, cleanup);
}

#[derive(Clone, Copy)]
pub(crate) enum SourceTag {
    TreeCleanup,
    ArchiveRename,
    ArchiveDirectory,
    ArchiveLedger,
    UninstallLedger,
    UninstallFile,
    UninstallDirectory,
    UninstallState,
    UninstallCatalog,
}
#[cfg(test)]
impl SourceTag {
    fn test_source(self) -> Source {
        match self {
            Self::TreeCleanup => Source::TreeCleanup,
            Self::ArchiveRename => Source::ArchiveRename,
            Self::ArchiveDirectory => Source::ArchiveDirectory,
            Self::ArchiveLedger => Source::ArchiveLedger,
            Self::UninstallLedger => Source::UninstallLedger,
            Self::UninstallFile => Source::UninstallFile,
            Self::UninstallDirectory => Source::UninstallDirectory,
            Self::UninstallState => Source::UninstallState,
            Self::UninstallCatalog => Source::UninstallCatalog,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{MaintenanceStatus, Source};
    use crate::filesystem::{CleanupStatus, DirectoryDurability};
    use std::io;
    use std::{assert, assert_eq, matches};

    #[test]
    fn status_distinguishes_not_attempted_and_keeps_worst_observation() {
        let mut status = MaintenanceStatus::default();
        assert_eq!(status, MaintenanceStatus::NotAttempted);
        status.observe(DirectoryDurability::Synced, CleanupStatus::Complete);
        status.observe(
            DirectoryDurability::Unconfirmed(io::ErrorKind::Other),
            CleanupStatus::Deferred(io::ErrorKind::WouldBlock),
        );
        status.observe(DirectoryDurability::Synced, CleanupStatus::Complete);
        assert_eq!(
            status,
            MaintenanceStatus::Observed {
                directory_durability: DirectoryDurability::Unconfirmed(io::ErrorKind::Other),
                cleanup: CleanupStatus::Deferred(io::ErrorKind::WouldBlock),
            }
        );
        let _ = Source::TreeCleanup;
        assert!(matches!(status, MaintenanceStatus::Observed { .. }));
    }
}
