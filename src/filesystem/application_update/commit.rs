//! Commit-chain evidence, separate from deferred version retirement.
use super::super::{CleanupStatus, CommitReceipt, DirectoryDurability};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Pending,
    ArchiveMember,
    ArchiveWitness,
    ArchiveRename,
    Ledger,
    TreeReserve,
    TreeBuild,
    TreeDetach,
    TreeActivate,
    TreeCatalog,
    PendingRemoval,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Status {
    pub durability: DirectoryDurability,
    pub cleanup: CleanupStatus,
}
impl Default for Status {
    fn default() -> Self {
        Self {
            durability: DirectoryDurability::Synced,
            cleanup: CleanupStatus::Complete,
        }
    }
}
impl From<CommitReceipt> for Status {
    fn from(receipt: CommitReceipt) -> Self {
        Self {
            durability: receipt.directory_durability,
            cleanup: receipt.cleanup,
        }
    }
}
impl From<DirectoryDurability> for Status {
    fn from(durability: DirectoryDurability) -> Self {
        Self {
            durability,
            ..Self::default()
        }
    }
}
impl Status {
    pub(super) fn combine(self, other: Self) -> Self {
        Self {
            durability: super::tree::combine(self.durability, other.durability),
            cleanup: match (self.cleanup, other.cleanup) {
                (CleanupStatus::Deferred(error), _) | (_, CleanupStatus::Deferred(error)) => {
                    CleanupStatus::Deferred(error)
                }
                _ => CleanupStatus::Complete,
            },
        }
    }
}

pub(super) fn observed(step: Step, actual: impl Into<Status>) -> Status {
    let status = actual.into();
    #[cfg(test)]
    if let Some(status) = injected(step) {
        return status;
    }
    let _ = step;
    status
}

// Scoped to the executing test thread; no environment variables, global IO
// bypass, altered on-disk bytes, or hooks in a production build. Every real IO
// still runs. Normalize unrelated receipts only while this scope is armed, so
// an existing Windows sync downgrade cannot conceal the missing source.
#[cfg(test)]
#[derive(Clone, Copy)]
struct Injection {
    step: Step,
    hits: usize,
}
#[cfg(test)]
std::thread_local! {
    #[allow(clippy::missing_const_for_thread_local)]
    static INJECTION: std::cell::Cell<Option<Injection>> = const { std::cell::Cell::new(None) };
}
#[cfg(test)]
fn injected(step: Step) -> Option<Status> {
    INJECTION.with(|slot| {
        let mut injection = slot.get()?;
        let mut status = Status::default();
        if injection.step == step {
            injection.hits += 1;
            status.durability = DirectoryDurability::Unconfirmed(std::io::ErrorKind::Unsupported);
            status.cleanup = CleanupStatus::Deferred(std::io::ErrorKind::WouldBlock);
        }
        slot.set(Some(injection));
        Some(status)
    })
}
#[cfg(test)]
pub(crate) fn with_degraded<T>(step: Step, work: impl FnOnce() -> T) -> (T, usize) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            INJECTION.with(|slot| slot.set(None));
        }
    }
    INJECTION.with(|slot| assert!(slot.replace(Some(Injection { step, hits: 0 })).is_none()));
    let _reset = Reset;
    let value = work();
    let hits = INJECTION.with(|slot| slot.get().expect("injection scope").hits);
    (value, hits)
}
