//! Fixed transaction-store control records, not stages or host allocation.
use super::*;
use crate::filesystem::ProtocolSpace;

#[cfg(test)]
#[path = "../../tests/filesystem/accounting_transaction_space.rs"]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactionControlSpaceScope {
    /// Validated store/replace owners and the namespace lock held by this query.
    /// Excludes stage records, intents, directory entries and other protocols.
    CurrentTransactionStoreControlRecords,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactionReplaceOwnerSpace {
    /// The optional shared seed has not been published; sampling does not create it.
    NotPublished,
    Published(ProtocolSpace),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransactionControlSpace {
    pub scope: TransactionControlSpaceScope,
    pub store_owner: ProtocolSpace,
    pub replace_owner: TransactionReplaceOwnerSpace,
    /// Metadata of the acquired lock handle; its contents have no protocol meaning.
    /// An empty lock is one record with zero logical bytes, not an absent record.
    pub held_namespace_lock: ProtocolSpace,
    /// Checked sum of the selected record roles, not physical allocation.
    pub total: ProtocolSpace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactionControlSpaceAccounting {
    NotSelected,
    Current(TransactionControlSpace),
}

pub(in crate::filesystem) fn collect(
    root: &DataRoot,
    guard: &NamespaceGuard<'_>,
) -> Result<TransactionControlSpaceAccounting, FsError> {
    guard.require_root(root)?;
    // Reuse the bounded, no-link production validators. No directory enumeration
    // or recovery is needed to establish these fixed protocol members.
    let store = validate_store(root)?;
    let mut store_owner = ProtocolSpace::default();
    store_owner.add(store.symlink_metadata(STORE_MARKER)?.len())?;
    let replace_owner = if validate_replace_owner(&root.transaction_io, &store)? {
        let mut space = ProtocolSpace::default();
        space.add(store.symlink_metadata(REPLACE_OWNER)?.len())?;
        TransactionReplaceOwnerSpace::Published(space)
    } else {
        TransactionReplaceOwnerSpace::NotPublished
    };
    let mut held_namespace_lock = ProtocolSpace::default();
    held_namespace_lock.add(guard._file.metadata()?.len())?;
    let mut total = store_owner.combine(held_namespace_lock)?;
    if let TransactionReplaceOwnerSpace::Published(space) = replace_owner {
        total = total.combine(space)?;
    }
    Ok(TransactionControlSpaceAccounting::Current(
        TransactionControlSpace {
            scope: TransactionControlSpaceScope::CurrentTransactionStoreControlRecords,
            store_owner,
            replace_owner,
            held_namespace_lock,
            total,
        },
    ))
}
