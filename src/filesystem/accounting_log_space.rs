//! Manifest-referenced log records, selected with an explicit policy.
use super::{
    committed, generation, linked, DataRoot, FsError, LogPolicy, NamespaceGuard,
    LOG_GENERATION_TX_MAGIC, TX_OWNER,
};
use crate::filesystem::ProtocolSpace;
use std::io;

#[cfg(test)]
#[path = "../../tests/filesystem/accounting_log_space.rs"]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogSpaceScope {
    /// Only current manifest references and their validated control records.
    /// Excludes public mirror names, unreferenced generations and staging.
    CurrentManifestLogRecords,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestLogSpace {
    pub scope: LogSpaceScope,
    pub policy: LogPolicy,
    pub active_generation: u64,
    pub manifest_pending: bool,
    pub maintenance_pending: bool,
    pub payloads: ProtocolSpace,
    pub journals: ProtocolSpace,
    /// store.owner, manifest and the optional maintenance record.
    pub control: ProtocolSpace,
    /// Optional transaction.owner records retained in referenced generations.
    pub generation_markers: ProtocolSpace,
    /// Verified committed prefixes; included in payloads, never added to total.
    pub committed_body_bytes: u64,
    /// Protocol record roles, not physical allocation or an inode union.
    pub total: ProtocolSpace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogSpaceAccounting {
    NotSelected,
    /// No managed store. Ordinary legacy public logs are not adopted.
    NoManagedStore,
    CurrentManifest(ManifestLogSpace),
}

impl DataRoot {
    pub(in crate::filesystem) fn log_space_locked(
        &self,
        policy: LogPolicy,
        guard: &NamespaceGuard<'_>,
    ) -> Result<LogSpaceAccounting, FsError> {
        guard.require_root(self)?;
        let Some(store) = self.existing_log_store()? else {
            return Ok(LogSpaceAccounting::NoManagedStore);
        };
        let manifest = self.manifest(&store, policy)?;
        let maintenance_pending = self.log_maintenance_pending(&store)?;
        let mut control = ProtocolSpace::default();
        for name in ["store.owner", "manifest"] {
            control.add(store.metadata(name)?.len())?;
        }
        if maintenance_pending {
            control.add(store.metadata("maintenance")?.len())?;
        }
        let mut payloads = ProtocolSpace::default();
        let mut journals = ProtocolSpace::default();
        let mut generation_markers = ProtocolSpace::default();
        let mut committed_body_bytes = 0u64;
        for id in std::iter::once(&manifest.active).chain(&manifest.archives) {
            // Preserve the production bounded type/header/hash/UTF-8 gates.
            // Committed exposes full lengths before truncating its in-memory view.
            let state = committed(&store, *id, policy, &self.log_body_io, &self.log_journal_io)?;
            payloads.add(state.payload_length as u64)?;
            journals.add(state.journal_length as u64)?;
            committed_body_bytes = committed_body_bytes
                .checked_add(state.bytes.len() as u64)
                .ok_or(FsError::UsageOverflow)?;
            let dir = store.open_dir(generation(*id))?;
            match dir.symlink_metadata(TX_OWNER) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
                Ok(metadata) => {
                    // Same type/magic gate used by log generation cleanup.
                    if linked(&metadata)
                        || !metadata.is_file()
                        || !crate::filesystem::transaction::read_transaction_magic(
                            &self.transaction_io,
                            &dir,
                            TX_OWNER,
                            LOG_GENERATION_TX_MAGIC,
                        )?
                    {
                        return Err(FsError::CorruptLogStore);
                    }
                    generation_markers.add(metadata.len())?;
                }
            }
        }
        Ok(LogSpaceAccounting::CurrentManifest(ManifestLogSpace {
            scope: LogSpaceScope::CurrentManifestLogRecords,
            policy,
            active_generation: manifest.active,
            manifest_pending: manifest.pending,
            maintenance_pending,
            payloads,
            journals,
            control,
            generation_markers,
            committed_body_bytes,
            total: payloads
                .combine(journals)?
                .combine(control)?
                .combine(generation_markers)?,
        }))
    }
}
