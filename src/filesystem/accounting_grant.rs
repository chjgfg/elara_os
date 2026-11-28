//! Root-marker transfers belonging to one completed root capability grant.
use super::accounting::HostIo;
use super::PayloadIo;
use crate::config::ROOTFS_DEFAULTS;
use std::io::{self, Read, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootGrantIoScope {
    /// DataRoot::open validates an existing root marker once.
    DirectOpenRootMarkerValidation,
    /// Bootstrap reads an existing marker or creates it, then DataRoot validates
    /// the same pinned directory. Includes both validations when already owned.
    PreparedRootMarkerTransfersAndValidation,
}

/// Frozen after the final root validation. Does not include directory metadata,
/// sync, namespace recovery, failed grants, or any later family transfers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootGrantAccounting {
    pub scope: RootGrantIoScope,
    pub io: PayloadIo,
}

pub(crate) struct RootGrantMeter {
    scope: RootGrantIoScope,
    io: HostIo,
}

impl RootGrantMeter {
    pub(crate) fn new(scope: RootGrantIoScope) -> Self {
        Self {
            scope,
            io: HostIo::default(),
        }
    }

    pub(crate) fn read_marker(&self, file: impl Read) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.io
            .meter(file)
            .take((ROOTFS_DEFAULTS.marker_contents.len() + 1) as u64)
            .read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    pub(crate) fn write_marker(&self, file: impl Write) -> io::Result<()> {
        self.io
            .meter(file)
            .write_all(ROOTFS_DEFAULTS.marker_contents)
    }

    pub(crate) fn snapshot(&self) -> RootGrantAccounting {
        RootGrantAccounting {
            scope: self.scope,
            io: self.io.snapshot(),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/filesystem/accounting_root_grants.rs"]
mod tests;
