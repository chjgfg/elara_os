//! Exact archive authorization and physical witnesses, never prefix adoption.
use super::*;
#[cfg(test)]
use std::assert;
use std::{format, matches};

pub(super) fn witness(id: ResourceId, version: u64, name: &str) -> PathBuf {
    version_root().join(format!("archive-app-{}-v{version}-{name}", id.value()))
}
fn absent(root: &DataRoot, path: &Path) -> Result<(), FsError> {
    match root.dir.symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
        Ok(_) => Err(FsError::OwnershipRecoveryBlocked),
    }
}
pub(super) fn preflight(
    root: &DataRoot,
    id: ResourceId,
    version: u64,
    package: &Package,
    registered: &[u64],
) -> Result<(), FsError> {
    for which in ["old", "new"] {
        absent(root, &version_root().join(stage_name(id, version, which)))?;
    }
    absent(root, &retired_path(id, version))?;
    if registered.contains(&version) {
        require_witnessed(root, &archive_path(id, version), id, version)?;
        if !same_package(&read_archive(root, id, version)?, package) {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
        return Ok(());
    }
    absent(root, &archive_path(id, version))?;
    for name in [OWNER, MANIFEST] {
        absent(root, &witness(id, version, name))?;
    }
    for (index, entry) in package.entries.iter().enumerate() {
        if matches!(&entry.content, Content::File(_)) {
            absent(root, &witness(id, version, &format!("payload-{index}")))?;
        }
    }
    Ok(())
}
pub(super) fn publish_member(
    root: &DataRoot,
    path: &Path,
    identity: (ResourceId, u64),
    name: &str,
    bytes: &[u8],
    guard: &NamespaceGuard<'_>,
) -> Result<super::commit::Status, FsError> {
    let published = super::commit::observed(
        super::commit::Step::ArchiveMember,
        root.publish_protocol_locked(&path.join(name), bytes, true, guard)?,
    );
    root.dir.hard_link(
        path.join(name),
        &root.dir,
        witness(identity.0, identity.1, name),
    )?;
    let witness = super::commit::observed(
        super::commit::Step::ArchiveWitness,
        super::super::metadata::sync_relative_directory(root, &version_root()),
    );
    Ok(published.combine(witness))
}
pub(super) fn verify_member(
    root: &DataRoot,
    path: &Path,
    id: ResourceId,
    version: u64,
    name: &str,
) -> Result<(), FsError> {
    super::super::binding::same_marker(root, &path.join(name), &witness(id, version, name))
}
pub(super) fn require_witnessed(
    root: &DataRoot,
    path: &Path,
    id: ResourceId,
    version: u64,
) -> Result<(), FsError> {
    if !read_bytes(root, &path.join(MANIFEST), MAX_RECORD)?.starts_with(VERSION_MAGIC) {
        return Err(FsError::OwnershipBindingUnconfirmed);
    }
    verify_member(root, path, id, version, OWNER)?;
    verify_member(root, path, id, version, MANIFEST)
}
pub(super) fn remove_member(
    root: &DataRoot,
    path: &Path,
    id: ResourceId,
    version: u64,
    name: &str,
) -> Result<(), FsError> {
    verify_member(root, path, id, version, name)?;
    root.dir.remove_file(path.join(name))?;
    #[cfg(test)]
    after_unlink(Some((name, false)))?;
    root.dir.remove_file(witness(id, version, name))?;
    #[cfg(test)]
    after_unlink(Some((name, true)))?;
    Ok(())
}
pub(super) fn require_absent_witness(
    root: &DataRoot,
    id: ResourceId,
    version: u64,
    name: &str,
) -> Result<(), FsError> {
    absent(root, &witness(id, version, name))
}
pub(super) fn require_no_root_witnesses(
    root: &DataRoot,
    id: ResourceId,
    version: u64,
) -> Result<(), FsError> {
    // A torn final cleanup or an unknown replacement is not permission to
    // delete a witness by name. Keep the ledger entry and report deferred.
    for name in [OWNER, MANIFEST] {
        absent(root, &witness(id, version, name))?;
    }
    // The manifest may be gone after a completed directory cleanup, so inspect
    // only the bounded, format-defined payload witness names. This is evidence
    // of a leftover object, not permission to reap a name by prefix.
    let prefix = format!("archive-app-{}-v{version}-payload-", id.value());
    let versions = match root.dir.open_dir(version_root()) {
        Ok(versions) => versions,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for entry in versions.entries()? {
        let name = entry?
            .file_name()
            .into_string()
            .map_err(|_| FsError::OwnershipRecoveryBlocked)?;
        if let Some(index) = name
            .strip_prefix(&prefix)
            .and_then(|suffix| suffix.parse::<usize>().ok())
        {
            if (1..4096).contains(&index) {
                return Err(FsError::OwnershipRecoveryBlocked);
            }
        }
    }
    Ok(())
}

// Cuts occur after real unlink calls, never by bypassing the ownership gate.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UnlinkPoint {
    Member(&'static str),
    Witness(&'static str),
    Directory,
}
#[cfg(test)]
std::thread_local! {
    #[allow(clippy::missing_const_for_thread_local)]
    static UNLINK: std::cell::Cell<Option<(UnlinkPoint, usize)>> = const { std::cell::Cell::new(None) };
}
#[cfg(test)]
pub(super) fn after_unlink(member: Option<(&str, bool)>) -> Result<(), FsError> {
    UNLINK.with(|slot| {
        if let Some((point, 0)) = slot.get() {
            let selected = match (point, member) {
                (UnlinkPoint::Member(expected), Some((name, false)))
                | (UnlinkPoint::Witness(expected), Some((name, true))) => expected == name,
                (UnlinkPoint::Directory, None) => true,
                _ => false,
            };
            if selected {
                slot.set(Some((point, 1)));
                return Err(FsError::InvalidOwnershipRecord);
            }
        }
        Ok(())
    })
}
#[cfg(test)]
pub(crate) fn with_unlink_fault<T>(point: UnlinkPoint, work: impl FnOnce() -> T) -> (T, usize) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            UNLINK.with(|slot| slot.set(None));
        }
    }
    UNLINK.with(|slot| assert!(slot.replace(Some((point, 0))).is_none()));
    let _reset = Reset;
    let value = work();
    let hits = UNLINK.with(|slot| slot.get().expect("unlink scope").1);
    (value, hits)
}
