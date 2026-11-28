//! Versioned application replacement with stable resource IDs and rollback.
//! The namespace guard hides intermediate states from cooperating Elara APIs.
use super::install::bundle;
use super::install::capture::{Content, Entry, Package};
use super::ownership::store_path;
use super::resource_model::within;
use super::transaction::NamespaceGuard;
use super::{
    Acl, CreationOptions, DataRoot, FsError, ResourceId, ResourceKind, ResourceState, VirtualMode,
};
use crate::users::Account;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};
use std::{format, matches, write};

const VERSION_MAGIC_V1: &[u8] = b"ELARA_APPLICATION_VERSION_V1\n";
const VERSION_MAGIC_V2: &[u8] = b"ELARA_APPLICATION_VERSION_V2\n";
const VERSION_MAGIC: &[u8] = b"ELARA_APPLICATION_VERSION_V3\n";
const RETIRED_PREFIX: &str = "retired-app-";
const LEDGER_MAGIC: &[u8] = b"ELARA_APPLICATION_LEDGER_V1\n";
const LEDGER_MAGIC_V2: &[u8] = b"ELARA_APPLICATION_LEDGER_V2\n";
const UPDATE_MAGIC_V1: &[u8] = b"ELARA_APPLICATION_UPDATE_V1\n";
const UPDATE_MAGIC: &[u8] = b"ELARA_APPLICATION_UPDATE_V2\n";
const ARCHIVE_MAGIC: &[u8] = b"ELARA_APPLICATION_ARCHIVE_V1\n";
const OWNER: &str = "archive.owner";
const MANIFEST: &str = "manifest";
const PENDING: &str = "app-update.pending";
const MAX_RECORD: usize = crate::config::ROOTFS_DEFAULTS.max_transaction_bytes;
mod archives;
#[path = "accounting_version_space.rs"]
mod space_accounting;
pub(super) use space_accounting::collect as version_space_locked;
pub use space_accounting::{
    ApplicationVersionRecordSpace, ApplicationVersionSpaceAccounting, ApplicationVersionSpaceScope,
    RegisteredApplicationVersionSpace,
};
mod commit;
use super::maintenance;
use maintenance::error_kind;
mod tree;
#[cfg(test)]
pub(crate) use archives::{with_unlink_fault, UnlinkPoint};
#[cfg(test)]
pub(crate) use commit::{with_degraded, Step};
#[cfg(test)]
pub(crate) use maintenance::{
    with_degraded as with_maintenance_degraded, Source as MaintenanceSource,
};
pub(crate) use maintenance::{MaintenanceStatus, SourceTag as MaintenanceSourceTag};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UpdateFault {
    None,
    #[cfg(test)]
    AfterIntent,
    #[cfg(test)]
    AfterOldStage,
    #[cfg(test)]
    AfterNewStage,
    #[cfg(test)]
    AfterOldArchiveMember,
    #[cfg(test)]
    AfterNewArchiveMember,
    #[cfg(test)]
    AfterOldArchiveRename,
    #[cfg(test)]
    AfterNewArchiveRename,
    #[cfg(test)]
    AfterFirstTreePayload,
    #[cfg(test)]
    AfterReady,
    #[cfg(test)]
    AfterApply,
    #[cfg(test)]
    AfterFirstDetachChild,
    #[cfg(test)]
    AfterFirstActivateChild,
    #[cfg(test)]
    AfterDetach,
    #[cfg(test)]
    AfterCatalog,
    #[cfg(test)]
    AfterLedger,
    #[cfg(test)]
    RecoverBeforeCatalog,
    #[cfg(test)]
    RecoverAfterCatalog,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionRetirement {
    Complete,
    NotAttempted,
    Deferred(io::ErrorKind),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApplicationVersion {
    pub active: u64,
    pub previous: Option<u64>,
    pub retirement: VersionRetirement,
    pub commit_durability: Option<super::DirectoryDurability>,
    pub commit_cleanup: Option<super::CleanupStatus>,
    pub maintenance: MaintenanceStatus,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Phase {
    Preparing,
    Ready,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum ArchiveFormat {
    WitnessedV3,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    active: u64,
    previous: Option<u64>,
    next: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    retired_trees: Vec<TreeRetirement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    archive_versions: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    archive_format: Option<ArchiveFormat>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TreeRetirement {
    target: String,
    plan: tree::TreePlan,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestEntry {
    suffix: String,
    mode: VirtualMode,
    bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    digest: Option<String>,
    payload: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    resource: ResourceId,
    version: u64,
    bytes: u64,
    objects: u64,
    entries: Vec<ManifestEntry>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateIntent {
    phase: Phase,
    resource: ResourceId,
    target: String,
    old: Ledger,
    new: Ledger,
    old_stage: String,
    new_stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    old_archive_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    new_archive_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tree: Option<tree::TreePlan>,
}
fn version_root() -> PathBuf {
    store_path()
}
fn ledger_path(id: ResourceId) -> PathBuf {
    version_root().join(format!("app-{}.ledger", id.value()))
}
fn archive_name(id: ResourceId, version: u64) -> String {
    format!("app-{}-v{}", id.value(), version)
}
fn archive_path(id: ResourceId, version: u64) -> PathBuf {
    version_root().join(archive_name(id, version))
}
fn stage_name(id: ResourceId, version: u64, which: &str) -> String {
    format!("stage-app-{}-v{}-{}", id.value(), version, which)
}
fn pending_path() -> PathBuf {
    store_path().join(PENDING)
}
fn encode<T: Serialize>(magic: &[u8], value: &T) -> Result<Vec<u8>, FsError> {
    let mut bytes = magic.to_vec();
    serde_json::to_writer(&mut bytes, value).map_err(|_| FsError::InvalidOwnershipRecord)?;
    if bytes.len() > MAX_RECORD {
        return Err(FsError::OwnershipCapacity);
    }
    Ok(bytes)
}
fn decode<T>(bytes: &[u8], magic: &[u8]) -> Result<T, FsError>
where
    T: for<'de> Deserialize<'de> + Serialize,
{
    if bytes.len() > MAX_RECORD {
        return Err(FsError::OwnershipCapacity);
    }
    let data = bytes
        .strip_prefix(magic)
        .ok_or(FsError::InvalidOwnershipRecord)?;
    let value: T = serde_json::from_slice(data).map_err(|_| FsError::InvalidOwnershipRecord)?;
    let mut canonical = magic.to_vec();
    serde_json::to_writer(&mut canonical, &value).map_err(|_| FsError::InvalidOwnershipRecord)?;
    if canonical != bytes {
        return Err(FsError::InvalidOwnershipRecord);
    }
    Ok(value)
}
fn read_bytes(root: &DataRoot, path: &Path, limit: usize) -> Result<Vec<u8>, FsError> {
    // Only version-ledger and archive records use this reader. Pending intents
    // use their transaction meter; shared stage writes are already charged there.
    super::ownership::read_bounded_from(
        root.application_version_io.meter(open_record(root, path)?),
        limit,
    )
}
fn open_record(root: &DataRoot, path: &Path) -> Result<cap_std::fs::File, FsError> {
    root.inspect_relative(path)?;
    let metadata = root.dir.symlink_metadata(path)?;
    if !metadata.is_file() {
        return Err(FsError::InvalidOwnershipRecord);
    }
    Ok(root.dir.open(path)?)
}
fn ensure_version_root(
    root: &DataRoot,
    guard: &NamespaceGuard<'_>,
) -> Result<cap_std::fs::Dir, FsError> {
    guard.require_root(root)?;
    root.ensure_owner_store(guard)
}
fn default_ledger() -> Ledger {
    Ledger {
        active: 1,
        previous: None,
        next: 2,
        retired_trees: Vec::new(),
        archive_versions: Vec::new(),
        archive_format: None,
    }
}
fn validate_ledger(ledger: &Ledger) -> Result<(), FsError> {
    if ledger.active == 0
        || ledger.next <= ledger.active
        || ledger.retired_trees.len() > 32
        || ledger.archive_versions.len() > 64
        || (!ledger.archive_versions.is_empty() && ledger.archive_format.is_none())
        || ledger
            .archive_versions
            .iter()
            .any(|version| *version == 0 || *version >= ledger.next)
        || ledger
            .archive_versions
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        || ledger.previous == Some(ledger.active)
        || ledger
            .previous
            .is_some_and(|previous| previous == 0 || previous >= ledger.next)
    {
        return Err(FsError::InvalidOwnershipRecord);
    }
    Ok(())
}
fn decode_ledger(bytes: &[u8]) -> Result<Ledger, FsError> {
    let magic = if bytes.starts_with(LEDGER_MAGIC_V2) {
        LEDGER_MAGIC_V2
    } else {
        LEDGER_MAGIC
    };
    let ledger: Ledger = decode(bytes, magic)?;
    if (magic == LEDGER_MAGIC_V2) != ledger.archive_format.is_some() {
        return Err(FsError::InvalidOwnershipRecord);
    }
    validate_ledger(&ledger)?;
    Ok(ledger)
}
fn read_ledger(
    root: &DataRoot,
    id: ResourceId,
    guard: &NamespaceGuard<'_>,
) -> Result<Ledger, FsError> {
    let _ = ensure_version_root(root, guard)?;
    read_ledger_readonly(root, id)
}
fn read_ledger_readonly(root: &DataRoot, id: ResourceId) -> Result<Ledger, FsError> {
    match root.dir.symlink_metadata(ledger_path(id)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(default_ledger()),
        Err(error) => Err(error.into()),
        Ok(_) => {
            let bytes = read_bytes(root, &ledger_path(id), MAX_RECORD)?;
            decode_ledger(&bytes)
        }
    }
}
/// Only registered versions are charged; a malformed or partially removed
/// archive blocks further allocation instead of silently releasing its budget.
pub(super) fn quota_usage_locked(
    root: &DataRoot,
    id: ResourceId,
) -> Result<super::ResourceUsage, FsError> {
    let ledger = read_ledger_readonly(root, id)?;
    if ledger.previous.is_some() && ledger.archive_format.is_none() {
        return Err(FsError::OwnershipBindingUnconfirmed);
    }
    let mut usage = super::ResourceUsage::default();
    for version in ledger.archive_versions {
        let manifest = parse_manifest(root, id, version)?;
        usage = usage.checked_add(super::ResourceUsage {
            bytes: manifest.bytes,
            objects: manifest.objects,
        })?;
    }
    for retirement in ledger.retired_trees {
        usage = usage.checked_add(
            retirement
                .plan
                .quota_retained_usage(root, &retirement.target)?,
        )?;
    }
    Ok(usage)
}
pub(super) fn active_version_locked(
    root: &DataRoot,
    id: ResourceId,
    guard: &NamespaceGuard<'_>,
) -> Result<u64, FsError> {
    Ok(read_ledger(root, id, guard)?.active)
}
fn encode_ledger(ledger: &Ledger) -> Result<Vec<u8>, FsError> {
    validate_ledger(ledger)?;
    encode(
        if ledger.archive_format.is_none() {
            LEDGER_MAGIC
        } else {
            LEDGER_MAGIC_V2
        },
        ledger,
    )
}
fn write_ledger(
    root: &DataRoot,
    id: ResourceId,
    ledger: &Ledger,
    guard: &NamespaceGuard<'_>,
) -> Result<commit::Status, FsError> {
    let receipt =
        root.publish_protocol_locked(&ledger_path(id), &encode_ledger(ledger)?, false, guard)?;
    Ok(commit::observed(commit::Step::Ledger, receipt))
}
fn retire_tree_records(
    root: &DataRoot,
    id: ResourceId,
    ledger: &mut Ledger,
    guard: &NamespaceGuard<'_>,
    busy_is_error: bool,
    maintenance: &mut MaintenanceStatus,
) -> Result<VersionRetirement, FsError> {
    if ledger.retired_trees.is_empty() {
        return Ok(VersionRetirement::Complete);
    }
    let mut deferred = None;
    for retirement in ledger.retired_trees.clone() {
        let cleanup =
            retirement
                .plan
                .cleanup_retired(root, &retirement.target, id, guard, maintenance);
        if let Err(error) = &cleanup {
            maintenance.defer(error_kind(error));
        }
        match cleanup {
            Ok(()) => {
                let mut updated = ledger.clone();
                updated.retired_trees.retain(|item| item != &retirement);
                match write_ledger(root, id, &updated, guard) {
                    Ok(status) => {
                        maintenance::observed(
                            MaintenanceSourceTag::ArchiveLedger,
                            maintenance,
                            status.durability,
                            status.cleanup,
                        );
                        *ledger = updated;
                    }
                    Err(error) => {
                        maintenance.defer(error_kind(&error));
                        return Err(error);
                    }
                }
            }
            Err(FsError::Vfs(super::vfs::Error::Busy)) => {
                deferred.get_or_insert(io::ErrorKind::WouldBlock);
            }
            Err(FsError::BusyPath(error)) => {
                deferred.get_or_insert(error.kind());
            }
            Err(FsError::Io(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::WouldBlock
                ) =>
            {
                deferred.get_or_insert(error.kind());
            }
            Err(error) => return Err(error),
        }
    }
    if let Some(error) = deferred {
        if busy_is_error {
            return Err(super::vfs::Error::Busy.into());
        }
        Ok(VersionRetirement::Deferred(error))
    } else {
        Ok(VersionRetirement::Complete)
    }
}
fn validate_package(package: &Package) -> Result<(), FsError> {
    if package.entries.is_empty()
        || package.entries.len() > 4096
        || package.bytes > 64 * 1024 * 1024
        || !matches!(
            package.entries.first().map(|entry| &entry.content),
            Some(Content::Directory)
        )
    {
        return Err(FsError::InvalidOwnershipRecord);
    }
    let mut names = std::collections::BTreeSet::new();
    let mut kinds = std::collections::BTreeMap::<String, bool>::new();
    let mut sum = 0u64;
    for (index, entry) in package.entries.iter().enumerate() {
        let canonical = if index == 0 {
            String::new()
        } else {
            super::ownership_model::key(&entry.suffix)?
        };
        if entry.mode.bits() & 0o7000 != 0
            || !names.insert(canonical.clone())
            || (index == 0 && !entry.suffix.is_empty())
            || (index != 0
                && (!entry.suffix.starts_with('/')
                    || entry.suffix.contains("//")
                    || entry.suffix.split('/').skip(1).any(str::is_empty)
                    || entry
                        .suffix
                        .split('/')
                        .any(|part| part == "." || part == "..")))
        {
            return Err(FsError::InvalidOwnershipRecord);
        }
        if index != 0 {
            let parent = canonical.rsplit_once('/').map_or("", |(parent, _)| parent);
            if !parent.is_empty() && kinds.get(parent) != Some(&true) {
                return Err(FsError::InvalidOwnershipRecord);
            }
        }
        match &entry.content {
            Content::Directory => {
                if entry.mode.bits() & !0o777 != 0 {
                    return Err(FsError::InvalidOwnershipRecord);
                }
            }
            Content::File(bytes) => {
                if bytes.len() > 1024 * 1024 {
                    return Err(FsError::OwnershipCapacity);
                }
                sum = sum
                    .checked_add(bytes.len() as u64)
                    .ok_or(FsError::OwnershipCapacity)?;
            }
        }
        kinds.insert(canonical, matches!(entry.content, Content::Directory));
    }
    if sum != package.bytes {
        return Err(FsError::InvalidOwnershipRecord);
    }
    Ok(())
}
fn manifest(id: ResourceId, version: u64, package: &Package) -> Manifest {
    let entries = package
        .entries
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let (bytes, digest) = match &entry.content {
                Content::Directory => (0, None),
                Content::File(bytes) => (bytes.len() as u64, Some(content_digest(bytes))),
            };
            ManifestEntry {
                suffix: entry.suffix.clone(),
                mode: entry.mode,
                bytes,
                digest,
                payload: matches!(entry.content, Content::File(_))
                    .then(|| format!("payload-{index}")),
            }
        })
        .collect();
    Manifest {
        resource: id,
        version,
        bytes: package.bytes,
        objects: package.entries.len() as u64,
        entries,
    }
}
fn content_digest(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut encoded = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        use std::fmt::Write as _;
        write!(encoded, "{byte:02x}").expect("writing into String cannot fail");
    }
    encoded
}
fn parse_manifest(root: &DataRoot, id: ResourceId, version: u64) -> Result<Manifest, FsError> {
    parse_manifest_at(root, &archive_path(id, version), id, version, true, false)
}
fn parse_manifest_at(
    root: &DataRoot,
    path: &Path,
    id: ResourceId,
    version: u64,
    check_owner: bool,
    allow_retired_payloads: bool,
) -> Result<Manifest, FsError> {
    if check_owner {
        let owner = read_bytes(root, &path.join(OWNER), 128)?;
        if owner
            != format!(
                "{}{} {}\n",
                String::from_utf8_lossy(ARCHIVE_MAGIC),
                id.value(),
                version
            )
            .as_bytes()
        {
            return Err(FsError::InvalidOwnershipRecord);
        }
    }
    let manifest_bytes = read_bytes(root, &path.join(MANIFEST), MAX_RECORD)?;
    let legacy = manifest_bytes.starts_with(VERSION_MAGIC_V1);
    let witnessed = manifest_bytes.starts_with(VERSION_MAGIC);
    let magic = if legacy {
        VERSION_MAGIC_V1
    } else if manifest_bytes.starts_with(VERSION_MAGIC_V2) {
        VERSION_MAGIC_V2
    } else {
        VERSION_MAGIC
    };
    if witnessed {
        archives::require_witnessed(root, path, id, version)?;
    }
    let manifest: Manifest = decode(&manifest_bytes, magic)?;
    if manifest.resource != id
        || manifest.version != version
        || manifest.objects != manifest.entries.len() as u64
        || manifest.entries.is_empty()
        || manifest.entries.len() > 4096
        || manifest.bytes > 64 * 1024 * 1024
    {
        return Err(FsError::InvalidOwnershipRecord);
    }
    let mut names = std::collections::BTreeSet::new();
    let mut canonical = std::collections::BTreeSet::new();
    let mut kinds = std::collections::BTreeMap::<String, bool>::new();
    let mut total = 0u64;
    for (index, entry) in manifest.entries.iter().enumerate() {
        let canonical_path = if index == 0 {
            String::new()
        } else {
            super::ownership_model::key(&entry.suffix)?
        };
        if !names.insert(entry.suffix.clone())
            || !canonical.insert(canonical_path.clone())
            || (index == 0
                && (!entry.suffix.is_empty() || entry.payload.is_some() || entry.digest.is_some()))
            || (index != 0
                && (!entry.suffix.starts_with('/')
                    || entry.suffix.contains("//")
                    || entry.suffix.split('/').skip(1).any(str::is_empty)
                    || entry
                        .suffix
                        .split('/')
                        .any(|part| part == "." || part == "..")))
            || entry.mode.bits() & 0o7000 != 0
        {
            return Err(FsError::InvalidOwnershipRecord);
        }
        if index != 0 {
            let parent = canonical_path
                .rsplit_once('/')
                .map_or("", |(parent, _)| parent);
            if !parent.is_empty() && kinds.get(parent) != Some(&true) {
                return Err(FsError::InvalidOwnershipRecord);
            }
        }
        match &entry.payload {
            None if entry.bytes == 0 && entry.digest.is_none() => {}
            Some(name) if name == &format!("payload-{index}") && entry.bytes <= 1024 * 1024 => {
                if !legacy
                    && entry.digest.as_ref().is_none_or(|digest| {
                        digest.len() != 64
                            || !digest
                                .bytes()
                                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
                    })
                {
                    return Err(FsError::InvalidOwnershipRecord);
                }
                let payload_path = path.join(name);
                match root.dir.symlink_metadata(&payload_path) {
                    Err(error)
                        if error.kind() == io::ErrorKind::NotFound && allow_retired_payloads => {}
                    Err(error) => return Err(error.into()),
                    Ok(_) => {
                        if witnessed {
                            archives::verify_member(root, path, id, version, name)?;
                        }
                        let bytes = read_bytes(root, &payload_path, entry.bytes as usize)?;
                        if bytes.len() as u64 != entry.bytes
                            || entry
                                .digest
                                .as_ref()
                                .is_some_and(|digest| digest != &content_digest(&bytes))
                        {
                            return Err(FsError::InvalidOwnershipRecord);
                        }
                    }
                }
                total = total
                    .checked_add(entry.bytes)
                    .ok_or(FsError::OwnershipCapacity)?;
            }
            _ => return Err(FsError::InvalidOwnershipRecord),
        }
        kinds.insert(canonical_path, entry.payload.is_none());
    }
    if total != manifest.bytes {
        return Err(FsError::InvalidOwnershipRecord);
    }
    Ok(manifest)
}
fn read_archive(root: &DataRoot, id: ResourceId, version: u64) -> Result<Package, FsError> {
    let manifest = parse_manifest(root, id, version)?;
    let mut entries = Vec::with_capacity(manifest.entries.len());
    for entry in manifest.entries {
        let content = match entry.payload {
            None => Content::Directory,
            Some(name) => Content::File(read_bytes(
                root,
                &archive_path(id, version).join(name),
                entry.bytes as usize,
            )?),
        };
        entries.push(Entry {
            suffix: entry.suffix,
            mode: entry.mode,
            content,
        });
    }
    let package = Package {
        entries,
        bytes: manifest.bytes,
    };
    validate_package(&package)?;
    Ok(package)
}
fn same_package(left: &Package, right: &Package) -> bool {
    left.bytes == right.bytes
        && left.entries.len() == right.entries.len()
        && left.entries.iter().zip(&right.entries).all(|(a, b)| {
            a.suffix == b.suffix
                && a.mode == b.mode
                && match (&a.content, &b.content) {
                    (Content::Directory, Content::Directory) => true,
                    (Content::File(x), Content::File(y)) => x == y,
                    _ => false,
                }
        })
}
fn stage_archive(
    root: &DataRoot,
    id: ResourceId,
    version: u64,
    package: &Package,
    which: &str,
    fault: UpdateFault,
    guard: &NamespaceGuard<'_>,
) -> Result<(String, commit::Status), FsError> {
    #[cfg(not(test))]
    let _ = fault;
    validate_package(package)?;
    let versions = ensure_version_root(root, guard)?;
    let final_path = archive_path(id, version);
    match root.dir.symlink_metadata(&final_path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
        Ok(_) => {
            archives::require_witnessed(root, &final_path, id, version)?;
            if !same_package(&read_archive(root, id, version)?, package) {
                return Err(FsError::OwnershipRecoveryBlocked);
            }
            return Ok((
                content_digest(&read_bytes(root, &final_path.join(MANIFEST), MAX_RECORD)?),
                commit::Status::default(),
            ));
        }
    }
    let stage = stage_name(id, version, which);
    match versions.create_dir(&stage) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
        Err(error) => return Err(error.into()),
    }
    let stage_path = version_root().join(&stage);
    let owner = format!(
        "{}{} {}\n",
        String::from_utf8_lossy(ARCHIVE_MAGIC),
        id.value(),
        version
    );
    let mut status = archives::publish_member(
        root,
        &stage_path,
        (id, version),
        OWNER,
        owner.as_bytes(),
        guard,
    )?;
    #[cfg(test)]
    if matches!(
        (which, fault),
        ("old", UpdateFault::AfterOldArchiveMember) | ("new", UpdateFault::AfterNewArchiveMember)
    ) {
        return Err(FsError::InvalidOwnershipRecord);
    }
    for (index, entry) in package.entries.iter().enumerate() {
        if let Content::File(bytes) = &entry.content {
            status = status.combine(archives::publish_member(
                root,
                &stage_path,
                (id, version),
                &format!("payload-{index}"),
                bytes,
                guard,
            )?);
        }
    }
    let manifest_bytes = encode(VERSION_MAGIC, &manifest(id, version, package))?;
    status = status.combine(archives::publish_member(
        root,
        &stage_path,
        (id, version),
        MANIFEST,
        &manifest_bytes,
        guard,
    )?);
    root.inspect_relative(&version_root())?;
    versions.rename(&stage, &versions, archive_name(id, version))?;
    #[cfg(test)]
    if matches!(
        (which, fault),
        ("old", UpdateFault::AfterOldArchiveRename) | ("new", UpdateFault::AfterNewArchiveRename)
    ) {
        return Err(FsError::InvalidOwnershipRecord);
    }
    status = status.combine(commit::observed(
        commit::Step::ArchiveRename,
        super::metadata::sync_relative_directory(root, &version_root()),
    ));
    Ok((content_digest(&manifest_bytes), status))
}
fn retired_name(id: ResourceId, version: u64) -> String {
    format!("{RETIRED_PREFIX}{}-v{version}", id.value())
}
fn retired_path(id: ResourceId, version: u64) -> PathBuf {
    version_root().join(retired_name(id, version))
}
fn open_protocol_directory(
    root: &DataRoot,
    path: &Path,
) -> Result<Option<cap_std::fs::Dir>, FsError> {
    match root.dir.symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
        Ok(metadata) if super::backend::linked(&metadata) || !metadata.is_dir() => {
            Err(FsError::OwnershipRecoveryBlocked)
        }
        Ok(_) => {
            root.inspect_relative(path)?;
            Ok(Some(root.dir.open_dir(path)?))
        }
    }
}
fn cleanup_retired_archive(root: &DataRoot, id: ResourceId, version: u64) -> Result<(), FsError> {
    let path = retired_path(id, version);
    let Some(dir) = open_protocol_directory(root, &path)? else {
        return archives::require_no_root_witnesses(root, id, version);
    };
    archives::require_witnessed(root, &path, id, version)?;
    let manifest = parse_manifest_at(root, &path, id, version, true, true)?;
    let names = dir
        .entries()?
        .map(|entry| {
            entry?
                .file_name()
                .into_string()
                .map_err(|_| FsError::OwnershipRecoveryBlocked)
        })
        .collect::<Result<std::collections::BTreeSet<_>, FsError>>()?;
    let expected = std::iter::once(MANIFEST.to_owned())
        .chain(std::iter::once(OWNER.to_owned()))
        .chain(
            manifest
                .entries
                .iter()
                .filter_map(|entry| entry.payload.clone()),
        )
        .collect::<std::collections::BTreeSet<_>>();
    if !names.is_subset(&expected) || !names.contains(MANIFEST) || !names.contains(OWNER) {
        return Err(FsError::OwnershipRecoveryBlocked);
    }
    // Preflight all payload bindings before deleting any member. A torn cleanup
    // without a surviving identity proof is deferred, never guessed from bytes.
    for entry in &manifest.entries {
        if let Some(name) = &entry.payload {
            if !names.contains(name) {
                archives::require_absent_witness(root, id, version, name)?;
            }
        }
    }
    for entry in &manifest.entries {
        if let Some(name) = &entry.payload {
            if names.contains(name) {
                archives::remove_member(root, &path, id, version, name)?;
            }
        }
    }
    archives::remove_member(root, &path, id, version, MANIFEST)?;
    archives::remove_member(root, &path, id, version, OWNER)?;
    drop(dir);
    root.dir.remove_dir(&path)?;
    #[cfg(test)]
    archives::after_unlink(None)?;
    Ok(())
}
fn remove_archive(
    root: &DataRoot,
    id: ResourceId,
    version: u64,
    guard: &NamespaceGuard<'_>,
    maintenance: &mut MaintenanceStatus,
) -> Result<(), FsError> {
    let result = remove_archive_objects(root, id, version, guard, maintenance);
    // Includes partial member/witness deletions when a later validation fails.
    maintenance::observed(
        MaintenanceSourceTag::ArchiveDirectory,
        maintenance,
        super::metadata::sync_relative_directory(root, &version_root()),
        super::CleanupStatus::Complete,
    );
    if let Err(error) = &result {
        maintenance.defer(error_kind(error));
    }
    result
}
fn remove_archive_objects(
    root: &DataRoot,
    id: ResourceId,
    version: u64,
    guard: &NamespaceGuard<'_>,
    maintenance: &mut MaintenanceStatus,
) -> Result<(), FsError> {
    let source = archive_path(id, version);
    let destination = retired_path(id, version);
    match (
        root.dir.symlink_metadata(&source),
        root.dir.symlink_metadata(&destination),
    ) {
        (Ok(_), Ok(_)) => return Err(FsError::OwnershipRecoveryBlocked),
        (Ok(_), Err(error)) if error.kind() == io::ErrorKind::NotFound => {
            archives::require_witnessed(root, &source, id, version)?;
            let manifest = parse_manifest(root, id, version)?;
            let dir = root.dir.open_dir(&source)?;
            let expected = std::iter::once(OWNER.to_owned())
                .chain(std::iter::once(MANIFEST.to_owned()))
                .chain(
                    manifest
                        .entries
                        .iter()
                        .filter_map(|entry| entry.payload.clone()),
                )
                .collect::<std::collections::BTreeSet<_>>();
            let names = dir
                .entries()?
                .map(|entry| {
                    entry?
                        .file_name()
                        .into_string()
                        .map_err(|_| FsError::OwnershipRecoveryBlocked)
                })
                .collect::<Result<std::collections::BTreeSet<_>, FsError>>()?;
            if names != expected {
                return Err(FsError::OwnershipRecoveryBlocked);
            }
            drop(dir);
            let versions = ensure_version_root(root, guard)?;
            versions.rename(
                archive_name(id, version),
                &versions,
                retired_name(id, version),
            )?;
            maintenance::observed(
                MaintenanceSourceTag::ArchiveRename,
                maintenance,
                super::metadata::sync_relative_directory(root, &version_root()),
                super::CleanupStatus::Complete,
            );
        }
        (Err(error), _) if error.kind() == io::ErrorKind::NotFound => {
            return cleanup_retired_archive(root, id, version);
        }
        (Err(error), _) => return Err(error.into()),
        (Ok(_), Err(error)) => return Err(error.into()),
    }
    cleanup_retired_archive(root, id, version)
}
fn cleanup_stage(
    root: &DataRoot,
    id: ResourceId,
    version: u64,
    which: &str,
) -> Result<(), FsError> {
    let path = version_root().join(stage_name(id, version, which));
    let Some(dir) = open_protocol_directory(root, &path)? else {
        return Ok(());
    };
    let names = dir
        .entries()?
        .map(|entry| {
            entry?
                .file_name()
                .into_string()
                .map_err(|_| FsError::OwnershipRecoveryBlocked)
        })
        .collect::<Result<std::collections::BTreeSet<_>, FsError>>()?;
    archives::verify_member(root, &path, id, version, OWNER)?;
    if !names.contains(OWNER) {
        return Err(FsError::OwnershipRecoveryBlocked);
    }
    let expected_owner = format!(
        "{}{} {}\n",
        String::from_utf8_lossy(ARCHIVE_MAGIC),
        id.value(),
        version
    );
    if read_bytes(root, &path.join(OWNER), 128)? != expected_owner.as_bytes() {
        return Err(FsError::OwnershipRecoveryBlocked);
    }
    if names.contains(MANIFEST) {
        let manifest = parse_manifest_at(root, &path, id, version, true, true)?;
        let expected = std::iter::once(OWNER.to_owned())
            .chain(std::iter::once(MANIFEST.to_owned()))
            .chain(
                manifest
                    .entries
                    .iter()
                    .filter_map(|entry| entry.payload.clone()),
            )
            .collect::<std::collections::BTreeSet<_>>();
        if !names.is_subset(&expected) {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
        for entry in &manifest.entries {
            if let Some(payload) = &entry.payload {
                if names.contains(payload) {
                    archives::remove_member(root, &path, id, version, payload)?;
                } else {
                    archives::require_absent_witness(root, id, version, payload)?;
                }
            }
        }
        archives::remove_member(root, &path, id, version, MANIFEST)?;
    } else if names.len() != 1 {
        return Err(FsError::OwnershipRecoveryBlocked);
    } else {
        archives::require_absent_witness(root, id, version, MANIFEST)?;
    }
    archives::remove_member(root, &path, id, version, OWNER)?;
    drop(dir);
    root.dir.remove_dir(&path)?;
    let _ = super::metadata::sync_relative_directory(root, &version_root());
    Ok(())
}
pub(super) fn recover_retired_versions_locked(
    root: &DataRoot,
    guard: &NamespaceGuard<'_>,
) -> Result<(), FsError> {
    guard.require_root(root)?;
    // Explicit recovery retries registered retirement. Ordinary namespace reads
    // recover only pending commits; they do not perform deferred maintenance.
    // Directory names, including a retired prefix, never authorize retirement.
    let catalog = root.load_access_catalog()?;
    for record in catalog.resources.values().filter(|record| {
        record.kind == ResourceKind::Application && record.state == ResourceState::Active
    }) {
        let mut ledger = read_ledger(root, record.id, guard)?;
        let mut maintenance = MaintenanceStatus::default();
        for retirement in [
            retire_tree_records(root, record.id, &mut ledger, guard, false, &mut maintenance)?,
            retire_unreferenced(root, record.id, &mut ledger, guard, &mut maintenance),
        ] {
            if let VersionRetirement::Deferred(kind) = retirement {
                return Err(FsError::BusyPath(io::Error::new(
                    kind,
                    "Registered application version retirement is deferred.",
                )));
            }
        }
    }
    Ok(())
}

struct VerifiedRecovery<'guard, 'root> {
    intent: &'guard UpdateIntent,
    decision: tree::RecoveryDecision,
    guard: &'guard NamespaceGuard<'root>,
}
fn verify_recovery_dependencies<'guard, 'root>(
    root: &DataRoot,
    intent: &'guard UpdateIntent,
    decision: tree::RecoveryDecision,
    guard: &'guard NamespaceGuard<'root>,
) -> Result<VerifiedRecovery<'guard, 'root>, FsError> {
    guard.require_root(root)?;
    let record = target_record(root, &intent.target)?;
    if record.id != intent.resource {
        return Err(FsError::OwnershipRecoveryBlocked);
    }
    let committed = decision == tree::RecoveryDecision::KeepNew;
    for (version, digest) in [
        (intent.old.active, intent.old_archive_digest.as_ref()),
        (intent.new.active, intent.new_archive_digest.as_ref()),
    ] {
        let withdraw = !committed
            && version == intent.new.active
            && !intent.old.archive_versions.contains(&version);
        if withdraw {
            continue;
        }
        let path = archive_path(intent.resource, version);
        match root.dir.symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if committed || intent.old.archive_versions.contains(&version) {
                    return Err(FsError::OwnershipRecoveryBlocked);
                }
                continue;
            }
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        let package = read_archive(root, intent.resource, version)?;
        if let Some(expected) = digest {
            if &content_digest(&read_bytes(root, &path.join(MANIFEST), MAX_RECORD)?) != expected {
                return Err(FsError::OwnershipRecoveryBlocked);
            }
        }
        bundle::validate_stored_package(package, record.limits)
            .map_err(|error| FsError::ApplicationDependency(Box::new(error)))?;
    }
    Ok(VerifiedRecovery {
        intent,
        decision,
        guard,
    })
}

fn recover_archive_registration(
    root: &DataRoot,
    verified: VerifiedRecovery<'_, '_>,
) -> Result<Ledger, FsError> {
    let intent = verified.intent;
    let guard = verified.guard;
    guard.require_root(root)?;
    let committed = verified.decision == tree::RecoveryDecision::KeepNew;
    let mut ledger = if committed {
        intent.new.clone()
    } else {
        intent.old.clone()
    };
    for (version, digest) in [
        (intent.old.active, intent.old_archive_digest.as_ref()),
        (intent.new.active, intent.new_archive_digest.as_ref()),
    ] {
        let path = archive_path(intent.resource, version);
        match root.dir.symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if !committed
                    && version == intent.new.active
                    && !intent.old.archive_versions.contains(&version)
                {
                    remove_archive(
                        root,
                        intent.resource,
                        version,
                        guard,
                        &mut MaintenanceStatus::default(),
                    )?;
                    continue;
                }
                archives::require_no_root_witnesses(root, intent.resource, version)?;
                if committed || intent.old.archive_versions.contains(&version) {
                    return Err(FsError::OwnershipRecoveryBlocked);
                }
                continue;
            }
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        archives::require_witnessed(root, &path, intent.resource, version)?;
        parse_manifest(root, intent.resource, version)?;
        if let Some(expected) = digest {
            if &content_digest(&read_bytes(root, &path.join(MANIFEST), MAX_RECORD)?) != expected {
                return Err(FsError::OwnershipRecoveryBlocked);
            }
        }
        let withdraw = !committed
            && version == intent.new.active
            && !intent.old.archive_versions.contains(&version);
        if withdraw {
            remove_archive(
                root,
                intent.resource,
                version,
                guard,
                &mut MaintenanceStatus::default(),
            )?;
        } else {
            ledger.archive_format = Some(ArchiveFormat::WitnessedV3);
            ledger.archive_versions.push(version);
        }
    }
    ledger.archive_versions.sort_unstable();
    ledger.archive_versions.dedup();
    write_ledger(root, intent.resource, &ledger, guard)?;
    Ok(ledger)
}
fn read_pending(root: &DataRoot) -> Result<UpdateIntent, FsError> {
    let bytes = super::ownership::read_bounded_from(
        root.transaction_io
            .meter(open_record(root, &pending_path())?),
        MAX_RECORD,
    )?;
    decode(
        &bytes,
        if bytes.starts_with(UPDATE_MAGIC_V1) {
            UPDATE_MAGIC_V1
        } else {
            UPDATE_MAGIC
        },
    )
}
fn write_pending(
    root: &DataRoot,
    intent: &UpdateIntent,
    guard: &NamespaceGuard<'_>,
    exclusive: bool,
) -> Result<commit::Status, FsError> {
    let receipt = root.publish_protocol_locked(
        &pending_path(),
        &encode(UPDATE_MAGIC, intent)?,
        exclusive,
        guard,
    )?;
    Ok(commit::observed(commit::Step::Pending, receipt))
}
fn remove_pending(root: &DataRoot) -> Result<commit::Status, FsError> {
    root.dir.remove_file(pending_path())?;
    let durability = commit::observed(
        commit::Step::PendingRemoval,
        super::metadata::sync_relative_directory(root, &store_path()),
    );
    Ok(durability)
}
fn admin() -> Account {
    Account {
        identity: Default::default(),
        name: "application-update".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn target_record(root: &DataRoot, target: &str) -> Result<super::ResourceRecord, FsError> {
    let path = super::ownership_model::key(target)?;
    root.load_access_catalog()?
        .resources
        .values()
        .find(|record| {
            record.path == path
                && record.kind == ResourceKind::Application
                && record.state == ResourceState::Active
        })
        .cloned()
        .ok_or(FsError::NotFound)
}
fn preflight_active_package(
    root: &DataRoot,
    target: &str,
    id: ResourceId,
    guard: &NamespaceGuard<'_>,
) -> Result<(), FsError> {
    let store = root
        .existing_owner_store()?
        .ok_or(FsError::UnownedOwnershipStore)?;
    let files = root.load_owner_catalog(&store)?;
    let mut directory_ids = std::collections::BTreeSet::new();
    let access = root.load_access_catalog()?;
    for info in access
        .directories
        .values()
        .filter(|info| within(&info.path, target))
    {
        if info.id != id.value()
            && info.delete_condition != super::DeleteCondition::ResourceDelete(id)
        {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
        directory_ids.insert(info.id);
    }
    root.check_host_cwd_unpinned_locked(&directory_ids, guard)?;
    for info in files
        .entries
        .values()
        .filter(|info| within(&info.path, target))
    {
        if info.delete_condition != super::DeleteCondition::ResourceDelete(id) {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
        root.verify_public_binding(&info, guard)?;
        root.check_host_io_locked(&info, None, true, guard)?;
    }
    if files.entries.values().any(|info| {
        info.delete_condition == super::DeleteCondition::ResourceDelete(id)
            && !within(&info.path, target)
    }) {
        return Err(FsError::OwnershipRecoveryBlocked);
    }
    Ok(())
}
fn purge_registered(
    root: &DataRoot,
    target: &str,
    id: ResourceId,
    guard: &NamespaceGuard<'_>,
) -> Result<(), FsError> {
    let actor = admin();
    let store = root
        .existing_owner_store()?
        .ok_or(FsError::UnownedOwnershipStore)?;
    let files = root.load_owner_catalog(&store)?;
    if files.entries.values().any(|info| {
        info.delete_condition == super::DeleteCondition::ResourceDelete(id)
            && !within(&info.path, target)
    }) {
        return Err(FsError::OwnershipRecoveryBlocked);
    }
    let mut paths = Vec::new();
    for info in files
        .entries
        .values()
        .filter(|info| within(&info.path, target))
    {
        if info.delete_condition != super::DeleteCondition::ResourceDelete(id) {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
        root.verify_public_binding(&info, guard)?;
        paths.push(info.path.clone());
    }
    for path in paths {
        root.remove_owned_file_locked(&actor, &path, guard)?;
    }
    let catalog = root.load_access_catalog()?;
    let mut directories = catalog
        .directories
        .values()
        .filter(|info| info.id != id.value() && within(&info.path, target))
        .collect::<Vec<_>>();
    directories.sort_by(|a, b| b.path.len().cmp(&a.path.len()));
    for info in directories {
        if info.delete_condition != super::DeleteCondition::ResourceDelete(id) {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
        root.remove_directory_locked(&info.path, &actor, guard)?;
    }
    let relative = super::backend::virtual_relative(target)?;
    let dir = root.dir.open_dir(relative)?;
    for item in dir.entries()? {
        let name = item?.file_name();
        if name != super::access::DIRECTORY_MARKER {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
    }
    Ok(())
}
fn finalize_package(
    root: &DataRoot,
    target: &str,
    id: ResourceId,
    package: &Package,
    guard: &NamespaceGuard<'_>,
) -> Result<(), FsError> {
    let old = root.load_access_catalog()?;
    let mut new = old.clone();
    let store = root
        .existing_owner_store()?
        .ok_or(FsError::UnownedOwnershipStore)?;
    let files = root.load_owner_catalog(&store)?;
    for entry in &package.entries {
        let path = super::ownership_model::key(&format!("{}{}", target, entry.suffix))?;
        match &entry.content {
            Content::Directory => {
                let mut info = new
                    .directories
                    .get(&path)
                    .ok_or(FsError::InvalidOwnershipRecord)?;
                if entry.suffix.is_empty() && info.id != id.value() {
                    return Err(FsError::InvalidOwnershipRecord);
                }
                info.mode = entry.mode;
                info.acl = Acl::default();
                new.default_acl.remove(&info.id);
                new.directories.insert(path, info)?;
            }
            Content::File(_) => {
                let info = files
                    .entries
                    .get(&path)
                    .ok_or(FsError::InvalidOwnershipRecord)?;
                if info.mode != entry.mode {
                    return Err(FsError::OwnershipDenied);
                }
                new.file_acl.remove(&info.id.value());
            }
        }
    }
    // Resource snapshots (including grants on associated data/cache) must not
    // survive a change of active package. The policy transaction normalizes
    // this changed record to precisely the next generation.
    let record = new
        .resources
        .get_mut(&id)
        .ok_or(FsError::ResourceInactive)?;
    record.generation = record
        .generation
        .checked_add(1)
        .ok_or(FsError::OwnershipIdentityExhausted)?;
    new.bump()?;
    root.commit_policy_locked(old, new, None, guard)?;
    Ok(())
}
fn materialize(
    root: &DataRoot,
    target: &str,
    package: &Package,
    guard: &NamespaceGuard<'_>,
) -> Result<(), FsError> {
    let actor = admin();
    for entry in &package.entries {
        let path = format!("{}{}", target, entry.suffix);
        match &entry.content {
            Content::Directory if entry.suffix.is_empty() => {}
            Content::Directory => {
                root.create_directory_registered_locked(
                    &actor,
                    &path,
                    CreationOptions::default(),
                    None,
                    guard,
                )?;
            }
            Content::File(bytes) => {
                root.create_owned_file_locked(
                    &actor,
                    &path,
                    bytes,
                    entry.mode,
                    super::ownership::OwnershipFault::None,
                    guard,
                )?;
            }
        }
    }
    finalize_package(
        root,
        target,
        target_record(root, target)?.id,
        package,
        guard,
    )
}
fn apply_package(
    root: &DataRoot,
    target: &str,
    id: ResourceId,
    package: &Package,
    guard: &NamespaceGuard<'_>,
) -> Result<(), FsError> {
    purge_registered(root, target, id, guard)?;
    materialize(root, target, package, guard)
}
fn retire_unreferenced(
    root: &DataRoot,
    id: ResourceId,
    ledger: &mut Ledger,
    guard: &NamespaceGuard<'_>,
    maintenance: &mut MaintenanceStatus,
) -> VersionRetirement {
    let mut result = VersionRetirement::Complete;
    for version in ledger.archive_versions.clone() {
        if version == ledger.active || Some(version) == ledger.previous {
            continue;
        }
        let retired = remove_archive(root, id, version, guard, maintenance).and_then(|_| {
            let mut updated = ledger.clone();
            updated.archive_versions.retain(|item| *item != version);
            let status = write_ledger(root, id, &updated, guard)?;
            maintenance::observed(
                MaintenanceSourceTag::ArchiveLedger,
                maintenance,
                status.durability,
                status.cleanup,
            );
            *ledger = updated;
            Ok(())
        });
        if let Err(error) = retired {
            let kind = error_kind(&error);
            maintenance.defer(kind);
            result = VersionRetirement::Deferred(kind);
        }
    }
    result
}
pub(super) fn retire_application_versions_locked(
    root: &DataRoot,
    id: ResourceId,
    target: &str,
    guard: &NamespaceGuard<'_>,
    maintenance: &mut MaintenanceStatus,
) -> Result<VersionRetirement, FsError> {
    guard.require_root(root)?;
    root.check_application_idle_locked(id, guard)?;
    let mut ledger = read_ledger(root, id, guard)?;
    if ledger
        .retired_trees
        .iter()
        .any(|item| item.target != target)
        || (ledger.archive_format.is_none() && ledger.previous.is_some())
    {
        // A readable legacy ledger does not authorize adopting unwitnessed
        // archives. Keep its resource registration until explicitly resolved.
        return Err(FsError::OwnershipBindingUnconfirmed);
    }
    let retirement = retire_tree_records(root, id, &mut ledger, guard, false, maintenance)?;
    if retirement != VersionRetirement::Complete {
        return Ok(retirement);
    }
    for version in ledger.archive_versions.clone() {
        remove_archive(root, id, version, guard, maintenance)?;
        let mut updated = ledger.clone();
        updated.archive_versions.retain(|item| *item != version);
        let status = write_ledger(root, id, &updated, guard)?;
        maintenance::observed(
            MaintenanceSourceTag::ArchiveLedger,
            maintenance,
            status.durability,
            status.cleanup,
        );
        ledger = updated;
    }
    match root.dir.remove_file(ledger_path(id)) {
        Ok(()) => maintenance::observed(
            MaintenanceSourceTag::UninstallLedger,
            maintenance,
            super::metadata::sync_relative_directory(root, &version_root()),
            super::CleanupStatus::Complete,
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(VersionRetirement::Complete)
}
fn preflight_update_records(
    intent: &UpdateIntent,
    old_package: &Package,
    new_package: &Package,
) -> Result<(), FsError> {
    // The first intent is smaller than Ready because its digests are absent.
    // Budget the largest future write before publishing any persistent intent.
    let mut ready = intent.clone();
    ready.phase = Phase::Ready;
    ready.old_archive_digest = Some(content_digest(&encode(
        VERSION_MAGIC,
        &manifest(intent.resource, intent.old.active, old_package),
    )?));
    ready.new_archive_digest = Some(content_digest(&encode(
        VERSION_MAGIC,
        &manifest(intent.resource, intent.new.active, new_package),
    )?));
    encode(UPDATE_MAGIC, &ready)?;
    encode_ledger(&intent.new)?;
    Ok(())
}
fn update_locked(
    root: &DataRoot,
    target: &str,
    source: Option<&str>,
    rollback: bool,
    fault: UpdateFault,
    guard: &NamespaceGuard<'_>,
) -> Result<ApplicationVersion, FsError> {
    #[cfg(not(test))]
    let _ = fault;
    let record = target_record(root, target)?;
    root.check_application_idle_locked(record.id, guard)?;
    let mut ledger = read_ledger(root, record.id, guard)?;
    let mut maintenance = MaintenanceStatus::default();
    let _ = retire_tree_records(root, record.id, &mut ledger, guard, false, &mut maintenance)?;
    preflight_active_package(root, target, record.id, guard)?;
    let old_package = root.capture_install_tree_locked(
        &admin(),
        target,
        record.limits,
        &root.load_access_catalog()?,
        guard,
    )?;
    let old_package = bundle::validate_stored_package(old_package, record.limits)
        .map_err(|error| FsError::ApplicationDependency(Box::new(error)))?;
    let (new_package, active, previous, next) = if rollback {
        let previous = ledger.previous.ok_or(FsError::NotFound)?;
        let package = read_archive(root, record.id, previous)?;
        let package = bundle::validate_stored_package(package, record.limits)
            .map_err(|error| FsError::ApplicationDependency(Box::new(error)))?;
        (package, previous, Some(ledger.active), ledger.next)
    } else {
        let source = source.ok_or(FsError::InvalidPath)?;
        if within(source, target) || within(target, source) {
            return Err(FsError::InvalidPath);
        }
        let package = root.capture_install_tree_locked(
            &admin(),
            source,
            record.limits,
            &root.load_access_catalog()?,
            guard,
        )?;
        let package = match bundle::prepare_bundle(package, record.limits)
            .map_err(|error| FsError::ApplicationDependency(Box::new(error)))?
        {
            bundle::PreparedBundle::Legacy(package) => package,
            bundle::PreparedBundle::Locked { package, lock } => {
                drop(lock);
                package
            }
        };
        let next = ledger.next;
        (
            package,
            next,
            Some(ledger.active),
            next.checked_add(1)
                .ok_or(FsError::OwnershipIdentityExhausted)?,
        )
    };
    archives::preflight(
        root,
        record.id,
        ledger.active,
        &old_package,
        &ledger.archive_versions,
    )?;
    archives::preflight(
        root,
        record.id,
        active,
        &new_package,
        &ledger.archive_versions,
    )?;
    let new_ledger = Ledger {
        active,
        previous,
        next,
        retired_trees: ledger.retired_trees.clone(),
        archive_versions: ledger.archive_versions.clone(),
        archive_format: Some(ArchiveFormat::WitnessedV3),
    };
    let mut new_ledger = new_ledger;
    new_ledger.archive_versions.extend([ledger.active, active]);
    new_ledger.archive_versions.sort_unstable();
    new_ledger.archive_versions.dedup();
    validate_ledger(&new_ledger)?;
    let tree_plan = tree::TreePlan::prepare(root, target, record.id, &new_package)?;
    new_ledger.retired_trees.push(TreeRetirement {
        target: target.to_owned(),
        plan: tree_plan.clone(),
    });
    validate_ledger(&new_ledger)?;
    let old_stage = stage_name(record.id, ledger.active, "old");
    let new_stage = stage_name(record.id, active, "new");
    let mut intent = UpdateIntent {
        phase: Phase::Preparing,
        resource: record.id,
        target: target.to_owned(),
        old: ledger.clone(),
        new: new_ledger.clone(),
        old_stage,
        new_stage,
        old_archive_digest: None,
        new_archive_digest: None,
        tree: Some(tree_plan),
    };
    preflight_update_records(&intent, &old_package, &new_package)?;
    // The namespace guard remains held through publication and recovery. Peak
    // reservation includes the candidate tree and every archive not yet stored.
    // Its eventual decision and object lists are persisted in this same intent.
    let mut peak = super::ResourceUsage {
        bytes: new_package.bytes,
        objects: new_package.entries.len() as u64,
    };
    for (version, package) in [(ledger.active, &old_package), (active, &new_package)] {
        if !ledger.archive_versions.contains(&version) {
            peak = peak.checked_add(super::ResourceUsage {
                bytes: package.bytes,
                objects: package.entries.len() as u64,
            })?;
        }
    }
    if root
        .ensure_resource_capacity_locked(
            super::cache_pressure::CapacityRequest {
                resource: record.id,
                before: super::ResourceUsage::default(),
                application_before: super::ResourceUsage::default(),
                after: peak,
                local: false,
                protected_path: source.unwrap_or(target),
                protected_file: None,
            },
            guard,
        )?
        .changed()
    {
        // TreePlan contains whole-catalog before/after snapshots. None of the
        // pre-eviction snapshots may reach a durable update intent.
        return update_locked(root, target, source, rollback, fault, guard);
    }
    let initial = write_pending(root, &intent, guard, true)?;
    #[cfg(test)]
    if fault == UpdateFault::AfterIntent {
        return Err(FsError::InvalidOwnershipRecord);
    }
    let mut commit_status = None;
    let prepared = (|| {
        let tree = intent
            .tree
            .as_ref()
            .ok_or(FsError::OwnershipRecoveryBlocked)?;
        let mut status = initial.combine(tree.reserve(root, guard)?);
        let (old_digest, old_archive) = stage_archive(
            root,
            record.id,
            ledger.active,
            &old_package,
            "old",
            fault,
            guard,
        )?;
        status = status.combine(old_archive);
        intent.old_archive_digest = Some(old_digest);
        status = status.combine(write_pending(root, &intent, guard, false)?);
        #[cfg(test)]
        if fault == UpdateFault::AfterOldStage {
            return Err(FsError::InvalidOwnershipRecord);
        }
        let (new_digest, new_archive) =
            stage_archive(root, record.id, active, &new_package, "new", fault, guard)?;
        status = status.combine(new_archive);
        intent.new_archive_digest = Some(new_digest);
        status = status.combine(write_pending(root, &intent, guard, false)?);
        #[cfg(test)]
        if fault == UpdateFault::AfterNewStage {
            return Err(FsError::InvalidOwnershipRecord);
        }
        status = status.combine(tree.build(root, target, record.id, &new_package, fault, guard)?);
        intent.phase = Phase::Ready;
        status = status.combine(write_pending(root, &intent, guard, false)?);
        #[cfg(test)]
        if fault == UpdateFault::AfterReady {
            return Err(FsError::InvalidOwnershipRecord);
        }
        status = status.combine(tree.detach(root, target, record.id, fault, guard)?);
        #[cfg(test)]
        if fault == UpdateFault::AfterDetach {
            return Err(FsError::InvalidOwnershipRecord);
        }
        status = status.combine(tree.activate(root, target, record.id, fault, guard)?);
        #[cfg(test)]
        if matches!(
            fault,
            UpdateFault::AfterApply | UpdateFault::RecoverBeforeCatalog
        ) {
            return Err(FsError::InvalidOwnershipRecord);
        }
        status = status.combine(tree.commit(root, guard)?);
        #[cfg(test)]
        if matches!(
            fault,
            UpdateFault::AfterCatalog | UpdateFault::RecoverAfterCatalog
        ) {
            return Err(FsError::InvalidOwnershipRecord);
        }
        status = status.combine(write_ledger(root, record.id, &new_ledger, guard)?);
        #[cfg(test)]
        if fault == UpdateFault::AfterLedger {
            return Err(FsError::InvalidOwnershipRecord);
        }
        if !tree.recover(root, target, record.id, guard)? {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
        status = status.combine(remove_pending(root)?);
        commit_status = Some(status);
        Ok::<(), FsError>(())
    })();
    if let Err(error) = prepared {
        #[cfg(test)]
        if fault != UpdateFault::None
            && !matches!(
                fault,
                UpdateFault::RecoverBeforeCatalog | UpdateFault::RecoverAfterCatalog
            )
        {
            return Err(error);
        }
        let recovered = match root.existing_owner_store() {
            Ok(Some(store)) => root
                .recover_access_intent_locked(&store, guard)
                .and_then(|_| root.recover_owner_intent_locked(&store, guard)),
            Ok(None) => Err(FsError::UnownedOwnershipStore),
            Err(error) => Err(error),
        }
        .and_then(|_| root.recover_application_update_locked(guard));
        match recovered {
            Ok(()) => {
                let recovered_ledger = read_ledger(root, record.id, guard)
                    .map_err(|error| FsError::ApplicationUpdateRecoveryPending(Box::new(error)))?;
                if (
                    recovered_ledger.active,
                    recovered_ledger.previous,
                    recovered_ledger.next,
                ) == (new_ledger.active, new_ledger.previous, new_ledger.next)
                {
                    return Err(FsError::ApplicationUpdateCommitted {
                        active: recovered_ledger.active,
                        error: Box::new(error),
                    });
                }
                if (
                    recovered_ledger.active,
                    recovered_ledger.previous,
                    recovered_ledger.next,
                ) != (ledger.active, ledger.previous, ledger.next)
                {
                    return Err(FsError::ApplicationUpdateRecoveryPending(Box::new(
                        FsError::OwnershipRecoveryBlocked,
                    )));
                }
                return Err(FsError::ApplicationUpdateRolledBack(Box::new(error)));
            }
            Err(recovery) => {
                return Err(FsError::ApplicationUpdateRecoveryPending(Box::new(
                    recovery,
                )));
            }
        }
    }
    let commit_status = commit_status.ok_or(FsError::OwnershipRecoveryBlocked)?;
    let archive_retirement =
        retire_unreferenced(root, record.id, &mut new_ledger, guard, &mut maintenance);
    let tree_retirement = retire_tree_records(
        root,
        record.id,
        &mut new_ledger,
        guard,
        false,
        &mut maintenance,
    )
    .map_err(|error| FsError::ApplicationUpdateCommitted {
        active: new_ledger.active,
        error: Box::new(error),
    })?;
    let retirement = match tree_retirement {
        VersionRetirement::Deferred(error) => VersionRetirement::Deferred(error),
        VersionRetirement::Complete | VersionRetirement::NotAttempted => archive_retirement,
    };
    Ok(ApplicationVersion {
        active: new_ledger.active,
        previous: new_ledger.previous,
        retirement,
        commit_durability: Some(commit_status.durability),
        commit_cleanup: Some(commit_status.cleanup),
        maintenance,
    })
}
impl DataRoot {
    pub fn update_application_as(
        &self,
        actor: &Account,
        source: &str,
        target: &str,
    ) -> Result<ApplicationVersion, FsError> {
        if !actor.is_admin() {
            return Err(FsError::OwnershipDenied);
        }
        let guard = self.namespace_guard()?;
        let source = super::ownership_model::key(source)?;
        let target = super::ownership_model::key(target)?;
        update_locked(
            self,
            &target,
            Some(&source),
            false,
            UpdateFault::None,
            &guard,
        )
    }
    #[cfg(test)]
    pub(super) fn update_application_with_fault(
        &self,
        actor: &Account,
        source: &str,
        target: &str,
        fault: UpdateFault,
    ) -> Result<ApplicationVersion, FsError> {
        if !actor.is_admin() {
            return Err(FsError::OwnershipDenied);
        }
        let guard = self.namespace_guard()?;
        let source = super::ownership_model::key(source)?;
        let target = super::ownership_model::key(target)?;
        update_locked(self, &target, Some(&source), false, fault, &guard)
    }
    pub fn rollback_application_as(
        &self,
        actor: &Account,
        target: &str,
    ) -> Result<ApplicationVersion, FsError> {
        if !actor.is_admin() {
            return Err(FsError::OwnershipDenied);
        }
        let guard = self.namespace_guard()?;
        update_locked(
            self,
            &super::ownership_model::key(target)?,
            None,
            true,
            UpdateFault::None,
            &guard,
        )
    }
    pub fn application_version_as(
        &self,
        actor: &Account,
        target: &str,
    ) -> Result<ApplicationVersion, FsError> {
        if !actor.is_admin() {
            return Err(FsError::OwnershipDenied);
        }
        let guard = self.namespace_guard()?;
        let record = target_record(self, target)?;
        let ledger = read_ledger(self, record.id, &guard)?;
        Ok(ApplicationVersion {
            active: ledger.active,
            previous: ledger.previous,
            retirement: VersionRetirement::NotAttempted,
            commit_durability: None,
            commit_cleanup: None,
            maintenance: MaintenanceStatus::NotAttempted,
        })
    }
    pub(super) fn recover_application_update_locked(
        &self,
        guard: &NamespaceGuard<'_>,
    ) -> Result<(), FsError> {
        let path = pending_path();
        match self.dir.symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
            Ok(metadata) if !metadata.is_file() => return Err(FsError::OwnershipRecoveryBlocked),
            Ok(_) => {}
        }
        let intent = read_pending(self)?;
        if super::ownership_model::key(&intent.target)? != intent.target
            || intent.resource.value() == 0
        {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
        let record = target_record(self, &intent.target)?;
        if record.id != intent.resource {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
        validate_ledger(&intent.old)?;
        validate_ledger(&intent.new)?;
        let forward = intent.new.active == intent.old.next
            && intent.new.previous == Some(intent.old.active)
            && intent.new.next
                == intent
                    .old
                    .next
                    .checked_add(1)
                    .ok_or(FsError::OwnershipIdentityExhausted)?;
        let rollback = intent.old.previous == Some(intent.new.active)
            && intent.new.previous == Some(intent.old.active)
            && intent.new.next == intent.old.next;
        if (!forward && !rollback)
            || intent.old_stage != stage_name(intent.resource, intent.old.active, "old")
            || intent.new_stage != stage_name(intent.resource, intent.new.active, "new")
        {
            return Err(FsError::OwnershipRecoveryBlocked);
        }
        if let Some(tree) = &intent.tree {
            let decision = tree.recovery_decision(self, guard)?;
            let verified = verify_recovery_dependencies(self, &intent, decision, guard)?;
            let committed = tree.recover(self, &intent.target, intent.resource, guard)?;
            if committed != (decision == tree::RecoveryDecision::KeepNew) {
                return Err(FsError::OwnershipRecoveryBlocked);
            }
            cleanup_stage(self, intent.resource, intent.old.active, "old")?;
            cleanup_stage(self, intent.resource, intent.new.active, "new")?;
            recover_archive_registration(self, verified)?;
            remove_pending(self)?;
            return Ok(());
        }
        if intent.phase == Phase::Preparing {
            cleanup_stage(self, intent.resource, intent.old.active, "old")?;
            cleanup_stage(self, intent.resource, intent.new.active, "new")?;
            if forward {
                // A Preparing transaction may have completed publishing its old
                // archive before rewriting the legacy intent with its digest.
                // That archive was preflighted as absent and is not in the old
                // ledger, so never leave it as an unregistered collision. Only
                // remove it when the pending digest and physical V3 witnesses
                // independently identify the exact archive; otherwise keep the
                // intent pending for explicit resolution.
                if !intent.old.archive_versions.contains(&intent.old.active) {
                    let old_archive = archive_path(intent.resource, intent.old.active);
                    match self.dir.symlink_metadata(&old_archive) {
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error.into()),
                        Ok(_) => {
                            let expected = intent
                                .old_archive_digest
                                .as_ref()
                                .ok_or(FsError::OwnershipRecoveryBlocked)?;
                            archives::require_witnessed(
                                self,
                                &old_archive,
                                intent.resource,
                                intent.old.active,
                            )?;
                            let actual = content_digest(&read_bytes(
                                self,
                                &old_archive.join(MANIFEST),
                                MAX_RECORD,
                            )?);
                            if &actual != expected {
                                return Err(FsError::OwnershipRecoveryBlocked);
                            }
                            parse_manifest(self, intent.resource, intent.old.active)?;
                            remove_archive(
                                self,
                                intent.resource,
                                intent.old.active,
                                guard,
                                &mut MaintenanceStatus::default(),
                            )?;
                        }
                    }
                }
                match self
                    .dir
                    .symlink_metadata(archive_path(intent.resource, intent.new.active))
                {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                    Ok(_) => remove_archive(
                        self,
                        intent.resource,
                        intent.new.active,
                        guard,
                        &mut MaintenanceStatus::default(),
                    )?,
                }
            }
            remove_pending(self)?;
        } else {
            for (version, expected) in [
                (intent.old.active, intent.old_archive_digest.as_ref()),
                (intent.new.active, intent.new_archive_digest.as_ref()),
            ] {
                let expected = expected.ok_or(FsError::OwnershipRecoveryBlocked)?;
                let actual = content_digest(&read_bytes(
                    self,
                    &archive_path(intent.resource, version).join(MANIFEST),
                    MAX_RECORD,
                )?);
                if &actual != expected {
                    return Err(FsError::OwnershipRecoveryBlocked);
                }
            }
            let old = read_archive(self, intent.resource, intent.old.active)?;
            let old = bundle::validate_stored_package(old, record.limits)
                .map_err(|error| FsError::ApplicationDependency(Box::new(error)))?;
            apply_package(self, &intent.target, intent.resource, &old, guard)?;
            write_ledger(self, intent.resource, &intent.old, guard)?;
            remove_pending(self)?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/filesystem/accounting_update_intents.rs"]
mod accounting_tests;
#[cfg(test)]
#[path = "../../tests/filesystem/accounting_versions.rs"]
mod accounting_version_tests;
#[cfg(test)]
#[path = "../../tests/filesystem/application_update_format.rs"]
mod format_tests;
