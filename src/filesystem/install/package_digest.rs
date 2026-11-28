//! V1 content fingerprint for a captured dependency tree; not an owner proof.
use super::capture::{Content, Package};
use crate::config::ROOTFS_DEFAULTS;
use crate::filesystem::FsError;
use crate::virtual_path::VirtualPath;
use ring::digest::{Context, SHA256};
use std::collections::BTreeSet;
use std::matches;

const DOMAIN: &[u8] = b"ELARA_DEPENDENCY_TREE_V1\0";
const MAX_OBJECTS: usize = 4096;
const MAX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PATH_BYTES: usize = 4096;
const MAX_TOTAL_PATH_BYTES: usize = 1024 * 1024;

pub(in crate::filesystem) fn package_digest(package: &Package) -> Result<[u8; 32], FsError> {
    if package.entries.len() > MAX_OBJECTS || package.bytes > MAX_BYTES {
        return Err(FsError::OwnershipCapacity);
    }
    let mut path_bytes = 0;
    for entry in &package.entries {
        let len = entry.suffix.len();
        if len > MAX_PATH_BYTES {
            return Err(FsError::OwnershipCapacity);
        }
        path_bytes += len;
        if path_bytes > MAX_TOTAL_PATH_BYTES {
            return Err(FsError::OwnershipCapacity);
        }
    }
    let mut entries: Vec<_> = package.entries.iter().collect();
    entries.sort_unstable_by(|a, b| a.suffix.cmp(&b.suffix));
    if !entries
        .first()
        .is_some_and(|entry| entry.suffix.is_empty() && matches!(entry.content, Content::Directory))
    {
        return Err(FsError::InvalidOwnershipRecord);
    }

    let mut hash = Context::new(&SHA256);
    hash.update(DOMAIN);
    hash.update(&(entries.len() as u64).to_le_bytes());
    let mut names = BTreeSet::new();
    let mut directories = BTreeSet::new();
    let mut file_bytes = 0;
    for entry in entries {
        let path = entry.suffix.as_str();
        if !path.is_empty() {
            let virtual_path =
                VirtualPath::strict(path).map_err(|_| FsError::InvalidOwnershipRecord)?;
            if !path.starts_with('/') || path == "/" || virtual_path.to_string() != path {
                return Err(FsError::InvalidOwnershipRecord);
            }
            if path.split('/').count() - 1 > ROOTFS_DEFAULTS.max_walk_depth {
                return Err(FsError::OwnershipCapacity);
            }
            let (parent, _) = path
                .rsplit_once('/')
                .ok_or(FsError::InvalidOwnershipRecord)?;
            if !directories.contains(parent) {
                return Err(FsError::InvalidOwnershipRecord);
            }
        }
        let mode = entry.mode.bits();
        if mode & !0o777 != 0 || !names.insert(path.to_ascii_lowercase()) {
            return Err(FsError::InvalidOwnershipRecord);
        }
        hash.update(&(path.len() as u64).to_le_bytes());
        hash.update(path.as_bytes());
        hash.update(&mode.to_le_bytes());
        match &entry.content {
            Content::Directory => {
                directories.insert(path);
                hash.update(b"D");
            }
            Content::File(bytes) => {
                file_bytes += bytes.len().min(ROOTFS_DEFAULTS.max_transaction_bytes + 1) as u64;
                if bytes.len() > ROOTFS_DEFAULTS.max_transaction_bytes || file_bytes > MAX_BYTES {
                    return Err(FsError::OwnershipCapacity);
                }
                hash.update(b"F");
                hash.update(&(bytes.len() as u64).to_le_bytes());
                hash.update(bytes);
            }
        }
    }
    if file_bytes != package.bytes {
        return Err(FsError::InvalidOwnershipRecord);
    }
    let mut digest = [0; 32];
    digest.copy_from_slice(hash.finish().as_ref());
    Ok(digest)
}
