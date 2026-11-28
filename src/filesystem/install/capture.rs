//! Capture an immutable, bounded package before publishing any install intent.
use super::*;
use crate::config::ROOTFS_DEFAULTS;
use crate::filesystem::access_model::AccessCatalog;
use crate::filesystem::backend::{linked, virtual_relative, visible_name};
use crate::filesystem::ownership::payload;
use std::io::Read;
use std::{format, matches, vec};

pub(in crate::filesystem) struct Entry {
    pub suffix: String,
    pub mode: VirtualMode,
    pub content: Content,
}
pub(in crate::filesystem) enum Content {
    Directory,
    File(Vec<u8>),
}
pub(in crate::filesystem) struct Package {
    pub entries: Vec<Entry>,
    pub bytes: u64,
}
impl DataRoot {
    pub(in crate::filesystem) fn capture_install_tree_locked(
        &self,
        actor: &Account,
        source: &str,
        limits: ResourceLimits,
        access: &AccessCatalog,
        guard: &NamespaceGuard<'_>,
    ) -> Result<Package, FsError> {
        guard.require_root(self)?;
        let store = self
            .existing_owner_store()?
            .ok_or(FsError::LegacyOwnershipUnknown)?;
        let files = self.load_owner_catalog(&store)?;
        let mut pending = vec![source.to_owned()];
        let mut package = Package {
            entries: Vec::new(),
            bytes: 0,
        };
        while let Some(path) = pending.pop() {
            if package.entries.len() as u64 >= limits.objects {
                return Err(FsError::ResourceQuota);
            }
            if !matches!(self.vfs.route(&path)?, vfs::Route::Host) {
                return Err(vfs::Error::Unsupported.into());
            }
            self.search_locked(actor, &path, access)?;
            let suffix = path
                .strip_prefix(source)
                .ok_or(FsError::InvalidPath)?
                .to_owned();
            if suffix.split('/').filter(|s| !s.is_empty()).count() > ROOTFS_DEFAULTS.max_walk_depth
            {
                return Err(FsError::WalkLimitExceeded);
            }
            let relative = virtual_relative(&path)?;
            self.inspect_relative(&relative)?;
            let metadata = self.dir.symlink_metadata(&relative)?;
            let (mode, content) = if metadata.is_dir() && !linked(&metadata) {
                let info = access
                    .directories
                    .get(&key(&path)?)
                    .ok_or(FsError::LegacyOwnershipUnknown)?;
                self.directory_access_locked(actor, &info, 5, access)?;
                if info.acl != Acl::default() || access.default_acl.contains_key(&info.id) {
                    return Err(vfs::Error::Unsupported.into());
                }
                let dir = self.dir.open_dir(&relative)?;
                let mut children = Vec::new();
                for entry in dir.entries()? {
                    let entry = entry?;
                    let name = entry.file_name();
                    if name == crate::filesystem::access::DIRECTORY_MARKER {
                        continue;
                    }
                    if !visible_name(&name) {
                        return Err(FsError::LegacyOwnershipUnknown);
                    }
                    let name = name.to_str().ok_or(FsError::InvalidPath)?;
                    let child = format!("{path}/{name}");
                    key(&child)?;
                    children.push(child);
                    if (package.entries.len() + pending.len() + children.len() + 1) as u64
                        > limits.objects
                    {
                        return Err(FsError::ResourceQuota);
                    }
                }
                children.sort();
                pending.extend(children.into_iter().rev());
                (info.mode, Content::Directory)
            } else if metadata.is_file() && !linked(&metadata) {
                let info = files
                    .entries
                    .get(&key(&path)?)
                    .ok_or(FsError::LegacyOwnershipUnknown)?;
                if !info.kind.is_regular() {
                    return Err(vfs::Error::Unsupported.into());
                }
                if access
                    .file_acl
                    .get(&info.id.value())
                    .is_some_and(|acl| *acl != Acl::default())
                {
                    return Err(vfs::Error::Unsupported.into());
                }
                self.authorize_file(actor, &info, true, false)?;
                self.verify_public_binding(&info, guard)?;
                self.check_host_io_locked(&info, None, false, guard)?;
                let maximum = limits
                    .bytes
                    .checked_sub(package.bytes)
                    .ok_or(FsError::ResourceQuota)?
                    .min(ROOTFS_DEFAULTS.max_transaction_bytes as u64);
                let mut bytes = Vec::new();
                self.host_io.meter(self.dir.open(payload(&info))?)
                    .take(maximum + 1)
                    .read_to_end(&mut bytes)?;
                if bytes.len() as u64 > maximum {
                    return Err(FsError::ResourceQuota);
                }
                package.bytes += bytes.len() as u64;
                (info.mode, Content::File(bytes))
            } else {
                return Err(FsError::OwnershipBindingUnconfirmed);
            };
            if mode.bits() & 0o7000 != 0 {
                return Err(FsError::OwnershipDenied);
            }
            package.entries.push(Entry {
                suffix,
                mode,
                content,
            });
        }
        if !matches!(
            package.entries.first().map(|e| &e.content),
            Some(Content::Directory)
        ) {
            return Err(FsError::NotDirectory);
        }
        let dirs = package
            .entries
            .iter()
            .filter(|e| matches!(e.content, Content::Directory))
            .count();
        if access.directories.len() + dirs > 4096
            || files.entries.len() + package.entries.len() - dirs > 4096
        {
            return Err(FsError::OwnershipCapacity);
        }
        Ok(package)
    }
}
