//! Capability-root open entry. It never accepts or opens ambient host paths.
use super::backend::DataRoot;
use super::objects::OpenFile;
use super::{FileBehavior, FileCreation, FileMode, FsError};
use crate::virtual_path::VirtualPath;
use cap_std::fs::OpenOptions;
use std::io;
use std::path::Path;

impl DataRoot {
    pub fn open_file(&self, virtual_path: &str, mode: FileMode) -> Result<OpenFile, FsError> {
        if self.ownership_requires_actor(virtual_path)? {
            return Err(FsError::OwnershipContextRequired);
        }
        let canonical = VirtualPath::strict(virtual_path).map_err(|_| FsError::InvalidPath)?;
        let mut path = match mode.creation() {
            FileCreation::Existing => self.resolve(virtual_path).map_err(classify_open_error)?,
            FileCreation::Exclusive => self.resolve_new(virtual_path)?,
            FileCreation::IfMissing => match self.resolve(virtual_path) {
                Ok(path) => path,
                Err(FsError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                    self.resolve_new(virtual_path)?
                }
                Err(error) => return Err(error),
            },
        };
        let lookup = if path.as_os_str().is_empty() {
            Path::new(".")
        } else {
            &path
        };
        match self.dir.metadata(lookup) {
            Ok(metadata) if metadata.is_dir() => return Err(FsError::IsDirectory),
            Ok(metadata) if !metadata.is_file() => return Err(FsError::NotFile),
            Ok(_) => {}
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    && mode.creation() != FileCreation::Existing => {}
            Err(error) => return Err(classify_open_error(error.into())),
        }
        if mode.writable() {
            self.ensure_write_allowed(virtual_path)?;
        }
        // Even a read-only descriptor publishes a data pin: unlink must remain
        // visible to independent-process accounting until the last clone closes.
        let guard = self.namespace_guard()?;
        if mode.writable() {
            self.ensure_write_allowed(virtual_path)?;
            path = match mode.creation() {
                FileCreation::Existing => {
                    self.resolve(virtual_path).map_err(classify_open_error)?
                }
                FileCreation::Exclusive => self.resolve_new(virtual_path)?,
                FileCreation::IfMissing => match self.resolve(virtual_path) {
                    Ok(path) => path,
                    Err(FsError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                        self.resolve_new(virtual_path)?
                    }
                    Err(error) => return Err(error),
                },
            };
        }
        let mut options = existing_options(mode);
        match mode.creation() {
            FileCreation::Existing => {}
            FileCreation::IfMissing => {
                options.create(true);
            }
            FileCreation::Exclusive => {
                options.create_new(true);
            }
        }
        let file = self
            .dir
            .open_with(&path, &options)
            .map_err(|error| classify_open_error(error.into()))?;
        if !file.metadata()?.is_file() {
            return Err(FsError::NotFile);
        }
        let domain = std::sync::Arc::new(self.clone_file_domain()?);
        let (id, token) = self.register_ordinary_open_locked(&path, &file, &guard)?;
        drop(guard);
        let lease = super::host_locks::OpenLease {
            root: domain,
            id,
            file: Some(token),
        };
        Ok(OpenFile::new_pinned(
            file,
            mode,
            canonical.to_string(),
            self.host_io.clone(),
            lease,
        ))
    }
}

/// Both raw and account-aware opens use the same host access/behavior flags.
/// Creation is handled separately by the namespace/ownership transaction.
pub(super) fn existing_options(mode: FileMode) -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .read(mode.readable())
        .write(mode.writable())
        .append(mode.behavior() == FileBehavior::Append)
        .truncate(mode.behavior() == FileBehavior::Truncate);
    options
}

pub(super) fn classify_open_error(error: FsError) -> FsError {
    match error {
        FsError::Io(error) if error.kind() == io::ErrorKind::NotFound => FsError::NotFound,
        FsError::Io(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            FsError::AlreadyExists
        }
        other => other,
    }
}
