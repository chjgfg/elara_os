//! Explicit filesystem adapter for host-side policy tests and kernel launchers.
//! This adapter NEVER executes ELF as a host process or opens ambient host paths.
use super::{DeviceIo, Errno, FileServices, IoResult, OpenOptions, Pid};
use crate::filesystem::{
    DataRoot, ExecutableImage, FileAccess, FileBehavior, FileCreation, FileMode, FsError, OpenFile,
};
use crate::users::Account;
use std::{
    collections::BTreeMap,
    io::SeekFrom,
    sync::atomic::{AtomicU64, Ordering},
};

static OBJECTS: AtomicU64 = AtomicU64::new(1);
pub struct HostFiles<'a> {
    key: super::ServiceKey,
    root: &'a DataRoot,
    actors: BTreeMap<u64, Account>,
    objects: BTreeMap<u64, (OpenFile, usize)>,
    image: Option<ExecutableImage>,
    interpreter: Option<ExecutableImage>,
    libraries: [Option<ExecutableImage>; super::LIBRARIES],
    names: [super::linker::Name; super::LIBRARIES],
}
impl<'a> HostFiles<'a> {
    pub fn new(root: &'a DataRoot) -> Self {
        Self {
            key: super::ServiceKey::new().expect("service identity"),
            root,
            actors: BTreeMap::new(),
            objects: BTreeMap::new(),
            image: None,
            interpreter: None,
            libraries: core::array::from_fn(|_| None),
            names: [super::linker::Name::EMPTY; super::LIBRARIES],
        }
    }
    /// Privileged, one-time initial binding. Descendants inherit this exact domain.
    pub fn bind(&mut self, pid: Pid, actor: Account) -> Result<(), Errno> {
        if self.actors.len() >= 16 || self.actors.contains_key(&pid.raw()) {
            return Err(Errno::Permission);
        }
        self.root.validate_application(&actor).map_err(error)?;
        self.actors.insert(pid.raw(), actor);
        Ok(())
    }
    pub fn open_descriptions(&self) -> usize {
        self.objects.len()
    }
    pub fn bound_processes(&self) -> usize {
        self.actors.len()
    }
    fn file(&self, object: u64) -> Result<&OpenFile, Errno> {
        self.objects
            .get(&object)
            .map(|(f, _)| f)
            .ok_or(Errno::BadHandle)
    }
}
fn error(e: FsError) -> Errno {
    use crate::filesystem::vfs::Error as V;
    match e {
        FsError::NotFound | FsError::Vfs(V::NotFound) => Errno::NotFound,
        FsError::AlreadyExists | FsError::Vfs(V::Exists) => Errno::Exists,
        FsError::Vfs(V::Denied | V::ReadOnly) => Errno::Permission,
        FsError::Vfs(V::Quota | V::NoSpace) => Errno::NoMemory,
        FsError::Vfs(V::InvalidPath | V::Overflow) => Errno::Invalid,
        FsError::Io(e) => match e.kind() {
            std::io::ErrorKind::NotFound => Errno::NotFound,
            std::io::ErrorKind::PermissionDenied => Errno::Permission,
            std::io::ErrorKind::AlreadyExists => Errno::Exists,
            _ => Errno::Io,
        },
        FsError::OwnershipDenied
        | FsError::AccessDenied(_)
        | FsError::HandleReadDenied
        | FsError::HandleWriteDenied
        | FsError::ProtectedPath
        | FsError::ReadOnlySystemPath => Errno::Permission,
        FsError::TooLarge(_) | FsError::IoRequestTooLarge(_) => Errno::TooBig,
        FsError::AllocationFailed | FsError::ResourceQuota => Errno::NoMemory,
        FsError::InvalidPath | FsError::InvalidOpenMode | FsError::InvalidOffset => Errno::Invalid,
        _ => Errno::Io,
    }
}
impl FileServices for HostFiles<'_> {
    fn key(&self) -> &super::ServiceKey {
        &self.key
    }
    fn stat(&mut self, caller: Pid, path: &str) -> Result<super::FileInfo, Errno> {
        let actor = self.actors.get(&caller.raw()).ok_or(Errno::Permission)?;
        let info = self.root.inode_as(actor, path, false).map_err(error)?;
        let kind = match info.kind {
            crate::filesystem::ObjectKind::File => 1,
            crate::filesystem::ObjectKind::Directory => 2,
            crate::filesystem::ObjectKind::Symlink => 3,
            _ => return Err(Errno::Permission),
        };
        let mode = match info.access {
            crate::filesystem::InodeAccess::Managed { mode, .. } => mode.bits() as u64,
            crate::filesystem::InodeAccess::ProtectedLayout
            | crate::filesystem::InodeAccess::Unknown => 1 << 63,
        };
        Ok(super::FileInfo {
            kind,
            length: info.length,
            mode,
        })
    }
    fn directory(&mut self, caller: Pid, path: &str) -> Result<(), Errno> {
        let actor = self.actors.get(&caller.raw()).ok_or(Errno::Permission)?;
        self.root.validate_directory_as(actor, path).map_err(error)
    }
    fn readdir(
        &mut self,
        caller: Pid,
        path: &str,
        index: usize,
    ) -> Result<Option<super::DirectoryItem>, Errno> {
        let actor = self.actors.get(&caller.raw()).ok_or(Errno::Permission)?;
        let mut directory = self.root.open_directory_as(actor, path).map_err(error)?;
        if index >= directory.len() {
            return Ok(None);
        }
        directory.seek(index).map_err(error)?;
        let entries = directory.read(1).map_err(error)?;
        let entry = entries.first().ok_or(Errno::Io)?;
        let name = entry.name.to_str().ok_or(Errno::Invalid)?;
        if name.len() > 255 {
            return Err(Errno::TooBig);
        }
        let mut bytes = [0; 256];
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        let kind = match entry.kind {
            crate::filesystem::ObjectKind::File => 1,
            crate::filesystem::ObjectKind::Directory => 2,
            crate::filesystem::ObjectKind::Symlink => 3,
            _ => 0,
        };
        Ok(Some(super::DirectoryItem {
            name: bytes,
            length: name.len(),
            kind,
        }))
    }
    fn mkdir(&mut self, caller: Pid, path: &str) -> Result<(), Errno> {
        let actor = self.actors.get(&caller.raw()).ok_or(Errno::Permission)?;
        self.root
            .create_directory_as(actor, path, crate::filesystem::CreationOptions::default())
            .map(|_| ())
            .map_err(error)
    }
    fn remove(&mut self, caller: Pid, path: &str, directory: bool) -> Result<(), Errno> {
        let actor = self.actors.get(&caller.raw()).ok_or(Errno::Permission)?;
        if directory {
            self.root
                .remove_directory_as(actor, path)
                .map(|_| ())
                .map_err(error)
        } else {
            self.root.remove_file_as(actor, path).map_err(error)
        }
    }
    fn rename(&mut self, caller: Pid, from: &str, to: &str) -> Result<(), Errno> {
        let actor = self.actors.get(&caller.raw()).ok_or(Errno::Permission)?;
        let directory = self.root.stat_as(actor, from).map_err(error)?.kind
            == crate::filesystem::ObjectKind::Directory;
        if directory {
            self.root
                .rename_directory_as(actor, from, to)
                .map(|_| ())
                .map_err(error)
        } else {
            self.root
                .rename_file_as(actor, from, to)
                .map(|_| ())
                .map_err(error)
        }
    }
    fn open(&mut self, caller: Pid, path: &str, o: OpenOptions) -> Result<u64, Errno> {
        super::services::validate_path(path.as_bytes())?;
        let o = OpenOptions::new(o.0)?;
        if self.objects.len() >= 128 {
            return Err(Errno::TooManyFiles);
        }
        let actor = self.actors.get(&caller.raw()).ok_or(Errno::Permission)?;
        let access = match (o.read(), o.write()) {
            (true, true) => FileAccess::ReadWrite,
            (false, true) => FileAccess::WriteOnly,
            _ => FileAccess::ReadOnly,
        };
        let creation = if o.0 & super::OPEN_EXCLUSIVE != 0 {
            FileCreation::Exclusive
        } else if o.0 & super::OPEN_CREATE != 0 {
            FileCreation::IfMissing
        } else {
            FileCreation::Existing
        };
        let behavior = if o.0 & super::OPEN_TRUNCATE != 0 {
            FileBehavior::Truncate
        } else if o.0 & super::OPEN_APPEND != 0 {
            FileBehavior::Append
        } else {
            FileBehavior::Preserve
        };
        // Reserve a non-reusable ID BEFORE a creating/truncating filesystem call.
        let id = OBJECTS
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Errno::TooManyFiles)?;
        if id > i64::MAX as u64 {
            return Err(Errno::TooManyFiles);
        }
        let file = self
            .root
            .open_file_as(
                actor,
                path,
                FileMode::new(access, creation, behavior).map_err(error)?,
            )
            .map_err(error)?;
        self.objects.insert(id, (file, 1));
        Ok(id)
    }
    fn retain(&mut self, object: u64) -> Result<(), Errno> {
        let (_, refs) = self.objects.get_mut(&object).ok_or(Errno::BadHandle)?;
        *refs = refs.checked_add(1).ok_or(Errno::TooManyFiles)?;
        Ok(())
    }
    fn close(&mut self, object: u64) {
        let (_, refs) = self
            .objects
            .get_mut(&object)
            .expect("runtime owns description reference");
        *refs -= 1;
        if *refs == 0 {
            self.objects.remove(&object);
        }
    }
    fn seek(&mut self, object: u64, offset: i64, whence: u64) -> Result<u64, Errno> {
        let from = match whence {
            0 if offset >= 0 => SeekFrom::Start(offset as u64),
            1 => SeekFrom::Current(offset),
            2 => SeekFrom::End(offset),
            _ => return Err(Errno::Invalid),
        };
        self.file(object)?.seek(from).map_err(error)
    }
    fn length(&mut self, object: u64) -> Result<u64, Errno> {
        Ok(self.file(object)?.info().map_err(error)?.length)
    }
    fn truncate(&mut self, object: u64, length: u64) -> Result<(), Errno> {
        self.file(object)?.truncate(length).map_err(error)
    }
    fn sync(&mut self, object: u64) -> Result<(), Errno> {
        self.file(object)?.sync_all().map_err(error)
    }
    fn executable(&mut self, caller: Pid, path: &str, limit: usize) -> Result<&[u8], Errno> {
        self.image = None;
        let actor = self.actors.get(&caller.raw()).ok_or(Errno::Permission)?;
        let image = self
            .root
            .load_executable_as(actor, path, limit as u64)
            .map_err(error)?;
        // Set-id needs an explicit identity transition protocol. Never silently ignore it.
        if image.file().mode().is_setuid() || image.file().mode().is_setgid() {
            return Err(Errno::Permission);
        }
        self.image = Some(image);
        Ok(self.image.as_ref().expect("image snapshot").bytes())
    }
    fn executable_set(
        &mut self,
        caller: Pid,
        path: &str,
        limit: usize,
    ) -> Result<super::ExecutableSet<'_>, Errno> {
        self.libraries = core::array::from_fn(|_| None);
        self.interpreter = None;
        self.names = [super::linker::Name::EMPTY; super::LIBRARIES];
        self.executable(caller, path, limit.min(super::EXEC_BYTES))?;
        let main = self.image.as_ref().expect("main snapshot");
        let mut used = main.bytes().len();
        let mut count = 0;
        super::linker::dependencies(
            &super::Image::metadata(main.bytes()).map_err(|_| Errno::Invalid)?,
            &mut self.names,
            &mut count,
        )
        .map_err(|_| Errno::Invalid)?;
        let actor = self.actors.get(&caller.raw()).ok_or(Errno::Permission)?;
        let mut at = 0;
        while at < count {
            let (path, n) = self.names[at].path();
            let path = core::str::from_utf8(&path[..n]).expect("library path");
            let remaining = limit
                .checked_sub(used)
                .ok_or(Errno::TooBig)?
                .min(super::EXEC_BYTES);
            let image = self
                .root
                .load_executable_as(actor, path, remaining as u64)
                .map_err(error)?;
            if image.file().mode().is_setuid() || image.file().mode().is_setgid() {
                return Err(Errno::Permission);
            }
            let parsed = super::Image::parse_library(
                image.bytes(),
                super::USER_BASE + (at as u64 + 1) * super::linker::LIBRARY_WINDOW,
            )
            .map_err(|_| Errno::Invalid)?;
            super::linker::dependencies(&parsed, &mut self.names, &mut count)
                .map_err(|_| Errno::Invalid)?;
            used += image.bytes().len();
            self.libraries[at] = Some(image);
            at += 1;
        }
        let parsed = super::Image::metadata(main.bytes()).map_err(|_| Errno::Invalid)?;
        if let Some(path) = parsed.interpreter {
            let remaining = limit
                .checked_sub(used)
                .ok_or(Errno::TooBig)?
                .min(super::EXEC_BYTES);
            let image = self
                .root
                .load_executable_as(actor, path, remaining as u64)
                .map_err(error)?;
            if image.file().mode().is_setuid() || image.file().mode().is_setgid() {
                return Err(Errno::Permission);
            }
            super::Image::parse_interpreter(image.bytes(), super::INTERPRETER_BASE)
                .map_err(|_| Errno::Invalid)?;
            self.interpreter = Some(image);
        }
        Ok(super::ExecutableSet {
            main: self.image.as_ref().expect("main snapshot").bytes(),
            libraries: core::array::from_fn(|i| {
                self.libraries[i].as_ref().map(|l| super::Library {
                    name: self.names[i].as_str(),
                    bytes: l.bytes(),
                })
            }),
            interpreter: self.interpreter.as_ref().map(|i| super::Interpreter {
                path: parsed.interpreter.expect("requested interpreter"),
                bytes: i.bytes(),
            }),
        })
    }
    fn inherit(&mut self, parent: Pid, child: Pid) -> Result<(), Errno> {
        let actor = self
            .actors
            .get(&parent.raw())
            .ok_or(Errno::Permission)?
            .clone();
        self.bind(child, actor)
    }
    fn forget(&mut self, pid: Pid) {
        self.actors.remove(&pid.raw());
    }
}
impl DeviceIo for HostFiles<'_> {
    fn files(&mut self) -> Option<&mut dyn FileServices> {
        Some(self)
    }
    fn read(&mut self, object: u64, out: &mut [u8]) -> IoResult {
        match self
            .file(object)
            .and_then(|f| f.read(out.len()).map_err(error))
        {
            Ok(b) => {
                out[..b.len()].copy_from_slice(&b);
                IoResult::Complete(b.len())
            }
            Err(error) => IoResult::Failed {
                completed: 0,
                error,
            },
        }
    }
    fn write(&mut self, object: u64, data: &[u8]) -> IoResult {
        let file = match self.file(object) {
            Ok(f) => f,
            Err(error) => {
                return IoResult::Failed {
                    completed: 0,
                    error,
                }
            }
        };
        match file.write(data) {
            Ok(n) => IoResult::Complete(n),
            Err(FsError::WritePositionUnconfirmed { bytes, .. }) => IoResult::Failed {
                completed: bytes,
                error: Errno::Io,
            },
            Err(e) => IoResult::Failed {
                completed: 0,
                error: error(e),
            },
        }
    }
}
