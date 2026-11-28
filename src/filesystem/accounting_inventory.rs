//! Namespace-independent occupancy: inspect every name, including unknown
//! records and corrupt protocols, without reading or adopting their contents.
use super::{DataRoot, DurableIoState, FsError};
use cap_std::fs::Dir;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum InventoryArea {
    RootControl,
    IoLedger,
    TransactionStore,
    ObjectStore,
    LogStore,
    OrdinaryHost,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InventoryKind {
    File,
    Directory,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InventoryEntry {
    pub path: PathBuf,
    /// Location classification only, never an ownership/content assertion.
    pub area: InventoryArea,
    pub kind: InventoryKind,
    pub native_identity: (u64, u64),
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    /// Another name for this native object was already included in the total.
    pub alias: bool,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InventoryTotals {
    pub names: u64,
    pub unique_files: u64,
    pub unique_directories: u64,
    pub aliases: u64,
    pub logical_file_bytes: u64,
    pub allocated_bytes: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostInventory {
    pub entries: Vec<InventoryEntry>,
    /// First sorted path charges each inode to exactly one location.
    pub areas: BTreeMap<InventoryArea, InventoryTotals>,
    pub total: InventoryTotals,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FullAccounting {
    pub inventory: HostInventory,
    pub durable_io: DurableIoState,
}
pub(super) fn identity(file: &File) -> io::Result<(u64, u64)> {
    #[cfg(windows)]
    {
        let m = winapi_util::file::information(file)?;
        Ok((m.volume_serial_number(), m.file_index()))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = file.metadata()?;
        Ok((m.dev(), m.ino()))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native file identity unavailable",
        ))
    }
}
fn area(path: &Path) -> InventoryArea {
    use crate::config::{
        PRIVATE_IO_LEDGER, PRIVATE_LOG_DIRECTORY, PRIVATE_OWNER_DIRECTORY, ROOTFS_DEFAULTS,
    };
    if path == Path::new(PRIVATE_IO_LEDGER) || path == Path::new(crate::config::PRIVATE_IO_LOCK) {
        InventoryArea::IoLedger
    } else if path == Path::new(".") || path == Path::new(ROOTFS_DEFAULTS.marker_filename) {
        InventoryArea::RootControl
    } else if path.starts_with(super::transaction::store_path()) {
        InventoryArea::TransactionStore
    } else if path
        .components()
        .any(|c| c.as_os_str() == PRIVATE_OWNER_DIRECTORY)
    {
        InventoryArea::ObjectStore
    } else if path
        .components()
        .any(|c| c.as_os_str() == PRIVATE_LOG_DIRECTORY)
    {
        InventoryArea::LogStore
    } else {
        InventoryArea::OrdinaryHost
    }
}
fn checked(target: &mut u64, delta: u64) -> Result<(), FsError> {
    *target = target.checked_add(delta).ok_or(FsError::UsageOverflow)?;
    Ok(())
}
fn charge(total: &mut InventoryTotals, entry: &InventoryEntry) -> Result<(), FsError> {
    checked(&mut total.names, 1)?;
    if entry.alias {
        checked(&mut total.aliases, 1)?;
    } else {
        match entry.kind {
            InventoryKind::File => {
                checked(&mut total.unique_files, 1)?;
                checked(&mut total.logical_file_bytes, entry.logical_bytes)?;
            }
            InventoryKind::Directory => checked(&mut total.unique_directories, 1)?,
        }
        checked(&mut total.allocated_bytes, entry.allocated_bytes)?;
    }
    Ok(())
}
struct Scan {
    result: HostInventory,
    seen: BTreeSet<(u64, u64)>,
}
impl Scan {
    fn observe(
        &mut self,
        path: PathBuf,
        file: &File,
        kind: InventoryKind,
    ) -> Result<bool, FsError> {
        if self.result.entries.len() >= crate::config::ROOTFS_DEFAULTS.max_walk_entries {
            return Err(FsError::WalkLimitExceeded);
        }
        let m = file.metadata()?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if m.file_attributes() & 0x400 != 0 {
                return Err(FsError::Link(path));
            }
        }
        if m.file_type().is_symlink()
            || (kind == InventoryKind::File && !m.is_file())
            || (kind == InventoryKind::Directory && !m.is_dir())
        {
            return Err(FsError::NotFile);
        }
        let id = identity(file)?;
        let alias = !self.seen.insert(id);
        let entry = InventoryEntry {
            area: area(&path),
            path,
            kind,
            native_identity: id,
            logical_bytes: if m.is_file() { m.len() } else { 0 },
            allocated_bytes: fs2::FileExt::allocated_size(file)?,
            alias,
        };
        charge(&mut self.result.total, &entry)?;
        charge(self.result.areas.entry(entry.area).or_default(), &entry)?;
        self.result.entries.push(entry);
        Ok(alias)
    }
    fn walk(&mut self, dir: &Dir, path: &Path, depth: usize) -> Result<(), FsError> {
        if depth > crate::config::ROOTFS_DEFAULTS.max_walk_depth {
            return Err(FsError::WalkLimitExceeded);
        }
        let mut names = Vec::new();
        for e in dir.entries()? {
            if names.len() + self.result.entries.len()
                >= crate::config::ROOTFS_DEFAULTS.max_walk_entries
            {
                return Err(FsError::WalkLimitExceeded);
            }
            names.push(e?.file_name());
        }
        names.sort();
        for name in names {
            let p = path.join(&name);
            let metadata = dir.symlink_metadata(&name)?;
            if super::backend::linked(&metadata) {
                return Err(FsError::Link(p));
            }
            if metadata.is_dir() {
                let child = dir.open_dir(&name)?;
                let file = child.try_clone()?.into_std_file();
                if !self.observe(p.clone(), &file, InventoryKind::Directory)? {
                    self.walk(&child, &p, depth + 1)?;
                }
            } else if metadata.is_file() {
                self.observe(p, &dir.open(&name)?.into_std(), InventoryKind::File)?;
            } else {
                return Err(FsError::NotFile);
            }
        }
        Ok(())
    }
}
impl DataRoot {
    /// Complete-or-error bounded native occupancy. Includes stages, intents,
    /// retired generations, live lease hardlinks and unknown objects, without
    /// requiring their protocol contents to be valid. Never runs recovery.
    /// Namespace membership is cooperative; native allocations are sampled,
    /// not a device-sector/reflink union or a cross-process content snapshot.
    pub fn full_accounting_as(
        &self,
        actor: &crate::users::Account,
    ) -> Result<FullAccounting, FsError> {
        if !actor.is_admin() {
            return Err(FsError::OwnershipDenied);
        }
        // Do not call namespace_guard(): its pre-return recovery would remove
        // exactly the pending/retired records that this inventory must observe.
        let store = super::transaction::ensure_store(self)?;
        let lock = super::transaction::lock_store(&store)?;
        let inventory = self.host_inventory()?;
        let durable_io = self.durable_io.snapshot();
        drop(lock);
        Ok(FullAccounting {
            inventory,
            durable_io,
        })
    }
    // Caller holds the namespace lock. Kept separate to avoid reentrant locking
    // when the ordinary registered-resource report also requests native totals.
    pub(super) fn host_inventory(&self) -> Result<HostInventory, FsError> {
        let mut scan = Scan {
            result: HostInventory {
                entries: Vec::new(),
                areas: BTreeMap::new(),
                total: InventoryTotals::default(),
            },
            seen: BTreeSet::new(),
        };
        let root = self.dir.try_clone()?.into_std_file();
        scan.observe(PathBuf::from("."), &root, InventoryKind::Directory)?;
        scan.walk(&self.dir, Path::new(""), 0)?;
        Ok(scan.result)
    }
    pub fn durable_io_as(&self, actor: &crate::users::Account) -> Result<DurableIoState, FsError> {
        if !actor.is_admin() {
            return Err(FsError::OwnershipDenied);
        }
        Ok(self.durable_io.snapshot())
    }
}

#[cfg(test)]
#[path = "../../tests/filesystem/accounting_inventory.rs"]
mod tests;
