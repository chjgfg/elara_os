//! Registered shared images; live mounts hold one cooperative image-write lease.
//! The retained domain has an empty VFS registry, preventing mount ownership cycles.
use super::shared_device::{Cipher, Device, SharedImage};
use super::{
    vfs::{self, block_store, shared_store},
    *,
};
use crate::{permissions::Access, users::Account};
use std::collections::{BTreeMap, BTreeSet};
use std::matches;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
#[derive(Default)]
pub(super) struct PoolRegistry(Mutex<BTreeMap<(ObjectId, u64), Weak<SharedDomain>>>);
type PoolStore<'a> = shared_store::Store<Device<super::accounting::Metered<'a, std::fs::File>>>;
struct SharedDomain {
    root: Arc<DataRoot>,
    file: std::fs::File,
    info: OwnedFileInfo,
    cache_pages: usize,
    cipher: Cipher,
    lease: super::host_locks::OpenLease,
    mounted: Mutex<BTreeSet<u64>>,
}
fn shared_error(error: shared_store::Error) -> FsError {
    match error {
        shared_store::Error::Storage(block_store::Error::Authentication) => {
            vfs::Error::Crypto.into()
        }
        error => FsError::SharedStore(Box::new(error)),
    }
}
fn volume_error(error: FsError) -> vfs::Error {
    match error {
        FsError::Vfs(e) => e,
        FsError::SharedStore(e) => match *e {
            shared_store::Error::Stale { .. } => vfs::Error::StaleRevision,
            shared_store::Error::ReadOnly => vfs::Error::ReadOnly,
            shared_store::Error::Busy => vfs::Error::Busy,
            shared_store::Error::Storage(block_store::Error::NoSpace) => vfs::Error::NoSpace,
            shared_store::Error::Storage(block_store::Error::Authentication) => vfs::Error::Crypto,
            _ => vfs::Error::InvalidImage,
        },
        _ => vfs::Error::InvalidImage,
    }
}
fn validate_views<D: block_store::Device>(disk: &shared_store::Store<D>) -> Result<(), FsError> {
    for view in disk.views() {
        let volume =
            vfs::Volume::load_block_records(&disk.records(view.id).map_err(shared_error)?, false)?;
        if volume.stats()?.access != vfs::VolumeAccess::ReadWrite {
            return Err(vfs::Error::InvalidImage.into());
        }
    }
    Ok(())
}
impl SharedDomain {
    fn store<'a>(
        &'a self,
        guard: &super::transaction::NamespaceGuard<'_>,
        write: bool,
    ) -> Result<PoolStore<'a>, FsError> {
        self.root
            .check_host_io_locked(&self.info, Some(self.lease.id), write, guard)?;
        let file = self.root.block_io.meter(self.file.try_clone()?);
        let device = self.cipher.device(file, &self.info)?;
        shared_store::Store::open(device, self.cache_pages).map_err(shared_error)
    }
    fn idle(&self, view: u64) -> Result<(), FsError> {
        if self
            .mounted
            .lock()
            .map_err(|_| vfs::Error::Busy)?
            .contains(&view)
        {
            return Err(vfs::Error::Busy.into());
        }
        Ok(())
    }
}
struct SharedMount {
    domain: Arc<SharedDomain>,
    view: u64,
    revision: Mutex<u64>,
}
impl Drop for SharedMount {
    fn drop(&mut self) {
        if let Ok(mut mounted) = self.domain.mounted.lock() {
            mounted.remove(&self.view);
        }
    }
}
struct Publication<'a> {
    mount: &'a SharedMount,
    guard: super::transaction::NamespaceGuard<'a>,
    revision: MutexGuard<'a, u64>,
}
impl vfs::persistence::Persistence for SharedMount {
    fn begin(&self) -> Result<Box<dyn vfs::persistence::Publication + '_>, vfs::Error> {
        let guard = self.domain.root.namespace_guard().map_err(volume_error)?;
        let revision = self.revision.lock().map_err(|_| vfs::Error::Busy)?;
        Ok(Box::new(Publication {
            mount: self,
            guard,
            revision,
        }))
    }
}
impl vfs::persistence::Publication for Publication<'_> {
    fn commit(
        &mut self,
        records: &block_store::Records,
    ) -> Result<(), vfs::persistence::CommitFailure> {
        use vfs::persistence::CommitFailure;
        let mut disk = self
            .mount
            .domain
            .store(&self.guard, true)
            .map_err(|e| CommitFailure::Refused(volume_error(e)))?;
        match disk.commit(self.mount.view, *self.revision, records) {
            Ok(view) => {
                *self.revision = view.revision;
                Ok(())
            }
            Err(error) => {
                if disk.recovery() != block_store::Recovery::Clean {
                    Err(CommitFailure::Unconfirmed)
                } else {
                    Err(CommitFailure::Refused(volume_error(shared_error(error))))
                }
            }
        }
    }
}
impl DataRoot {
    fn shared_domain(
        &self,
        actor: &Account,
        image: SharedImage<'_>,
        cache_pages: usize,
    ) -> Result<Arc<SharedDomain>, FsError> {
        let (image, cipher) = image.resolve(self, actor)?;
        let image = image.as_str();
        if !(1..=512).contains(&cache_pages) {
            return Err(vfs::Error::Quota.into());
        }
        let guard = self.namespace_guard()?;
        let (info, file) = self.block_image_file_locked(actor, image, false, &guard)?;

        let key = (info.id, info.storage_generation);
        let mut domains = self.shared_pools.0.lock().map_err(|_| vfs::Error::Busy)?;
        domains.retain(|_, domain| domain.strong_count() != 0);
        if let Some(domain) = domains.get(&key).and_then(Weak::upgrade) {
            if domain.cache_pages != cache_pages {
                return Err(vfs::Error::Busy.into());
            }
            match (&cipher, &domain.cipher) {
                (Cipher::Plain, Cipher::Plain) => drop(file),
                (Cipher::Sealed(_), Cipher::Sealed(_)) => {
                    // Authenticate this request, never borrow the cached key.
                    let disk = shared_store::Store::open(cipher.device(file, &info)?, cache_pages)
                        .map_err(shared_error)?;
                    drop(disk);
                }
                _ => return Err(vfs::Error::Crypto.into()),
            }
            drop(domains);
            drop(guard);
            return Ok(domain);
        }
        drop(file);
        self.check_host_io_locked(&info, None, true, &guard)?;
        let (_, file) = self.block_image_file_locked(actor, image, true, &guard)?;
        let disk = shared_store::Store::open(cipher.device(file, &info)?, cache_pages)
            .map_err(shared_error)?;
        validate_views(&disk)?;
        drop(disk);
        let mut detached = self.clone_file_domain()?;
        detached.vfs = Arc::new(vfs::Registry::default());
        let root = Arc::new(detached);
        let file = self
            .dir
            .open_with(
                super::ownership::payload(&info),
                cap_std::fs::OpenOptions::new().read(true).write(true),
            )?
            .into_std();
        let (id, token) =
            self.register_host_open_locked(&info, vfs::ShareMode::Shared, false, &guard)?;
        self.set_host_lock_locked(&info, id, Some(vfs::LockMode::Shared), &guard)?;
        drop(guard);
        let domain = Arc::new(SharedDomain {
            root: root.clone(),
            file,
            info,
            cache_pages,
            cipher,
            lease: super::host_locks::OpenLease {
                root,
                id,
                file: Some(token),
            },
            mounted: Mutex::new(BTreeSet::new()),
        });
        domains.insert(key, Arc::downgrade(&domain));
        Ok(domain)
    }
    pub fn create_shared_image_as<'a>(
        &self,
        actor: &Account,
        point: &str,
        image: impl Into<SharedImage<'a>>,
        name: &str,
        slots: u32,
        cache_pages: usize,
    ) -> Result<shared_store::Stats, FsError> {
        let (image, cipher) = image.into().resolve(self, actor)?;
        let image = image.as_str();
        self.block_image_path(actor, image, true)?;
        shared_store::Store::<std::fs::File>::validate_named(
            name,
            &block_store::Records::new(),
            slots,
            cache_pages,
        )
        .map_err(shared_error)?;
        let records = self.volume_block_records_as(actor, point)?;
        if vfs::Volume::load_block_records(&records, false)?
            .stats()?
            .access
            != vfs::VolumeAccess::ReadWrite
        {
            return Err(vfs::Error::ReadOnly.into());
        }
        shared_store::Store::<std::fs::File>::validate_named(name, &records, slots, cache_pages)
            .map_err(shared_error)?;
        let guard = self.namespace_guard()?;
        let image = self.resolve_host_locked(actor, image, Access::Write, false, &guard)?;
        self.block_image_path(actor, &image, true)?;
        if !matches!(
            self.resource_condition_locked(&image)?,
            super::resource_model::CreationResource::Ordinary
        ) {
            return Err(FsError::OwnershipClassMismatch);
        }
        self.create_owned_file_locked(
            actor,
            &image,
            b"",
            VirtualMode::new(0o600)?,
            super::ownership::OwnershipFault::None,
            &guard,
        )?;
        let (info, file) = self.block_image_file_locked(actor, &image, true, &guard)?;
        let file = cipher.device(file, &info)?;
        let disk = shared_store::Store::format_named(file, slots, cache_pages, name, &records)
            .map_err(shared_error)?;
        Ok(disk.stats())
    }
    fn with_shared<T>(
        &self,
        actor: &Account,
        image: SharedImage<'_>,
        cache_pages: usize,
        action: impl FnOnce(&SharedDomain, &mut PoolStore<'_>) -> Result<T, FsError>,
    ) -> Result<T, FsError> {
        let domain = self.shared_domain(actor, image, cache_pages)?;
        let guard = domain.root.namespace_guard()?;
        let mut disk = domain.store(&guard, true)?;
        validate_views(&disk)?;
        action(&domain, &mut disk)
    }
    pub fn shared_views_as<'a>(
        &self,
        actor: &Account,
        image: impl Into<SharedImage<'a>>,
        cache_pages: usize,
    ) -> Result<
        (
            block_store::Recovery,
            shared_store::Stats,
            Vec<shared_store::ViewInfo>,
        ),
        FsError,
    > {
        self.with_shared(actor, image.into(), cache_pages, |_, disk| {
            Ok((disk.recovery(), disk.stats(), disk.views()))
        })
    }
    pub fn shared_snapshot_as<'a>(
        &self,
        actor: &Account,
        image: impl Into<SharedImage<'a>>,
        source: &str,
        name: &str,
        cache_pages: usize,
    ) -> Result<shared_store::ViewInfo, FsError> {
        self.with_shared(actor, image.into(), cache_pages, |_, disk| {
            let source = disk.lookup(source).map_err(shared_error)?;
            disk.snapshot(source.id, source.revision, name)
                .map_err(shared_error)
        })
    }
    pub fn shared_overlay_as<'a>(
        &self,
        actor: &Account,
        image: impl Into<SharedImage<'a>>,
        base: &str,
        name: &str,
        cache_pages: usize,
    ) -> Result<shared_store::ViewInfo, FsError> {
        self.with_shared(actor, image.into(), cache_pages, |_, disk| {
            let base = disk.lookup(base).map_err(shared_error)?;
            disk.overlay(base.id, name).map_err(shared_error)
        })
    }
    pub fn shared_merge_as<'a>(
        &self,
        actor: &Account,
        image: impl Into<SharedImage<'a>>,
        overlay: &str,
        target: &str,
        cache_pages: usize,
    ) -> Result<shared_store::ViewInfo, FsError> {
        self.with_shared(actor, image.into(), cache_pages, |domain, disk| {
            let overlay = disk.lookup(overlay).map_err(shared_error)?;
            let target = disk.lookup(target).map_err(shared_error)?;
            domain.idle(target.id)?;
            let records = disk
                .merged_records(overlay.id, overlay.revision, target.id, target.revision)
                .map_err(shared_error)?;
            let volume = vfs::Volume::load_block_records(&records, false)?;
            if volume.stats()?.access != vfs::VolumeAccess::ReadWrite {
                return Err(vfs::Error::InvalidImage.into());
            }
            disk.commit(target.id, target.revision, &records)
                .map_err(shared_error)
        })
    }
    pub fn shared_remove_as<'a>(
        &self,
        actor: &Account,
        image: impl Into<SharedImage<'a>>,
        name: &str,
        cache_pages: usize,
    ) -> Result<(), FsError> {
        self.with_shared(actor, image.into(), cache_pages, |domain, disk| {
            let view = disk.lookup(name).map_err(shared_error)?;
            domain.idle(view.id)?;
            disk.remove(view.id, view.revision).map_err(shared_error)
        })
    }
    pub fn shared_repair_as<'a>(
        &self,
        actor: &Account,
        image: impl Into<SharedImage<'a>>,
        cache_pages: usize,
    ) -> Result<u64, FsError> {
        self.with_shared(actor, image.into(), cache_pages, |domain, disk| {
            if !domain
                .mounted
                .lock()
                .map_err(|_| vfs::Error::Busy)?
                .is_empty()
            {
                return Err(vfs::Error::Busy.into());
            }
            disk.repair().map_err(shared_error)
        })
    }
    pub fn mount_shared_view_as<'a>(
        &self,
        actor: &Account,
        image: impl Into<SharedImage<'a>>,
        name: &str,
        point: &str,
        cache_pages: usize,
    ) -> Result<block_store::Recovery, FsError> {
        let domain = self.shared_domain(actor, image.into(), cache_pages)?;
        let (volume, recovery) = {
            let guard = domain.root.namespace_guard()?;
            let disk = domain.store(&guard, false)?;
            validate_views(&disk)?;
            let view = disk.lookup(name).map_err(shared_error)?;
            let records = disk.records(view.id).map_err(shared_error)?;
            let recovery = disk.recovery();
            let frozen = view.kind == shared_store::ViewKind::Snapshot;
            let access = match (frozen, recovery == block_store::Recovery::Clean) {
                (false, true) => vfs::VolumeAccess::ReadWrite,
                (true, true) => vfs::VolumeAccess::FrozenSnapshot,
                (false, false) => vfs::VolumeAccess::RecoveryReadOnly,
                (true, false) => vfs::VolumeAccess::FrozenRecoveredReadOnly,
            };
            if !domain
                .mounted
                .lock()
                .map_err(|_| vfs::Error::Busy)?
                .insert(view.id)
            {
                return Err(vfs::Error::Busy.into());
            }
            let backend = Arc::new(SharedMount {
                domain: domain.clone(),
                view: view.id,
                revision: Mutex::new(view.revision),
            });
            (
                vfs::Volume::load_persistent_records(&records, access, backend)?,
                recovery,
            )
        };
        self.attach_volume_as(actor, point, volume)?;
        Ok(recovery)
    }
}

#[cfg(test)]
#[path = "../../tests/filesystem/shared_domain.rs"]
mod tests;
