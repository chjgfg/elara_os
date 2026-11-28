//! Explicit key envelopes and root-scoped encrypted arenas; no ambient IO.
use super::{
    vfs::{self, block_store, domain_store},
    *,
};
use crate::users::Account;
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    sync::{Arc, Mutex, MutexGuard, Weak},
};
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"ELARAKR1";
mod portable;
pub use portable::{DomainArchiveInfo, DomainImport};
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootIdentity(pub u64, pub u64);
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    root: RootIdentity,
    domain: [u8; 16],
    arena: String,
    object: u64,
    generation: u64,
    descriptor: u64,
    key_file: String,
    epoch: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    header: Header,
    nonce: [u8; 12],
    wrapped: Vec<u8>,
}
#[derive(Clone, Debug)]
pub struct DomainRegistration {
    pub descriptor: String,
    pub arena: String,
    pub domain: [u8; 16],
    pub key_file: String,
    pub epoch: u64,
}
#[derive(Default)]
pub(super) struct Registry(pub Mutex<BTreeMap<(ObjectId, u64), Weak<SecureDomain>>>);
pub struct SecureDomain {
    root: Arc<DataRoot>,
    info: OwnedFileInfo,
    file: std::fs::File,
    secret: Zeroizing<Vec<u8>>,
    header: Header,
    lease: super::host_locks::OpenLease,
    mounted: Mutex<BTreeSet<u64>>,
}
type Disk<'a> =
    domain_store::Store<vfs::sealed::SealedDevice<super::accounting::Metered<'a, std::fs::File>>>;
pub(super) fn store_error(e: domain_store::Error) -> FsError {
    match e {
        domain_store::Error::Storage(block_store::Error::Authentication) => {
            vfs::Error::Crypto.into()
        }
        e => FsError::SharedStore(Box::new(e)),
    }
}
pub(super) fn vfs_error(e: FsError) -> vfs::Error {
    match e {
        FsError::Vfs(e) => e,
        FsError::SharedStore(e) => match *e {
            domain_store::Error::ReadOnly => vfs::Error::ReadOnly,
            domain_store::Error::NotFound => vfs::Error::NotFound,
            domain_store::Error::Stale { .. } => vfs::Error::StaleRevision,
            domain_store::Error::Storage(block_store::Error::NoSpace) => vfs::Error::NoSpace,
            _ => vfs::Error::InvalidImage,
        },
        _ => vfs::Error::Busy,
    }
}
fn random<const N: usize>() -> Result<[u8; N], FsError> {
    let mut b = [0; N];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| vfs::Error::Crypto)?;
    Ok(b)
}
pub(super) fn request_id() -> Result<[u8; 16], vfs::Error> {
    random().map_err(vfs_error)
}
fn cipher(key: &[u8]) -> Result<aead::LessSafeKey, FsError> {
    Ok(aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::CHACHA20_POLY1305, key).map_err(|_| vfs::Error::Crypto)?,
    ))
}
fn wrap(header: Header, key: &[u8], secret: &[u8]) -> Result<Vec<u8>, FsError> {
    let nonce = random()?;
    let aad = serde_json::to_vec(&header).map_err(|_| vfs::Error::InvalidImage)?;
    let mut wrapped = Zeroizing::new(secret.to_vec());
    cipher(key)?
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(&aad),
            &mut *wrapped,
        )
        .map_err(|_| vfs::Error::Crypto)?;
    let mut bytes = MAGIC.to_vec();
    bytes.extend(
        serde_json::to_vec(&Envelope {
            header,
            nonce,
            wrapped: wrapped.to_vec(),
        })
        .map_err(|_| vfs::Error::InvalidImage)?,
    );
    Ok(bytes)
}
fn decode(bytes: &[u8]) -> Result<Envelope, FsError> {
    if bytes.len() > 16384 || !bytes.starts_with(MAGIC) {
        return Err(vfs::Error::InvalidImage.into());
    }
    let e: Envelope =
        serde_json::from_slice(&bytes[MAGIC.len()..]).map_err(|_| vfs::Error::InvalidImage)?;
    if e.header.epoch == 0
        || e.wrapped.len() != 48
        || serde_json::to_vec(&e).map_err(|_| vfs::Error::InvalidImage)? != bytes[MAGIC.len()..]
    {
        return Err(vfs::Error::InvalidImage.into());
    }
    Ok(e)
}
fn unwrap(e: &Envelope, key: &[u8]) -> Result<Zeroizing<Vec<u8>>, FsError> {
    let aad = serde_json::to_vec(&e.header).map_err(|_| vfs::Error::InvalidImage)?;
    let mut b = Zeroizing::new(e.wrapped.clone());
    let n = cipher(key)?
        .open_in_place(
            aead::Nonce::assume_unique_for_key(e.nonce),
            aead::Aad::from(&aad),
            &mut b,
        )
        .map_err(|_| vfs::Error::Crypto)?
        .len();
    b.truncate(n);
    if n != 32 {
        return Err(vfs::Error::Crypto.into());
    }
    Ok(b)
}
fn device<D: block_store::Device>(
    file: D,
    secret: Zeroizing<Vec<u8>>,
    header: &Header,
) -> Result<vfs::sealed::SealedDevice<D>, FsError> {
    let mut bytes = b"ELARA_DOMAIN_DEVICE_V1".to_vec();
    bytes.extend(header.root.0.to_le_bytes());
    bytes.extend(header.root.1.to_le_bytes());
    bytes.extend(header.domain);
    let domain = crate::sha256::sha256(&bytes)[..16]
        .try_into()
        .expect("domain length");
    let mut image = [0; 16];
    image[..8].copy_from_slice(&header.object.to_le_bytes());
    image[8..].copy_from_slice(&header.generation.to_le_bytes());
    vfs::sealed::SealedDevice::new(file, secret, domain, image).map_err(super::block_images::error)
}
fn validate_records(records: &block_store::Records) -> Result<(), FsError> {
    if vfs::Volume::load_block_records(records, false)?
        .stats()?
        .access
        != vfs::VolumeAccess::ReadWrite
    {
        return Err(vfs::Error::InvalidImage.into());
    }
    Ok(())
}
impl DataRoot {
    pub fn root_identity(&self) -> Result<RootIdentity, FsError> {
        let (a, b) = super::accounting_inventory::identity(&self.dir.try_clone()?.into_std_file())?;
        Ok(RootIdentity(a, b))
    }
    pub fn create_secure_domain_as(
        &self,
        actor: &Account,
        descriptor: &str,
        arena: &str,
        key_file: &str,
        slots: u32,
    ) -> Result<(), FsError> {
        for path in [descriptor, arena, key_file] {
            self.block_image_path(actor, path, true)?;
        }
        let paths = [descriptor, arena, key_file].map(super::ownership_model::key);
        let paths: Vec<_> = paths.into_iter().collect::<Result<_, _>>()?;
        if paths.iter().collect::<BTreeSet<_>>().len() != 3 || !(32..=65536).contains(&slots) {
            return Err(FsError::InvalidPath);
        }
        let key = self.image_key_as(actor, key_file)?;
        let guard = self.namespace_guard()?;
        for path in [descriptor, arena] {
            let resolved = self.resolve_host_locked(
                actor,
                path,
                crate::permissions::Access::Write,
                false,
                &guard,
            )?;
            if !std::matches!(
                self.resource_condition_locked(&resolved)?,
                super::resource_model::CreationResource::Ordinary
            ) {
                return Err(FsError::OwnershipClassMismatch);
            }
            match self
                .dir
                .symlink_metadata(super::backend::virtual_relative(&resolved)?)
            {
                Ok(_) => return Err(FsError::AlreadyExists),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        for path in [descriptor, arena] {
            self.create_owned_file_locked(
                actor,
                path,
                b"",
                VirtualMode::new(0o600)?,
                super::ownership::OwnershipFault::None,
                &guard,
            )?;
        }
        let (d, _) = self.block_image_file_locked(actor, descriptor, true, &guard)?;
        let (info, file) = self.block_image_file_locked(actor, arena, true, &guard)?;
        let header = Header {
            root: self.root_identity()?,
            domain: random()?,
            arena: paths[1].clone(),
            object: info.id.value(),
            generation: info.storage_generation,
            descriptor: d.id.value(),
            key_file: paths[2].clone(),
            epoch: 1,
        };
        let secret = vfs::sealed::new_key()?;
        let encoded = wrap(header.clone(), &key, secret.as_ref())?;
        let disk = domain_store::Store::format(
            device(file, Zeroizing::new(secret.to_vec()), &header)?,
            slots,
            2,
        )
        .map_err(store_error)?;
        drop(disk);
        self.replace_owned_file_guarded(
            actor,
            descriptor,
            &encoded,
            super::ownership::OwnershipFault::None,
            guard,
        )?;
        Ok(())
    }
    pub fn open_secure_domain_as(
        &self,
        actor: &Account,
        descriptor: &str,
        key_override: Option<&str>,
    ) -> Result<Arc<SecureDomain>, FsError> {
        self.block_image_path(actor, descriptor, false)?;
        let bytes = self.read_file_as(actor, descriptor, 16384)?;
        let envelope = decode(&bytes)?;
        if envelope.header.root != self.root_identity()? {
            return Err(vfs::Error::Crypto.into());
        }
        let key = self.image_key_as(actor, key_override.unwrap_or(&envelope.header.key_file))?;
        let secret = unwrap(&envelope, &key)?;
        let guard = self.namespace_guard()?;
        let (desc, mut f) = self.block_image_file_locked(actor, descriptor, false, &guard)?;
        let mut current = Vec::new();
        f.by_ref().take(16385).read_to_end(&mut current)?;
        if current != bytes || desc.id.value() != envelope.header.descriptor {
            return Err(vfs::Error::Crypto.into());
        }
        drop(f);
        let (info, file) =
            self.block_image_file_locked(actor, &envelope.header.arena, false, &guard)?;
        if info.id.value() != envelope.header.object
            || info.storage_generation != envelope.header.generation
        {
            return Err(vfs::Error::Crypto.into());
        }
        let disk = domain_store::Store::open(device(file, secret.clone(), &envelope.header)?, 2)
            .map_err(store_error)?;
        for pool in disk.stats().pools {
            validate_records(&disk.records(pool.id).map_err(store_error)?)?;
        }
        drop(disk);
        let mut registry = self.secure_domains.0.lock().map_err(|_| vfs::Error::Busy)?;
        registry.retain(|_, d| d.strong_count() > 0);
        if let Some(domain) = registry
            .get(&(info.id, info.storage_generation))
            .and_then(Weak::upgrade)
        {
            return Ok(domain);
        }
        self.check_host_io_locked(&info, None, true, &guard)?;
        let (_, file) =
            self.block_image_file_locked(actor, &envelope.header.arena, true, &guard)?;
        drop(file);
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
        let mut detached = self.clone_file_domain()?;
        detached.vfs = Arc::new(vfs::Registry::default());
        detached.network_services = Default::default();
        let root = Arc::new(detached);
        let domain = Arc::new(SecureDomain {
            root: root.clone(),
            info: info.clone(),
            file,
            secret,
            header: envelope.header,
            lease: super::host_locks::OpenLease {
                root,
                id,
                file: Some(token),
            },
            mounted: Mutex::new(BTreeSet::new()),
        });
        registry.insert((info.id, info.storage_generation), Arc::downgrade(&domain));
        Ok(domain)
    }
    pub fn rotate_secure_domain_key_as(
        &self,
        actor: &Account,
        descriptor: &str,
        new_key_file: &str,
    ) -> Result<OwnedCommit, FsError> {
        let expected = self.read_file_as(actor, descriptor, 16384)?;
        let previous = decode(&expected)?;
        let previous_key = self.image_key_as(actor, &previous.header.key_file)?;
        let previous_secret = unwrap(&previous, &previous_key)?;
        let domain = self.open_secure_domain_as(actor, descriptor, None)?;
        let key = self.image_key_as(actor, new_key_file)?;
        let guard = self.namespace_guard()?;
        let (info, mut file) = self.block_image_file_locked(actor, descriptor, true, &guard)?;
        let mut bytes = Vec::new();
        file.by_ref().take(16385).read_to_end(&mut bytes)?;
        drop(file);
        let envelope = decode(&bytes)?;
        if bytes != expected
            || info.id.value() != domain.header.descriptor
            || envelope.header.domain != domain.header.domain
            || envelope.header.root != domain.header.root
            || envelope.header.object != domain.header.object
            || envelope.header.generation != domain.header.generation
            || envelope.header.arena != domain.header.arena
        {
            return Err(vfs::Error::Crypto.into());
        }
        let mut header = envelope.header;
        header.epoch = header.epoch.checked_add(1).ok_or(vfs::Error::Overflow)?;
        header.key_file = super::ownership_model::key(new_key_file)?;
        if header.key_file == super::ownership_model::key(descriptor)?
            || header.key_file == header.arena
        {
            return Err(FsError::InvalidPath);
        }
        let bytes = wrap(header, &key, &previous_secret)?;
        self.replace_owned_file_guarded(
            actor,
            descriptor,
            &bytes,
            super::ownership::OwnershipFault::None,
            guard,
        )
    }
    pub fn secure_domains_as(&self, actor: &Account) -> Result<Vec<DomainRegistration>, FsError> {
        if !actor.is_admin() {
            return Err(FsError::OwnershipDenied);
        }
        let paths: Vec<_> = {
            let _guard = self.namespace_guard()?;
            match self.existing_owner_store()? {
                None => Vec::new(),
                Some(s) => {
                    let catalog = self.load_owner_catalog(&s)?;
                    catalog
                        .entries
                        .keys()
                        .filter(|p| {
                            catalog.entries.get(p).is_some_and(|i| {
                                i.storage_class == OwnedStorageClass::UserData
                                    && i.delete_condition == DeleteCondition::OwnerRequest
                            })
                        })
                        .cloned()
                        .collect()
                }
            }
        };
        let mut out = Vec::new();
        for path in paths {
            self.block_image_path(actor, &path, false)?;
            let guard = self.namespace_guard()?;
            let (info, mut file) = self.block_image_file_locked(actor, &path, false, &guard)?;
            let mut bytes = Vec::new();
            file.by_ref().take(16385).read_to_end(&mut bytes)?;
            if !bytes.starts_with(MAGIC) {
                continue;
            }
            let e = decode(&bytes)?;
            if e.header.root != self.root_identity()? || e.header.descriptor != info.id.value() {
                return Err(vfs::Error::Crypto.into());
            }
            drop(file);
            drop(guard);
            // Discovery authenticates the envelope and arena, not just its magic.
            let authenticated = self.open_secure_domain_as(actor, &path, None)?;
            drop(authenticated);
            out.push(DomainRegistration {
                descriptor: path,
                arena: e.header.arena,
                domain: e.header.domain,
                key_file: e.header.key_file,
                epoch: e.header.epoch,
            });
        }
        Ok(out)
    }
    pub fn mount_domain_pool_as(
        &self,
        actor: &Account,
        domain: &Arc<SecureDomain>,
        pool: &str,
        point: &str,
    ) -> Result<(), FsError> {
        if domain.header.root != self.root_identity()? {
            return Err(vfs::Error::CrossDevice.into());
        }
        self.attach_volume_as(actor, point, domain.mount(pool)?)
    }
    pub fn create_domain_pool_as(
        &self,
        actor: &Account,
        domain: &SecureDomain,
        pool: &str,
        point: &str,
    ) -> Result<domain_store::PoolInfo, FsError> {
        if domain.header.root != self.root_identity()? {
            return Err(vfs::Error::CrossDevice.into());
        }
        domain.create_pool(pool, &self.volume_block_records_as(actor, point)?, false)
    }
}
impl SecureDomain {
    fn disk<'a>(
        &'a self,
        guard: &super::transaction::NamespaceGuard<'_>,
    ) -> Result<Disk<'a>, FsError> {
        self.root
            .check_host_io_locked(&self.info, Some(self.lease.id), true, guard)?;
        domain_store::Store::open(
            device(
                self.root.block_io.meter(self.file.try_clone()?),
                self.secret.clone(),
                &self.header,
            )?,
            2,
        )
        .map_err(store_error)
    }
    pub fn root_identity(&self) -> RootIdentity {
        self.header.root
    }
    pub fn id(&self) -> [u8; 16] {
        self.header.domain
    }
    pub fn stats(&self) -> Result<domain_store::Stats, FsError> {
        let guard = self.root.namespace_guard()?;
        Ok(self.disk(&guard)?.stats())
    }
    pub fn create_pool(
        &self,
        name: &str,
        records: &block_store::Records,
        frozen: bool,
    ) -> Result<domain_store::PoolInfo, FsError> {
        validate_records(records)?;
        let guard = self.root.namespace_guard()?;
        self.disk(&guard)?
            .create(name, records, frozen)
            .map_err(store_error)
    }
    pub fn snapshot(
        &self,
        source: &str,
        name: &str,
        frozen: bool,
    ) -> Result<domain_store::PoolInfo, FsError> {
        let guard = self.root.namespace_guard()?;
        let mut disk = self.disk(&guard)?;
        let info = disk.lookup(source).map_err(store_error)?;
        let records = disk.records(info.id).map_err(store_error)?;
        disk.create(name, &records, frozen).map_err(store_error)
    }
    pub fn read_pool(
        &self,
        id: u64,
    ) -> Result<(domain_store::PoolInfo, block_store::Records), FsError> {
        let (info, records, _) = self.pool_snapshot(id)?;
        Ok((info, records))
    }
    pub(super) fn pool_snapshot(
        &self,
        id: u64,
    ) -> Result<(domain_store::PoolInfo, block_store::Records, bool), FsError> {
        let guard = self.root.namespace_guard()?;
        let disk = self.disk(&guard)?;
        Ok((
            disk.info(id).map_err(store_error)?,
            disk.records(id).map_err(store_error)?,
            disk.recovery() == block_store::Recovery::Clean,
        ))
    }
    pub fn commit_pool(
        &self,
        id: u64,
        revision: u64,
        request: [u8; 16],
        records: &block_store::Records,
    ) -> Result<domain_store::PoolInfo, FsError> {
        validate_records(records)?;
        let guard = self.root.namespace_guard()?;
        self.disk(&guard)?
            .commit(id, revision, request, records)
            .map_err(store_error)
    }
    pub fn remove_pool(&self, name: &str) -> Result<(), FsError> {
        let guard = self.root.namespace_guard()?;
        let mut disk = self.disk(&guard)?;
        let info = disk.lookup(name).map_err(store_error)?;
        if self
            .mounted
            .lock()
            .map_err(|_| vfs::Error::Busy)?
            .contains(&info.id)
        {
            return Err(vfs::Error::Busy.into());
        }
        disk.remove(info.id).map_err(store_error)
    }
    pub fn repair(&self) -> Result<u64, FsError> {
        let guard = self.root.namespace_guard()?;
        if !self
            .mounted
            .lock()
            .map_err(|_| vfs::Error::Busy)?
            .is_empty()
        {
            return Err(vfs::Error::Busy.into());
        }
        self.disk(&guard)?.repair().map_err(store_error)
    }
    pub fn mount(self: &Arc<Self>, name: &str) -> Result<Arc<vfs::Volume>, FsError> {
        self.mount_with_info(name).map(|(_, volume)| volume)
    }
    pub(super) fn mount_with_info(
        self: &Arc<Self>,
        name: &str,
    ) -> Result<(domain_store::PoolInfo, Arc<vfs::Volume>), FsError> {
        let guard = self.root.namespace_guard()?;
        let disk = self.disk(&guard)?;
        let info = disk.lookup(name).map_err(store_error)?;
        let records = disk.records(info.id).map_err(store_error)?;
        let clean = disk.recovery() == block_store::Recovery::Clean;
        let access = match (info.frozen, clean) {
            (false, true) => vfs::VolumeAccess::ReadWrite,
            (true, true) => vfs::VolumeAccess::FrozenSnapshot,
            (false, false) => vfs::VolumeAccess::RecoveryReadOnly,
            (true, false) => vfs::VolumeAccess::FrozenRecoveredReadOnly,
        };
        if !self
            .mounted
            .lock()
            .map_err(|_| vfs::Error::Busy)?
            .insert(info.id)
        {
            return Err(vfs::Error::Busy.into());
        }
        let mount = Arc::new(Mount {
            domain: self.clone(),
            id: info.id,
            revision: Mutex::new(info.revision),
        });
        Ok((
            info,
            vfs::Volume::load_persistent_records(&records, access, mount)?,
        ))
    }
}
struct Mount {
    domain: Arc<SecureDomain>,
    id: u64,
    revision: Mutex<u64>,
}
impl Drop for Mount {
    fn drop(&mut self) {
        if let Ok(mut m) = self.domain.mounted.lock() {
            m.remove(&self.id);
        }
    }
}
struct Publication<'a> {
    mount: &'a Mount,
    guard: super::transaction::NamespaceGuard<'a>,
    revision: MutexGuard<'a, u64>,
}
impl vfs::persistence::Persistence for Mount {
    fn begin(&self) -> Result<Box<dyn vfs::persistence::Publication + '_>, vfs::Error> {
        let guard = self.domain.root.namespace_guard().map_err(vfs_error)?;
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
            .disk(&self.guard)
            .map_err(|e| CommitFailure::Refused(vfs_error(e)))?;
        let request = request_id().map_err(CommitFailure::Refused)?;
        match disk.commit(self.mount.id, *self.revision, request, records) {
            Ok(info) => {
                *self.revision = info.revision;
                Ok(())
            }
            Err(e) => {
                if disk.recovery() != block_store::Recovery::Clean {
                    Err(CommitFailure::Unconfirmed)
                } else {
                    Err(CommitFailure::Refused(vfs_error(store_error(e))))
                }
            }
        }
    }
}
