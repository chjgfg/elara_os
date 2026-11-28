//! Authenticated portable snapshots. Imports allocate new root-bound identities
//! and a fresh data key; the original domain is never rebound or overwritten.
use super::*;
const PORTABLE: &[u8; 8] = b"ELARAXP1";
const AAD: &[u8] = b"ELARA_PORTABLE_DOMAIN_V1";

#[derive(Clone, Debug)]
pub struct DomainArchiveInfo {
    pub source_root: RootIdentity,
    pub source_domain: [u8; 16],
    pub records: usize,
}
pub struct DomainImport<'a> {
    pub archive: &'a str,
    pub archive_key: &'a str,
    pub descriptor: &'a str,
    pub arena: &'a str,
    pub key_file: &'a str,
    pub slots: u32,
}
fn encode(
    info: &DomainArchiveInfo,
    records: &block_store::Records,
    key: &[u8],
) -> Result<Zeroizing<Vec<u8>>, FsError> {
    let size = records
        .values()
        .try_fold(36usize, |n, b| n.checked_add(15 + b.len()))
        .ok_or(vfs::Error::Overflow)?;
    if size + 36 > crate::config::ROOTFS_DEFAULTS.max_transaction_bytes || records.len() > 32768 {
        return Err(FsError::IoRequestTooLarge(
            crate::config::ROOTFS_DEFAULTS.max_transaction_bytes,
        ));
    }
    let mut plain = Zeroizing::new(Vec::with_capacity(size + 16));
    plain.extend(info.source_root.0.to_le_bytes());
    plain.extend(info.source_root.1.to_le_bytes());
    plain.extend(info.source_domain);
    plain.extend((records.len() as u32).to_le_bytes());
    for ((kind, inode, page), bytes) in records {
        plain.push(*kind);
        plain.extend(inode.to_le_bytes());
        plain.extend(page.to_le_bytes());
        plain.extend((bytes.len() as u16).to_le_bytes());
        plain.extend(bytes);
    }
    let nonce = random()?;
    cipher(key)?
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(AAD),
            &mut *plain,
        )
        .map_err(|_| vfs::Error::Crypto)?;
    let mut output = Zeroizing::new(Vec::with_capacity(20 + plain.len()));
    output.extend(PORTABLE);
    output.extend(nonce);
    output.extend(&*plain);
    Ok(output)
}
fn decode(
    bytes: &mut [u8],
    key: &[u8],
) -> Result<(DomainArchiveInfo, block_store::Records), FsError> {
    if bytes.len() < 72
        || bytes.len() > crate::config::ROOTFS_DEFAULTS.max_transaction_bytes
        || &bytes[..8] != PORTABLE
    {
        return Err(vfs::Error::InvalidImage.into());
    }
    let nonce = bytes[8..20]
        .try_into()
        .map_err(|_| vfs::Error::InvalidImage)?;
    let plain = cipher(key)?
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(AAD),
            &mut bytes[20..],
        )
        .map_err(|_| vfs::Error::Crypto)?;
    let mut input = std::io::Cursor::new(plain);
    fn take<const N: usize>(input: &mut std::io::Cursor<&mut [u8]>) -> Result<[u8; N], FsError> {
        let mut b = [0; N];
        input
            .read_exact(&mut b)
            .map_err(|_| vfs::Error::InvalidImage)?;
        Ok(b)
    }
    let source_root = RootIdentity(
        u64::from_le_bytes(take(&mut input)?),
        u64::from_le_bytes(take(&mut input)?),
    );
    let source_domain = take(&mut input)?;
    let count = u32::from_le_bytes(take(&mut input)?) as usize;
    if count > 32768 {
        return Err(vfs::Error::InvalidImage.into());
    }
    let mut records = block_store::Records::new();
    let mut previous = None;
    for _ in 0..count {
        let [kind] = take(&mut input)?;
        let key = (
            kind,
            u64::from_le_bytes(take(&mut input)?),
            u32::from_le_bytes(take(&mut input)?),
        );
        let len = u16::from_le_bytes(take(&mut input)?) as usize;
        if len == 0 || len > block_store::BLOCK || previous.is_some_and(|p| p >= key) {
            return Err(vfs::Error::InvalidImage.into());
        }
        let mut b = std::vec![0;len];
        input
            .read_exact(&mut b)
            .map_err(|_| vfs::Error::InvalidImage)?;
        records.insert(key, b);
        previous = Some(key);
    }
    if input.position() as usize != input.get_ref().len() {
        return Err(vfs::Error::InvalidImage.into());
    }
    Ok((
        DomainArchiveInfo {
            source_root,
            source_domain,
            records: count,
        },
        records,
    ))
}
impl DataRoot {
    pub fn export_secure_domain_as(
        &self,
        actor: &Account,
        descriptor: &str,
        archive_key: &str,
        output: &str,
    ) -> Result<DomainArchiveInfo, FsError> {
        self.block_image_path(actor, output, true)?;
        let key = self.image_key_as(actor, archive_key)?;
        let domain = self.open_secure_domain_as(actor, descriptor, None)?;
        let records = {
            let guard = domain.root.namespace_guard()?;
            domain.disk(&guard)?.portable_wire().map_err(store_error)?
        };
        let info = DomainArchiveInfo {
            source_root: domain.root_identity(),
            source_domain: domain.id(),
            records: records.len(),
        };
        let bytes = encode(&info, &records, &key)?;
        self.create_owned_file(actor, output, &bytes, VirtualMode::new(0o600)?)?;
        Ok(info)
    }
    pub fn import_secure_domain_as(
        &self,
        actor: &Account,
        options: DomainImport<'_>,
    ) -> Result<DomainArchiveInfo, FsError> {
        let key = self.image_key_as(actor, options.archive_key)?;
        let mut bytes = {
            let guard = self.namespace_guard()?;
            let (_, file) = self.block_image_file_locked(actor, options.archive, false, &guard)?;
            let mut b = Zeroizing::new(Vec::new());
            file.take(crate::config::ROOTFS_DEFAULTS.max_transaction_bytes as u64 + 1)
                .read_to_end(&mut b)?;
            b
        };
        let (info, records) = decode(&mut bytes, &key)?;
        domain_store::Store::<std::fs::File>::validate_portable(&records, options.slots)
            .map_err(store_error)?;
        let install = || -> Result<(), FsError> {
            self.create_secure_domain_as(
                actor,
                options.descriptor,
                options.arena,
                options.key_file,
                options.slots,
            )?;
            let domain = self.open_secure_domain_as(actor, options.descriptor, None)?;
            let guard = domain.root.namespace_guard()?;
            domain
                .disk(&guard)?
                .install_portable(&records)
                .map_err(store_error)?;
            Ok(())
        };
        install().map_err(|error| FsError::DomainImportIncomplete {
            descriptor: options.descriptor.to_owned(),
            arena: options.arena.to_owned(),
            error: Box::new(error),
        })?;
        Ok(info)
    }
}
