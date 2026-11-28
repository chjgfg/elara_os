//! Authenticated checkpoints and transparent fixed-size block-device encryption.
//! Keys are 256 random bits, not passwords; the caller owns their lifecycle.
use super::{Error, Loaded, Volume};
use crate::filesystem::Credentials;
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use std::io::Read;
use std::vec;
use zeroize::Zeroizing;
const MAGIC: &[u8; 8] = b"ELARASE1";
const PREFIX: usize = 20;
const MAX: usize = 1024 * 1024;
const BLOCK_MAGIC: &[u8; 8] = b"ELARABD1";
const BLOCK_NONCE: usize = 12;
const BLOCK_TAG: usize = 16;
const BLOCK_PHYSICAL: usize = super::block_store::BLOCK * 2;
/// One full logical 4 KiB block is sealed into 4124 bytes, padded to an 8 KiB slot.
pub const SEALED_BLOCK_PLAINTEXT: usize = super::block_store::BLOCK;
const SEALED_BLOCK_ENCODED: usize = SEALED_BLOCK_PLAINTEXT + BLOCK_NONCE + BLOCK_TAG;
pub fn new_key() -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut key = Zeroizing::new([0; 32]);
    SystemRandom::new()
        .fill(key.as_mut())
        .map_err(|_| Error::Crypto)?;
    Ok(key)
}
fn key(bytes: &[u8]) -> Result<aead::LessSafeKey, Error> {
    Ok(aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::CHACHA20_POLY1305, bytes).map_err(|_| Error::Crypto)?,
    ))
}
fn block_aad(domain_id: &[u8; 16], image_id: &[u8; 16], block_index: u64) -> [u8; 48] {
    let mut aad = [0; 48];
    aad[..8].copy_from_slice(BLOCK_MAGIC);
    aad[8..24].copy_from_slice(domain_id);
    aad[24..40].copy_from_slice(image_id);
    aad[40..].copy_from_slice(&block_index.to_le_bytes());
    aad
}
/// Encrypt one full logical block; the encoded bytes occupy a two-block physical slot.
/// The caller must retain the key and provide stable domain/image identities.
pub fn seal_block(
    secret: &[u8],
    domain_id: &[u8; 16],
    image_id: &[u8; 16],
    block_index: u64,
    plaintext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if plaintext.len() != SEALED_BLOCK_PLAINTEXT {
        return Err(Error::Crypto);
    }
    let cipher = key(secret)?;
    let mut nonce = [0; BLOCK_NONCE];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| Error::Crypto)?;
    let mut ciphertext = Zeroizing::new(plaintext.to_vec());
    let tag = cipher
        .seal_in_place_separate_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(block_aad(domain_id, image_id, block_index)),
            ciphertext.as_mut_slice(),
        )
        .map_err(|_| Error::Crypto)?;
    let mut block = Zeroizing::new(Vec::with_capacity(SEALED_BLOCK_ENCODED));
    block.extend_from_slice(&nonce);
    block.extend_from_slice(&ciphertext);
    block.extend_from_slice(tag.as_ref());
    if block.len() != SEALED_BLOCK_ENCODED {
        return Err(Error::Crypto);
    }
    Ok(block)
}
/// Authenticate and decrypt one fixed-size physical block.
pub fn open_block(
    secret: &[u8],
    domain_id: &[u8; 16],
    image_id: &[u8; 16],
    block_index: u64,
    block: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if block.len() != SEALED_BLOCK_ENCODED {
        return Err(Error::Crypto);
    }
    let nonce: [u8; BLOCK_NONCE] = block[..BLOCK_NONCE].try_into().map_err(|_| Error::Crypto)?;
    let cipher = key(secret)?;
    let mut plaintext = Zeroizing::new(block[BLOCK_NONCE..].to_vec());
    let plaintext_len = cipher
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(block_aad(domain_id, image_id, block_index)),
            &mut plaintext,
        )
        .map_err(|_| Error::Crypto)?
        .len();
    plaintext.truncate(plaintext_len);
    if plaintext.len() != SEALED_BLOCK_PLAINTEXT {
        return Err(Error::Crypto);
    }
    Ok(plaintext)
}
#[derive(Debug)]
struct AuthenticationFailure;
impl std::fmt::Display for AuthenticationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("sealed block authentication failed")
    }
}
impl std::error::Error for AuthenticationFailure {}
fn authentication_error() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, AuthenticationFailure)
}
/// Presents a two-slot-per-page authenticated image as a logical block device.
pub struct SealedDevice<D> {
    inner: D,
    secret: Zeroizing<Vec<u8>>,
    domain_id: [u8; 16],
    image_id: [u8; 16],
    cursor: u64,
    logical_len: u64,
}
impl<D: super::block_store::Device> SealedDevice<D> {
    pub fn new(
        mut inner: D,
        secret: Zeroizing<Vec<u8>>,
        domain_id: [u8; 16],
        image_id: [u8; 16],
    ) -> Result<Self, super::block_store::Error> {
        key(&secret).map_err(|_| super::block_store::Error::Authentication)?;
        let physical_len = inner.seek(std::io::SeekFrom::End(0))?;
        if !physical_len.is_multiple_of(BLOCK_PHYSICAL as u64) {
            return Err(super::block_store::Error::Invalid);
        }
        Ok(Self {
            inner,
            secret,
            domain_id,
            image_id,
            cursor: 0,
            logical_len: physical_len / 2,
        })
    }
    fn read_page(&mut self, index: u64) -> std::io::Result<Zeroizing<Vec<u8>>> {
        let offset = index
            .checked_mul(BLOCK_PHYSICAL as u64)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        self.inner.seek(std::io::SeekFrom::Start(offset))?;
        let mut encoded = Zeroizing::new(vec![0; BLOCK_PHYSICAL]);
        if let Err(error) = self.inner.read_exact(&mut encoded) {
            return Err(if error.kind() == std::io::ErrorKind::UnexpectedEof {
                authentication_error()
            } else {
                error
            });
        }
        if encoded.iter().all(|byte| *byte == 0) {
            return Ok(Zeroizing::new(vec![0; SEALED_BLOCK_PLAINTEXT]));
        }
        if encoded[SEALED_BLOCK_ENCODED..]
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(authentication_error());
        }
        open_block(
            &self.secret,
            &self.domain_id,
            &self.image_id,
            index,
            &encoded[..SEALED_BLOCK_ENCODED],
        )
        .map_err(|_| authentication_error())
    }
    fn write_page(&mut self, index: u64, plaintext: &[u8]) -> std::io::Result<()> {
        let offset = index
            .checked_mul(BLOCK_PHYSICAL as u64)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        let sealed = seal_block(
            &self.secret,
            &self.domain_id,
            &self.image_id,
            index,
            plaintext,
        )
        .map_err(|_| std::io::Error::other("sealed block encryption failed"))?;
        let mut physical = vec![0; BLOCK_PHYSICAL];
        physical[..sealed.len()].copy_from_slice(&sealed);
        self.inner.seek(std::io::SeekFrom::Start(offset))?;
        self.inner.write_all(&physical)
    }
}
impl<D: super::block_store::Device> Read for SealedDevice<D> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if output.is_empty() || self.cursor >= self.logical_len {
            return Ok(0);
        }
        let mut copied = 0;
        while copied < output.len() && self.cursor < self.logical_len {
            let index = self.cursor / super::block_store::BLOCK as u64;
            let within = (self.cursor % super::block_store::BLOCK as u64) as usize;
            let page = match self.read_page(index) {
                Ok(page) => page,
                Err(_error) if copied != 0 => return Ok(copied),
                Err(error) => return Err(error),
            };
            let count = (SEALED_BLOCK_PLAINTEXT - within)
                .min(output.len() - copied)
                .min((self.logical_len - self.cursor) as usize);
            output[copied..copied + count].copy_from_slice(&page[within..within + count]);
            self.cursor += count as u64;
            copied += count;
        }
        Ok(copied)
    }
}
impl<D: super::block_store::Device> std::io::Write for SealedDevice<D> {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        let mut written = 0;
        while written < input.len() && self.cursor < self.logical_len {
            let index = self.cursor / super::block_store::BLOCK as u64;
            let within = (self.cursor % super::block_store::BLOCK as u64) as usize;
            let count = (SEALED_BLOCK_PLAINTEXT - within)
                .min(input.len() - written)
                .min((self.logical_len - self.cursor) as usize);
            let result = (|| {
                let mut page = if within == 0 && count == SEALED_BLOCK_PLAINTEXT {
                    Zeroizing::new(vec![0; SEALED_BLOCK_PLAINTEXT])
                } else {
                    self.read_page(index)?
                };
                page[within..within + count].copy_from_slice(&input[written..written + count]);
                self.write_page(index, &page)
            })();
            if let Err(error) = result {
                return if written == 0 {
                    Err(error)
                } else {
                    Ok(written)
                };
            }
            self.cursor += count as u64;
            written += count;
        }
        Ok(written)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
impl<D: super::block_store::Device> std::io::Seek for SealedDevice<D> {
    fn seek(&mut self, position: std::io::SeekFrom) -> std::io::Result<u64> {
        let base = match position {
            std::io::SeekFrom::Start(offset) => {
                self.cursor = offset;
                return Ok(offset);
            }
            std::io::SeekFrom::Current(_) => i128::from(self.cursor),
            std::io::SeekFrom::End(_) => i128::from(self.logical_len),
        };
        let delta = match position {
            std::io::SeekFrom::Current(delta) | std::io::SeekFrom::End(delta) => i128::from(delta),
            std::io::SeekFrom::Start(_) => unreachable!(),
        };
        let next = base
            .checked_add(delta)
            .filter(|offset| *offset >= 0 && *offset <= i128::from(u64::MAX))
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        self.cursor = next as u64;
        Ok(self.cursor)
    }
}
impl<D: super::block_store::Device> super::block_store::Device for SealedDevice<D> {
    fn sync(&mut self) -> std::io::Result<()> {
        self.inner.sync()
    }
    fn resize(&mut self, bytes: u64) -> std::io::Result<()> {
        if !bytes.is_multiple_of(super::block_store::BLOCK as u64) {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
        }
        let physical = bytes
            .checked_mul(2)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        self.inner.resize(physical)?;
        self.logical_len = bytes;
        Ok(())
    }
    fn is_authentication_failure(&self, error: &std::io::Error) -> bool {
        error
            .get_ref()
            .is_some_and(|source| source.is::<AuthenticationFailure>())
    }
}
impl Volume {
    pub fn sealed_image(
        &self,
        actor: &Credentials,
        secret: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let cipher = key(secret)?;
        let (image, _) = self.image(actor)?;
        let mut payload = Zeroizing::new(image);
        if payload.len() > MAX - PREFIX - aead::CHACHA20_POLY1305.tag_len() {
            return Err(Error::Quota);
        }
        let mut nonce = [0; 12];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Error::Crypto)?;
        cipher
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(MAGIC.as_slice()),
                &mut *payload,
            )
            .map_err(|_| Error::Crypto)?;
        let mut output = Zeroizing::new(Vec::with_capacity(PREFIX + payload.len()));
        output.extend_from_slice(MAGIC);
        output.extend_from_slice(&nonce);
        output.extend_from_slice(&payload);
        Ok(output)
    }
    pub fn load_sealed_image(bytes: &[u8], secret: &[u8]) -> Result<Loaded, Error> {
        if bytes.len() > MAX
            || bytes.len() < PREFIX + aead::CHACHA20_POLY1305.tag_len()
            || &bytes[..8] != MAGIC
        {
            return Err(Error::Crypto);
        }
        let cipher = key(secret)?;
        let nonce: [u8; 12] = bytes[8..PREFIX].try_into().map_err(|_| Error::Crypto)?;
        let mut plaintext = Zeroizing::new(bytes[PREFIX..].to_vec());
        let decoded = cipher
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(MAGIC.as_slice()),
                &mut plaintext,
            )
            .map_err(|_| Error::Crypto)?;
        Self::load_image(decoded)
    }
}
#[cfg(test)]
mod block_tests {
    use super::super::block_store::{self, Device, Records, Recovery, Store, BLOCK};
    use super::{
        open_block, seal_block, Error, SealedDevice, SEALED_BLOCK_ENCODED, SEALED_BLOCK_PLAINTEXT,
    };
    use std::cell::RefCell;
    use std::io::{self, Read, Seek, SeekFrom, Write};
    use std::rc::Rc;
    use std::{matches, vec};
    use zeroize::Zeroizing;

    #[derive(Clone, Default)]
    struct MemoryDevice {
        bytes: Rc<RefCell<Vec<u8>>>,
        cursor: u64,
    }
    impl Read for MemoryDevice {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            let start = usize::try_from(self.cursor)
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            let bytes = self.bytes.borrow();
            if start >= bytes.len() {
                return Ok(0);
            }
            let count = output.len().min(bytes.len() - start);
            output[..count].copy_from_slice(&bytes[start..start + count]);
            self.cursor += count as u64;
            Ok(count)
        }
    }
    impl Write for MemoryDevice {
        fn write(&mut self, input: &[u8]) -> io::Result<usize> {
            let start = usize::try_from(self.cursor)
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            let end = start
                .checked_add(input.len())
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
            let mut bytes = self.bytes.borrow_mut();
            if end > bytes.len() {
                bytes.resize(end, 0);
            }
            bytes[start..end].copy_from_slice(input);
            self.cursor = end as u64;
            Ok(input.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Seek for MemoryDevice {
        fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
            let base = match position {
                SeekFrom::Start(offset) => {
                    self.cursor = offset;
                    return Ok(offset);
                }
                SeekFrom::Current(_) => i128::from(self.cursor),
                SeekFrom::End(_) => i128::from(self.bytes.borrow().len() as u64),
            };
            let delta = match position {
                SeekFrom::Current(delta) | SeekFrom::End(delta) => i128::from(delta),
                SeekFrom::Start(_) => unreachable!(),
            };
            let next = base
                .checked_add(delta)
                .filter(|offset| *offset >= 0 && *offset <= i128::from(u64::MAX))
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
            self.cursor = next as u64;
            Ok(self.cursor)
        }
    }
    impl Device for MemoryDevice {
        fn sync(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn resize(&mut self, bytes: u64) -> io::Result<()> {
            let length =
                usize::try_from(bytes).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            self.bytes.borrow_mut().resize(length, 0);
            Ok(())
        }
    }
    fn sealed_device(bytes: Rc<RefCell<Vec<u8>>>, secret: [u8; 32]) -> SealedDevice<MemoryDevice> {
        SealedDevice::new(
            MemoryDevice { bytes, cursor: 0 },
            Zeroizing::new(secret.to_vec()),
            [1; 16],
            [2; 16],
        )
        .unwrap()
    }

    #[test]
    fn sealed_block_roundtrip_binds_key_domain_image_and_index() {
        let key = [7; 32];
        let domain = [1; 16];
        let image = [2; 16];
        let plaintext = vec![0x5a; SEALED_BLOCK_PLAINTEXT];
        let ciphertext = seal_block(&key, &domain, &image, 19, &plaintext).unwrap();
        assert_eq!(ciphertext.len(), SEALED_BLOCK_ENCODED);
        assert_ne!(&ciphertext[12..], plaintext.as_slice());
        assert_eq!(
            open_block(&key, &domain, &image, 19, &ciphertext)
                .unwrap()
                .as_slice(),
            plaintext.as_slice()
        );
        assert!(matches!(
            open_block(&[8; 32], &domain, &image, 19, &ciphertext),
            Err(Error::Crypto)
        ));
        assert!(matches!(
            open_block(&key, &[3; 16], &image, 19, &ciphertext),
            Err(Error::Crypto)
        ));
        assert!(matches!(
            open_block(&key, &domain, &[4; 16], 19, &ciphertext),
            Err(Error::Crypto)
        ));
        assert!(matches!(
            open_block(&key, &domain, &image, 20, &ciphertext),
            Err(Error::Crypto)
        ));
    }

    #[test]
    fn sealed_block_rejects_wrong_lengths_and_tampering() {
        let key = [9; 32];
        let domain = [5; 16];
        let image = [6; 16];
        let plaintext = vec![0xa5; SEALED_BLOCK_PLAINTEXT];
        assert!(matches!(
            seal_block(
                &key,
                &domain,
                &image,
                0,
                &plaintext[..SEALED_BLOCK_PLAINTEXT - 1]
            ),
            Err(Error::Crypto)
        ));
        let sealed = seal_block(&key, &domain, &image, 0, &plaintext).unwrap();
        assert!(matches!(
            open_block(&key, &domain, &image, 0, &sealed[..sealed.len() - 1]),
            Err(Error::Crypto)
        ));
        for offset in [0, 12, sealed.len() - 1] {
            let mut damaged = sealed.to_vec();
            damaged[offset] ^= 1;
            assert!(matches!(
                open_block(&key, &domain, &image, 0, &damaged),
                Err(Error::Crypto)
            ));
        }
    }

    #[test]
    fn sealed_block_uses_a_fresh_nonce_for_each_write() {
        let key = [11; 32];
        let domain = [12; 16];
        let image = [13; 16];
        let plaintext = vec![0; SEALED_BLOCK_PLAINTEXT];
        let first = seal_block(&key, &domain, &image, 4, &plaintext).unwrap();
        let second = seal_block(&key, &domain, &image, 4, &plaintext).unwrap();
        assert_ne!(&first[..12], &second[..12]);
        assert_ne!(first.as_slice(), second.as_slice());
    }

    #[test]
    fn sealed_device_keeps_cow_recovery_on_authenticated_damage() {
        for damaged_block in [0usize, 4] {
            let bytes = Rc::new(RefCell::new(Vec::new()));
            let secret = [21; 32];
            let mut store = Store::format(sealed_device(bytes.clone(), secret), 8, 2).unwrap();
            let first = Records::from([((2, 1, 0), b"old-root".to_vec())]);
            store.commit(&first).unwrap();
            let latest = Records::from([((2, 1, 0), b"new-root".to_vec())]);
            store.commit(&latest).unwrap();
            drop(store);

            bytes.borrow_mut()[damaged_block * 2 * BLOCK] ^= 1;
            let mut recovered = Store::open(sealed_device(bytes, secret), 2).unwrap();
            assert_eq!(
                recovered.recovery(),
                Recovery::RecoveredReadOnly {
                    selected_generation: 2
                }
            );
            assert_eq!(recovered.records().unwrap(), first);
            assert!(matches!(
                recovered.commit(&latest),
                Err(block_store::Error::ReadOnly)
            ));
        }
    }

    #[test]
    fn sealed_device_classifies_wrong_key_as_authentication_failure() {
        let bytes = Rc::new(RefCell::new(Vec::new()));
        let mut store = Store::format(sealed_device(bytes.clone(), [31; 32]), 8, 1).unwrap();
        store
            .commit(&Records::from([((2, 1, 0), b"secret".to_vec())]))
            .unwrap();
        drop(store);

        assert!(matches!(
            Store::open(sealed_device(bytes, [32; 32]), 1),
            Err(block_store::Error::Authentication)
        ));
    }
}
