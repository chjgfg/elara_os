//! Explicit storage mode for shared pools; a sealed request never retries plain IO.
use super::{vfs::block_store, DataRoot, FsError, OwnedFileInfo};
use crate::users::Account;
use std::io::{self, Read, Seek, SeekFrom, Write};
use zeroize::Zeroizing;

/// Key paths are resolved and authorized on every administrative operation.
/// A live mount retains the granted key until its last mount/FD is released.
pub enum SharedImage<'a> {
    Plain(&'a str),
    Sealed { image: &'a str, key_file: &'a str },
}
impl<'a> From<&'a str> for SharedImage<'a> {
    fn from(image: &'a str) -> Self {
        Self::Plain(image)
    }
}
impl<'a> From<&'a String> for SharedImage<'a> {
    fn from(image: &'a String) -> Self {
        Self::Plain(image)
    }
}
impl SharedImage<'_> {
    pub(super) fn resolve(
        self,
        root: &DataRoot,
        actor: &Account,
    ) -> Result<(String, Cipher), FsError> {
        match self {
            Self::Plain(image) => {
                root.block_image_path(actor, image, false)?;
                Ok((image.to_owned(), Cipher::Plain))
            }
            Self::Sealed { image, key_file } => {
                root.block_image_path(actor, image, false)?;
                if super::ownership_model::key(image)? == super::ownership_model::key(key_file)? {
                    return Err(FsError::InvalidPath);
                }
                Ok((
                    image.to_owned(),
                    Cipher::Sealed(root.image_key_as(actor, key_file)?),
                ))
            }
        }
    }
}
pub(super) enum Cipher {
    Plain,
    Sealed(Zeroizing<Vec<u8>>),
}
impl Cipher {
    pub(super) fn device<D: block_store::Device>(
        &self,
        device: D,
        info: &OwnedFileInfo,
    ) -> Result<Device<D>, FsError> {
        match self {
            Self::Plain => Ok(Device::Plain(device)),
            Self::Sealed(secret) => Ok(Device::Sealed(super::block_images::sealed_device(
                device,
                secret.clone(),
                info,
            )?)),
        }
    }
}
pub(super) enum Device<D> {
    Plain(D),
    Sealed(super::vfs::sealed::SealedDevice<D>),
}
impl<D: block_store::Device> Read for Device<D> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(d) => d.read(bytes),
            Self::Sealed(d) => d.read(bytes),
        }
    }
}
impl<D: block_store::Device> Write for Device<D> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(d) => d.write(bytes),
            Self::Sealed(d) => d.write(bytes),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(d) => d.flush(),
            Self::Sealed(d) => d.flush(),
        }
    }
}
impl<D: block_store::Device> Seek for Device<D> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        match self {
            Self::Plain(d) => d.seek(position),
            Self::Sealed(d) => d.seek(position),
        }
    }
}
impl<D: block_store::Device> block_store::Device for Device<D> {
    fn sync(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(d) => d.sync(),
            Self::Sealed(d) => d.sync(),
        }
    }
    fn resize(&mut self, bytes: u64) -> io::Result<()> {
        match self {
            Self::Plain(d) => d.resize(bytes),
            Self::Sealed(d) => d.resize(bytes),
        }
    }
    fn is_authentication_failure(&self, error: &io::Error) -> bool {
        match self {
            Self::Plain(d) => d.is_authentication_failure(error),
            Self::Sealed(d) => d.is_authentication_failure(error),
        }
    }
}
