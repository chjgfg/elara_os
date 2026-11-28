//! Mutation guards acquire durable coordination before the live volume mutex.
//! The candidate tree becomes visible only after its shared root is confirmed.
use super::{block_store::Records, model::Tree, volume::State, Error, Volume, VolumeAccess};
use std::sync::Arc;
pub(crate) enum CommitFailure {
    Refused(Error),
    Unconfirmed,
}
pub(crate) trait Publication {
    fn commit(&mut self, records: &Records) -> Result<(), CommitFailure>;
}
pub(crate) trait Persistence: Send + Sync {
    fn begin(&self) -> Result<Box<dyn Publication + '_>, Error>;
}
pub(super) enum Mutation<'a> {
    Volatile,
    Durable(Box<dyn Publication + 'a>),
}
impl Mutation<'_> {
    pub fn publish(&mut self, state: &mut State, next: &Tree) -> Result<(), Error> {
        let Self::Durable(publication) = self else {
            return Ok(());
        };
        let records = super::block_volume::tree_records(next, state.access.archive_kind())?;
        match publication.commit(&records) {
            Ok(()) => Ok(()),
            Err(CommitFailure::Refused(error)) => Err(error),
            Err(CommitFailure::Unconfirmed) => {
                state.access = VolumeAccess::RecoveryReadOnly;
                Err(Error::CommitUnconfirmed)
            }
        }
    }
}
impl Volume {
    pub(super) fn mutation(&self) -> Result<Mutation<'_>, Error> {
        match &self.persistence {
            None => Ok(Mutation::Volatile),
            Some(backend) => Ok(Mutation::Durable(backend.begin()?)),
        }
    }
    pub(crate) fn load_persistent_records(
        records: &Records,
        access: VolumeAccess,
        backend: Arc<dyn Persistence>,
    ) -> Result<Arc<Self>, Error> {
        if access == VolumeAccess::VirtualProvider {
            return Err(Error::Unsupported);
        }
        let mut volume = Self::load_block_records(records, false)?;
        if volume.stats()?.access != VolumeAccess::ReadWrite {
            return Err(Error::ReadOnly);
        }
        volume.guard()?.access = access;
        Arc::get_mut(&mut volume).ok_or(Error::Busy)?.persistence = Some(backend);
        Ok(volume)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::filesystem::vfs::{Limits, ShareMode};
    use crate::filesystem::{
        Credentials, FileAccess, FileBehavior, FileCreation, FileMode, FileOwner, VirtualMode,
    };
    use std::collections::BTreeSet;
    use std::sync::{
        atomic::{AtomicU8, Ordering},
        Mutex, Weak,
    };
    use std::{assert, assert_eq};
    #[derive(Default)]
    struct Backend {
        records: Mutex<Records>,
        volume: Mutex<Option<Weak<Volume>>>,
        fault: AtomicU8,
    }
    struct Guard<'a>(&'a Backend);
    impl Persistence for Backend {
        fn begin(&self) -> Result<Box<dyn Publication + '_>, Error> {
            if let Some(volume) = self.volume.lock().unwrap().as_ref().and_then(Weak::upgrade) {
                assert!(
                    volume.state.try_lock().is_ok(),
                    "durable coordination must precede the live volume mutex"
                );
            }
            Ok(Box::new(Guard(self)))
        }
    }
    impl Publication for Guard<'_> {
        fn commit(&mut self, records: &Records) -> Result<(), CommitFailure> {
            match self.0.fault.load(Ordering::SeqCst) {
                1 => return Err(CommitFailure::Refused(Error::NoSpace)),
                2 => return Err(CommitFailure::Unconfirmed),
                _ => {}
            }
            *self.0.records.lock().unwrap() = records.clone();
            Ok(())
        }
    }
    fn actor() -> Credentials {
        Credentials {
            uid: 0,
            gid: 0,
            groups: BTreeSet::from([0]),
        }
    }
    fn setup() -> (Arc<Volume>, Arc<Backend>) {
        let seed = Volume::memory(
            FileOwner { uid: 0, gid: 0 },
            Limits {
                bytes: 65536,
                inodes: 64,
            },
        )
        .unwrap();
        seed.create(&actor(), "/file", b"old", VirtualMode::new(0o600).unwrap())
            .unwrap();
        let records = seed.block_records(&actor()).unwrap();
        let backend = Arc::new(Backend::default());
        *backend.records.lock().unwrap() = records.clone();
        let volume =
            Volume::load_persistent_records(&records, VolumeAccess::ReadWrite, backend.clone())
                .unwrap();
        *backend.volume.lock().unwrap() = Some(Arc::downgrade(&volume));
        (volume, backend)
    }
    fn restored(backend: &Backend) -> Arc<Volume> {
        Volume::load_block_records(&backend.records.lock().unwrap(), false).unwrap()
    }
    fn bytes(volume: &Arc<Volume>) -> Vec<u8> {
        volume
            .open(&actor(), "/file", FileMode::READ, ShareMode::Shared)
            .unwrap()
            .read(64)
            .unwrap()
    }
    fn mode(creation: FileCreation, behavior: FileBehavior) -> FileMode {
        FileMode::new(FileAccess::ReadWrite, creation, behavior).unwrap()
    }
    #[test]
    fn publication_every_live_write_channel_reloads_confirmed_records() {
        let (v, b) = setup();
        v.create(
            &actor(),
            "/new",
            b"created",
            VirtualMode::new(0o600).unwrap(),
        )
        .unwrap();
        assert!(restored(&b).stat(&actor(), "/new", true).is_ok());
        v.replace(&actor(), "/file", b"replace").unwrap();
        assert_eq!(bytes(&restored(&b)), b"replace");
        let f = v
            .open(
                &actor(),
                "/file",
                mode(FileCreation::Existing, FileBehavior::Preserve),
                ShareMode::Shared,
            )
            .unwrap();
        f.write_at(1, b"XY").unwrap();
        assert_eq!(bytes(&restored(&b)), b"rXYlace");
        f.truncate(3).unwrap();
        assert_eq!(bytes(&restored(&b)), b"rXY");
        drop(f);
        let f = v
            .open(
                &actor(),
                "/file",
                mode(FileCreation::Existing, FileBehavior::Append),
                ShareMode::Shared,
            )
            .unwrap();
        f.write(b"!").unwrap();
        assert_eq!(bytes(&restored(&b)), b"rXY!");
        drop(f);
        drop(
            v.open(
                &actor(),
                "/opened",
                mode(FileCreation::Exclusive, FileBehavior::Preserve),
                ShareMode::Shared,
            )
            .unwrap(),
        );
        assert!(restored(&b).stat(&actor(), "/opened", true).is_ok());
        drop(
            v.open(
                &actor(),
                "/file",
                mode(FileCreation::Existing, FileBehavior::Truncate),
                ShareMode::Shared,
            )
            .unwrap(),
        );
        assert_eq!(bytes(&restored(&b)), b"");
        v.chmod(&actor(), "/file", VirtualMode::new(0o640).unwrap())
            .unwrap();
        assert_eq!(
            restored(&b)
                .stat(&actor(), "/file", true)
                .unwrap()
                .mode
                .bits(),
            0o640
        );
        v.quota(
            &actor(),
            0,
            Limits {
                bytes: 32,
                inodes: 8,
            },
        )
        .unwrap();
        assert_eq!(
            restored(&b).create(
                &actor(),
                "/too-large",
                &[9; 33],
                VirtualMode::new(0o600).unwrap()
            ),
            Err(Error::Quota)
        );
    }
    #[test]
    fn publication_refused_and_unconfirmed_have_distinct_live_outcomes() {
        let (v, b) = setup();
        let revision = v.revision().unwrap();
        let records = b.records.lock().unwrap().clone();
        b.fault.store(1, Ordering::SeqCst);
        assert_eq!(
            v.replace(&actor(), "/file", b"refused"),
            Err(Error::NoSpace)
        );
        assert_eq!(bytes(&v), b"old");
        assert_eq!(v.revision().unwrap(), revision);
        assert_eq!(*b.records.lock().unwrap(), records);
        assert_eq!(v.stats().unwrap().access, VolumeAccess::ReadWrite);
        b.fault.store(2, Ordering::SeqCst);
        assert_eq!(
            v.replace(&actor(), "/file", b"unconfirmed"),
            Err(Error::CommitUnconfirmed)
        );
        assert_eq!(bytes(&v), b"old");
        assert_eq!(v.stats().unwrap().access, VolumeAccess::RecoveryReadOnly);
        b.fault.store(0, Ordering::SeqCst);
        assert_eq!(v.replace(&actor(), "/file", b"later"), Err(Error::ReadOnly));
        assert_eq!(*b.records.lock().unwrap(), records);
    }
}
