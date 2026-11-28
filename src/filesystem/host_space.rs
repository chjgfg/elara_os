//! Advisory free-space sampling. It is never a reservation or an IO receipt.
use super::{accounting_inventory::identity, DataRoot, FsError};
use crate::users::Account;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostSpaceSample {
    pub available_bytes: u64,
    pub allocation_granularity: u64,
}
impl DataRoot {
    pub fn host_space_as(&self, actor: &Account) -> Result<HostSpaceSample, FsError> {
        if !actor.is_admin() {
            return Err(FsError::OwnershipDenied);
        }
        self.host_space_sample()
    }
    pub(super) fn host_space_sample(&self) -> Result<HostSpaceSample, FsError> {
        // fs2 exposes path-only statvfs. Check its diagnostic path against the
        // granted handle on both sides; all mutations still use self.dir.
        let expected = identity(&self.dir.try_clone()?.into_std_file())?;
        let verify = || -> Result<(), FsError> {
            let dir = cap_std::fs::Dir::open_ambient_dir(&self.root, cap_std::ambient_authority())?;
            if identity(&dir.into_std_file())? != expected {
                return Err(FsError::OwnershipBindingUnconfirmed);
            }
            Ok(())
        };
        verify()?;
        let stat = fs2::statvfs(&self.root)?;
        verify()?;
        let sample = HostSpaceSample {
            available_bytes: stat.available_space(),
            allocation_granularity: stat.allocation_granularity().max(1),
        };
        #[cfg(test)]
        let sample = SAMPLES.with(|samples| {
            let mut sample = sample;
            if let Some((values, index)) = &mut *samples.borrow_mut() {
                sample.available_bytes = values[(*index).min(values.len() - 1)];
                *index += 1;
            }
            sample
        });
        Ok(sample)
    }
}

#[cfg(test)]
std::thread_local! {
    #[allow(clippy::missing_const_for_thread_local)]
    static SAMPLES: std::cell::RefCell<Option<(Vec<u64>, usize)>> = const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
pub(super) fn with_samples<T>(values: &[u64], work: impl FnOnce() -> T) -> T {
    std::assert!(!values.is_empty());
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            SAMPLES.with(|s| *s.borrow_mut() = None);
        }
    }
    SAMPLES.with(|s| *s.borrow_mut() = Some((values.to_vec(), 0)));
    let _reset = Reset;
    work()
}
