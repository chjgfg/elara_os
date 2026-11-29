use super::{Permissions, SpaceId};
pub const PAGE_BYTES: usize = 4096;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendError {
    Unsupported,
    Capacity,
    Io,
    PartialIo { completed: usize },
    Stale,
    Corrupt,
}

/// Trusted platform boundary. A manager has exclusive ownership of its backend.
/// create/prepare fail without changing any visible mapping. After prepare,
/// install/remove/activate must finish synchronously, including acknowledged
/// invalidation on every CPU that can use the old mapping. No allocation, I/O,
/// callbacks or scheduler locks in those commits. IPI handlers never take the
/// manager lock. A failed shootdown must fail-stop, never return and free a page.
/// Physical transfers address only the pool admitted at construction. File I/O
/// is a whole-page operation; failed stores may have external partial effects,
/// and the manager retains the dirty page for explicit retry.
/// A hardware caller serializes the manager, excluding local reentry. Switching
/// an address space on a different CPU participates in that same serialization.
pub trait Backend {
    fn create(&mut self, space: SpaceId) -> Result<(), BackendError>;
    fn destroy(&mut self, space: SpaceId);
    fn activate(&mut self, space: Option<SpaceId>);
    /// Includes all CPUs, not merely the thread/CPU that owns this &mut backend.
    fn is_active(&self, _space: SpaceId) -> bool {
        false
    }
    fn prepare(&mut self, space: SpaceId, address: u64) -> Result<(), BackendError>;
    fn install(&mut self, space: SpaceId, address: u64, physical: u64, permissions: Permissions);
    fn remove(&mut self, space: SpaceId, address: u64);
    fn read(&self, physical: u64, data: &mut [u8; PAGE_BYTES]);
    fn write(&mut self, physical: u64, data: &[u8; PAGE_BYTES]);
    fn prepare_huge(&mut self, _space: SpaceId, _address: u64) -> Result<(), BackendError> {
        Err(BackendError::Unsupported)
    }
    fn install_huge(
        &mut self,
        _space: SpaceId,
        _address: u64,
        _physical: u64,
        _permissions: Permissions,
    ) {
        panic!("huge page not prepared");
    }
    fn swap_out(&mut self, _data: &[u8; PAGE_BYTES]) -> Result<super::Stored, super::SwapFailure> {
        Err(BackendError::Unsupported.into())
    }
    fn swap_in(
        &mut self,
        _page: &super::SwapPage,
        _data: &mut [u8; PAGE_BYTES],
    ) -> Result<(), BackendError> {
        Err(BackendError::Unsupported)
    }
    fn swap_release(&mut self, _page: super::SwapPage) {
        panic!("swap ownership missing");
    }
    fn load(
        &mut self,
        _object: u64,
        _page: u64,
        _data: &mut [u8; PAGE_BYTES],
    ) -> Result<(), BackendError> {
        Err(BackendError::Unsupported)
    }
    fn store(
        &mut self,
        _object: u64,
        _page: u64,
        _data: &[u8; PAGE_BYTES],
    ) -> Result<(), BackendError> {
        Err(BackendError::Unsupported)
    }
}
