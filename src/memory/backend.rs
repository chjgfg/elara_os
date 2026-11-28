use super::{Permissions, SpaceId};
pub const PAGE_BYTES: usize = 4096;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendError {
    Unsupported,
    Capacity,
    Io,
    PartialIo { completed: usize },
}

/// Trusted platform boundary. A manager has exclusive ownership of its backend.
/// create/prepare fail without changing any visible mapping. After prepare,
/// install/remove/activate must finish synchronously, including local TLB
/// invalidation. No allocation, I/O, callbacks or scheduling in those commits.
/// Physical transfers address only the pool admitted at construction. File I/O
/// is a whole-page operation; failed stores may have external partial effects,
/// and the manager retains the dirty page for explicit retry.
/// A hardware caller must exclude concurrent access and interrupts while using
/// this interface; this is a single-CPU contract, not an SMP shootdown protocol.
pub trait Backend {
    fn create(&mut self, space: SpaceId) -> Result<(), BackendError>;
    fn destroy(&mut self, space: SpaceId);
    fn activate(&mut self, space: Option<SpaceId>);
    fn prepare(&mut self, space: SpaceId, address: u64) -> Result<(), BackendError>;
    fn install(&mut self, space: SpaceId, address: u64, physical: u64, permissions: Permissions);
    fn remove(&mut self, space: SpaceId, address: u64);
    fn read(&self, physical: u64, data: &mut [u8; PAGE_BYTES]);
    fn write(&mut self, physical: u64, data: &[u8; PAGE_BYTES]);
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
