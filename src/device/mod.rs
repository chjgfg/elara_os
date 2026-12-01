//! Allocation-free device authority shared by host tests and x86-64 drivers.
//! Hardware operations live exclusively in the independent baremetal crate.
#![forbid(unsafe_code)]
mod block;
mod dma;
pub mod devicetree;
pub mod firmware;
pub mod interrupt;
pub mod net;
pub mod pci;
pub mod power;
pub mod spi;
mod registry;
pub mod rtc;
pub mod virtqueue;
use core::sync::atomic::{AtomicU64, Ordering};
static NEXT: AtomicU64 = AtomicU64::new(1);
fn instance() -> u64 {
    NEXT.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1))
        .expect("device namespace exhausted")
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Stale,
    Capacity,
    Conflict,
    Busy,
    Unsupported,
    Absent,
    Io,
    Timeout,
    Protocol,
    ReadOnly,
    Quota,
    NotRunning,
    ClockReversed,
}
pub use block::{
    BlockBackend, BlockCost, BlockSession, CompletionMode, ManagedBlock, Operation, RequestContext,
    Transfer,
};
pub use dma::{Dma, DmaLease, DmaStats};
pub use registry::{
    Control, DeviceId, DeviceInfo, Driver, PowerControl, Quiescence, Registry, Resource,
    ResourceKind, State,
};
#[cfg(test)]
mod tests;
#[cfg(test)]
mod platform_tests;
