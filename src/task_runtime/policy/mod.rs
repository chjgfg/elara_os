//! Allocation-free single-CPU policies, shared by host tests and the bare-metal kernel.
//! Time is a monotonic hardware-tick count; no host scheduling is implied.
mod bandwidth;
mod memory;
mod preempt;
mod wheel;
use core::sync::atomic::{AtomicU64, Ordering};
static NEXT_NAMESPACE: AtomicU64 = AtomicU64::new(1);
fn namespace() -> u64 {
    NEXT_NAMESPACE
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        .expect("resource namespace exhausted")
}

pub use bandwidth::{
    Bandwidth, DeferredIoPermit, IoAdmission, IoCompletion, IoCompletionScope, IoError, IoPermit,
    IoShaper,
};
pub use memory::{Allocation, Frame, FramePool, MemoryError, MemoryLimit, PAGE_SIZE};
pub use preempt::{
    Dispatch, LockResult, Realtime, ScheduleError, Scheduler, State, StopReason, StoppedTask,
    TaskKey,
};
pub use wheel::{Due, Event, TimerError, TimerId, TimerWheel};
pub const TASKS: usize = 16;
pub const LOCKS: usize = 8;
#[cfg(test)]
mod tests;
