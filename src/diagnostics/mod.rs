//! Allocation-free structured diagnostics. Hardware access stays in baremetal.
#![forbid(unsafe_code)]
mod buffer;
pub mod crash;
mod event;
mod health_progress;
mod irq;
pub mod normal_log;
pub mod persistence;
pub mod pmu;
mod stats;
mod syscall;
mod trace;
pub use buffer::*;
use core::sync::atomic::{AtomicBool, Ordering};
pub use event::*;
pub use health_progress::*;
pub use irq::*;
pub use stats::*;
pub use syscall::*;
pub use trace::*;
static ENABLED: AtomicBool = AtomicBool::new(true);
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Acquire)
}
/// Trusted boot/benchmark control. This does not grant users any authority.
pub fn set_enabled(enabled: bool) {
    ENABLED.store(enabled, Ordering::Release);
}
/// Static reserved cost is reported by `reserved_bytes`; no secondary page pool.
pub static EVENTS: Recorder<2, 32> = Recorder::with_live_filters();
pub static TRACE: TraceControl = TraceControl::new();
pub static PROFILE: ProfileControl = ProfileControl::new();
pub static METRICS: Metrics = Metrics::new();
pub static IRQ: IrqTimings<2, 16> = IrqTimings::new();
pub static SYSCALLS: SyscallTimings<2> = SyscallTimings::new();
pub static SYNC_IO: ServiceTimings<2> = ServiceTimings::new();
pub static HEALTH: HealthMonitor = HealthMonitor::new(HealthThresholds::DEFAULT);
pub static DRAIN_HEALTH: DrainHealth<2> = DrainHealth::new();
pub const fn reserved_bytes() -> usize {
    core::mem::size_of::<AtomicBool>()
        + core::mem::size_of::<Recorder<2, 32>>()
        + core::mem::size_of::<TraceControl>()
        + core::mem::size_of::<ProfileControl>()
        + core::mem::size_of::<Metrics>()
        + core::mem::size_of::<IrqTimings<2, 16>>()
        + core::mem::size_of::<SyscallTimings<2>>()
        + core::mem::size_of::<ServiceTimings<2>>()
        + core::mem::size_of::<HealthMonitor>()
        + core::mem::size_of::<DrainHealth<2>>()
}
