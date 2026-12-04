//! Acceptance-only hold at the existing device adapter, never inside a driver.
//! Real requests, IRQs, Runtime ticks, I/O budgets and stop/reclaim stay intact.
use super::{diagnostics as d, diagnostics_hardware, machine, user_runtime, Kernel};
use core::{
    format_args,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

static RELEASE: AtomicBool = AtomicBool::new(false);
static STARTED: AtomicBool = AtomicBool::new(false);
static LOG_BASE: AtomicU64 = AtomicU64::new(0);

pub fn hold_poll() -> bool {
    !RELEASE.load(Ordering::Acquire)
}

pub fn tick(k: &Kernel) {
    if !hold_poll() {
        return;
    }
    if let user_runtime::DiagnosticDeviceHealth::Pending { oldest, .. } =
        k.runtime.diagnostic_device_health()
    {
        if !STARTED.swap(true, Ordering::AcqRel) {
            LOG_BASE.store(
                diagnostics_hardware::confirmed_log_bytes(),
                Ordering::Release,
            );
        }
        let age = k
            .runtime
            .now()
            .checked_sub(oldest.ticks)
            .expect("health probe clock");
        // Preserve the detector's original threshold, consecutive checks and
        // cooldown. This bounds the injected hold, not the QEMU watchdog.
        let limits = d::HealthThresholds::DEFAULT;
        let bound =
            limits.stalled_ticks + limits.cooldown_ticks + u64::from(limits.consecutive) + 8;
        assert!(age <= bound, "DIAG_HEALTH_STALL_NOT_OBSERVED");
    }
}

pub fn observe(
    k: &Kernel,
    input: d::HealthInput,
    result: d::HealthResult,
    idle: bool,
    log_oldest: d::Stamp,
) {
    if !hold_poll() || !STARTED.load(Ordering::Acquire) {
        return;
    }
    let d::HealthResult::Alert { flags } = result else {
        return;
    };
    if flags & d::HEALTH_STALLED == 0 {
        return;
    }
    let user_runtime::DiagnosticDeviceHealth::Pending { requests, oldest } =
        k.runtime.diagnostic_device_health()
    else {
        return;
    };
    let age = input
        .stamp
        .ticks
        .checked_sub(oldest.ticks)
        .expect("device health clock");
    if age < d::HealthThresholds::DEFAULT.stalled_ticks
        || input.oldest_request != oldest
        || (log_oldest.flags & d::STAMP_VALID != 0
            && input.stamp.ticks - log_oldest.ticks >= d::HealthThresholds::DEFAULT.stalled_ticks)
    {
        return;
    }
    assert!(idle, "device stall must be observed from idle");
    assert!(k.runtime.current_on(0).is_none() && k.runtime.current_on(1).is_none());
    assert!((1..=2).contains(&requests));
    assert!(requests < d::HealthThresholds::DEFAULT.queue_depth);
    assert_eq!(k.io.async_started, 2);
    assert_eq!(k.io.async_completed, 0);
    assert_eq!(k.io.async_requests.iter().flatten().count(), 2);
    assert_eq!(k.runtime.pending_device_io() as u64, requests);
    let log_confirmed_delta = diagnostics_hardware::confirmed_log_bytes()
        .checked_sub(LOG_BASE.load(Ordering::Acquire))
        .expect("log confirmation counter");
    assert!(log_confirmed_delta > 0 && log_confirmed_delta.is_multiple_of(512));
    machine::print(format_args!("DIAG_HEALTH_STALLED domain={} tick={} oldest={} pending={} flags={} idle=true log_confirmed_delta={}\n",
        input.stamp.domain, input.stamp.ticks, oldest.ticks, requests, flags, log_confirmed_delta));
    RELEASE.store(true, Ordering::Release);
}

pub fn complete(k: &Kernel) {
    assert!(STARTED.load(Ordering::Acquire) && !hold_poll());
    assert_eq!(k.io.async_started, 2);
    assert_eq!(k.io.async_completed, 2);
    assert_eq!(k.runtime.pending_device_io(), 0);
    assert!(k.io.async_requests.iter().all(Option::is_none));
    assert_eq!(k.runtime.stats().physical.free, k.free);
    machine::print(format_args!("DIAG_HEALTH_PROBE_OK published=2 completed=2 retained_after_alert=true resources_reclaimed=true\n"));
}
