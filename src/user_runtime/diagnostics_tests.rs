use super::super::diagnostics as diag_sys;
use super::*;
use crate::diagnostics as d;
const REQUEST: u64 = USER_END - 1024;
const OUTPUT: u64 = USER_END - 768;
fn reset() {
    d::set_enabled(true);
    let s = d::TRACE.status().unwrap();
    if s.active {
        d::TRACE.revoke(s.owner).unwrap();
    }
    let s = d::PROFILE.status().unwrap();
    if s.active {
        d::PROFILE.revoke(s.owner).unwrap();
    }
    for cpu in 0..2 {
        let s = d::EVENTS.status(cpu).unwrap();
        d::EVENTS.freeze(cpu, false).unwrap();
        d::EVENTS.clear(cpu, s.generation).unwrap();
    }
}
fn request() -> [u64; 16] {
    let mut w = [0; 16];
    w[0] = 1;
    w[4] = OUTPUT;
    w[5] = 256;
    w[8] = 65535;
    w[11] = u64::MAX;
    w[13] = 1;
    w
}
fn invoke(
    r: &mut TestRuntime,
    b: Boot,
    device: &mut impl DeviceIo,
    op: u64,
    w: [u64; 16],
) -> (SysResult, [u8; 256]) {
    let mut bytes = [0; 128];
    for (i, n) in w.iter().enumerate() {
        bytes[i * 8..i * 8 + 8].copy_from_slice(&n.to_le_bytes());
    }
    r.memory.write(b.space, REQUEST, &bytes).unwrap();
    let result = r.syscall(
        Call {
            number: diag_sys::SYSCALL,
            args: [op, REQUEST, 128],
        },
        device,
    );
    let mut out = [0; 256];
    r.memory.read(b.space, OUTPUT, &mut out).unwrap();
    (result, out)
}
fn word(out: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(out[i * 8..i * 8 + 8].try_into().unwrap())
}
// Source binding lasts a boot; use this exact native executable with fresh statics.
fn service_test_in_fresh_process(name: &str) -> bool {
    // module_path includes the crate name; libtest's displayed identity does not.
    let name = name.split_once("::").expect("fully qualified test name").1;
    const KEY: &str = "ELARA_DIAGNOSTICS_SERVICE_TEST";
    if std::env::var(KEY).is_ok_and(|value| value == name) {
        return false;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--test-threads=1", "--nocapture"])
        .env(KEY, name)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "isolated production service test failed: {}{}",
        std::string::String::from_utf8_lossy(&output.stdout),
        std::string::String::from_utf8_lossy(&output.stderr)
    );
    assert!(std::string::String::from_utf8_lossy(&output.stdout)
        .contains("1 passed; 0 failed; 0 ignored"));
    true
}
#[test]
fn actual_sync_io_service_uses_platform_delta_error_subset_and_original_completion_gate() {
    if service_test_in_fresh_process(concat!(
        module_path!(),
        "::actual_sync_io_service_uses_platform_delta_error_subset_and_original_completion_gate"
    )) {
        return;
    }
    struct Timed {
        ticks: core::cell::Cell<u64>,
        mode: u8,
    }
    impl DeviceIo for Timed {
        fn read(&mut self, _: u64, out: &mut [u8]) -> IoResult {
            self.ticks.set(self.ticks.get() + 7);
            out.fill(42);
            IoResult::Complete(out.len())
        }
        fn write(&mut self, _: u64, bytes: &[u8]) -> IoResult {
            self.ticks
                .set(self.ticks.get() + if self.mode == 1 { 11 } else { 29 });
            match self.mode {
                1 => IoResult::Failed {
                    completed: 2,
                    error: Errno::Io,
                },
                2 => IoResult::Failed {
                    completed: 0,
                    error: Errno::Again,
                },
                _ => IoResult::Complete(bytes.len()),
            }
        }
        fn diagnostics_service_stamp(&self) -> ServiceStamp {
            match self.mode {
                3 => ServiceStamp::Unavailable(d::StatError::ClockUnavailable),
                4 => ServiceStamp::CoarseRuntimeTicks,
                _ => ServiceStamp::Hardware {
                    cpu: 0,
                    stamp: d::Stamp {
                        domain: d::SYSCALL_CLOCK_BASE,
                        ticks: self.ticks.get(),
                        flags: d::STAMP_VALID,
                    },
                },
            }
        }
    }
    let (mut r, p) = setup(DIAG_ALL);
    let fd = r.grant(p.pid, 1, true, true).unwrap();
    let address = USER_END - 512;
    r.memory.write(p.space, address, &[1; 4]).unwrap();
    let mut io = Timed {
        ticks: core::cell::Cell::new(100),
        mode: 0,
    };
    let async_before = d::METRICS.snapshot(d::Metric::IoComplete).unwrap();
    assert_eq!(
        r.syscall(
            Call {
                number: 1,
                args: [fd, address, 4]
            },
            &mut io
        ),
        SysResult::Return(4)
    );
    assert_eq!(
        r.now(),
        0,
        "platform sample must not rely on advancing Runtime ticks"
    );
    let first = d::SYNC_IO.snapshot(0, false).unwrap();
    assert_eq!(
        (
            first.distribution.count,
            first.distribution.total,
            first.distribution.minimum,
            first.distribution.maximum,
            first.missing
        ),
        (1, 29, 29, 29, 0)
    );
    io.mode = 1;
    assert_eq!(
        r.syscall(
            Call {
                number: 1,
                args: [fd, address, 4]
            },
            &mut io
        ),
        SysResult::Partial {
            completed: 2,
            external: 2,
            error: Errno::Io
        }
    );
    assert_eq!(
        r.syscall(
            Call {
                number: 0,
                args: [fd, address, 4]
            },
            &mut io
        ),
        SysResult::Return(4)
    );
    let all = d::SYNC_IO.snapshot(0, false).unwrap();
    let errors = d::SYNC_IO.snapshot(0, true).unwrap();
    assert_eq!(
        (
            all.distribution.clock_domain,
            all.distribution.count,
            all.distribution.total
        ),
        (d::SYSCALL_CLOCK_BASE, 3, 47)
    );
    assert_eq!(
        (errors.distribution.count, errors.distribution.total),
        (1, 11)
    );
    io.mode = 2;
    assert_eq!(
        r.syscall(
            Call {
                number: 1,
                args: [fd, address, 4]
            },
            &mut io
        ),
        SysResult::Partial {
            completed: 0,
            external: 0,
            error: Errno::Again
        }
    );
    assert_eq!(
        d::SYNC_IO.snapshot(0, false).unwrap(),
        all,
        "backpressure became completed service latency"
    );
    assert_eq!(d::SYNC_IO.snapshot(0, true).unwrap(), errors);
    io.mode = 3;
    assert_eq!(
        r.syscall(
            Call {
                number: 1,
                args: [fd, address, 4]
            },
            &mut io
        ),
        SysResult::Return(4)
    );
    io.mode = 4;
    assert_eq!(
        r.syscall(
            Call {
                number: 1,
                args: [fd, address, 4]
            },
            &mut io
        ),
        SysResult::Return(4)
    );
    let final_sample = d::SYNC_IO.snapshot(0, false).unwrap();
    assert_eq!(final_sample.distribution, all.distribution);
    assert_eq!(
        (final_sample.missing, final_sample.flags),
        (
            2,
            d::SYSCALL_TIMING_HARDWARE_TSC | d::SYSCALL_CLOCK_UNAVAILABLE | d::SYSCALL_CLOCK_DOMAIN
        )
    );
    assert_eq!(
        d::METRICS.snapshot(d::Metric::IoComplete).unwrap(),
        async_before,
        "sync service polluted async tick distribution"
    );
    for cpu in 0..2 {
        let mut req = request();
        req[1] = cpu;
        req[3] = 12;
        let (result, bytes) = invoke(&mut r, p, &mut io, diag_sys::OP_STATS, req);
        assert_eq!(result, SysResult::Return(256));
        assert_eq!(
            (
                word(&bytes, 2),
                word(&bytes, 26),
                word(&bytes, 27),
                word(&bytes, 28)
            ),
            (12, cpu, 0, 0)
        );
        if cpu == 0 {
            assert_eq!(
                (
                    word(&bytes, 3),
                    word(&bytes, 4),
                    word(&bytes, 5),
                    word(&bytes, 29),
                    word(&bytes, 30)
                ),
                (
                    d::SYSCALL_CLOCK_BASE,
                    3,
                    47,
                    final_sample.missing,
                    final_sample.flags
                )
            );
        } else {
            assert_eq!(
                (
                    word(&bytes, 3),
                    word(&bytes, 4),
                    word(&bytes, 5),
                    word(&bytes, 29),
                    word(&bytes, 30)
                ),
                (0, 0, 0, 0, 0)
            );
        }
    }
}
#[test]
fn actual_sync_io_coarse_clock_zero_is_missing_with_explicit_source() {
    if service_test_in_fresh_process(concat!(
        module_path!(),
        "::actual_sync_io_coarse_clock_zero_is_missing_with_explicit_source"
    )) {
        return;
    }
    let (mut r, p) = setup(DIAG_ALL);
    let fd = r.grant(p.pid, 1, false, true).unwrap();
    let address = USER_END - 512;
    r.memory.write(p.space, address, &[1; 4]).unwrap();
    assert_eq!(
        r.syscall(
            Call {
                number: 1,
                args: [fd, address, 4]
            },
            &mut io()
        ),
        SysResult::Return(4)
    );
    let snapshot = d::SYNC_IO.snapshot(0, false).unwrap();
    assert_eq!(
        (
            snapshot.distribution.clock_domain,
            snapshot.distribution.count,
            snapshot.distribution.total,
            snapshot.missing,
            snapshot.flags
        ),
        (
            d::SERVICE_COARSE_CLOCK_BASE,
            0,
            0,
            1,
            d::SYSCALL_TIMING_COARSE_RUNTIME_TICKS | d::SYSCALL_ZERO_DELTA
        )
    );
    let mut req = request();
    req[3] = 12;
    let (result, bytes) = invoke(&mut r, p, &mut io(), diag_sys::OP_STATS, req);
    assert_eq!(result, SysResult::Return(256));
    assert_eq!(
        (word(&bytes, 26), word(&bytes, 29), word(&bytes, 30)),
        (0, 1, snapshot.flags)
    );
}
#[test]
fn syscall_stats_use_requested_cpu_hardware_and_separate_error_subset() {
    struct Timed {
        timings: d::SyscallTimings<2>,
        seen: core::cell::Cell<Option<(usize, bool)>>,
    }
    impl DeviceIo for Timed {
        fn read(&mut self, _: u64, _: &mut [u8]) -> IoResult {
            IoResult::Complete(0)
        }
        fn write(&mut self, _: u64, data: &[u8]) -> IoResult {
            IoResult::Complete(data.len())
        }
        fn diagnostics_syscall(&self, cpu: usize, error: bool) -> SyscallTiming {
            self.seen.set(Some((cpu, error)));
            match self.timings.snapshot(cpu, error) {
                Ok(snapshot) => SyscallTiming::Hardware(snapshot),
                Err(error) => SyscallTiming::Unavailable(error),
            }
        }
    }
    let (mut runtime, process) = setup(DIAG_OWN | DIAG_SYSTEM);
    let mut io = Timed {
        timings: d::SyscallTimings::new(),
        seen: core::cell::Cell::new(None),
    };
    for (cpu, duration, error) in [(0, 9, false), (1, 23, false), (1, 13, true)] {
        let start = d::Stamp {
            domain: d::SYSCALL_CLOCK_BASE + cpu as u64,
            ticks: 100,
            flags: d::STAMP_VALID,
        };
        io.timings
            .record(
                cpu,
                start,
                d::Stamp {
                    ticks: 100 + duration,
                    ..start
                },
                error,
            )
            .unwrap();
    }
    assert_eq!(
        io.timings
            .record(1, d::Stamp::UNKNOWN, d::Stamp::UNKNOWN, true),
        Err(d::StatError::ClockUnavailable)
    );
    for (cpu, metric, count, total) in [(0, 2, 1, 9), (1, 2, 2, 36), (1, 3, 1, 13)] {
        let mut req = request();
        req[1] = cpu;
        req[3] = metric;
        let (result, bytes) = invoke(&mut runtime, process, &mut io, diag_sys::OP_STATS, req);
        assert_eq!(result, SysResult::Return(256));
        assert_eq!(io.seen.get(), Some((cpu as usize, metric == 3)));
        assert_eq!(
            (word(&bytes, 3), word(&bytes, 4), word(&bytes, 5)),
            (d::SYSCALL_CLOCK_BASE + cpu, count, total)
        );
        assert_eq!(
            (
                word(&bytes, 26),
                word(&bytes, 27),
                word(&bytes, 28),
                word(&bytes, 29),
                word(&bytes, 30)
            ),
            (
                cpu,
                0,
                0,
                u64::from(cpu == 1),
                d::SYSCALL_TIMING_HARDWARE_TSC
                    | if cpu == 1 {
                        d::SYSCALL_CLOCK_UNAVAILABLE
                    } else {
                        0
                    }
            )
        );
        assert_eq!(
            u32::from_le_bytes(bytes[252..].try_into().unwrap()),
            d::crc32c(&bytes[..252])
        );
    }
    runtime.grant_diagnostics(process.pid, DIAG_OWN).unwrap();
    io.seen.set(None);
    let mut denied_request = request();
    denied_request[3] = 2;
    let (result, _) = invoke(
        &mut runtime,
        process,
        &mut io,
        diag_sys::OP_STATS,
        denied_request,
    );
    assert_eq!(result, SysResult::Error(Errno::Permission));
    assert_eq!(
        io.seen.get(),
        None,
        "denied stats reached hardware timing backend"
    );
}
#[test]
fn unavailable_syscall_hardware_never_falls_back_to_coarse_ticks() {
    struct Unavailable;
    impl DeviceIo for Unavailable {
        fn read(&mut self, _: u64, _: &mut [u8]) -> IoResult {
            IoResult::Complete(0)
        }
        fn write(&mut self, _: u64, data: &[u8]) -> IoResult {
            IoResult::Complete(data.len())
        }
        fn diagnostics_syscall(&self, _: usize, _: bool) -> SyscallTiming {
            SyscallTiming::Unavailable(d::StatError::Busy)
        }
    }
    let (mut runtime, process) = setup(DIAG_OWN | DIAG_SYSTEM);
    for metric in [2, 3] {
        let mut req = request();
        req[3] = metric;
        let (result, _) = invoke(
            &mut runtime,
            process,
            &mut Unavailable,
            diag_sys::OP_STATS,
            req,
        );
        assert_eq!(
            result,
            SysResult::Error(Errno::Again),
            "unavailable hardware silently fell back to coarse ticks"
        );
    }
}
#[test]
fn default_syscall_stats_explicitly_mark_coarse_runtime_source() {
    let (mut runtime, process) = setup(DIAG_OWN | DIAG_SYSTEM);
    let mut device = io();
    for metric in [2, 3] {
        let mut req = request();
        req[1] = 1;
        req[3] = metric;
        let (result, bytes) = invoke(&mut runtime, process, &mut device, diag_sys::OP_STATS, req);
        assert_eq!(result, SysResult::Return(256));
        assert_eq!(
            (
                word(&bytes, 26),
                word(&bytes, 27),
                word(&bytes, 28),
                word(&bytes, 29),
                word(&bytes, 30)
            ),
            (1, 0, 0, 0, d::SYSCALL_TIMING_COARSE_RUNTIME_TICKS)
        );
    }
}
#[test]
fn profile_report_preserves_platform_pmu_probe_and_unsupported_reason() {
    struct PmuIo([u64; 7], core::cell::Cell<usize>);
    impl DeviceIo for PmuIo {
        fn read(&mut self, _: u64, _: &mut [u8]) -> IoResult {
            IoResult::Complete(0)
        }
        fn write(&mut self, _: u64, bytes: &[u8]) -> IoResult {
            IoResult::Complete(bytes.len())
        }
        fn diagnostics_pmu(&self) -> [u64; 7] {
            self.1.set(self.1.get() + 1);
            self.0
        }
    }
    // Platform fixtures test transport only, never stand in for a hardware run.
    for platform in [
        [1, 2, 3, 0, 1234, 48, 1],
        [0, 0, 0, 1, 0, 0, 0],
        [0, 0, 0, 16, 0, 0, 0],
    ] {
        let (mut runtime, process) = setup(DIAG_OWN | DIAG_SYSTEM | DIAG_PROFILE);
        let mut io = PmuIo(platform, core::cell::Cell::new(0));
        let (result, bytes) = invoke(
            &mut runtime,
            process,
            &mut io,
            diag_sys::OP_PROFILE_REPORT,
            request(),
        );
        assert_eq!(result, SysResult::Return(256));
        for (index, value) in platform.iter().enumerate() {
            assert_eq!(
                word(&bytes, 9 + index),
                *value,
                "PMU report fabricated platform metadata"
            );
        }
        assert_eq!(
            u32::from_le_bytes(bytes[252..].try_into().unwrap()),
            d::crc32c(&bytes[..252])
        );
        assert_eq!(io.1.get(), 1);
        let mut status = request();
        status[3] = 1;
        let (result, bytes) = invoke(&mut runtime, process, &mut io, diag_sys::OP_STATUS, status);
        assert_eq!(result, SysResult::Return(256));
        for (index, value) in platform[..4].iter().enumerate() {
            assert_eq!(word(&bytes, 8 + index), *value);
        }
        assert_eq!(io.1.get(), 2);
        runtime.grant_diagnostics(process.pid, DIAG_OWN).unwrap();
        let (result, _) = invoke(
            &mut runtime,
            process,
            &mut io,
            diag_sys::OP_PROFILE_REPORT,
            request(),
        );
        assert_eq!(result, SysResult::Error(Errno::Permission));
        assert_eq!(io.1.get(), 2, "permission denial reached PMU backend");
    }
}
fn setup(rights: u64) -> (TestRuntime, Boot) {
    reset();
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.grant_diagnostics(p.pid, rights).unwrap();
    r.dispatch().unwrap();
    (r, p)
}
fn recorded_events() -> Vec<d::Event> {
    let mut out = Vec::new();
    let mut cursor = d::Cursor::default();
    loop {
        match d::EVENTS.read(cursor).unwrap() {
            d::Read::Record { event, next } => {
                out.push(event);
                cursor = next;
            }
            d::Read::Gap { .. } => panic!("unexpected event gap"),
            d::Read::End { .. } => return out,
        }
    }
}
#[test]
fn actual_waitpid_nohang_retry_preserves_base_log_and_all_syscall_counters() {
    if service_test_in_fresh_process(concat!(
        module_path!(),
        "::actual_waitpid_nohang_retry_preserves_base_log_and_all_syscall_counters"
    )) {
        return;
    }
    let (mut r, parent) = setup(DIAG_ALL);
    let mut device = io();
    let child = r.fork(parent.pid, &mut device).unwrap();
    r.memory
        .write(parent.space, OUTPUT, b"keep-user-log")
        .unwrap();
    let mut w = request();
    w[5] = 13;
    w[9] = d::Severity::Info as u64;
    assert_eq!(
        invoke(&mut r, parent, &mut device, diag_sys::OP_LOG, w).0,
        SysResult::Return(13)
    );
    let identity = r.diagnostic_identity(parent.pid).unwrap();
    let before = d::EVENTS.status(0).unwrap();
    let calls = d::METRICS.snapshot(d::Metric::Syscall).unwrap();
    let errors = d::METRICS.snapshot(d::Metric::SyscallError).unwrap();
    for _ in 0..96 {
        assert_eq!(
            r.syscall(
                Call {
                    number: 47,
                    args: [child.pid.raw(), 1, 0]
                },
                &mut device
            ),
            SysResult::Error(Errno::Again)
        );
    }
    let after = d::EVENTS.status(0).unwrap();
    assert_eq!(
        (after.latest, after.used, after.losses.overwritten),
        (before.latest, before.used, before.losses.overwritten),
        "expected WNOHANG retries bypassed base filtering and displaced the user log"
    );
    assert_eq!(after.losses.filtered - before.losses.filtered, 96);
    let log = recorded_events()
        .into_iter()
        .find(|e| e.kind == d::Kind::UserLog)
        .unwrap();
    assert_eq!(log.identity, identity);
    assert_eq!(&log.text[..log.text_len as usize], b"keep-user-log");
    for (metric, before) in [
        (d::Metric::Syscall, calls),
        (d::Metric::SyscallError, errors),
    ] {
        let after = d::METRICS.snapshot(metric).unwrap();
        assert_eq!(after.clock_domain, parent.task.namespace());
        assert_eq!(
            after.count - before.count,
            96,
            "retry was removed from syscall metrics"
        );
        assert_eq!(after.buckets[0] - before.buckets[0], 96);
        assert_eq!(after.total, before.total);
    }
}
#[test]
fn actual_syscall_trace_keeps_retry_identity_real_errors_and_block_switch() {
    if service_test_in_fresh_process(concat!(
        module_path!(),
        "::actual_syscall_trace_keeps_retry_identity_real_errors_and_block_switch"
    )) {
        return;
    }
    struct FailedIo(Errno);
    impl DeviceIo for FailedIo {
        fn read(&mut self, _: u64, _: &mut [u8]) -> IoResult {
            IoResult::Failed {
                completed: 0,
                error: self.0,
            }
        }
        fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
            IoResult::Failed {
                completed: 0,
                error: self.0,
            }
        }
    }
    let (mut r, parent) = setup(DIAG_ALL);
    let mut device = FailedIo(Errno::Io);
    let child = r.fork(parent.pid, &mut device).unwrap();
    let identity = r.diagnostic_identity(parent.pid).unwrap();
    let mut w = request();
    w[7] = d::Kind::Syscall.mask() | d::Kind::Device.mask();
    w[6] = 2;
    let session = invoke(&mut r, parent, &mut device, diag_sys::OP_TRACE_START, w)
        .0
        .abi();
    assert!(session > 0);
    let writable = r.grant(parent.pid, 17, false, true).unwrap();
    r.memory.write(parent.space, OUTPUT, &[42]).unwrap();
    let start = d::EVENTS.status(0).unwrap().latest;
    for _ in 0..4 {
        assert_eq!(
            r.syscall(
                Call {
                    number: 47,
                    args: [child.pid.raw(), 1, 0]
                },
                &mut device
            ),
            SysResult::Error(Errno::Again)
        );
    }
    assert_eq!(
        r.syscall(
            Call {
                number: 0,
                args: [writable, OUTPUT, 1]
            },
            &mut device
        ),
        SysResult::Error(Errno::Permission)
    );
    assert_eq!(
        r.syscall(
            Call {
                number: 8,
                args: [u64::MAX, 0, 0]
            },
            &mut device
        ),
        SysResult::Error(Errno::BadHandle)
    );
    assert_eq!(
        r.syscall(
            Call {
                number: 1,
                args: [writable, OUTPUT, 1]
            },
            &mut device
        ),
        SysResult::Partial {
            completed: 0,
            external: 0,
            error: Errno::Io
        }
    );
    device.0 = Errno::Interrupted;
    assert_eq!(
        r.syscall(
            Call {
                number: 1,
                args: [writable, OUTPUT, 1]
            },
            &mut device
        ),
        SysResult::Partial {
            completed: 0,
            external: 0,
            error: Errno::Interrupted
        }
    );
    // The signal wait uses an internal negative sentinel, then returns typed Switch.
    assert_eq!(
        r.syscall(
            Call {
                number: 47,
                args: [child.pid.raw(), 0, 0]
            },
            &mut device
        ),
        SysResult::Switch
    );
    let rows: Vec<_> = recorded_events()
        .into_iter()
        .filter(|e| e.sequence > start)
        .collect();
    let syscalls: Vec<_> = rows.iter().filter(|e| e.kind == d::Kind::Syscall).collect();
    assert_eq!(syscalls.len(), 9);
    for event in &syscalls {
        assert_eq!(event.identity, identity);
        assert_eq!(event.session, session as u64);
        assert_eq!(event.flags & d::TASK_VALID, d::TASK_VALID);
    }
    assert_eq!(
        syscalls
            .iter()
            .filter(|e| e.id == 47
                && e.values[0] == (-(Errno::Again as i64)) as u64
                && e.severity == d::Severity::Info)
            .count(),
        4
    );
    for (id, error) in [
        (0, Errno::Permission),
        (8, Errno::BadHandle),
        (1, Errno::Io),
    ] {
        assert!(
            syscalls.iter().any(|e| e.id == id
                && e.values[0] == (-(error as i64)) as u64
                && e.severity == d::Severity::Warning),
            "real error lost Warning: {error:?}"
        );
    }
    assert!(rows.iter().any(|e| e.kind == d::Kind::Device
        && e.id == 1
        && e.values[0] == (-(Errno::Io as i64)) as u64
        && e.severity == d::Severity::Warning));
    assert!(syscalls.iter().any(|e| e.id == 1
        && e.values[0] == (-(Errno::Interrupted as i64)) as u64
        && e.severity == d::Severity::Info));
    assert!(syscalls
        .iter()
        .any(|e| e.id == 47 && e.values[0] == 0 && e.severity == d::Severity::Info));
    assert!(rows
        .iter()
        .any(|e| e.kind == d::Kind::Authorization && e.severity == d::Severity::Warning));
    d::TRACE.stop(identity, session as u64).unwrap();
}
#[test]
fn typed_syscall_controls_preserve_severity_without_abi_sign_inference() {
    let (r, p) = setup(DIAG_ALL);
    let identity = r.diagnostic_identity(p.pid).unwrap();
    let session = d::TRACE.start(identity, d::Filter::ALL).unwrap();
    for (id, result) in [
        SysResult::Switch,
        SysResult::Exited,
        SysResult::SignalReturn,
        SysResult::Replaced(p),
        SysResult::Forked(p),
        SysResult::Return(i64::MIN),
        SysResult::Error(Errno::Again),
        SysResult::Error(Errno::Interrupted),
        SysResult::Partial {
            completed: 1,
            external: 1,
            error: Errno::Io,
        },
    ]
    .into_iter()
    .enumerate()
    {
        r.diagnostic_syscall_result(p.pid, d::Kind::Syscall, 100 + id as u32, result);
        let event = recorded_events()
            .into_iter()
            .find(|e| e.id == 100 + id as u32)
            .unwrap();
        assert_eq!(
            event.severity,
            d::Severity::Info,
            "normal typed control became Warning"
        );
        assert_eq!(event.values[0], result.abi() as u64);
        assert_eq!(event.identity, identity);
    }
    r.diagnostic_record(p.pid, d::Kind::Task, 900, [u64::MAX, 0, 0, 0]);
    r.diagnostic_record(p.pid, d::Kind::Authorization, 901, [0; 4]);
    for id in [900, 901] {
        assert_eq!(
            recorded_events()
                .into_iter()
                .find(|e| e.id == id)
                .unwrap()
                .severity,
            d::Severity::Warning,
            "generic event policy changed"
        );
    }
    d::TRACE.stop(identity, session).unwrap();
}
struct CrashIo {
    calls: usize,
    fail: bool,
}
impl DeviceIo for CrashIo {
    fn read(&mut self, _: u64, _: &mut [u8]) -> IoResult {
        IoResult::Complete(0)
    }
    fn write(&mut self, _: u64, b: &[u8]) -> IoResult {
        IoResult::Complete(b.len())
    }
    fn diagnostics_reservation(&self, _: u64, _: usize) -> u64 {
        512
    }
    fn diagnostics_crash(&mut self, _: u64, _: u64, b: &mut [u8]) -> Result<usize, Errno> {
        self.calls += 1;
        if self.fail {
            Err(Errno::Io)
        } else {
            b.fill(0x42);
            Ok(b.len())
        }
    }
    fn diagnostics_history(&mut self, _: u64, _: &mut [u8]) -> Result<u64, Errno> {
        self.calls += 1;
        Err(Errno::NotFound)
    }
}
#[test]
fn permission_precedes_pointer_clear_and_backend_side_effects() {
    let (mut r, p) = setup(0);
    let mut io = CrashIo {
        calls: 0,
        fail: false,
    };
    let before = [d::EVENTS.status(0).unwrap(), d::EVENTS.status(1).unwrap()];
    let trace_before = d::TRACE.status().unwrap();
    let profile_before = d::PROFILE.status().unwrap();
    let required = [
        (diag_sys::OP_STATUS, DIAG_OWN),
        (diag_sys::OP_LOG, DIAG_LOG),
        (diag_sys::OP_EVENTS, DIAG_OWN),
        (diag_sys::OP_STATS, DIAG_OWN | DIAG_SYSTEM),
        (diag_sys::OP_SNAPSHOT, DIAG_OWN),
        (diag_sys::OP_TRACE_START, DIAG_TRACE),
        (diag_sys::OP_TRACE_STOP, DIAG_TRACE),
        (diag_sys::OP_TRACE_SHOW, DIAG_TRACE),
        (diag_sys::OP_TRACE_EXPORT, DIAG_OWN | DIAG_TRACE),
        (diag_sys::OP_PROFILE_START, DIAG_PROFILE),
        (diag_sys::OP_PROFILE_STOP, DIAG_PROFILE),
        (diag_sys::OP_PROFILE_REPORT, DIAG_PROFILE),
        (diag_sys::OP_CRASH_LIST, DIAG_RAW),
        (diag_sys::OP_CRASH_READ, DIAG_RAW),
        (diag_sys::OP_CRASH_CLEAR, DIAG_RAW | DIAG_CLEAR),
        (diag_sys::OP_CLEAR, DIAG_CLEAR),
        (diag_sys::OP_FREEZE, DIAG_CLEAR),
        (diag_sys::OP_FOLLOW, DIAG_OWN),
        (diag_sys::OP_HISTORY, DIAG_SYSTEM),
        (diag_sys::OP_HISTORY_CLEAR, DIAG_SYSTEM | DIAG_CLEAR),
    ];
    // Try every subset of the seven rights. Every operation missing even one
    // required bit must reject before touching the intentionally invalid
    // request pointer or invoking a device backend.
    for rights in 0..=DIAG_ALL {
        r.grant_diagnostics(p.pid, rights).unwrap();
        for (op, mask) in required {
            if rights & mask == mask {
                continue;
            }
            assert_eq!(
                r.syscall(
                    Call {
                        number: diag_sys::SYSCALL,
                        args: [op, u64::MAX, 128]
                    },
                    &mut io
                ),
                SysResult::Error(Errno::Permission),
                "operation {op} must be denied with rights {rights:#x}"
            );
        }
        assert_eq!(io.calls, 0, "rights {rights:#x}");
        assert_eq!(r.stats().physical.pinned, 0, "rights {rights:#x}");
        assert_eq!(r.io_totals(), (0, 0), "rights {rights:#x}");
        assert_eq!(
            [d::EVENTS.status(0).unwrap(), d::EVENTS.status(1).unwrap()],
            before
        );
        assert_eq!(d::TRACE.status().unwrap(), trace_before);
        assert_eq!(d::PROFILE.status().unwrap(), profile_before);
    }
    r.grant_diagnostics(p.pid, 0).unwrap();
    let mut foreign = runtime();
    let other = foreign.spawn(&elf(), Spawn::default()).unwrap();
    assert_eq!(
        r.grant_diagnostics(other.pid, DIAG_ALL),
        Err(Errno::Permission)
    );
    assert_eq!(r.process(p.pid).unwrap().diagnostics, 0);
}
#[test]
fn output_boundary_invalid_filter_and_generation_leave_no_pins() {
    let (mut r, p) = setup(DIAG_ALL);
    let mut dev = io();
    let initial = r.stats();
    let mut w = request();
    w[4] = USER_END - 128;
    assert_eq!(
        invoke(&mut r, p, &mut dev, 0, w).0,
        SysResult::Error(Errno::Fault)
    );
    for (index, value) in [
        (6, 8),
        (7, 1 << 16),
        (8, 65536),
        (9, 6),
        (15, u32::MAX as u64 + 1),
    ] {
        let mut w = request();
        w[index] = value;
        assert_eq!(
            invoke(&mut r, p, &mut dev, 2, w).0,
            SysResult::Error(Errno::Invalid)
        );
    }
    let mut w = request();
    w[2] = d::EVENTS.status(0).unwrap().generation + 1;
    assert_eq!(
        invoke(&mut r, p, &mut dev, 15, w).0,
        SysResult::Error(Errno::Stale)
    );
    assert_eq!(r.stats().physical.pinned, 0);
    assert_eq!(r.stats().spaces, initial.spaces);
    r.exit(p.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    assert_eq!(r.stats().physical.free, 128);
}
#[test]
fn user_log_identity_cannot_be_forged_and_raw_payload_is_redacted() {
    let (mut r, p) = setup(DIAG_LOG | DIAG_OWN);
    let mut dev = io();
    r.memory.write(p.space, OUTPUT, b"hello\n\x1b[31m").unwrap();
    let mut w = request();
    w[4] = OUTPUT;
    w[5] = 11;
    w[9] = 2;
    assert_eq!(invoke(&mut r, p, &mut dev, 1, w).0, SysResult::Return(11));
    let mut w = request();
    w[7] = d::Kind::UserLog.mask();
    let (result, out) = invoke(&mut r, p, &mut dev, 2, w);
    assert_eq!(result, SysResult::Return(256));
    let e = d::Event::decode(&out).unwrap();
    assert_eq!(e.identity, r.diagnostic_identity(p.pid).unwrap());
    assert_eq!(e.source, d::Source::User);
    assert_eq!(e.kind, d::Kind::UserLog);
    assert_eq!(e.id, 1);
    assert!(e.flags & d::REDACTED != 0);
    assert_eq!(e.values, [0; 4]);
    assert!(!e.text.contains(&27));
}
#[test]
fn own_filter_blocks_other_runtime_and_system_own_flag_is_honored() {
    let (mut r, p) = setup(DIAG_SYSTEM);
    let mut dev = io();
    let mine = r.diagnostic_identity(p.pid).unwrap();
    let mut event = d::Event::new(d::Kind::UserLog, 44, 0);
    event.identity = mine;
    event.flags |= d::TASK_VALID;
    event.values = [0xdeadbeef; 4];
    d::EVENTS.emit(event).unwrap();
    let mut foreign = event;
    foreign.identity.namespace += 1;
    foreign.id = 45;
    d::EVENTS.emit(foreign).unwrap();
    let mut w = request();
    w[6] = 2;
    w[7] = d::Kind::UserLog.mask();
    w[15] = 45;
    assert_eq!(
        invoke(&mut r, p, &mut dev, 2, w).0,
        SysResult::Error(Errno::Permission),
        "SYSTEM visibility does not grant the live-event operation without OWN"
    );
    r.grant_diagnostics(p.pid, DIAG_OWN).unwrap();
    let (_, out) = invoke(&mut r, p, &mut dev, 2, w);
    assert_eq!(word(&out, 1), 3);
    w[15] = 44;
    let (_, out) = invoke(&mut r, p, &mut dev, 2, w);
    let e = d::Event::decode(&out).unwrap();
    assert_eq!(e.values, [0; 4]);
    r.grant_diagnostics(p.pid, DIAG_ALL).unwrap();
    let (_, out) = invoke(&mut r, p, &mut dev, 2, w);
    assert_eq!(d::Event::decode(&out).unwrap().values, [0xdeadbeef; 4]);
}
#[test]
fn trace_profile_controller_survives_child_exit_and_revokes_with_shell() {
    let (mut r, shell) = setup(DIAG_ALL);
    let mut dev = io();
    let child = r.fork(shell.pid, &mut dev).unwrap();
    assert_eq!(r.process(child.pid).unwrap().diagnostics, DIAG_ALL);
    let mut w = request();
    w[7] = d::Kind::Syscall.mask();
    let mut bytes = [0; 128];
    for (i, n) in w.iter().enumerate() {
        bytes[i * 8..i * 8 + 8].copy_from_slice(&n.to_le_bytes());
    }
    r.memory.write(child.space, REQUEST, &bytes).unwrap();
    let start = super::super::diagnostics::execute(
        &mut r,
        child.pid,
        Call {
            number: diag_sys::SYSCALL,
            args: [5, REQUEST, 128],
        },
        &mut dev,
    );
    assert!(start.abi() > 0);
    let owner = r.diagnostic_identity(shell.pid).unwrap();
    assert_eq!(d::TRACE.status().unwrap().owner, owner);
    r.exit(child.pid, Exit::Code(0)).unwrap();
    assert!(d::TRACE.status().unwrap().active);
    r.grant_diagnostics(shell.pid, DIAG_OWN).unwrap();
    assert!(!d::TRACE.status().unwrap().active);
}
#[test]
fn follow_sleeps_without_pins_and_interrupts_via_original_runtime() {
    let (mut r, parent) = setup(DIAG_ALL);
    let mut dev = io();
    let child = r
        .spawn(
            &elf(),
            Spawn {
                parent: Some(parent.pid),
                ..Spawn::default()
            },
        )
        .unwrap();
    let mut w = request();
    w[7] = d::Kind::UserLog.mask();
    w[15] = 98765;
    let result = invoke(&mut r, parent, &mut dev, 17, w).0;
    assert_eq!(result, SysResult::Switch);
    assert_eq!(r.stats().physical.pinned, 0);
    assert_eq!(r.dispatch().unwrap().unwrap().pid, child.pid);
    // A child cannot interrupt its parent. The authoritative caller can cancel itself.
    assert_eq!(r.interrupt(child.pid, parent.pid), Err(Errno::Permission));
    r.grant_diagnostics(parent.pid, 0).unwrap();
    r.tick().unwrap();
    r.poll_io(&mut dev).unwrap();
    let next = r.dispatch().unwrap().unwrap();
    assert_eq!(next.pid, parent.pid);
    assert_eq!(next.resume, Some(-(Errno::Permission as i64)));
}
#[test]
fn crash_backend_failure_is_charged_and_output_is_not_reported() {
    let (mut r, p) = setup(DIAG_ALL);
    let mut dev = CrashIo {
        calls: 0,
        fail: true,
    };
    assert_eq!(
        invoke(&mut r, p, &mut dev, 12, request()).0,
        SysResult::Error(Errno::Io)
    );
    assert_eq!(dev.calls, 1);
    assert_eq!(r.io_totals(), (512, 0));
    assert_eq!(r.stats().physical.pinned, 0);
    dev.fail = false;
    assert_eq!(
        invoke(&mut r, p, &mut dev, 13, request()).0,
        SysResult::Return(256)
    );
    assert_eq!(r.io_totals(), (1024, 256));
}
#[test]
fn snapshot_uses_authoritative_memory_and_thread_rows() {
    let (mut r, p) = setup(DIAG_ALL);
    let mut dev = io();
    let mut w = request();
    let (_, out) = invoke(&mut r, p, &mut dev, 4, w);
    assert_eq!(word(&out, 1), 8);
    assert_eq!(word(&out, 3), 1);
    assert_eq!(word(&out, 4), 1);
    w[3] = 1;
    let (_, out) = invoke(&mut r, p, &mut dev, 4, w);
    assert_eq!(word(&out, 1), 9);
    assert_eq!(word(&out, 6), p.pid.raw());
    let usage = r.memory.usage(p.space).unwrap();
    assert_eq!(word(&out, 10), usage.committed as u64);
    assert_eq!(word(&out, 11), usage.resident as u64);
    w[3] = 2;
    let (_, out) = invoke(&mut r, p, &mut dev, 4, w);
    assert_eq!(word(&out, 1), 10);
}
#[test]
fn sha256_identity_matches_standard_padding_vectors_and_loaded_elf() {
    fn hex(bytes: [u8; 32]) -> std::string::String {
        use std::fmt::Write;
        let mut s = std::string::String::new();
        for b in bytes {
            std::write!(&mut s, "{b:02x}").unwrap();
        }
        s
    }
    for (input, expected) in [
        (
            b"".as_slice(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            b"abc".as_slice(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".as_slice(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
    ] {
        assert_eq!(hex(super::super::image_identity::sha256(input)), expected);
    }
    assert_eq!(
        hex(super::super::image_identity::sha256(&vec![b'a'; 1_000_000])),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
    let (mut r, p) = setup(DIAG_ALL);
    assert_eq!(
        r.diagnostic_image(p.pid).unwrap(),
        super::super::image_identity::sha256(&elf())
    );
    let child = r.fork(p.pid, &mut io()).unwrap();
    assert_eq!(r.diagnostic_image(child.pid), r.diagnostic_image(p.pid));
}
#[test]
fn actual_parent_interrupt_cancels_follow_and_restart_revalidates_rights() {
    let (mut r, parent) = setup(DIAG_ALL);
    let child = r
        .spawn(
            &elf(),
            Spawn {
                parent: Some(parent.pid),
                ..Spawn::default()
            },
        )
        .unwrap();
    let mut dev = io();
    r.dispatch().unwrap();
    assert_eq!(r.current(), Some(child.pid));
    let mut w = request();
    w[7] = d::Kind::UserLog.mask();
    w[15] = 54321;
    assert_eq!(invoke(&mut r, child, &mut dev, 17, w).0, SysResult::Switch);
    r.dispatch().unwrap();
    assert_eq!(r.current(), Some(parent.pid));
    r.interrupt(parent.pid, child.pid).unwrap();
    let next = r.dispatch().unwrap().unwrap();
    assert_eq!(next.pid, child.pid);
    assert_eq!(next.resume, Some(-(Errno::Interrupted as i64)));
    assert_eq!(r.stats().physical.pinned, 0);
    r.grant_diagnostics(child.pid, 0).unwrap();
    assert_eq!(
        r.syscall(
            Call {
                number: 25,
                args: [0; 3]
            },
            &mut dev
        ),
        SysResult::Error(Errno::Permission)
    );
}
#[test]
fn process_cannot_escalate_diagnostics_and_losing_rights_does_not_mutate_shell() {
    let (mut r, parent) = setup(DIAG_ALL);
    let mut dev = io();
    let child = r.fork(parent.pid, &mut dev).unwrap();
    r.dispatch().unwrap();
    assert_eq!(r.current(), Some(child.pid));
    let mut w = request();
    w[3] = DIAG_OWN;
    assert_eq!(
        invoke(&mut r, child, &mut dev, 18, w).0,
        SysResult::Return(0)
    );
    assert_eq!(r.process(parent.pid).unwrap().diagnostics, DIAG_ALL);
    w[3] = DIAG_ALL;
    assert_eq!(
        invoke(&mut r, child, &mut dev, 18, w).0,
        SysResult::Error(Errno::Permission)
    );
    assert_eq!(r.process(child.pid).unwrap().diagnostics, DIAG_OWN);
    assert_eq!(
        invoke(&mut r, child, &mut dev, 3, request()).0,
        SysResult::Error(Errno::Permission)
    );
}
#[test]
fn controller_requires_the_same_trace_or_profile_right() {
    let (mut r, parent) = setup(DIAG_PROFILE);
    let mut dev = io();
    let child = r.fork(parent.pid, &mut dev).unwrap();
    r.grant_diagnostics(child.pid, DIAG_ALL).unwrap();
    r.dispatch().unwrap();
    assert_eq!(r.current(), Some(child.pid));
    let n = invoke(&mut r, child, &mut dev, 5, request()).0;
    assert!(n.abi() > 0);
    assert_eq!(
        d::TRACE.status().unwrap().owner,
        r.diagnostic_identity(child.pid).unwrap()
    );
    r.exit(child.pid, Exit::Code(0)).unwrap();
    assert!(!d::TRACE.status().unwrap().active);
}
struct HistoryIo {
    calls: usize,
    event: d::Event,
    valid: bool,
}
impl DeviceIo for HistoryIo {
    fn read(&mut self, _: u64, _: &mut [u8]) -> IoResult {
        IoResult::Complete(0)
    }
    fn write(&mut self, _: u64, b: &[u8]) -> IoResult {
        IoResult::Complete(b.len())
    }
    fn diagnostics_history(&mut self, sequence: u64, out: &mut [u8]) -> Result<u64, Errno> {
        self.calls += 1;
        if sequence > 71 {
            return Err(Errno::NotFound);
        }
        if sequence != 0 && sequence < 71 {
            return Err(Errno::Stale);
        }
        out.copy_from_slice(&self.event.encode());
        if !self.valid {
            out[112] ^= 1;
        }
        Ok(71)
    }
}
#[test]
fn persistent_history_keeps_disk_cursor_distinct_and_validates_crc_before_redaction() {
    let (mut r, p) = setup(DIAG_SYSTEM);
    let mut event = d::Event::new(d::Kind::Memory, 100, 0);
    event.values = [0xffff888812345678, 1, 2, 3];
    event.flags |= d::ADDRESS_PAYLOAD;
    event.sequence = 7;
    let mut dev = HistoryIo {
        calls: 0,
        event,
        valid: true,
    };
    let (result, out) = invoke(&mut r, p, &mut dev, 19, request());
    assert_eq!(result, SysResult::Return(71));
    let e = d::Event::decode(&out).unwrap();
    assert_eq!(e.sequence, 7);
    assert_eq!(e.values, [0; 4]);
    assert!(e.flags & d::REDACTED != 0);
    assert_eq!(e.flags & d::ADDRESS_PAYLOAD, 0);
    assert_eq!(r.io_totals(), (512, 256));
    let mut w = request();
    w[3] = 70;
    assert_eq!(
        invoke(&mut r, p, &mut dev, 19, w).0,
        SysResult::Error(Errno::Stale)
    );
    w[3] = 72;
    assert_eq!(
        invoke(&mut r, p, &mut dev, 19, w).0,
        SysResult::Error(Errno::NotFound)
    );
    dev.valid = false;
    assert_eq!(
        invoke(&mut r, p, &mut dev, 19, request()).0,
        SysResult::Error(Errno::Io)
    );
    assert_eq!(r.stats().physical.pinned, 0);
    r.grant_diagnostics(p.pid, DIAG_OWN).unwrap();
    let before = dev.calls;
    assert_eq!(
        r.syscall(
            Call {
                number: diag_sys::SYSCALL,
                args: [19, u64::MAX, 128]
            },
            &mut dev
        ),
        SysResult::Error(Errno::Permission)
    );
    assert_eq!(dev.calls, before);
}
struct BoundsHistoryIo {
    out: [u8; 256],
    result: u64,
    calls: usize,
    requested: u64,
}
impl DeviceIo for BoundsHistoryIo {
    fn read(&mut self, _: u64, _: &mut [u8]) -> IoResult {
        IoResult::Complete(0)
    }
    fn write(&mut self, _: u64, b: &[u8]) -> IoResult {
        IoResult::Complete(b.len())
    }
    fn diagnostics_history(&mut self, sequence: u64, out: &mut [u8]) -> Result<u64, Errno> {
        self.calls += 1;
        self.requested = sequence;
        out.copy_from_slice(&self.out);
        Ok(self.result)
    }
}
fn history_bounds(latest: u64) -> BoundsHistoryIo {
    let mut out = [0; 256];
    out[..8].copy_from_slice(b"ELDS0001");
    for (i, value) in [11, latest.saturating_sub(127).max(1), latest, 128, 1, 0]
        .iter()
        .enumerate()
    {
        out[(i + 1) * 8..(i + 2) * 8].copy_from_slice(&value.to_le_bytes());
    }
    history_bounds_crc(&mut out);
    BoundsHistoryIo {
        out,
        result: 0,
        calls: 0,
        requested: 0,
    }
}
fn history_bounds_crc(out: &mut [u8; 256]) {
    let crc = d::crc32c(&out[..252]);
    out[252..].copy_from_slice(&crc.to_le_bytes());
}
#[test]
fn history_bounds_uses_system_authority_original_budget_and_pinned_copy() {
    for latest in [0, 1, 71, 128, 129, i64::MAX as u64] {
        let (mut r, p) = setup(DIAG_SYSTEM);
        let mut io = history_bounds(latest);
        let mut w = request();
        w[3] = u64::MAX;
        let (result, out) = invoke(&mut r, p, &mut io, diag_sys::OP_HISTORY, w);
        assert_eq!(result, SysResult::Return(0));
        assert_eq!(out, io.out);
        assert_eq!((io.calls, io.requested), (1, u64::MAX));
        assert_eq!(
            (word(&out, 2), word(&out, 3), word(&out, 4)),
            (latest.saturating_sub(127).max(1), latest, 128)
        );
        assert_eq!(r.io_totals(), (512, 256));
        assert_eq!(r.stats().physical.pinned, 0);
    }
}
#[test]
fn history_bounds_denies_missing_system_or_invalid_output_before_backend() {
    for rights in [0, DIAG_OWN, DIAG_RAW, DIAG_ALL & !DIAG_SYSTEM] {
        let (mut r, p) = setup(rights);
        let mut io = history_bounds(157);
        let mut w = request();
        w[3] = u64::MAX;
        assert_eq!(
            invoke(&mut r, p, &mut io, diag_sys::OP_HISTORY, w).0,
            SysResult::Error(Errno::Permission)
        );
        assert_eq!(io.calls, 0);
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(r.stats().physical.pinned, 0);
    }
    let (mut r, p) = setup(DIAG_SYSTEM);
    let mut io = history_bounds(157);
    let mut w = request();
    w[3] = u64::MAX;
    w[4] = USER_END - 255;
    assert_eq!(
        invoke(&mut r, p, &mut io, diag_sys::OP_HISTORY, w).0,
        SysResult::Error(Errno::Fault)
    );
    assert_eq!(io.calls, 0);
    assert_eq!(r.io_totals(), (0, 0));
    assert_eq!(r.stats().physical.pinned, 0);
}
#[test]
fn history_bounds_rejects_crc_type_range_reserved_and_nonzero_result() {
    for corruption in 0..10 {
        let (mut r, p) = setup(DIAG_SYSTEM);
        let mut io = history_bounds(157);
        match corruption {
            0 => io.out[252] ^= 1,
            1 => io.out[0] ^= 1,
            2 => io.out[8] = 12,
            3 => io.out[16..24].copy_from_slice(&31u64.to_le_bytes()),
            4 => io.out[24..32].copy_from_slice(&u64::MAX.to_le_bytes()),
            5 => io.out[32..40].copy_from_slice(&127u64.to_le_bytes()),
            6 => io.out[56] = 1,
            7 => io.out = d::Event::new(d::Kind::Memory, 1, 0).encode(),
            8 => io.result = 157,
            9 => {
                io = history_bounds(0);
                io.out[16..24].copy_from_slice(&0u64.to_le_bytes());
            }
            _ => unreachable!(),
        }
        if corruption != 0 {
            history_bounds_crc(&mut io.out);
        }
        let before = [0xa5; 256];
        r.memory.write(p.space, OUTPUT, &before).unwrap();
        let mut w = request();
        w[3] = u64::MAX;
        let (result, out) = invoke(&mut r, p, &mut io, diag_sys::OP_HISTORY, w);
        assert_eq!(
            result,
            SysResult::Error(Errno::Io),
            "bounds corruption {corruption}"
        );
        assert_eq!(out, before, "invalid metadata must not reach userspace");
        assert_eq!(r.io_totals(), (512, 0));
        assert_eq!(r.stats().physical.pinned, 0);
    }
}
#[test]
fn history_zero_return_is_metadata_only_for_the_reserved_sentinel() {
    for sequence in [0, 1, 157, i64::MAX as u64] {
        let (mut r, p) = setup(DIAG_SYSTEM);
        let mut io = history_bounds(157);
        let mut w = request();
        w[3] = sequence;
        assert_eq!(
            invoke(&mut r, p, &mut io, diag_sys::OP_HISTORY, w).0,
            SysResult::Error(Errno::Io)
        );
        assert_eq!(r.stats().physical.pinned, 0);
    }
}
#[test]
fn user_log_byte_cost_is_charged_on_original_process_budget() {
    let (mut r, p) = setup(DIAG_ALL);
    let mut dev = io();
    r.memory.write(p.space, OUTPUT, b"cost").unwrap();
    let mut w = request();
    w[5] = 4;
    w[9] = 2;
    assert_eq!(invoke(&mut r, p, &mut dev, 1, w).0, SysResult::Return(4));
    assert_eq!(r.io_totals(), (4, 4));
}

fn self_io_request() -> [u64; 16] {
    let mut w = request();
    w[3] = 2;
    w
}
fn assert_self_io_frame(out: &[u8; 256], process: Boot, tid: u64, totals: (u64, u64)) {
    assert_eq!(&out[..8], b"ELDS0001");
    assert_eq!(word(out, 1), 12);
    assert_eq!(
        (
            word(out, 2),
            word(out, 3),
            word(out, 4),
            word(out, 5),
            word(out, 6)
        ),
        (
            process.task.namespace(),
            process.task.slot() as u64,
            process.task.generation() as u64,
            process.pid.raw(),
            tid
        )
    );
    assert_eq!((word(out, 7), word(out, 8)), totals);
    assert!(out[72..252].iter().all(|byte| *byte == 0));
    assert_eq!(
        u32::from_le_bytes(out[252..].try_into().unwrap()),
        d::crc32c(&out[..252])
    );
}

#[test]
fn self_io_preserves_exact_768_charge_while_other_client_drain_completes() {
    struct ClearIo(usize);
    impl DeviceIo for ClearIo {
        fn read(&mut self, _: u64, _: &mut [u8]) -> IoResult {
            IoResult::Complete(0)
        }
        fn write(&mut self, _: u64, b: &[u8]) -> IoResult {
            IoResult::Complete(b.len())
        }
        fn diagnostics_history_clear(
            &mut self,
            generation: u64,
            through: u64,
        ) -> Result<u64, Errno> {
            assert_eq!((generation, through), (4, 135));
            self.0 += 1;
            Ok(5)
        }
    }
    let (mut r, p) = setup(DIAG_OWN | DIAG_SYSTEM | DIAG_CLEAR);
    let background = r.spawn(&elf(), Spawn::default()).unwrap();
    let owner = r.io_owner(background.pid).unwrap();
    let pending = match r.begin_service_io(owner, 512) {
        ServiceIoStart::Admitted(lease) => lease,
        other => panic!("background admission failed: {other:?}"),
    };
    let mut device = ClearIo(0);
    let tid = r.diagnostic_identity(p.pid).unwrap().tid;
    let (result, before) = invoke(
        &mut r,
        p,
        &mut device,
        diag_sys::OP_STATUS,
        self_io_request(),
    );
    assert_eq!(result, SysResult::Return(256));
    assert_self_io_frame(&before, p, tid, (256, 0));
    let global_before = (768, 0);
    r.complete_service_io(pending, 512).unwrap();
    let pending = match r.begin_service_io(owner, 512) {
        ServiceIoStart::Admitted(lease) => lease,
        other => panic!("second background admission failed: {other:?}"),
    };
    r.complete_service_io(pending, 512).unwrap();
    let mut clear = request();
    clear[2] = 4;
    clear[3] = 135;
    clear[4] = u64::MAX;
    clear[5] = 0;
    assert_eq!(
        invoke(&mut r, p, &mut device, diag_sys::OP_HISTORY_CLEAR, clear).0,
        SysResult::Return(5)
    );
    let (result, after) = invoke(
        &mut r,
        p,
        &mut device,
        diag_sys::OP_STATUS,
        self_io_request(),
    );
    assert_eq!(result, SysResult::Return(256));
    assert_self_io_frame(&after, p, tid, (1024, 768));
    assert_eq!(
        (
            word(&after, 7) - word(&before, 7),
            word(&after, 8) - word(&before, 8)
        ),
        (768, 768)
    );
    assert_eq!(r.io.client_totals(background.task), Ok((1024, 1024)));
    // STATUS is admitted before serializing and completed after copying its frame.
    let global_after_snapshot = (r.io_totals().0, r.io_totals().1 - 256);
    assert_eq!(
        (
            global_after_snapshot.0 - global_before.0,
            global_after_snapshot.1 - global_before.1
        ),
        (1280, 1792)
    );
    assert_eq!(device.0, 1);
    assert_eq!(r.stats().physical.pinned, 0);
}

#[test]
fn self_io_requires_own_authority_and_rejects_external_identity_filters() {
    let (mut r, p) = setup(0);
    let mut device = io();
    assert_eq!(
        invoke(
            &mut r,
            p,
            &mut device,
            diag_sys::OP_STATUS,
            self_io_request()
        )
        .0,
        SysResult::Error(Errno::Permission)
    );
    assert_eq!(r.io_totals(), (0, 0));
    let other = r.spawn(&elf(), Spawn::default()).unwrap();
    for rights in [DIAG_OWN, DIAG_ALL] {
        r.grant_diagnostics(p.pid, rights).unwrap();
        for (index, value) in [
            (2, other.task.namespace()),
            (6, 2),
            (7, 1),
            (8, 1),
            (9, 1),
            (10, 1),
            (11, 1),
            (12, other.pid.raw()),
            (13, 2),
            (14, other.pid.raw()),
            (15, 1),
        ] {
            let before = r.io_totals();
            let marker = [0xa5; 256];
            r.memory.write(p.space, OUTPUT, &marker).unwrap();
            let mut bad = self_io_request();
            bad[index] = value;
            let (result, out) = invoke(&mut r, p, &mut device, diag_sys::OP_STATUS, bad);
            assert_eq!(
                result,
                SysResult::Error(Errno::Invalid),
                "foreign/filter field {index}"
            );
            assert_eq!(out, marker);
            assert_eq!(r.io_totals(), before, "rejected field {index} charged I/O");
            assert_eq!(r.stats().physical.pinned, 0);
        }
        let previous = r.io.client_totals(p.task).unwrap();
        let tid = r.diagnostic_identity(p.pid).unwrap().tid;
        let (result, out) = invoke(
            &mut r,
            p,
            &mut device,
            diag_sys::OP_STATUS,
            self_io_request(),
        );
        assert_eq!(result, SysResult::Return(256));
        assert_self_io_frame(&out, p, tid, (previous.0 + 256, previous.1));
        assert_eq!(r.io.client_totals(other.task), Ok((0, 0)));
    }
}

#[test]
fn self_io_sibling_thread_keeps_original_budget_key_and_real_current_tid() {
    let (mut r, p) = setup(DIAG_OWN);
    let mut device = io();
    let leader_tid = r.diagnostic_identity(p.pid).unwrap().tid;
    let (result, before) = invoke(
        &mut r,
        p,
        &mut device,
        diag_sys::OP_STATUS,
        self_io_request(),
    );
    assert_eq!(result, SysResult::Return(256));
    assert_self_io_frame(&before, p, leader_tid, (256, 0));
    let base = IMAGE_END + 20 * 8192;
    r.memory
        .map(p.space, base, 2, Permissions::WRITE, Source::Anonymous)
        .unwrap();
    let sibling_tid = r
        .create_thread(
            p.pid,
            ThreadStart {
                entry: p.entry,
                stack: base + 8192 - 8,
                tls: base,
                argument: 0,
            },
        )
        .unwrap();
    let sibling = r.dispatch_on(1).unwrap().unwrap();
    assert_eq!(sibling.pid, p.pid);
    assert_ne!(sibling.task, p.task);
    assert_eq!(r.current_thread().unwrap().1, p.pid);
    assert_eq!(r.diagnostic_identity(p.pid).unwrap().tid, sibling_tid.raw());
    let (result, out) = invoke(
        &mut r,
        sibling,
        &mut device,
        diag_sys::OP_STATUS,
        self_io_request(),
    );
    assert_eq!(result, SysResult::Return(256));
    assert_self_io_frame(&out, p, sibling_tid.raw(), (512, 256));
    assert_ne!(word(&out, 6), leader_tid);
    assert_eq!(
        r.io.client_totals(sibling.task),
        Err(crate::task_runtime::policy::IoError::Stale)
    );
    assert_eq!(r.io.client_totals(p.task), Ok((512, 512)));
    assert_eq!(r.stats().physical.pinned, 0);
}
#[test]
fn actual_runtime_tick_and_blocked_interval_feed_original_tick_histograms() {
    let (mut r, p) = setup(DIAG_ALL);
    let domain = p.task.namespace();
    let before = d::METRICS.snapshot(d::Metric::Runtime).unwrap();
    r.tick().unwrap();
    let after = d::METRICS.snapshot(d::Metric::Runtime).unwrap();
    if before.clock_domain == 0 || before.clock_domain == domain {
        assert_eq!(
            (after.count - before.count, after.total - before.total),
            (1, 1)
        );
        assert_eq!(after.clock_domain, domain);
    } else {
        assert_eq!(after, before);
    }
    let before = d::METRICS.snapshot(d::Metric::Wait).unwrap();
    let mut dev = io();
    let deadline = r.now() + 3;
    assert_eq!(
        r.syscall(
            Call {
                number: 26,
                args: [deadline, 0, 0]
            },
            &mut dev
        ),
        SysResult::Switch
    );
    r.dispatch().unwrap();
    for _ in 0..3 {
        r.tick().unwrap();
        r.poll_io(&mut dev).unwrap();
    }
    assert_eq!(r.dispatch().unwrap().unwrap().resume, Some(0));
    let after = d::METRICS.snapshot(d::Metric::Wait).unwrap();
    if before.clock_domain == 0 || before.clock_domain == domain {
        assert_eq!(
            (after.count - before.count, after.total - before.total),
            (1, 3)
        );
        assert_eq!(after.clock_domain, domain);
    } else {
        assert_eq!(after, before);
    }
    std::println!(
        "PRODUCER_TICKS_RUNTIME=1 WAIT=3 domain={domain} original_clock_domain_preserved=true"
    );
}

#[test]
fn targeted_trace_validates_all_identity_fields_and_rejects_foreign_runtime() {
    let (mut r, p) = setup(DIAG_ALL);
    let mut device = io();
    let target = r.diagnostic_identity(p.pid).unwrap();
    let mut base = request();
    base[2] = target.namespace;
    base[3] = (u64::from(target.generation) << 32) | u64::from(target.slot);
    base[4] = target.pid;
    base[5] = target.tid;
    base[6] = diag_sys::FLAG_TARGET;
    for (field, change, error) in [
        (2, 1, Errno::Permission),
        (3, 1, Errno::Stale),
        (3, 1 << 32, Errno::Stale),
        (4, 1, Errno::Stale),
        (5, 1, Errno::Stale),
    ] {
        let mut bad = base;
        bad[field] += change;
        assert_eq!(
            invoke(&mut r, p, &mut device, diag_sys::OP_TRACE_START, bad).0,
            SysResult::Error(error)
        );
        assert!(!d::TRACE.active());
    }
    let mut both = base;
    both[6] |= 2;
    assert_eq!(
        invoke(&mut r, p, &mut device, diag_sys::OP_TRACE_START, both).0,
        SysResult::Error(Errno::Invalid)
    );
    assert!(
        invoke(&mut r, p, &mut device, diag_sys::OP_TRACE_START, base)
            .0
            .abi()
            > 0
    );
    let state = d::TRACE.status().unwrap();
    assert_eq!(state.filter.identity, target);
    assert!(state.filter.identity_enabled);
    let (_, out) = invoke(&mut r, p, &mut device, diag_sys::OP_TRACE_SHOW, request());
    assert_eq!(
        (
            word(&out, 15),
            word(&out, 16),
            word(&out, 17),
            word(&out, 18),
            word(&out, 19),
            word(&out, 20)
        ),
        (
            1,
            target.namespace,
            target.slot as u64,
            target.generation as u64,
            target.pid,
            target.tid
        )
    );
    r.exit(p.pid, Exit::Code(0)).unwrap();
    assert!(!d::TRACE.active());
}

#[test]
fn trace_own_uses_shell_controller_and_target_exit_retires_only_its_session() {
    let (mut r, shell) = setup(DIAG_ALL);
    let mut device = io();
    let child = r.fork(shell.pid, &mut device).unwrap();
    let mut w = request();
    w[6] = 2;
    let mut bytes = [0; 128];
    for (index, value) in w.iter().enumerate() {
        bytes[index * 8..index * 8 + 8].copy_from_slice(&value.to_le_bytes());
    }
    r.memory.write(child.space, REQUEST, &bytes).unwrap();
    assert!(
        diag_sys::execute(
            &mut r,
            child.pid,
            Call {
                number: diag_sys::SYSCALL,
                args: [diag_sys::OP_TRACE_START, REQUEST, 128]
            },
            &mut device
        )
        .abi()
            > 0
    );
    let owner = r.diagnostic_identity(shell.pid).unwrap();
    assert_eq!(d::TRACE.status().unwrap().filter.identity, owner);
    r.exit(child.pid, Exit::Code(0)).unwrap();
    assert!(
        d::TRACE.active(),
        "short CLI exit must not revoke the parent target"
    );
    d::TRACE.revoke(owner).unwrap();
    let target = r.spawn(&elf(), Spawn::default()).unwrap();
    let identity = r.diagnostic_identity(target.pid).unwrap();
    let mut w = request();
    w[6] = diag_sys::FLAG_TARGET;
    w[2] = identity.namespace;
    w[3] = (u64::from(identity.generation) << 32) | u64::from(identity.slot);
    w[4] = identity.pid;
    w[5] = identity.tid;
    r.grant_diagnostics(shell.pid, DIAG_TRACE).unwrap();
    assert_eq!(
        invoke(&mut r, shell, &mut device, diag_sys::OP_TRACE_START, w).0,
        SysResult::Error(Errno::Permission)
    );
    r.grant_diagnostics(shell.pid, DIAG_ALL).unwrap();
    assert!(
        invoke(&mut r, shell, &mut device, diag_sys::OP_TRACE_START, w)
            .0
            .abi()
            > 0
    );
    r.exit(target.pid, Exit::Code(0)).unwrap();
    assert!(!d::TRACE.active());
    assert_eq!(d::TRACE.status().unwrap().filter.identity, identity);
}

#[test]
fn history_clear_uses_original_authority_and_accounts_one_metadata_sector() {
    struct ClearIo {
        calls: usize,
        arguments: (u64, u64),
        result: Result<u64, Errno>,
    }
    impl DeviceIo for ClearIo {
        fn read(&mut self, _: u64, _: &mut [u8]) -> IoResult {
            IoResult::Complete(0)
        }
        fn write(&mut self, _: u64, b: &[u8]) -> IoResult {
            IoResult::Complete(b.len())
        }
        fn diagnostics_history_clear(&mut self, g: u64, s: u64) -> Result<u64, Errno> {
            self.calls += 1;
            self.arguments = (g, s);
            self.result
        }
    }
    for rights in [
        0,
        DIAG_SYSTEM,
        DIAG_CLEAR,
        DIAG_ALL & !DIAG_SYSTEM,
        DIAG_ALL & !DIAG_CLEAR,
    ] {
        let (mut r, _p) = setup(rights);
        let mut device = ClearIo {
            calls: 0,
            arguments: (0, 0),
            result: Ok(1),
        };
        assert_eq!(
            r.syscall(
                Call {
                    number: diag_sys::SYSCALL,
                    args: [diag_sys::OP_HISTORY_CLEAR, u64::MAX, 128]
                },
                &mut device
            ),
            SysResult::Error(Errno::Permission)
        );
        assert_eq!(device.calls, 0);
        assert_eq!(r.io_totals(), (0, 0));
    }
    for returned in [
        Ok(9),
        Err(Errno::Busy),
        Err(Errno::Io),
        Err(Errno::Stale),
        Ok(0),
        Ok(8),
        Ok(10),
        Ok(u64::MAX),
    ] {
        let (mut r, p) = setup(DIAG_SYSTEM | DIAG_CLEAR);
        let mut device = ClearIo {
            calls: 0,
            arguments: (0, 0),
            result: returned,
        };
        let mut w = request();
        w[2] = 8;
        w[3] = 135;
        w[4] = u64::MAX;
        w[5] = 0;
        let result = invoke(&mut r, p, &mut device, diag_sys::OP_HISTORY_CLEAR, w).0;
        let success = returned == Ok(9);
        let expected = match returned {
            Ok(9) => SysResult::Return(9),
            Ok(_) => SysResult::Error(Errno::Io),
            Err(e) => SysResult::Error(e),
        };
        assert_eq!(result, expected);
        assert_eq!((device.calls, device.arguments), (1, (8, 135)));
        assert_eq!(r.io_totals(), (512, if success { 512 } else { 0 }));
        assert_eq!(r.stats().physical.pinned, 0);
    }
}

#[test]
fn history_bounds_cleared_floor_and_empty_high_water_are_explicit() {
    for (latest, floor, generation) in [
        (0u64, 1u64, 0u64),
        (13, 14, 1),
        (156, 140, 2),
        (i64::MAX as u64, i64::MAX as u64 + 1, 3),
    ] {
        let (mut r, p) = setup(DIAG_SYSTEM);
        let mut device = history_bounds(latest);
        device.out[16..24].copy_from_slice(&latest.saturating_sub(127).max(floor).to_le_bytes());
        device.out[40..48].copy_from_slice(&floor.to_le_bytes());
        device.out[48..56].copy_from_slice(&generation.to_le_bytes());
        history_bounds_crc(&mut device.out);
        let mut w = request();
        w[3] = u64::MAX;
        assert_eq!(
            invoke(&mut r, p, &mut device, diag_sys::OP_HISTORY, w).0,
            SysResult::Return(0)
        );
    }
}

#[test]
fn snapshot_machine_rows_expose_interval_consistency_and_missing_scope() {
    for rights in [DIAG_OWN, DIAG_ALL] {
        let (mut r, p) = setup(rights);
        let mut device = io();
        let (_, summary) = invoke(&mut r, p, &mut device, diag_sys::OP_SNAPSHOT, request());
        assert!(word(&summary, 2) <= word(&summary, 15));
        assert_eq!(word(&summary, 16), 3);
        assert_eq!(word(&summary, 17), if rights == DIAG_ALL { 1 } else { 3 });
        let mut w = request();
        w[3] = 1;
        let (_, thread) = invoke(&mut r, p, &mut device, diag_sys::OP_SNAPSHOT, w);
        assert!(word(&thread, 21) <= word(&thread, 20));
        assert_eq!(word(&thread, 22), 3);
        assert_eq!(word(&thread, 23), 0);
    }
}
