//! Versioned diagnostic operations behind process authority and original I/O cost.
use super::{Call, DeviceIo, Errno, Error, Pid, ProcessState, Runtime, SysResult};
use crate::diagnostics::{self as d, Cursor, Event, Identity, Kind, Read, Severity, Source};
use crate::memory::{Access, Backend};
use crate::task_runtime::policy::IoAdmission;
use core::matches;

pub const SYSCALL: u64 = 50;
pub const OP_STATUS: u64 = 0;
pub const OP_LOG: u64 = 1;
pub const OP_EVENTS: u64 = 2;
pub const OP_STATS: u64 = 3;
pub const OP_SNAPSHOT: u64 = 4;
pub const OP_TRACE_START: u64 = 5;
pub const OP_TRACE_STOP: u64 = 6;
pub const OP_TRACE_SHOW: u64 = 7;
pub const OP_TRACE_EXPORT: u64 = 8;
pub const OP_PROFILE_START: u64 = 9;
pub const OP_PROFILE_STOP: u64 = 10;
pub const OP_PROFILE_REPORT: u64 = 11;
pub const OP_CRASH_LIST: u64 = 12;
pub const OP_CRASH_READ: u64 = 13;
pub const OP_CRASH_CLEAR: u64 = 14;
pub const OP_CLEAR: u64 = 15;
pub const OP_FREEZE: u64 = 16;
pub const OP_FOLLOW: u64 = 17;
pub const OP_RESTRICT: u64 = 18;
pub const OP_HISTORY: u64 = 19;
pub const OP_HISTORY_CLEAR: u64 = 20;
pub const STATUS_SELF_IO: u64 = 2;
pub const FRAME_SELF_IO: u64 = 12;
pub const FLAG_TARGET: u64 = 8;
pub const SNAPSHOT_ROW_SERIALIZED: u64 = 1;
pub const SNAPSHOT_CROSS_ROW_NONATOMIC: u64 = 2;
pub const SNAPSHOT_EXTERNAL_DEVICES_MISSING: u64 = 1;
pub const SNAPSHOT_REDACTED: u64 = 2;
pub const REQUEST_VERSION: u64 = 1;
pub const REQUEST_WORDS: usize = 16;
pub const DIAG_LOG: u64 = 1;
pub const DIAG_OWN: u64 = 2;
pub const DIAG_SYSTEM: u64 = 4;
pub const DIAG_TRACE: u64 = 8;
pub const DIAG_CLEAR: u64 = 16;
pub const DIAG_RAW: u64 = 32;
pub const DIAG_PROFILE: u64 = 64;
pub const DIAG_ALL: u64 = 127;
const REQUEST_BYTES: usize = 128;
const OUTPUT_BYTES: usize = 256;

fn word(b: &[u8], n: usize) -> u64 {
    u64::from_le_bytes(b[n * 8..n * 8 + 8].try_into().expect("diagnostic word"))
}
fn words(values: &[u64]) -> [u8; OUTPUT_BYTES] {
    let mut out = [0; OUTPUT_BYTES];
    out[..8].copy_from_slice(b"ELDS0001");
    for (i, value) in values.iter().take(30).enumerate() {
        out[(i + 1) * 8..(i + 2) * 8].copy_from_slice(&value.to_le_bytes());
    }
    let crc = d::crc32c(&out[..252]);
    out[252..].copy_from_slice(&crc.to_le_bytes());
    out
}
fn record_errno(e: d::RecordError) -> Errno {
    match e {
        d::RecordError::Busy => Errno::Again,
        d::RecordError::Frozen => Errno::Busy,
        d::RecordError::Stale { .. } => Errno::Stale,
        d::RecordError::Exhausted | d::RecordError::Capacity => Errno::NoMemory,
        _ => Errno::Invalid,
    }
}
fn control_errno(e: d::ControlError) -> Errno {
    match e {
        d::ControlError::Busy => Errno::Again,
        d::ControlError::Stale => Errno::Stale,
        d::ControlError::Permission => Errno::Permission,
        d::ControlError::Exhausted => Errno::NoMemory,
        d::ControlError::Invalid => Errno::Invalid,
    }
}
const METRICS: [d::Metric; 13] = [
    d::Metric::Runtime,
    d::Metric::Wait,
    d::Metric::Syscall,
    d::Metric::SyscallError,
    d::Metric::Irq,
    d::Metric::IoQueue,
    d::Metric::IoComplete,
    d::Metric::PageFault,
    d::Metric::Reclaim,
    d::Metric::AllocationFailure,
    d::Metric::UserLog,
    d::Metric::Drop,
    d::Metric::SyncIoService,
];

impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    Runtime<B, F, V, M, C>
{
    /// Privileged grant binds the actual process row; a raw PID is never authority.
    pub fn grant_diagnostics(&mut self, pid: Pid, rights: u64) -> Result<(), Errno> {
        if rights & !DIAG_ALL != 0 {
            return Err(Errno::Invalid);
        }
        let p = self.process(pid).map_err(|_| Errno::Permission)?;
        if matches!(p.state, ProcessState::Zombie { .. }) {
            return Err(Errno::Permission);
        }
        if p.diagnostics & rights != p.diagnostics {
            self.diagnostic_revoke(pid);
        }
        self.processes[p.task.slot()]
            .as_mut()
            .expect("process")
            .diagnostics = rights;
        Ok(())
    }
    pub fn diagnostic_identity(&self, pid: Pid) -> Result<Identity, Error> {
        let p = self.process(pid)?;
        let execution = self.execution(pid).ok();
        let key = execution.map_or(p.task, |t| t.task);
        Ok(Identity {
            namespace: key.namespace(),
            slot: key.slot() as u32,
            generation: key.generation(),
            pid: pid.raw(),
            tid: execution.map_or(0, |t| t.tid.raw()),
        })
    }
    fn diagnostic_controller(&self, pid: Pid, right: u64) -> Result<Identity, Error> {
        let mut p = self.process(pid)?;
        for _ in 0..64 {
            let Some(parent) = p
                .parent
                .and_then(|id| self.process(id).ok())
                .filter(|q| q.session == p.session && right != 0 && q.diagnostics & right == right)
            else {
                break;
            };
            p = parent;
        }
        self.diagnostic_identity(p.pid)
    }
    fn diagnostic_trace_target(
        &self,
        caller: Identity,
        controller: Identity,
        rights: u64,
        target: Identity,
    ) -> Result<Identity, Errno> {
        if target.namespace != caller.namespace {
            return Err(Errno::Permission);
        }
        if target.generation == 0 || target.pid == 0 || target.tid == 0 {
            return Err(Errno::Invalid);
        }
        if target != caller && target != controller && rights & DIAG_SYSTEM == 0 {
            return Err(Errno::Permission);
        }
        let live = self.threads.iter().flatten().any(|thread| {
            thread.task.namespace() == target.namespace
                && thread.task.slot() as u32 == target.slot
                && thread.task.generation() == target.generation
                && thread.pid.raw() == target.pid
                && thread.tid.raw() == target.tid
                && !matches!(thread.state, ProcessState::Zombie { .. })
                && self.scheduler.state(thread.task).is_ok()
        });
        if live {
            Ok(target)
        } else {
            Err(Errno::Stale)
        }
    }
    pub fn diagnostic_image(&self, pid: Pid) -> Result<[u8; 32], Error> {
        Ok(self.process(pid)?.image)
    }
    pub fn diagnostic_event(&self, kind: Kind, id: u32, values: [u64; 4]) -> Event {
        let mut event = Event::new(kind, id, self.current_cpu() as u16);
        event.module = 1;
        event.values = values;
        if let Some(pid) = self.current() {
            self.fill_diagnostic_identity(pid, &mut event);
        }
        event
    }
    pub(super) fn fill_diagnostic_identity(&self, pid: Pid, event: &mut Event) {
        if let Ok(identity) = self.diagnostic_identity(pid) {
            event.identity = identity;
            event.flags |= d::TASK_VALID;
            // Scheduler tick domain is shared by every CPU of this Runtime.
            event.clock = d::Stamp {
                domain: identity.namespace,
                ticks: self.now(),
                flags: d::STAMP_VALID | d::STAMP_COMPARABLE,
            };
            if let Ok(image) = self.diagnostic_image(pid) {
                event.build = image;
                event.flags |= d::BUILD_VALID;
            }
        }
    }
    pub(super) fn diagnostic_record(&self, pid: Pid, kind: Kind, id: u32, values: [u64; 4]) {
        let severity = if kind == Kind::Authorization || (values[0] as i64) < 0 {
            Severity::Warning
        } else {
            Severity::Info
        };
        self.diagnostic_record_severity(pid, kind, id, values, severity);
    }
    pub(super) fn diagnostic_syscall_result(
        &self,
        pid: Pid,
        kind: Kind,
        id: u32,
        result: SysResult,
    ) {
        // Retry/interruption is expected control flow, independent of its ABI sign.
        let severity = match result {
            SysResult::Error(Errno::Again | Errno::Interrupted)
            | SysResult::Partial {
                completed: 0,
                error: Errno::Again | Errno::Interrupted,
                ..
            } => Severity::Info,
            SysResult::Error(_) | SysResult::Partial { completed: 0, .. } => Severity::Warning,
            _ => Severity::Info,
        };
        self.diagnostic_record_severity(pid, kind, id, [result.abi() as u64, 0, 0, 0], severity);
    }
    fn diagnostic_record_severity(
        &self,
        pid: Pid,
        kind: Kind,
        id: u32,
        values: [u64; 4],
        severity: Severity,
    ) {
        let mut event = Event::new(kind, id, self.current_cpu() as u16);
        event.module = 1;
        event.values = values;
        self.fill_diagnostic_identity(pid, &mut event);
        event.severity = severity;
        if let Err(error) = d::EVENTS.emit(event) {
            if !matches!(
                error,
                d::RecordError::Disabled | d::RecordError::Filtered | d::RecordError::Sampled
            ) {
                let _ = d::METRICS.observe_domain(d::Metric::Drop, event.clock.domain, 0);
            }
        }
    }
    pub(super) fn diagnostic_revoke(&self, pid: Pid) {
        for thread in self.threads.iter().flatten().filter(|t| t.pid == pid) {
            let owner = Identity {
                namespace: thread.task.namespace(),
                slot: thread.task.slot() as u32,
                generation: thread.task.generation(),
                pid: pid.raw(),
                tid: thread.tid.raw(),
            };
            let _ = d::TRACE.revoke(owner);
            d::TRACE.revoke_target(owner);
            let _ = d::PROFILE.revoke(owner);
        }
    }
    fn diagnostic_read_user(
        &mut self,
        pid: Pid,
        address: u64,
        out: &mut [u8],
    ) -> Result<(), Errno> {
        let p = self.process(pid).map_err(|_| Errno::Permission)?;
        self.memory
            .check_access(p.space, address, out.len(), Access::Read)
            .map_err(|_| Errno::Fault)?;
        let first = address & !4095;
        let last = address
            .checked_add(out.len().saturating_sub(1) as u64)
            .ok_or(Errno::Fault)?
            & !4095;
        self.memory
            .pin_access(p.space, first, Access::Read)
            .map_err(|_| Errno::Fault)?;
        if last != first && self.memory.pin_access(p.space, last, Access::Read).is_err() {
            self.memory.unpin(p.space, first).expect("diagnostic pin");
            return Err(Errno::Fault);
        }
        let result = self
            .memory
            .read(p.space, address, out)
            .map(|_| ())
            .map_err(|_| Errno::Fault);
        if last != first {
            self.memory.unpin(p.space, last).expect("diagnostic pin");
        }
        self.memory.unpin(p.space, first).expect("diagnostic pin");
        result
    }
    fn diagnostic_status(
        &self,
        pid: Pid,
        cpu: u16,
        reserved: u64,
    ) -> Result<[u8; OUTPUT_BYTES], Errno> {
        let p = self.process(pid).map_err(|_| Errno::Permission)?;
        let s = d::EVENTS.status(cpu).map_err(record_errno)?;
        let m = self.stats();
        let io = self.io_totals();
        let all = p.diagnostics & DIAG_SYSTEM != 0;
        let tasks = self
            .threads
            .iter()
            .flatten()
            .filter(|t| all || t.pid == pid)
            .count() as u64;
        let handles = self
            .processes
            .iter()
            .flatten()
            .filter(|q| all || q.pid == pid)
            .map(|q| q.handles.iter().flatten().count() as u64)
            .sum::<u64>();
        Ok(words(&[
            1,
            p.diagnostics,
            self.now(),
            cpu as u64,
            s.generation,
            s.earliest,
            s.latest,
            s.capacity as u64,
            s.used as u64,
            u64::from(s.frozen),
            s.losses.filtered,
            s.losses.sampled,
            s.losses.overwritten,
            s.losses.capacity,
            s.losses.contention,
            s.losses.backend,
            s.losses.encoding,
            s.losses.frozen,
            tasks,
            handles,
            if all { m.physical.free as u64 } else { 0 },
            if all { m.physical.resident as u64 } else { 0 },
            if all { m.physical.pinned as u64 } else { 0 },
            if all { m.spaces as u64 } else { 0 },
            if all { m.regions as u64 } else { 0 },
            if all { m.mappings as u64 } else { 0 },
            if all { io.0 } else { 0 },
            if all { io.1 } else { 0 },
            reserved,
            self.now(),
        ]))
    }
    fn diagnostic_snapshot(&self, pid: Pid, index: u64) -> Result<[u8; OUTPUT_BYTES], Errno> {
        let begin = self.now();
        let caller = self.process(pid).map_err(|_| Errno::Permission)?;
        let all = caller.diagnostics & DIAG_SYSTEM != 0;
        if index == 0 {
            let visible = |p: &&super::process::Process| all || p.pid == pid;
            let processes = self.processes.iter().flatten().filter(visible).count();
            let mut states = [0u64; 7];
            for t in self
                .threads
                .iter()
                .flatten()
                .filter(|t| all || t.pid == pid)
            {
                let i = match self.scheduler.state(t.task) {
                    Ok(crate::task_runtime::policy::State::Ready) => 0,
                    Ok(crate::task_runtime::policy::State::Running) => 1,
                    Ok(crate::task_runtime::policy::State::Waiting(_)) => 2,
                    Ok(crate::task_runtime::policy::State::Sleeping) => 3,
                    Ok(crate::task_runtime::policy::State::PeriodWait) => 4,
                    Ok(crate::task_runtime::policy::State::Stopped(_)) => 5,
                    Err(_) => 6,
                };
                states[i] += 1;
            }
            let (streams, queued) = if all {
                self.diagnostic_streams()
            } else {
                (0, 0)
            };
            return Ok(words(&[
                8,
                begin,
                processes as u64,
                states.iter().sum(),
                states[0],
                states[1],
                states[2],
                states[3],
                states[4],
                states[5],
                states[6],
                streams,
                queued,
                self.diagnostic_deferred(pid, all),
                self.now(),
                SNAPSHOT_ROW_SERIALIZED | SNAPSHOT_CROSS_ROW_NONATOMIC,
                SNAPSHOT_EXTERNAL_DEVICES_MISSING
                    | if all { 0 } else { SNAPSHOT_REDACTED }
                    | if states[6] == 0 { 0 } else { 4 },
            ]));
        }
        let Some(t) = self
            .threads
            .iter()
            .flatten()
            .filter(|t| all || t.pid == pid)
            .nth(usize::try_from(index - 1).map_err(|_| Errno::Invalid)?)
        else {
            return Ok(words(&[10, index]));
        };
        let p = self.process(t.pid).map_err(|_| Errno::Stale)?;
        let u = self.memory.usage(p.space).map_err(|_| Errno::Stale)?;
        let state = match t.state {
            ProcessState::Suspended => 0,
            ProcessState::Live => 1,
            ProcessState::Waiting(_) => 2,
            ProcessState::Joining(_) => 3,
            ProcessState::Blocked => 4,
            ProcessState::Executing => 5,
            ProcessState::Zombie { .. } => 6,
        };
        let remaining = self.scheduler.remaining(t.task);
        let blocking = self.scheduler.blocking_remaining(t.task);
        Ok(words(&[
            9,
            index,
            t.task.namespace(),
            t.task.slot() as u64,
            t.task.generation() as u64,
            t.pid.raw(),
            t.tid.raw(),
            state,
            p.handles.iter().flatten().count() as u64,
            u.committed as u64,
            u.resident as u64,
            u.compressed as u64,
            u.swapped as u64,
            u.limit as u64,
            u64::from(t.pending.is_some()),
            t.retry_at,
            remaining.unwrap_or(0),
            blocking.unwrap_or(0),
            p.diagnostics,
            self.now(),
            begin,
            SNAPSHOT_ROW_SERIALIZED | SNAPSHOT_CROSS_ROW_NONATOMIC,
            (if remaining.is_ok() { 0 } else { 4 }) | (if blocking.is_ok() { 0 } else { 8 }),
        ]))
    }
}

/// Operations use a fixed sixteen-word LE request. All output is <=256 bytes.
pub(super) fn execute<
    B: Backend,
    const F: usize,
    const V: usize,
    const M: usize,
    const C: usize,
>(
    r: &mut Runtime<B, F, V, M, C>,
    pid: Pid,
    call: Call,
    io: &mut impl DeviceIo,
) -> SysResult {
    let result = retry(r, pid, call, io);
    if call.args[0] == 17 && result == SysResult::Error(Errno::Again) {
        r.block(pid, super::blocking::Pending::Diagnostics(call))
    } else {
        result
    }
}
pub(super) fn retry<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>(
    r: &mut Runtime<B, F, V, M, C>,
    pid: Pid,
    call: Call,
    io: &mut impl DeviceIo,
) -> SysResult {
    match operation(r, pid, call, io) {
        Ok(n) => SysResult::Return(n),
        Err(e) => SysResult::Error(e),
    }
}
fn operation<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>(
    r: &mut Runtime<B, F, V, M, C>,
    pid: Pid,
    call: Call,
    io: &mut impl DeviceIo,
) -> Result<i64, Errno> {
    let op = call.args[0];
    let p = r.process(pid).map_err(|_| Errno::Permission)?;
    let required = match op {
        OP_RESTRICT => 0,
        OP_STATUS | OP_EVENTS | OP_SNAPSHOT | OP_FOLLOW => DIAG_OWN,
        OP_STATS => DIAG_OWN | DIAG_SYSTEM,
        OP_HISTORY => DIAG_SYSTEM,
        OP_HISTORY_CLEAR => DIAG_SYSTEM | DIAG_CLEAR,
        OP_TRACE_EXPORT => DIAG_OWN | DIAG_TRACE,
        OP_LOG => DIAG_LOG,
        OP_TRACE_START..=OP_TRACE_SHOW => DIAG_TRACE,
        OP_PROFILE_START..=OP_PROFILE_REPORT => DIAG_PROFILE,
        OP_CRASH_LIST | OP_CRASH_READ => DIAG_RAW,
        OP_CRASH_CLEAR => DIAG_RAW | DIAG_CLEAR,
        OP_CLEAR | OP_FREEZE => DIAG_CLEAR,
        _ => return Err(Errno::Invalid),
    };
    if p.diagnostics & required != required {
        return Err(Errno::Permission);
    }
    if call.args[2] != REQUEST_BYTES as u64 {
        return Err(Errno::Invalid);
    }
    let mut request = [0; REQUEST_BYTES];
    r.diagnostic_read_user(pid, call.args[1], &mut request)?;
    if word(&request, 0) != REQUEST_VERSION {
        return Err(Errno::Invalid);
    }
    let w = core::array::from_fn::<_, REQUEST_WORDS, _>(|i| word(&request, i));
    if op == OP_STATUS
        && w[3] == STATUS_SELF_IO
        && (w[2] != 0
            || w[6] != 0
            || w[7] != 0
            || w[8] != 65535
            || w[9] != 0
            || w[10] != 0
            || w[11] != u64::MAX
            || w[12] != 0
            || w[13] != 1
            || w[14] != 0
            || w[15] != 0)
    {
        return Err(Errno::Invalid);
    }
    if op != OP_FREEZE
        && (w[6] & !(if op == OP_TRACE_START { 15 } else { 7 }) != 0
            || w[6] & FLAG_TARGET != 0 && w[6] & 2 != 0
            || w[7] & !0xffff != 0
            || w[8] > 65535
            || w[9] > 5
            || w[15] > u32::MAX as u64
            || w[6] & 4 != 0 && w[10] > w[11])
    {
        return Err(Errno::Invalid);
    }
    let cpu = u16::try_from(w[1]).map_err(|_| Errno::Invalid)?;
    if cpu as usize >= d::EVENTS.cpu_count() {
        return Err(Errno::Invalid);
    }
    let owner = r.diagnostic_identity(pid).map_err(|_| Errno::Permission)?;
    let controller = r
        .diagnostic_controller(
            pid,
            if matches!(op, OP_TRACE_START..=OP_TRACE_EXPORT) {
                DIAG_TRACE
            } else if matches!(op, OP_PROFILE_START..=OP_PROFILE_REPORT) {
                DIAG_PROFILE
            } else {
                0
            },
        )
        .map_err(|_| Errno::Permission)?;
    let output = matches!(
        op,
        OP_STATUS
            | OP_EVENTS
            | OP_STATS
            | OP_SNAPSHOT
            | OP_TRACE_SHOW
            | OP_TRACE_EXPORT
            | OP_PROFILE_REPORT
            | OP_CRASH_LIST
            | OP_CRASH_READ
            | OP_FOLLOW
            | OP_HISTORY
    );
    let needed = if op == OP_CRASH_READ {
        usize::try_from(w[5]).map_err(|_| Errno::TooBig)?
    } else if output {
        OUTPUT_BYTES
    } else {
        0
    };
    if output && (needed == 0 || needed > OUTPUT_BYTES || w[5] < needed as u64) {
        return Err(Errno::TooBig);
    }
    let address = w[4];
    let first = address & !4095;
    let last = address
        .checked_add(needed.saturating_sub(1) as u64)
        .ok_or(Errno::Fault)?
        & !4095;
    if output {
        r.memory
            .check_access(p.space, address, needed, Access::Write)
            .map_err(|_| Errno::Fault)?;
        r.memory
            .pin_access(p.space, first, Access::Write)
            .map_err(|_| Errno::Fault)?;
        if last != first && r.memory.pin_access(p.space, last, Access::Write).is_err() {
            r.memory.unpin(p.space, first).expect("diagnostic pin");
            return Err(Errno::Fault);
        }
    }
    let outcome = (|| {
        let reservation = if matches!(op, OP_CRASH_LIST..=OP_CRASH_CLEAR) {
            io.diagnostics_reservation(op - OP_CRASH_LIST, needed)
                .max(1)
        } else if matches!(op, OP_HISTORY | OP_HISTORY_CLEAR) {
            512
        } else if op == OP_LOG {
            w[5].clamp(1, 64)
        } else {
            needed.max(1) as u64
        };
        let permit = match r.io.admit(p.task, reservation, r.now()) {
            IoAdmission::Permit(p) => p,
            IoAdmission::Wait { .. } => return Err(Errno::Again),
            IoAdmission::Denied(_) => return Err(Errno::Permission),
        };
        let mut out = [0; OUTPUT_BYTES];
        let mut count = needed;
        let result = (|| -> Result<i64, Errno> {
            match op {
                OP_STATUS => {
                    out = match w[3] {
                        0 => r.diagnostic_status(pid, cpu, io.diagnostics_reserved())?,
                        1 => {
                            let h = d::HEALTH.thresholds;
                            let pmu = io.diagnostics_pmu();
                            words(&[
                                11,
                                h.queue_depth,
                                h.lost_per_check,
                                h.free_pages,
                                h.stalled_ticks,
                                h.consecutive as u64,
                                h.cooldown_ticks,
                                pmu[0],
                                pmu[1],
                                pmu[2],
                                pmu[3],
                            ])
                        }
                        STATUS_SELF_IO => {
                            // Existing process I/O is admitted to p.task even
                            // when a sibling thread is the current caller.
                            let totals = r.io.client_totals(p.task).map_err(|_| Errno::Io)?;
                            words(&[
                                FRAME_SELF_IO,
                                p.task.namespace(),
                                p.task.slot() as u64,
                                u64::from(p.task.generation()),
                                pid.raw(),
                                owner.tid,
                                totals.0,
                                totals.1,
                            ])
                        }
                        _ => return Err(Errno::Invalid),
                    };
                    Ok(needed as i64)
                }
                OP_STATS => {
                    let metric = METRICS
                        .get(usize::try_from(w[3]).map_err(|_| Errno::Invalid)?)
                        .ok_or(Errno::Invalid)?;
                    let (s, tail) = if *metric == d::Metric::Irq {
                        let irq = d::IRQ.snapshot(cpu as usize).map_err(|_| Errno::Again)?;
                        (
                            irq.distribution,
                            [irq.depth, irq.max_depth, irq.nested, irq.missing, irq.flags],
                        )
                    } else if *metric == d::Metric::SyncIoService {
                        let snapshot = d::SYNC_IO
                            .snapshot(cpu as usize, false)
                            .map_err(|_| Errno::Again)?;
                        (
                            snapshot.distribution,
                            [u64::from(cpu), 0, 0, snapshot.missing, snapshot.flags],
                        )
                    } else if matches!(*metric, d::Metric::Syscall | d::Metric::SyscallError) {
                        match io
                            .diagnostics_syscall(cpu as usize, *metric == d::Metric::SyscallError)
                        {
                            super::SyscallTiming::CoarseRuntimeTicks => (
                                d::METRICS.snapshot(*metric).map_err(|_| Errno::Again)?,
                                [
                                    u64::from(cpu),
                                    0,
                                    0,
                                    0,
                                    d::SYSCALL_TIMING_COARSE_RUNTIME_TICKS,
                                ],
                            ),
                            super::SyscallTiming::Hardware(snapshot) => (
                                snapshot.distribution,
                                [
                                    u64::from(cpu),
                                    0,
                                    0,
                                    snapshot.missing,
                                    snapshot.flags | d::SYSCALL_TIMING_HARDWARE_TSC,
                                ],
                            ),
                            // A platform hardware failure cannot become a plausible
                            // coarse/zero duration measurement. Caller retries explicitly.
                            super::SyscallTiming::Unavailable(_) => return Err(Errno::Again),
                        }
                    } else {
                        (
                            d::METRICS.snapshot(*metric).map_err(|_| Errno::Again)?,
                            [0; 5],
                        )
                    };
                    let mut values = [0; 30];
                    values[..9].copy_from_slice(&[
                        7,
                        w[3],
                        s.clock_domain,
                        s.count,
                        s.total,
                        s.minimum,
                        s.maximum,
                        s.contention,
                        u64::from(s.exhausted),
                    ]);
                    values[9..25].copy_from_slice(&s.buckets);
                    values[25..30].copy_from_slice(&tail);
                    out = words(&values);
                    Ok(needed as i64)
                }
                OP_SNAPSHOT => {
                    out = r.diagnostic_snapshot(pid, w[3])?;
                    Ok(needed as i64)
                }
                OP_LOG => {
                    let n = usize::try_from(w[5]).map_err(|_| Errno::TooBig)?;
                    if n == 0 || n > 64 {
                        return Err(Errno::TooBig);
                    }
                    let mut text = [0; 64];
                    r.diagnostic_read_user(pid, w[4], &mut text[..n])?;
                    let mut event = r.diagnostic_event(Kind::UserLog, 1, [0; 4]);
                    event.source = Source::User;
                    event.severity = match w[9] {
                        2 => Severity::Info,
                        3 => Severity::Warning,
                        _ => return Err(Errno::Invalid),
                    };
                    event.set_text(&text[..n]);
                    d::EVENTS.emit(event).map_err(record_errno)?;
                    let _ = d::METRICS.observe_domain(d::Metric::UserLog, owner.namespace, 0);
                    count = n;
                    Ok(n as i64)
                }
                OP_EVENTS | OP_TRACE_EXPORT | OP_FOLLOW => {
                    let mut cursor = Cursor {
                        cpu,
                        generation: w[2],
                        sequence: w[3],
                    };
                    for _ in 0..32 {
                        match d::EVENTS.read(cursor).map_err(record_errno)? {
                            Read::Record { mut event, next } => {
                                cursor = next;
                                if (p.diagnostics & DIAG_SYSTEM == 0 || w[6] & 2 != 0)
                                    && (event.flags & d::TASK_VALID == 0
                                        || event.identity.namespace != owner.namespace
                                        || event.identity.pid != owner.pid)
                                {
                                    continue;
                                }
                                if op == OP_TRACE_EXPORT && w[14] != 0 && event.session != w[14] {
                                    continue;
                                }
                                if w[7] != 0 && w[7] & event.kind.mask() == 0 {
                                    continue;
                                }
                                if w[8] != 65535 && w[8] != event.module as u64 {
                                    continue;
                                }
                                if w[15] != 0 && w[15] != event.id as u64 {
                                    continue;
                                }
                                if (event.severity as u64) < w[9] {
                                    continue;
                                }
                                if w[6] & 4 != 0
                                    && (event.clock.domain != w[12]
                                        || event.clock.flags & d::STAMP_VALID == 0
                                        || event.clock.ticks < w[10]
                                        || event.clock.ticks > w[11])
                                {
                                    continue;
                                }
                                if p.diagnostics & DIAG_RAW == 0 {
                                    event.values = [0; 4];
                                    event.flags = (event.flags & !d::ADDRESS_PAYLOAD) | d::REDACTED;
                                }
                                out = event.encode();
                                return Ok(OUTPUT_BYTES as i64);
                            }
                            Read::Gap { missed, next } => {
                                out = words(&[
                                    2,
                                    next.cpu as u64,
                                    next.generation,
                                    next.sequence,
                                    missed,
                                ]);
                                return Ok(OUTPUT_BYTES as i64);
                            }
                            Read::End { next } => {
                                if op == OP_FOLLOW {
                                    return Err(Errno::Again);
                                }
                                out = words(&[3, next.cpu as u64, next.generation, next.sequence]);
                                return Ok(OUTPUT_BYTES as i64);
                            }
                        }
                    }
                    out = words(&[4, cursor.cpu as u64, cursor.generation, cursor.sequence]);
                    Ok(OUTPUT_BYTES as i64)
                }
                OP_TRACE_START => {
                    let target = if w[6] & FLAG_TARGET != 0 {
                        r.diagnostic_trace_target(
                            owner,
                            controller,
                            p.diagnostics,
                            Identity {
                                namespace: w[2],
                                slot: w[3] as u32,
                                generation: (w[3] >> 32) as u32,
                                pid: w[4],
                                tid: w[5],
                            },
                        )?
                    } else {
                        controller
                    };
                    let filter = d::Filter {
                        id: if w[15] == 0 {
                            u32::MAX
                        } else {
                            u32::try_from(w[15]).map_err(|_| Errno::Invalid)?
                        },
                        kinds: if w[7] == 0 { 0xffff } else { w[7] },
                        cpu: if w[6] & 1 != 0 { cpu } else { u16::MAX },
                        module: u16::try_from(w[8]).map_err(|_| Errno::Invalid)?,
                        minimum: match w[9] {
                            0 => Severity::Trace,
                            1 => Severity::Debug,
                            2 => Severity::Info,
                            3 => Severity::Warning,
                            4 => Severity::Error,
                            5 => Severity::Fatal,
                            _ => return Err(Errno::Invalid),
                        },
                        identity: target,
                        identity_enabled: w[6] & (2 | FLAG_TARGET) != 0,
                        time_enabled: w[6] & 4 != 0,
                        domain: w[12],
                        begin: w[10],
                        end: w[11],
                        sample_every: u32::try_from(w[13].max(1)).map_err(|_| Errno::Invalid)?,
                    };
                    d::TRACE
                        .start(controller, filter)
                        .map(|g| g as i64)
                        .map_err(control_errno)
                }
                OP_TRACE_STOP => {
                    d::TRACE.stop(controller, w[14]).map_err(control_errno)?;
                    Ok(0)
                }
                OP_TRACE_SHOW => {
                    let s = d::TRACE.status().map_err(control_errno)?;
                    out = words(&[
                        5,
                        u64::from(s.active),
                        s.generation,
                        s.owner.namespace,
                        s.owner.pid,
                        s.owner.tid,
                        s.filter.kinds,
                        s.filter.module as u64,
                        s.filter.cpu as u64,
                        s.seen,
                        s.accepted,
                        s.filtered,
                        s.sampled,
                        s.contention,
                        u64::from(s.filter.identity_enabled),
                        s.filter.identity.namespace,
                        s.filter.identity.slot as u64,
                        s.filter.identity.generation as u64,
                        s.filter.identity.pid,
                        s.filter.identity.tid,
                    ]);
                    Ok(OUTPUT_BYTES as i64)
                }
                OP_PROFILE_START => d::PROFILE
                    .start(
                        controller,
                        u32::try_from(w[13]).map_err(|_| Errno::Invalid)?,
                    )
                    .map(|g| g as i64)
                    .map_err(control_errno),
                OP_PROFILE_STOP => {
                    d::PROFILE.stop(controller, w[14]).map_err(control_errno)?;
                    Ok(0)
                }
                OP_PROFILE_REPORT => {
                    let s = d::PROFILE.status().map_err(control_errno)?;
                    let pmu = io.diagnostics_pmu();
                    out = words(&[
                        6,
                        u64::from(s.active),
                        s.generation,
                        s.every as u64,
                        s.seen,
                        s.accepted,
                        s.contention,
                        u64::from(s.exhausted),
                        pmu[0],
                        pmu[1],
                        pmu[2],
                        pmu[3],
                        pmu[4],
                        pmu[5],
                        pmu[6],
                    ]);
                    Ok(OUTPUT_BYTES as i64)
                }
                OP_CRASH_LIST | OP_CRASH_READ => {
                    count = io.diagnostics_crash(op - OP_CRASH_LIST, w[3], &mut out[..needed])?;
                    if count > needed {
                        return Err(Errno::Io);
                    }
                    Ok(count as i64)
                }
                OP_CRASH_CLEAR => io.diagnostics_crash(2, 0, &mut []).map(|_| 0),
                OP_CLEAR => d::EVENTS
                    .clear(cpu, w[2])
                    .map(|g| g as i64)
                    .map_err(record_errno),
                OP_FREEZE => {
                    if w[6] > 1 {
                        return Err(Errno::Invalid);
                    }
                    d::EVENTS.freeze(cpu, w[6] != 0).map_err(record_errno)?;
                    Ok(0)
                }
                OP_RESTRICT => {
                    if w[3] & !p.diagnostics != 0 {
                        return Err(Errno::Permission);
                    }
                    r.grant_diagnostics(pid, w[3])?;
                    Ok(0)
                }
                OP_HISTORY => {
                    let sequence = io.diagnostics_history(w[3], &mut out)?;
                    if w[3] == u64::MAX {
                        let earliest = word(&out, 2);
                        let latest = word(&out, 3);
                        let capacity = word(&out, 4);
                        let floor = word(&out, 5);
                        let clear_generation = word(&out, 6);
                        if sequence != 0
                            || &out[..8] != b"ELDS0001"
                            || word(&out, 1) != 11
                            || capacity != 128
                            || latest > i64::MAX as u64
                            || floor == 0
                            || floor > latest + 1
                            || clear_generation == 0 && floor != 1
                            || clear_generation > i64::MAX as u64
                            || earliest != latest.saturating_sub(127).max(floor)
                            || out[56..252].iter().any(|&byte| byte != 0)
                            || u32::from_le_bytes(out[252..256].try_into().expect("bounds CRC"))
                                != d::crc32c(&out[..252])
                        {
                            return Err(Errno::Io);
                        }
                        return Ok(0);
                    }
                    if sequence == 0 || sequence > i64::MAX as u64 {
                        return Err(Errno::Io);
                    }
                    let mut event = Event::decode(&out).map_err(|_| Errno::Io)?;
                    if p.diagnostics & DIAG_RAW == 0 {
                        event.values = [0; 4];
                        event.flags = (event.flags & !d::ADDRESS_PAYLOAD) | d::REDACTED;
                    }
                    out = event.encode();
                    Ok(sequence as i64)
                }
                OP_HISTORY_CLEAR => {
                    let generation = io.diagnostics_history_clear(w[2], w[3])?;
                    if generation == 0
                        || generation > i64::MAX as u64
                        || w[2].checked_add(1) != Some(generation)
                    {
                        return Err(Errno::Io);
                    }
                    count = 512;
                    Ok(generation as i64)
                }
                _ => Err(Errno::Invalid),
            }
        })();
        let actual = if result.is_ok() && (output || matches!(op, OP_LOG | OP_HISTORY_CLEAR)) {
            count as u64
        } else {
            0
        };
        r.io.complete(permit, actual).map_err(|_| Errno::Io)?;
        let value = result?;
        if output {
            r.memory
                .write(p.space, address, &out[..count])
                .map_err(|_| Errno::Fault)?;
        }
        Ok(value)
    })();
    if output {
        if last != first {
            r.memory.unpin(p.space, last).expect("diagnostic pin");
        }
        r.memory.unpin(p.space, first).expect("diagnostic pin");
    }
    outcome
}
