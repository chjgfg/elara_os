use super::{Error, Exit, Pid, ProcessState, Runtime, Wait, STACK_BASE, USER_BASE, USER_END};
pub use crate::diagnostics::ServiceStamp;
use crate::memory::{Access, Backend, Permissions, Source, VmError, PAGE_SIZE};
use crate::task_runtime::policy::IoAdmission;
use core::{
    matches,
    sync::atomic::{AtomicU64, Ordering},
};
#[repr(i64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Errno {
    Interrupted = 4,
    Busy = 16,
    Invalid = 22,
    Fault = 14,
    BadHandle = 9,
    Permission = 13,
    Again = 11,
    NoChild = 10,
    NoMemory = 12,
    NotImplemented = 38,
    Io = 5,
    NotFound = 2,
    TooBig = 7,
    Exists = 17,
    TooManyFiles = 24,
    BrokenPipe = 32,
    NotDirectory = 20,
    IsDirectory = 21,
    NotEmpty = 39,
    Stale = 116,
    AddressNotAvailable = 99,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoResult {
    Complete(usize),
    Failed { completed: usize, error: Errno },
}
/// Platform timing source for the synchronous Runtime::syscall service window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyscallTiming {
    CoarseRuntimeTicks,
    Hardware(crate::diagnostics::SyscallSnapshot),
    Unavailable(crate::diagnostics::StatError),
}
/// Device methods report actual external progress even when the call fails.
pub trait DeviceIo {
    fn supports_async(&self, _object: u64, _input: bool) -> bool {
        false
    }
    /// Copy write input to device-owned storage before publishing DMA.
    fn start_async(
        &mut self,
        _object: u64,
        _input: bool,
        _buffer: &[u8],
    ) -> Result<super::IoTicket, Errno> {
        Err(Errno::NotImplemented)
    }
    fn poll_async(&mut self, _ticket: super::IoTicket, _buffer: &mut [u8]) -> super::IoPoll {
        super::IoPoll::Pending
    }
    fn cancel_async(&mut self, _ticket: super::IoTicket) -> super::IoCancel {
        super::IoCancel::Draining
    }
    /// Upper bound on external bytes, including backend write amplification.
    /// Admission is charged even on failure; this must have no external effects.
    fn reservation(&self, _object: u64, _input: bool, bytes: usize) -> u64 {
        bytes as u64
    }
    /// Dedicated seed path. Generic device reads never imply entropy authority.
    /// The syscall publishes only a complete packet, including on backend error.
    fn read_entropy(&mut self, _object: u64, _out: &mut [u8]) -> IoResult {
        IoResult::Failed {
            completed: 0,
            error: Errno::NotImplemented,
        }
    }
    /// Fixed ETM1 snapshot, only after explicit per-handle read authorization.
    /// A short or failed backend result is never partially published to userspace.
    fn read_tls_time(&mut self, _object: u64, _ticks: u64, _out: &mut [u8]) -> IoResult {
        IoResult::Failed {
            completed: 0,
            error: Errno::NotImplemented,
        }
    }
    /// Separate write+read capability; user transport cannot choose key, nonce,
    /// send timestamp, elapsed time or policy. Runtime pins and charges first.
    fn begin_authenticated_time(
        &mut self,
        _object: u64,
        _ticks: u64,
        _out: &mut [u8],
    ) -> Result<(), Errno> {
        Err(Errno::NotImplemented)
    }
    fn complete_authenticated_time(
        &mut self,
        _object: u64,
        _ticks: u64,
        _response: &[u8],
    ) -> Result<(), Errno> {
        Err(Errno::NotImplemented)
    }
    fn read(&mut self, object: u64, out: &mut [u8]) -> IoResult;
    fn write(&mut self, object: u64, data: &[u8]) -> IoResult;
    /// Platform crash store; Runtime authorizes raw access before calling.
    fn diagnostics_reservation(&self, _operation: u64, bytes: usize) -> u64 {
        bytes as u64
    }
    /// [supported, version, fixed counters, reason, startup probe delta, width, CPU].
    /// This is a bounded hardware probe, separate from timer profile samples.
    fn diagnostics_pmu(&self) -> [u64; 7] {
        [0, 0, 0, 1, 0, 0, 0]
    }
    /// Hosted backends use explicitly labelled Runtime ticks. Hardware backends
    /// report their completed per-CPU samples or an explicit unavailable reason.
    fn diagnostics_syscall(&self, _cpu: usize, _error: bool) -> SyscallTiming {
        SyscallTiming::CoarseRuntimeTicks
    }
    /// Monotonic source for synchronous service windows. The Runtime supplies
    /// its own ticks only for an explicitly selected coarse hosted source.
    fn diagnostics_service_stamp(&self) -> ServiceStamp {
        ServiceStamp::CoarseRuntimeTicks
    }
    fn diagnostics_reserved(&self) -> u64 {
        crate::diagnostics::reserved_bytes() as u64
    }
    /// One verified event; positive disk sequence is separate from its CPU cursor.
    fn diagnostics_history(&mut self, _sequence: u64, _out: &mut [u8]) -> Result<u64, Errno> {
        Err(Errno::NotImplemented)
    }
    /// Logical deletion under the caller's existing I/O authority and budget.
    fn diagnostics_history_clear(&mut self, _generation: u64, _through: u64) -> Result<u64, Errno> {
        Err(Errno::NotImplemented)
    }
    fn diagnostics_crash(
        &mut self,
        _operation: u64,
        _offset: u64,
        _out: &mut [u8],
    ) -> Result<usize, Errno> {
        Err(Errno::NotImplemented)
    }
    fn sockets(&mut self) -> Option<&mut dyn super::SocketServices> {
        None
    }
    fn files(&mut self) -> Option<&mut dyn super::FileServices> {
        None
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SysResult {
    Return(i64),
    Partial {
        completed: usize,
        external: usize,
        error: Errno,
    },
    Switch,
    Exited,
    /// Successful exec replaces the complete machine context before returning to Ring3.
    Replaced(super::Boot),
    /// Platform clones the interrupted machine context; child rax is zero.
    Forked(super::Boot),
    SignalReturn,
    Error(Errno),
}
impl SysResult {
    pub fn abi(self) -> i64 {
        match self {
            Self::Return(n) => n,
            Self::Partial {
                completed, error, ..
            } => {
                if completed > 0 {
                    completed as i64
                } else {
                    -(error as i64)
                }
            }
            Self::Error(e) => -(e as i64),
            Self::Forked(boot) => boot.pid.raw() as i64,
            Self::Switch | Self::Exited | Self::Replaced(_) | Self::SignalReturn => 0,
        }
    }
}
/// int 0x80: rax=number, rdi/rsi/rdx=args. All pointers are userspace addresses.
/// 0 read,1 write,2 exit,3 wait(pid)->status,4 ticks,5 map,6 unmap,7 protect,
/// 8 close,9 yield,10 getpid. read/write are bounded short transfers (<=256).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Call {
    pub number: u64,
    pub args: [u64; 3],
}
#[derive(Clone, Copy)]
pub(super) struct Handle {
    pub(super) kind: super::ipc::Kind,
    pub(super) token: u64,
    pub(super) object: u64,
    pub(super) read: bool,
    pub(super) write: bool,
    pub(super) owned: bool,
    pub(super) cloexec: bool,
}
static HANDLES: AtomicU64 = AtomicU64::new(1);
impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    Runtime<B, F, V, M, C>
{
    /// Privileged capability grant. Tokens are unique across runtimes and reuse.
    pub fn grant(&mut self, pid: Pid, object: u64, read: bool, write: bool) -> Result<u64, Error> {
        let p = self.process(pid)?;
        if matches!(p.state, ProcessState::Zombie { .. }) || !(read || write) {
            return Err(Error::State);
        }
        let at = p
            .handles
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Exhausted)?;
        let token = HANDLES
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::Exhausted)?;
        // Signed return values reserve the upper half for errors.
        if token > i64::MAX as u64 {
            return Err(Error::Exhausted);
        }
        self.processes[p.task.slot()]
            .as_mut()
            .expect("process")
            .handles[at] = Some(Handle {
            token,
            kind: super::ipc::Kind::External,
            object,
            read,
            write,
            owned: false,
            cloexec: false,
        });
        Ok(token)
    }
}
fn errno(e: VmError) -> Errno {
    match e {
        VmError::Quota | VmError::MetadataFull | VmError::Physical(_) | VmError::Evict { .. } => {
            Errno::NoMemory
        }
        VmError::Permission => Errno::Permission,
        _ => Errno::Fault,
    }
}
pub(super) fn execute<
    B: Backend,
    const F: usize,
    const V: usize,
    const M: usize,
    const C: usize,
>(
    r: &mut Runtime<B, F, V, M, C>,
    call: Call,
    io: &mut impl DeviceIo,
) -> SysResult {
    let Some(pid) = r.current() else {
        return SysResult::Error(Errno::Permission);
    };
    let Ok(p) = r.process(pid) else {
        return SysResult::Error(Errno::Permission);
    };
    if r.execution(pid)
        .map_or(true, |t| t.state != ProcessState::Live || t.suspended)
    {
        return SysResult::Error(Errno::Permission);
    }
    let [a, b, _c] = call.args;
    match call.number {
        super::diagnostics::SYSCALL => super::diagnostics::execute(r, pid, call, io),
        49 => super::sockets::execute(r, pid, call, io),
        53 | 54 => super::time::authenticated(r, pid, call, io),
        48 => super::environment::execute(r, pid, call, io),
        40..=47 => super::signals::execute(r, pid, call),
        38 | 39 => super::ipc::execute(r, pid, call, io),
        34..=37 => super::dload::execute(r, pid, call, io),
        33 if call.args[2] == 0 => match r.loader_step(pid, a, b) {
            Ok(address) => SysResult::Return(address as i64),
            Err(e) => SysResult::Error(e),
        },
        28..=32 => super::threads::execute(r, pid, call),
        0 | 1 | 50 | 52 => transfer(r, pid, call, io),
        22..=27 => super::blocking::execute(r, pid, call, io),
        2 => match r.exit(pid, Exit::Code(a as i32)) {
            Ok(()) => SysResult::Exited,
            Err(_) => SysResult::Error(Errno::Invalid),
        },
        3 => match r.lookup(a).and_then(|child| r.wait(pid, child)) {
            Ok(Wait::Pending) => SysResult::Switch,
            Ok(Wait::Exited(e)) => SysResult::Return(e.status()),
            Err(_) => SysResult::Error(Errno::NoChild),
        },
        4 => SysResult::Return(r.now() as i64),
        5..=7 => {
            // Mutations are confined to the anonymous heap window, never the image/stack.
            if !(p.heap_base..STACK_BASE - PAGE_SIZE).contains(&a) || !a.is_multiple_of(PAGE_SIZE) {
                return SysResult::Error(Errno::Invalid);
            }
            let end = if call.number == 5 {
                a.saturating_add(b.saturating_mul(PAGE_SIZE))
            } else {
                a.saturating_add(1)
            };
            if r.dsos[p.task.slot()].is_some()
                && a < super::dload::DSO_END
                && end > super::dload::DSO_BASE
            {
                return SysResult::Error(Errno::Permission);
            }
            let result = match call.number {
                5 => {
                    if b == 0
                        || b > 256
                        || a.checked_add(b * PAGE_SIZE)
                            .is_none_or(|e| e > STACK_BASE - PAGE_SIZE)
                    {
                        return SysResult::Error(Errno::Invalid);
                    }
                    r.memory.map(
                        p.space,
                        a,
                        b as usize,
                        Permissions::WRITE,
                        Source::Anonymous,
                    )
                }
                6 => r.memory.unmap(p.space, a),
                _ => {
                    if b > 1 {
                        return SysResult::Error(Errno::Permission);
                    }
                    r.memory.protect(
                        p.space,
                        a,
                        if b == 0 {
                            Permissions::READ
                        } else {
                            Permissions::WRITE
                        },
                    )
                }
            };
            match result {
                Ok(()) => SysResult::Return(if call.number == 5 { a as i64 } else { 0 }),
                Err(e) => SysResult::Error(errno(e)),
            }
        }
        8 => {
            let Some(at) = p
                .handles
                .iter()
                .position(|h| h.is_some_and(|h| h.token == a))
            else {
                return SysResult::Error(Errno::BadHandle);
            };
            r.processes[p.task.slot()]
                .as_mut()
                .expect("process")
                .handles[at] = None;
            if let Some(h) = p.handles[at].filter(|h| h.owned) {
                r.retire_handle(h);
            }
            SysResult::Return(0)
        }
        9 => SysResult::Switch,
        10 => SysResult::Return(pid.raw() as i64),
        11..=18 => super::file_calls::execute(r, pid, call, io),
        19 => match r.fork(pid, io) {
            Ok(boot) => SysResult::Forked(boot),
            Err(e) => SysResult::Error(e),
        },
        20 => match r.set_tls(pid, a) {
            Ok(()) => SysResult::Return(0),
            Err(e) => SysResult::Error(e),
        },
        21 => SysResult::Return(r.current_cpu() as i64),
        _ => SysResult::Error(Errno::NotImplemented),
    }
}

/// One short transfer, also used when a sleeping call is retried. No pins survive it.
pub(super) fn transfer<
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
    let Ok(p) = r.process(pid) else {
        return SysResult::Error(Errno::BadHandle);
    };
    let [a, b, c] = call.args;
    let Some(h) = p.handles.iter().flatten().find(|h| h.token == a) else {
        return SysResult::Error(Errno::BadHandle);
    };
    if matches!(
        h.kind,
        super::ipc::Kind::Network
            | super::ipc::Kind::NetworkEcho
            | super::ipc::Kind::NetworkStream
            | super::ipc::Kind::NetworkListener
    ) {
        return SysResult::Error(Errno::Invalid);
    }
    let entropy = call.number == 50;
    let time = call.number == 52;
    let atomic = entropy || time;
    if atomic && h.kind != super::ipc::Kind::External {
        return SysResult::Error(Errno::Invalid);
    }
    let input = call.number != 1;
    if if input { !h.read } else { !h.write } {
        return SysResult::Error(Errno::Permission);
    }
    if input && !atomic && h.kind == super::ipc::Kind::External {
        if let Err(e) = r.terminal_read(pid, h.object) {
            return SysResult::Error(e);
        }
    }
    if c > 256
        || (entropy && c <= super::entropy::HEADER_BYTES as u64)
        || (time && c != super::time::PACKET_BYTES as u64)
    {
        return SysResult::Error(Errno::Invalid);
    }
    let count = c as usize;
    if b < USER_BASE || b.checked_add(c).is_none_or(|end| end > USER_END) {
        return SysResult::Error(Errno::Fault);
    }
    let access = if input { Access::Write } else { Access::Read };
    if let Err(e) = r.memory.check_access(p.space, b, count, access) {
        return SysResult::Error(errno(e));
    }
    if count == 0 {
        return SysResult::Return(0);
    }
    let first = b & !(PAGE_SIZE - 1);
    let last = (b + c - 1) & !(PAGE_SIZE - 1);
    let mut pinned = 0;
    for page in [first, last]
        .into_iter()
        .take(if first == last { 1 } else { 2 })
    {
        let result = r.memory.pin_access(p.space, page, access);
        if let Err(e) = result {
            if pinned > 0 {
                r.memory.unpin(p.space, first).expect("owned pin");
            }
            return SysResult::Error(errno(e));
        }
        pinned += 1;
    }
    let mut buffer = [0; 256];
    let result = (|| {
        if !input {
            if let Err(e) = r.memory.read(p.space, b, &mut buffer[..count]) {
                return SysResult::Partial {
                    completed: 0,
                    external: 0,
                    error: errno(e.error),
                };
            }
        }
        let reservation = if entropy {
            super::entropy::cost(count)
                .expect("validated seed packet length")
                .admission_bytes
        } else if time {
            512
        } else if h.kind == super::ipc::Kind::External {
            io.reservation(h.object, input, count)
        } else {
            count as u64
        };
        if reservation < count as u64 {
            return SysResult::Error(Errno::Invalid);
        }
        let permit = match r.io.admit(p.task, reservation, r.scheduler.now()) {
            IoAdmission::Permit(p) => p,
            IoAdmission::Wait { .. } => return SysResult::Error(Errno::Again),
            IoAdmission::Denied(_) => return SysResult::Error(Errno::Invalid),
        };
        let started = r.now();
        let _ = crate::diagnostics::METRICS.observe_domain(
            crate::diagnostics::Metric::IoQueue,
            p.task.namespace(),
            r.execution(pid)
                .ok()
                .filter(|t| t.state == ProcessState::Blocked)
                .map_or(0, |t| started.saturating_sub(t.diagnostic_wait)),
        );
        let service_cpu = r.current_cpu();
        let service_start = io.diagnostics_service_stamp().sample(service_cpu, r.now());
        let progress = if h.kind != super::ipc::Kind::External {
            r.stream_transfer(*h, input, &mut buffer[..count])
        } else if entropy {
            io.read_entropy(h.object, &mut buffer[..count])
        } else if time {
            io.read_tls_time(h.object, r.now(), &mut buffer[..count])
        } else if input {
            io.read(h.object, &mut buffer[..count])
        } else {
            io.write(h.object, &buffer[..count])
        };
        let service_end = io
            .diagnostics_service_stamp()
            .sample(r.current_cpu(), r.now());
        let (external, mut error) = match progress {
            IoResult::Complete(n) => (n, None),
            IoResult::Failed { completed, error } => (completed, Some(error)),
        };
        assert!(external <= count, "device exceeded authorized buffer");
        let done = if atomic && (error.is_some() || external != count) {
            error = Some(error.unwrap_or(Errno::Io));
            0
        } else {
            external
        };
        // Backpressure is a queue attempt, never a completed I/O latency.
        if !matches!((done, error), (0, Some(Errno::Again))) {
            let _ = crate::diagnostics::SYNC_IO.record_service(
                service_cpu,
                service_start,
                service_end,
                error.is_some(),
            );
        }
        r.io.complete(permit, external as u64)
            .expect("owned I/O permit");
        if input {
            if let Err(e) = r.memory.write(p.space, b, &buffer[..done]) {
                return SysResult::Partial {
                    completed: e.completed,
                    external,
                    error: errno(e.error),
                };
            }
        }
        match error {
            Some(error) => SysResult::Partial {
                completed: done,
                external,
                error,
            },
            None => SysResult::Return(done as i64),
        }
    })();
    for page in [first, last].into_iter().take(pinned) {
        r.memory.unpin(p.space, page).expect("owned pin");
    }
    if matches!(
        result,
        SysResult::Partial {
            error: Errno::BrokenPipe,
            ..
        }
    ) {
        r.queue_signal(pid, 13).expect("pipe owner");
    }
    result
}
