use super::{DeviceIo, ElfError, ExecutableSet, SysResult};
use crate::memory::{
    Access, Backend, Limit, MemoryManager, Permissions, Source, SpaceId, TransferError, VmError,
    VmStats,
};
use crate::task_runtime::policy::{
    Bandwidth, Dispatch, IoShaper, Realtime, Scheduler, State, StopReason, TaskKey, TASKS,
};
use core::{
    array, matches,
    sync::atomic::{AtomicU64, Ordering},
};
pub(super) static IDS: AtomicU64 = AtomicU64::new(1);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pid(u64);
impl Pid {
    pub const fn raw(self) -> u64 {
        self.0
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Signal(u8),
    Code(i32),
    Fault { address: u64, code: u64 },
    Stopped(StopReason),
}
impl Exit {
    pub fn status(self) -> i64 {
        match self {
            Self::Signal(number) => 0x3_0000_0000 | number as i64,
            // Wait statuses are nonnegative tagged values. Negative syscall
            // returns are exclusively errno, including for exit(-10/-14).
            Self::Code(n) => n as u32 as i64,
            Self::Fault { code, .. } => 0x1_0000_0000 | ((code >> 32) & 0xffff) as i64,
            Self::Stopped(reason) => {
                0x2_0000_0000
                    | match reason {
                        StopReason::Exited => 0,
                        StopReason::Cancelled => 1,
                        StopReason::BudgetExceeded => 2,
                        StopReason::BlockingExceeded => 3,
                        StopReason::DeadlineMiss => 4,
                        StopReason::OutOfMemory => 5,
                    }
            }
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessState {
    Suspended,
    Live,
    Waiting(Pid),
    Joining(super::Tid),
    Blocked,
    /// The replacement is loaded; old contexts must detach before commit.
    Executing,
    Zombie {
        exit: Exit,
        released: bool,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    Pending,
    Exited(Exit),
}
/// A failed allocation never frees a selected CPU context. The platform must
/// reschedule all CPUs named by the victim's running context, then retry the PF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultAction {
    Resolved(crate::memory::Resolution),
    RetryAfterStop {
        victim: Pid,
        failure: crate::memory::ResolveError,
    },
    Rejected(crate::memory::ResolveError),
}
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Elf(ElfError),
    Memory(VmError),
    Copy(TransferError),
    Scheduler,
    Stale,
    Parent,
    State,
    Exhausted,
}
impl From<VmError> for Error {
    fn from(e: VmError) -> Self {
        Self::Memory(e)
    }
}
impl From<TransferError> for Error {
    fn from(e: TransferError) -> Self {
        Self::Copy(e)
    }
}
impl From<ElfError> for Error {
    fn from(e: ElfError) -> Self {
        Self::Elf(e)
    }
}
pub struct Spawn<'a> {
    pub parent: Option<Pid>,
    pub priority: u8,
    pub pages: usize,
    pub realtime: Option<Realtime>,
    pub bandwidth: Bandwidth,
    pub args: &'a [&'a [u8]],
    pub env: &'a [&'a [u8]],
}
impl Default for Spawn<'_> {
    fn default() -> Self {
        Self {
            parent: None,
            priority: 10,
            pages: 128,
            realtime: None,
            bandwidth: Bandwidth {
                bytes: super::EXEC_SET_BYTES as u64,
                period: 1,
                burst: super::EXEC_SET_BYTES as u64,
            },
            args: &[],
            env: &[],
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Boot {
    pub pid: Pid,
    pub task: TaskKey,
    pub space: SpaceId,
    pub entry: u64,
    pub stack: u64,
    pub resume: Option<i64>,
    pub tls: u64,
    pub argument: u64,
}
#[derive(Clone, Copy)]
pub(super) struct Process {
    pub pid: Pid,
    pub task: TaskKey,
    pub space: SpaceId,
    pub parent: Option<Pid>,
    pub state: ProcessState,
    pub entry: u64,
    pub stack: u64,
    pub handles: [Option<super::syscall::Handle>; 8],
    pub tls: u64,
    pub managed: bool,
    pub heap_base: u64,
    pub limit: usize,
    pub priority: u8,
    pub bandwidth: Bandwidth,
    pub group: u64,
    pub session: u64,
    pub service_domain: Option<crate::service_manager::Domain>,
    pub diagnostics: u64,
    pub image: [u8; 32],
}
/// One authority owns the actual scheduler and memory manager; no default side runtime.
pub struct Runtime<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize> {
    pub(super) scheduler: Scheduler,
    pub(super) memory: MemoryManager<B, F, V, M, C>,
    pub(super) processes: [Option<Process>; TASKS],
    pub(super) threads: [Option<super::threads::UserThread>; TASKS],
    pub(super) execs: [Option<super::exec::PendingExec>; TASKS],
    pub(super) streams: [Option<super::ipc::Stream>; 8],
    pub(super) loaders: [super::lifecycle::Loader; TASKS],
    pub(super) dsos: [Option<super::dload::Dso>; TASKS],
    pub(super) signals: [super::signals::Signals; TASKS],
    pub(super) terminal: Option<super::signals::Terminal>,
    pub(super) cwd: [super::environment::Path; TASKS],
    pub(super) io: IoShaper,
    pub(super) deferred: [Option<super::async_io::Deferred>; TASKS],
    pub(super) closed: [Option<super::program::Retired>; 128],
    pub(super) forgotten: [Option<Pid>; 16],
    pub(super) service: Option<u64>,
    pub(super) network_service: Option<u64>,
    cpu: usize,
}
impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    Runtime<B, F, V, M, C>
{
    pub fn new(memory: MemoryManager<B, F, V, M, C>) -> Self {
        Self::with_bandwidth(
            memory,
            Bandwidth {
                bytes: 1_048_576,
                period: 1,
                burst: 1_048_576,
            },
        )
        .expect("valid default bandwidth")
    }
    pub fn with_bandwidth(
        memory: MemoryManager<B, F, V, M, C>,
        bandwidth: Bandwidth,
    ) -> Result<Self, Error> {
        Ok(Self {
            scheduler: Scheduler::new(),
            memory,
            processes: array::from_fn(|_| None),
            threads: [None; TASKS],
            execs: [None; TASKS],
            streams: [None; 8],
            loaders: [super::lifecycle::Loader::EMPTY; TASKS],
            dsos: [None; TASKS],
            signals: [super::signals::Signals::EMPTY; TASKS],
            terminal: None,
            cwd: [super::environment::Path::ROOT; TASKS],
            io: IoShaper::new(bandwidth).map_err(|_| Error::State)?,
            deferred: [const { None }; TASKS],
            closed: [None; 128],
            forgotten: [None; 16],
            service: None,
            network_service: None,
            cpu: 0,
        })
    }
    pub fn io_totals(&self) -> (u64, u64) {
        self.io.totals()
    }
    pub fn stats(&self) -> VmStats {
        self.memory.stats()
    }
    pub fn now(&self) -> u64 {
        self.scheduler.now()
    }
    pub fn current(&self) -> Option<Pid> {
        self.current_on(self.cpu)
    }
    pub fn current_on(&self, cpu: usize) -> Option<Pid> {
        self.scheduler.current_on(cpu).and_then(|k| {
            self.threads[k.slot()]
                .filter(|t| t.task == k)
                .map(|t| t.pid)
        })
    }
    /// Platform serializes Runtime and calls this on every CPU/trap entry.
    pub fn enter_cpu(&mut self, cpu: usize) -> Result<(), Error> {
        if cpu >= 16 {
            return Err(Error::State);
        }
        self.cpu = cpu;
        Ok(())
    }
    pub(super) fn process(&self, pid: Pid) -> Result<Process, Error> {
        self.processes
            .iter()
            .flatten()
            .find(|p| p.pid == pid)
            .copied()
            .ok_or(Error::Stale)
    }
    pub fn lookup(&self, raw: u64) -> Result<Pid, Error> {
        self.processes
            .iter()
            .flatten()
            .find(|p| p.pid.0 == raw)
            .map(|p| p.pid)
            .ok_or(Error::Stale)
    }
    pub fn state(&self, pid: Pid) -> Result<ProcessState, Error> {
        let p = self.process(pid)?;
        Ok(
            if self.signals[p.task.slot()].stopped
                && !matches!(p.state, ProcessState::Zombie { .. })
            {
                ProcessState::Suspended
            } else {
                p.state
            },
        )
    }
    pub fn task(&self, pid: Pid) -> Result<TaskKey, Error> {
        Ok(self.process(pid)?.task)
    }
    pub fn spawn(&mut self, bytes: &[u8], config: Spawn<'_>) -> Result<Boot, Error> {
        self.spawn_set(&ExecutableSet::single(bytes), config)
    }
    // A LinkPlan is a bounded but large value. Do not inline its storage into
    // callers that retain their own frame across a nested spawn/exec path.
    #[inline(never)]
    pub fn spawn_set(&mut self, set: &ExecutableSet<'_>, config: Spawn<'_>) -> Result<Boot, Error> {
        let image = super::linker::LinkPlan::new(set)?;
        self.spawn_plan(&image, config)
    }
    pub(super) fn spawn_plan(
        &mut self,
        image: &super::linker::LinkPlan<'_>,
        config: Spawn<'_>,
    ) -> Result<Boot, Error> {
        let loader = image.lifecycle()?;
        let mut stack = super::Stack {
            bytes: [0; 4096],
            pointer: 0,
        };
        image.initialize_stack(&mut stack, config.args, config.env)?;
        let parent = match config.parent {
            Some(p) => {
                let p = self.process(p)?;
                if matches!(p.state, ProcessState::Zombie { .. }) {
                    return Err(Error::Parent);
                }
                Some(self.execution(p.pid)?.task)
            }
            None => None,
        };
        let pid = Pid(IDS
            .fetch_update(
                Ordering::Relaxed,
                Ordering::Relaxed,
                super::service_access::next_pid,
            )
            .map_err(|_| Error::Exhausted)?);
        if pid.raw() > i64::MAX as u64 {
            return Err(Error::Exhausted);
        }
        let tid = super::Tid::allocate()?;
        let task = self
            .scheduler
            .spawn(config.priority, parent, config.realtime)
            .map_err(|_| Error::Scheduler)?;
        if self.io.register(task, config.bandwidth).is_err() {
            self.scheduler
                .stop(task, StopReason::Cancelled)
                .expect("new task");
            self.scheduler.reap(task).expect("not dispatched");
            return Err(Error::State);
        }
        let space = match self.memory.create(
            task,
            Limit {
                pages: config.pages,
                priority: config.priority,
                killable: true,
                protected: false,
            },
        ) {
            Ok(s) => s,
            Err(e) => {
                self.io.retire(task).expect("registered task");
                self.scheduler
                    .stop(task, StopReason::Cancelled)
                    .expect("new task");
                self.scheduler.reap(task).expect("not dispatched");
                return Err(e.into());
            }
        };
        let load = (|| -> Result<(), Error> {
            image.load(&mut self.memory, space)?;
            self.memory.map(
                space,
                super::STACK_BASE,
                super::STACK_PAGES,
                Permissions::WRITE,
                Source::Anonymous,
            )?;
            self.memory
                .write(space, super::USER_END - 4096, &stack.bytes)?;
            Ok(())
        })();
        if let Err(e) = load {
            self.io.retire(task).expect("registered task");
            self.scheduler
                .stop(task, StopReason::Cancelled)
                .expect("new task");
            self.memory
                .destroy(self.scheduler.stopped(task).expect("not dispatched"))
                .expect("loader owns inactive unpinned space");
            self.scheduler.reap(task).expect("rollback task");
            return Err(e);
        }
        let (group, session) = config
            .parent
            .and_then(|id| self.process(id).ok())
            .map_or((pid.raw(), pid.raw()), |p| (p.group, p.session));
        self.processes[task.slot()] = Some(Process {
            pid,
            task,
            space,
            parent: config.parent,
            state: ProcessState::Live,
            entry: image.entry(),
            stack: stack.pointer,
            handles: [None; 8],
            tls: image.tls(),
            limit: config.pages,
            priority: config.priority,
            bandwidth: config.bandwidth,
            heap_base: if image.tls() == 0 {
                super::IMAGE_END
            } else {
                super::linker::TLS_POINTER + crate::memory::PAGE_SIZE
            },
            managed: false,
            group,
            session,
            service_domain: config
                .parent
                .and_then(|id| self.process(id).ok())
                .and_then(|p| p.service_domain),
            diagnostics: config
                .parent
                .and_then(|id| self.process(id).ok())
                .map_or(0, |p| p.diagnostics),
            image: image.image_identity(),
        });
        self.loaders[task.slot()] = loader;
        self.dsos[task.slot()] = None;
        self.signals[task.slot()] = super::signals::Signals::EMPTY;
        self.cwd[task.slot()] = config
            .parent
            .and_then(|id| self.process(id).ok())
            .map_or(super::environment::Path::ROOT, |p| self.cwd[p.task.slot()]);
        let boot = Boot {
            pid,
            task,
            space,
            entry: image.entry(),
            stack: stack.pointer,
            resume: None,
            tls: image.tls(),
            argument: 0,
        };
        self.threads[task.slot()] = Some(super::threads::UserThread::new(boot, tid));
        self.diagnostic_record(pid, crate::diagnostics::Kind::Task, 1, [0; 4]);
        Ok(boot)
    }
    pub fn exit(&mut self, pid: Pid, exit: Exit) -> Result<(), Error> {
        let p = self.process(pid)?;
        if matches!(p.state, ProcessState::Zombie { .. }) {
            return Err(Error::State);
        }
        self.diagnostic_record(
            pid,
            crate::diagnostics::Kind::Task,
            2,
            [exit.status() as u64, 0, 0, 0],
        );
        self.diagnostic_revoke(pid);
        self.abort_exec(pid)?;
        self.release_terminal(pid);
        self.cancel_device_process(pid);
        self.io.retire(p.task).expect("live task bandwidth");
        for at in 0..TASKS {
            if let Some(mut t) = self.threads[at].filter(|t| t.pid == pid) {
                self.scheduler
                    .stop(t.task, StopReason::Exited)
                    .map_err(|_| Error::Scheduler)?;
                t.state = ProcessState::Zombie {
                    exit,
                    released: false,
                };
                t.pending = None;
                t.interrupted = None;
                t.resume = None;
                self.threads[at] = Some(t);
            }
        }
        let row = self.processes[p.task.slot()].as_mut().expect("process");
        row.diagnostics = 0;
        row.state = ProcessState::Zombie {
            exit,
            released: false,
        };
        let handles = core::mem::take(&mut row.handles);
        for h in handles.into_iter().flatten().filter(|h| h.owned) {
            self.retire_handle(h);
        }
        if p.managed {
            let at = self
                .forgotten
                .iter()
                .position(Option::is_none)
                .expect("bounded managed processes; flush before service admission");
            self.forgotten[at] = Some(pid);
        }
        for child in self.processes.iter_mut().flatten() {
            if child.parent == Some(pid) {
                child.parent = None;
            }
        }
        // Waiters wake only after off-CPU reclamation; a remote zombie can still
        // own its CR3/context until that CPU takes a reschedule interrupt.
        if let Some(parent) = p.parent {
            let _ = self.queue_signal(parent, 17);
        }
        Ok(())
    }
    /// Fork the current process through the existing COW manager and scheduler.
    /// Hardware must clone the interrupted register/FPU context before dispatch.
    pub fn fork(&mut self, parent: Pid, device: &mut impl DeviceIo) -> Result<Boot, super::Errno> {
        use super::{program::as_errno, Errno};
        self.flush_io(device)?;
        let p = self.process(parent).map_err(as_errno)?;
        let caller = self.execution(parent).map_err(as_errno)?;
        if self.current() != Some(parent) || caller.state != ProcessState::Live {
            return Err(Errno::Permission);
        }
        if self.signals[p.task.slot()].active() {
            return Err(Errno::Busy);
        }
        let live = self
            .processes
            .iter()
            .flatten()
            .flat_map(|p| p.handles.iter().flatten())
            .filter(|h| h.owned)
            .count();
        let inherited = p.handles.iter().flatten().filter(|h| h.owned).count();
        if live + inherited + self.closed.iter().flatten().count() > 128 {
            return Err(Errno::TooManyFiles);
        }
        let pid = Pid(IDS
            .fetch_update(
                Ordering::Relaxed,
                Ordering::Relaxed,
                super::service_access::next_pid,
            )
            .map_err(|_| Errno::Again)?);
        if pid.raw() > i64::MAX as u64 {
            return Err(Errno::Again);
        }
        let tid = super::Tid::allocate().map_err(as_errno)?;
        let task = self
            .scheduler
            .spawn(p.priority, Some(caller.task), None)
            .map_err(|_| Errno::Again)?;
        if self.io.register(task, p.bandwidth).is_err() {
            self.scheduler
                .stop(task, StopReason::Cancelled)
                .expect("new task");
            self.scheduler.reap(task).expect("new task");
            return Err(Errno::Again);
        }
        // Every fallible service operation precedes COW protection of the parent.
        let mut handles = [None; 8];
        let mut managed = false;
        let install = (|| -> Result<(), Errno> {
            managed = super::program::inherit_services(device, parent, pid)?;
            for (i, h) in p.handles.into_iter().enumerate() {
                if let Some(h) = h {
                    if h.owned {
                        super::program::retain_reference(device, h)?;
                    }
                    handles[i] = Some(h);
                }
            }
            Ok(())
        })();
        if let Err(e) = install {
            for h in handles.into_iter().flatten().filter(|h| h.owned) {
                super::program::close_reference(device, h);
            }
            if managed {
                super::program::forget_services(device, pid);
            }
            self.io.retire(task).expect("new bandwidth");
            self.scheduler
                .stop(task, StopReason::Cancelled)
                .expect("new task");
            self.scheduler.reap(task).expect("new task");
            return Err(e);
        }
        let space = match self.memory.fork(
            p.space,
            task,
            Limit {
                pages: p.limit,
                priority: p.priority,
                killable: true,
                protected: false,
            },
        ) {
            Ok(space) => space,
            Err(e) => {
                for h in handles.into_iter().flatten().filter(|h| h.owned) {
                    super::program::close_reference(device, h);
                }
                if managed {
                    super::program::forget_services(device, pid);
                }
                self.io.retire(task).expect("new bandwidth");
                self.scheduler
                    .stop(task, StopReason::Cancelled)
                    .expect("new task");
                self.scheduler.reap(task).expect("new task");
                return Err(as_errno(Error::Memory(e)));
            }
        };
        let mut child = p;
        child.pid = pid;
        child.task = task;
        child.space = space;
        child.parent = Some(parent);
        child.handles = handles;
        child.managed = managed;
        child.state = ProcessState::Live;
        child.tls = caller.tls;
        self.loaders[task.slot()] = self.loaders[p.task.slot()].after_fork();
        self.dsos[task.slot()] = self.dsos[p.task.slot()].map(|mut d| {
            d.loader = d.loader.after_fork();
            d
        });
        self.signals[task.slot()] = self.signals[p.task.slot()].forked();
        self.cwd[task.slot()] = self.cwd[p.task.slot()];
        self.processes[task.slot()] = Some(child);
        let boot = Boot {
            pid,
            task,
            space,
            entry: p.entry,
            stack: p.stack,
            resume: None,
            tls: caller.tls,
            argument: 0,
        };
        self.threads[task.slot()] = Some(super::threads::UserThread::new(boot, tid));
        self.diagnostic_record(
            pid,
            crate::diagnostics::Kind::Task,
            3,
            [parent.raw(), 0, 0, 0],
        );
        Ok(boot)
    }
    pub fn wait(&mut self, parent: Pid, child: Pid) -> Result<Wait, Error> {
        let caller = self.process(parent)?;
        let mut thread = self.execution(parent)?;
        if matches!(caller.state, ProcessState::Zombie { .. }) {
            return Err(Error::State);
        }
        let child = self.process(child)?;
        if child.service_domain.is_some() && child.service_domain != caller.service_domain {
            return Err(Error::Parent);
        }
        if child.parent != Some(parent) {
            return Err(Error::Parent);
        }
        if self.threads.iter().flatten().any(|t| {
            t.pid == parent && t.tid != thread.tid && t.state == ProcessState::Waiting(child.pid)
        }) {
            return Err(Error::State);
        }
        if let ProcessState::Zombie {
            exit,
            released: true,
        } = child.state
        {
            self.scheduler
                .reap(child.task)
                .map_err(|_| Error::Scheduler)?;
            self.processes[child.task.slot()] = None;
            self.threads[child.task.slot()] = None;
            thread.state = ProcessState::Live;
            self.update_thread(thread);
            return Ok(Wait::Exited(exit));
        }
        self.scheduler
            .sleep(thread.task)
            .map_err(|_| Error::Scheduler)?;
        thread.state = ProcessState::Waiting(child.pid);
        thread.diagnostic_wait = self.now();
        self.update_thread(thread);
        Ok(Wait::Pending)
    }
    /// Root/orphan status collection is privileged; child status belongs to its parent.
    pub fn reap_root(&mut self, pid: Pid) -> Result<Exit, Error> {
        let p = self.process(pid)?;
        if p.parent.is_some() || p.service_domain.is_some() {
            return Err(Error::Parent);
        }
        if let ProcessState::Zombie {
            exit,
            released: true,
        } = p.state
        {
            self.scheduler.reap(p.task).map_err(|_| Error::Scheduler)?;
            self.processes[p.task.slot()] = None;
            self.threads[p.task.slot()] = None;
            Ok(exit)
        } else {
            Err(Error::State)
        }
    }
    pub fn dispatch(&mut self) -> Result<Option<Boot>, Error> {
        self.dispatch_on(0)
    }
    /// A scheduler context without a matching user-thread row is an invariant
    /// violation. Quarantine it after the CPU has detached, record its stable
    /// TaskKey, and fail closed instead of allowing dispatch to select it again.
    fn reconcile_unmapped_task(
        &mut self,
        key: crate::task_runtime::policy::TaskKey,
    ) -> Result<(), Error> {
        if self.threads[key.slot()].is_some_and(|thread| thread.task == key) {
            return Ok(());
        }
        let state = self.scheduler.state(key);
        let state_code = match state {
            Ok(State::Ready) => 1,
            Ok(State::Running) => 2,
            Ok(State::Waiting(lock)) => 0x100 | u64::from(lock),
            Ok(State::Sleeping) => 3,
            Ok(State::PeriodWait) => 4,
            Ok(State::Stopped(_)) => 5,
            Err(_) => 0,
        };
        let quarantined = matches!(state, Ok(State::Stopped(_)))
            || self.scheduler.stop(key, StopReason::Cancelled).is_ok();
        let mut event = crate::diagnostics::Event::new(
            crate::diagnostics::Kind::Task,
            0xffff_0001,
            self.current_cpu() as u16,
        );
        event.severity = crate::diagnostics::Severity::Error;
        event.module = 1;
        event.flags |= crate::diagnostics::TASK_VALID;
        event.clock = crate::diagnostics::Stamp {
            domain: key.namespace(),
            ticks: self.now(),
            flags: crate::diagnostics::STAMP_VALID | crate::diagnostics::STAMP_COMPARABLE,
        };
        event.identity = crate::diagnostics::Identity {
            namespace: key.namespace(),
            slot: key.slot() as u32,
            generation: key.generation(),
            pid: 0,
            tid: 0,
        };
        event.values = [state_code, 0, 0, 0];
        let _ = crate::diagnostics::EVENTS.emit(event);
        if quarantined {
            Ok(())
        } else {
            Err(Error::Scheduler)
        }
    }
    /// Preserve the original dispatch error while leaving a bounded event in
    /// the crash capsule's recent-event window. The compact numeric fields
    /// identify the failed phase and the underlying error class.
    pub(super) fn record_dispatch_failure(
        &self,
        key: TaskKey,
        phase: u64,
        detail: u64,
        cpu: usize,
    ) {
        let mut event =
            crate::diagnostics::Event::new(crate::diagnostics::Kind::Task, 0xffff_0002, cpu as u16);
        event.severity = crate::diagnostics::Severity::Error;
        event.module = 1;
        event.flags |= crate::diagnostics::TASK_VALID;
        event.clock = crate::diagnostics::Stamp {
            domain: key.namespace(),
            ticks: self.now(),
            flags: crate::diagnostics::STAMP_VALID | crate::diagnostics::STAMP_COMPARABLE,
        };
        let process = self
            .processes
            .get(key.slot())
            .copied()
            .flatten()
            .filter(|process| process.task == key);
        let thread = self
            .threads
            .get(key.slot())
            .copied()
            .flatten()
            .filter(|thread| thread.task == key);
        event.identity = crate::diagnostics::Identity {
            namespace: key.namespace(),
            slot: key.slot() as u32,
            generation: key.generation(),
            pid: process.map_or(0, |process| process.pid.raw()),
            tid: thread.map_or(0, |thread| thread.tid.raw()),
        };
        event.values = [phase, detail, 0, 0];
        let _ = crate::diagnostics::EVENTS.emit(event);
    }
    pub fn dispatch_on(&mut self, cpu: usize) -> Result<Option<Boot>, Error> {
        self.enter_cpu(cpu)?;
        self.memory.activate(None)?;
        let detached = self.scheduler.current_on(cpu);
        self.scheduler.detach(cpu).map_err(|_| Error::Scheduler)?;
        if let Some(key) = detached {
            self.reconcile_unmapped_task(key)?;
        }
        if let Err(error) = self.complete_execs() {
            // The transaction owner is encoded by its process row when one
            // exists; otherwise retain a deterministic CPU-level marker.
            if let Some(process) = self
                .processes
                .iter()
                .flatten()
                .find(|process| self.execs[process.task.slot()].is_some())
            {
                self.record_dispatch_failure(process.task, 1, dispatch_error_code(&error), cpu);
            }
            return Err(error);
        }
        self.release_thread_contexts()?;
        for i in 0..TASKS {
            if let Some(p) = self.processes[i] {
                if let ProcessState::Zombie {
                    exit,
                    released: false,
                } = p.state
                {
                    if self.threads.iter().flatten().any(|t| {
                        t.pid == p.pid
                            && !matches!(t.state, ProcessState::Zombie { released: true, .. })
                    }) {
                        continue;
                    }
                    match self.scheduler.stopped(p.task) {
                        Ok(proof) => match self.memory.destroy(proof) {
                            Ok(_) => {
                                for at in 0..TASKS {
                                    if let Some(t) = self.threads[at]
                                        .filter(|t| t.pid == p.pid && t.task != p.task)
                                    {
                                        self.scheduler
                                            .reap(t.task)
                                            .map_err(|_| Error::Scheduler)?;
                                        self.threads[at] = None;
                                    }
                                }
                                self.processes[i].as_mut().expect("zombie").state =
                                    ProcessState::Zombie {
                                        exit,
                                        released: true,
                                    }
                            }
                            Err(VmError::Active | VmError::Busy | VmError::Pinned) => {}
                            Err(e) => {
                                self.record_dispatch_failure(p.task, 2, vm_error_code(e), cpu);
                                return Err(e.into());
                            }
                        },
                        Err(crate::task_runtime::policy::ScheduleError::Busy) => {}
                        Err(_) => return Err(Error::Scheduler),
                    }
                }
            }
        }
        // Reclamation above can complete a child wait in this dispatch itself.
        self.release_thread_contexts()?;
        // Each orphan can be quarantined once; bound retries by the scheduler
        // task capacity so a malformed queue can never spin in the kernel.
        for _ in 0..TASKS {
            let selected = self
                .scheduler
                .dispatch_on(cpu)
                .map_err(|_| Error::Scheduler)?;
            match selected {
                Dispatch::Idle => return Ok(None),
                Dispatch::Run(task) => {
                    let Some(t) = self.threads[task.slot()].filter(|thread| thread.task == task)
                    else {
                        // The task was selected but has not entered user mode yet.
                        // Detach it while already in the kernel, then quarantine
                        // the orphan without guessing which resources it owns.
                        self.scheduler.detach(cpu).map_err(|_| Error::Scheduler)?;
                        self.reconcile_unmapped_task(task)?;
                        continue;
                    };
                    let p = self.process(t.pid)?;
                    let resume = match t.state {
                        ProcessState::Waiting(child) => match self.wait(p.pid, child) {
                            Ok(Wait::Exited(exit)) => Some(exit.status()),
                            Err(Error::Stale | Error::Parent) => {
                                let mut row = t;
                                row.state = ProcessState::Live;
                                self.update_thread(row);
                                Some(-(super::Errno::NoChild as i64))
                            }
                            _ => return Err(Error::State),
                        },
                        ProcessState::Joining(tid) => match self.join_thread(p.pid, tid) {
                            Ok(Wait::Exited(exit)) => Some(exit.status()),
                            _ => return Err(Error::State),
                        },
                        _ => self.threads[task.slot()]
                            .as_mut()
                            .expect("selected")
                            .resume
                            .take(),
                    };
                    if let Err(error) = self.memory.activate(Some(p.space)) {
                        self.record_dispatch_failure(task, 3, vm_error_code(error), cpu);
                        return Err(error.into());
                    }
                    self.diagnostic_record(
                        p.pid,
                        crate::diagnostics::Kind::Schedule,
                        1,
                        [cpu as u64, t.tid.raw(), 0, 0],
                    );
                    return Ok(Some(Boot {
                        pid: p.pid,
                        task,
                        space: p.space,
                        entry: t.entry,
                        stack: t.stack,
                        resume,
                        tls: t.tls,
                        argument: t.argument,
                    }));
                }
            }
        }
        Err(Error::Scheduler)
    }
    pub fn tick(&mut self) -> Result<(), Error> {
        for cpu in 0..16 {
            if let Some(task) = self
                .scheduler
                .current_on(cpu)
                .filter(|task| self.scheduler.state(*task) == Ok(State::Running))
            {
                let _ = crate::diagnostics::METRICS.observe_domain(
                    crate::diagnostics::Metric::Runtime,
                    task.namespace(),
                    1,
                );
            }
        }
        self.scheduler
            .advance_tick()
            .map_err(|_| Error::Scheduler)?;
        for i in 0..TASKS {
            if let Some(t) = self.threads[i] {
                if let Ok(State::Stopped(reason)) = self.scheduler.state(t.task) {
                    if !matches!(t.state, ProcessState::Zombie { .. }) {
                        self.exit(t.pid, Exit::Stopped(reason))?;
                    }
                }
            }
        }
        Ok(())
    }
    pub fn tls(&self, pid: Pid) -> Result<u64, Error> {
        Ok(self.execution(pid)?.tls)
    }
    pub fn current_cpu(&self) -> usize {
        self.cpu
    }
    pub fn set_tls(&mut self, pid: Pid, address: u64) -> Result<(), super::Errno> {
        let p = self.process(pid).map_err(super::program::as_errno)?;
        let mut thread = self.execution(pid).map_err(super::program::as_errno)?;
        if self.current() != Some(pid) || thread.state != ProcessState::Live {
            return Err(super::Errno::Permission);
        }
        if address != 0 {
            if address < super::USER_BASE
                || address.checked_add(8).is_none_or(|e| e > super::USER_END)
            {
                return Err(super::Errno::Fault);
            }
            self.memory
                .check_access(p.space, address, 8, Access::Read)
                .map_err(|_| super::Errno::Fault)?;
        }
        thread.tls = address;
        self.update_thread(thread);
        if thread.task == p.task {
            self.processes[p.task.slot()]
                .as_mut()
                .expect("TLS process")
                .tls = address;
        }
        Ok(())
    }
    pub fn fault(&mut self, pid: Pid, address: u64, access: Access) -> Result<(), Error> {
        match self.fault_action(pid, address, access)? {
            FaultAction::Resolved(_) => Ok(()),
            FaultAction::RetryAfterStop { failure, .. } | FaultAction::Rejected(failure) => {
                Err(Error::Memory(failure.error))
            }
        }
    }
    pub fn fault_action(
        &mut self,
        pid: Pid,
        address: u64,
        access: Access,
    ) -> Result<FaultAction, Error> {
        let p = self.process(pid)?;
        if matches!(p.state, ProcessState::Zombie { .. }) {
            return Err(Error::State);
        }
        let before = self.stats();
        let resolved = self.memory.resolve(p.space, address, access);
        let after = self.stats();
        let cost = match resolved.as_ref() {
            Ok(value) => value.cost,
            Err(value) => value.cost,
        };
        for _ in 0..cost.reclaimed_pages {
            let _ = crate::diagnostics::METRICS.observe_domain(
                crate::diagnostics::Metric::Reclaim,
                p.task.namespace(),
                0,
            );
        }
        let mut event = self.diagnostic_event(
            crate::diagnostics::Kind::Memory,
            100,
            [
                address,
                u64::from(resolved.is_ok()),
                before.physical.free as u64,
                after.physical.free as u64,
            ],
        );
        self.fill_diagnostic_identity(pid, &mut event);
        event.flags |= crate::diagnostics::ADDRESS_PAYLOAD;
        if resolved.is_err() {
            event.severity = crate::diagnostics::Severity::Warning;
        }
        let _ = crate::diagnostics::EVENTS.emit(event);
        let _ = crate::diagnostics::METRICS.observe_domain(
            crate::diagnostics::Metric::PageFault,
            p.task.namespace(),
            0,
        );
        if resolved.as_ref().is_err_and(|f| {
            matches!(
                f.error,
                VmError::Quota
                    | VmError::MetadataFull
                    | VmError::Physical(_)
                    | VmError::Evict { .. }
            )
        }) {
            let _ = crate::diagnostics::METRICS.observe_domain(
                crate::diagnostics::Metric::AllocationFailure,
                p.task.namespace(),
                0,
            );
        }
        match resolved {
            Ok(resolution) => Ok(FaultAction::Resolved(resolution)),
            Err(failure) => {
                if let VmError::Evict { victim } = failure.error {
                    let victim = self
                        .processes
                        .get(victim.slot())
                        .and_then(|p| *p)
                        .filter(|p| p.task == victim)
                        .or_else(|| {
                            self.execs
                                .iter()
                                .flatten()
                                .find(|e| e.staged.task == victim)
                                .and_then(|e| self.process(e.pid).ok())
                        })
                        .ok_or(Error::Stale)?;
                    if !matches!(victim.state, ProcessState::Zombie { .. }) {
                        self.exit(victim.pid, Exit::Stopped(StopReason::OutOfMemory))?;
                    }
                    Ok(FaultAction::RetryAfterStop {
                        victim: victim.pid,
                        failure,
                    })
                } else {
                    Ok(FaultAction::Rejected(failure))
                }
            }
        }
    }
    pub fn read_user(&mut self, pid: Pid, address: u64, out: &mut [u8]) -> Result<usize, Error> {
        let p = self.process(pid)?;
        Ok(self.memory.read(p.space, address, out)?)
    }
    #[cfg(test)]
    pub(crate) fn write_user_for_test(
        &mut self,
        pid: Pid,
        address: u64,
        bytes: &[u8],
    ) -> Result<usize, Error> {
        let p = self.process(pid)?;
        self.memory
            .write(p.space, address, bytes)
            .map_err(Error::Copy)
    }
    pub fn syscall(&mut self, call: super::Call, io: &mut impl DeviceIo) -> SysResult {
        if let Err(e) = self.flush_io(io) {
            return SysResult::Error(e);
        }
        if io.files().is_some() || io.sockets().is_some() {
            if let Some(pid) = self.current() {
                let p = self.process(pid).expect("current process");
                self.processes[p.task.slot()]
                    .as_mut()
                    .expect("current")
                    .managed = true;
            }
        }
        let was_live = self
            .current()
            .and_then(|pid| self.process(pid).ok())
            .is_some_and(|p| {
                !matches!(p.state, ProcessState::Zombie { .. })
                    && !self.signals[p.task.slot()].stopped
            });
        let diagnostic_caller = self.current();
        let diagnostic_start = self.now();
        let result = super::syscall::execute(self, call, io);
        if let Some(pid) = diagnostic_caller {
            if let Ok(p) = self.process(pid) {
                let _ = crate::diagnostics::METRICS.observe_domain(
                    crate::diagnostics::Metric::Syscall,
                    p.task.namespace(),
                    self.now().saturating_sub(diagnostic_start),
                );
                if result.abi() < 0 {
                    let _ = crate::diagnostics::METRICS.observe_domain(
                        crate::diagnostics::Metric::SyscallError,
                        p.task.namespace(),
                        self.now().saturating_sub(diagnostic_start),
                    );
                }
            }
        }
        if call.number != super::diagnostics::SYSCALL {
            if let Some(pid) = diagnostic_caller {
                let kind = match call.number {
                    5..=7 => crate::diagnostics::Kind::Memory,
                    11..=18 | 48 => crate::diagnostics::Kind::File,
                    38 | 39 => crate::diagnostics::Kind::Ipc,
                    0 | 1 | 22 | 23 => crate::diagnostics::Kind::Device,
                    49 => crate::diagnostics::Kind::Network,
                    _ => crate::diagnostics::Kind::Syscall,
                };
                self.diagnostic_syscall_result(pid, kind, call.number as u32, result);
                if kind != crate::diagnostics::Kind::Syscall {
                    self.diagnostic_syscall_result(
                        pid,
                        crate::diagnostics::Kind::Syscall,
                        call.number as u32,
                        result,
                    );
                }
                if result.abi() == -(super::Errno::Permission as i64) {
                    self.diagnostic_record(
                        pid,
                        crate::diagnostics::Kind::Authorization,
                        1,
                        [call.number, 0, 0, 0],
                    );
                }
            }
        }
        self.flush_io(io).expect("bound service");
        self.collect_streams();
        if was_live {
            if let Some(pid) = self.current() {
                let p = self.process(pid).expect("current");
                if (self.signals[p.task.slot()].stopped
                    || matches!(p.state, ProcessState::Zombie { .. }))
                    && !matches!(result, SysResult::Exited | SysResult::Switch)
                {
                    if self.signals[p.task.slot()].stopped {
                        let mut t = self.execution(pid).expect("current thread");
                        t.resume = Some(result.abi());
                        self.update_thread(t);
                    }
                    return SysResult::Switch;
                }
            }
        }
        result
    }
}

fn dispatch_error_code(error: &Error) -> u64 {
    match error {
        Error::Memory(error) => vm_error_code(*error),
        Error::Scheduler => 0x100,
        Error::Stale => 0x101,
        Error::Parent => 0x102,
        Error::State => 0x103,
        Error::Exhausted => 0x104,
        Error::Elf(_) => 0x105,
        Error::Copy(_) => 0x106,
    }
}

pub(super) fn vm_error_code(error: VmError) -> u64 {
    match error {
        VmError::Invalid => 1,
        VmError::Stale => 2,
        VmError::Overlap => 3,
        VmError::Missing => 4,
        VmError::Permission => 5,
        VmError::Quota => 6,
        VmError::MetadataFull => 7,
        VmError::Active => 8,
        VmError::Busy => 9,
        VmError::Pinned => 10,
        VmError::Backend(_) => 11,
        VmError::Physical(_) => 12,
        VmError::Evict { .. } => 13,
    }
}
