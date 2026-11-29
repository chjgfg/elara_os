use super::{DeviceIo, ElfError, Image, Stack, SysResult};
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
static IDS: AtomicU64 = AtomicU64::new(1);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pid(u64);
impl Pid {
    pub const fn raw(self) -> u64 {
        self.0
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Code(i32),
    Fault { address: u64, code: u64 },
    Stopped(StopReason),
}
impl Exit {
    pub fn status(self) -> i64 {
        match self {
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
    Live,
    Waiting(Pid),
    Zombie { exit: Exit, released: bool },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    Pending,
    Exited(Exit),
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
                bytes: 16384,
                period: 1,
                burst: 16384,
            },
            args: &[],
            env: &[],
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub struct Boot {
    pub pid: Pid,
    pub task: TaskKey,
    pub space: SpaceId,
    pub entry: u64,
    pub stack: u64,
    pub resume: Option<i64>,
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
}
/// One authority owns the actual scheduler and memory manager; no default side runtime.
pub struct Runtime<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize> {
    pub(super) scheduler: Scheduler,
    pub(super) memory: MemoryManager<B, F, V, M, C>,
    pub(super) processes: [Option<Process>; TASKS],
    pub(super) io: IoShaper,
}
impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    Runtime<B, F, V, M, C>
{
    pub fn new(memory: MemoryManager<B, F, V, M, C>) -> Self {
        Self::with_bandwidth(
            memory,
            Bandwidth {
                bytes: 65536,
                period: 1,
                burst: 65536,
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
            io: IoShaper::new(bandwidth).map_err(|_| Error::State)?,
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
        self.scheduler.current().and_then(|k| {
            self.processes[k.slot()]
                .filter(|p| p.task == k)
                .map(|p| p.pid)
        })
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
        Ok(self.process(pid)?.state)
    }
    pub fn task(&self, pid: Pid) -> Result<TaskKey, Error> {
        Ok(self.process(pid)?.task)
    }
    pub fn spawn(&mut self, bytes: &[u8], config: Spawn<'_>) -> Result<Boot, Error> {
        let image = Image::parse(bytes)?;
        let stack = Stack::build(config.args, config.env, image.entry)?;
        let parent = match config.parent {
            Some(p) => {
                let p = self.process(p)?;
                if matches!(p.state, ProcessState::Zombie { .. }) {
                    return Err(Error::Parent);
                }
                Some(p.task)
            }
            None => None,
        };
        let pid = Pid(IDS
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::Exhausted)?);
        if pid.raw() > i64::MAX as u64 {
            return Err(Error::Exhausted);
        }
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
            for s in image.segments() {
                self.memory.map(
                    space,
                    s.start,
                    s.pages,
                    Permissions::WRITE,
                    Source::Anonymous,
                )?;
                self.memory.write(space, s.address, image.data(s))?;
                self.memory.protect(space, s.start, s.permissions)?;
            }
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
        self.processes[task.slot()] = Some(Process {
            pid,
            task,
            space,
            parent: config.parent,
            state: ProcessState::Live,
            entry: image.entry,
            stack: stack.pointer,
            handles: [None; 8],
        });
        Ok(Boot {
            pid,
            task,
            space,
            entry: image.entry,
            stack: stack.pointer,
            resume: None,
        })
    }
    pub fn exit(&mut self, pid: Pid, exit: Exit) -> Result<(), Error> {
        let p = self.process(pid)?;
        if matches!(p.state, ProcessState::Zombie { .. }) {
            return Err(Error::State);
        }
        self.io.retire(p.task).expect("live task bandwidth");
        self.scheduler
            .stop(p.task, StopReason::Exited)
            .map_err(|_| Error::Scheduler)?;
        let row = self.processes[p.task.slot()].as_mut().expect("process");
        row.state = ProcessState::Zombie {
            exit,
            released: false,
        };
        row.handles = [None; 8];
        for child in self.processes.iter_mut().flatten() {
            if child.parent == Some(pid) {
                child.parent = None;
            }
        }
        if let Some(parent) = p.parent.and_then(|id| self.process(id).ok()) {
            if parent.state == ProcessState::Waiting(pid) {
                self.scheduler
                    .wake(parent.task)
                    .map_err(|_| Error::Scheduler)?;
            }
        }
        Ok(())
    }
    pub fn wait(&mut self, parent: Pid, child: Pid) -> Result<Wait, Error> {
        let caller = self.process(parent)?;
        if matches!(caller.state, ProcessState::Zombie { .. }) {
            return Err(Error::State);
        }
        let child = self.process(child)?;
        if child.parent != Some(parent) {
            return Err(Error::Parent);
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
            self.processes[caller.task.slot()]
                .as_mut()
                .expect("parent")
                .state = ProcessState::Live;
            return Ok(Wait::Exited(exit));
        }
        self.scheduler
            .sleep(caller.task)
            .map_err(|_| Error::Scheduler)?;
        self.processes[caller.task.slot()]
            .as_mut()
            .expect("parent")
            .state = ProcessState::Waiting(child.pid);
        Ok(Wait::Pending)
    }
    /// Root/orphan status collection is privileged; child status belongs to its parent.
    pub fn reap_root(&mut self, pid: Pid) -> Result<Exit, Error> {
        let p = self.process(pid)?;
        if p.parent.is_some() {
            return Err(Error::Parent);
        }
        if let ProcessState::Zombie {
            exit,
            released: true,
        } = p.state
        {
            self.scheduler.reap(p.task).map_err(|_| Error::Scheduler)?;
            self.processes[p.task.slot()] = None;
            Ok(exit)
        } else {
            Err(Error::State)
        }
    }
    pub fn dispatch(&mut self) -> Result<Option<Boot>, Error> {
        self.memory.activate(None)?;
        // A privileged caller may wait after the child has already stopped but
        // before its space has been retired. Don't lose that completion wakeup.
        for p in self.processes.iter().flatten() {
            if let ProcessState::Waiting(child) = p.state {
                if self
                    .process(child)
                    .is_ok_and(|c| matches!(c.state, ProcessState::Zombie { .. }))
                    && self.scheduler.state(p.task) == Ok(State::Sleeping)
                {
                    self.scheduler.wake(p.task).map_err(|_| Error::Scheduler)?;
                }
            }
        }
        let selected = self.scheduler.dispatch();
        for i in 0..TASKS {
            if let Some(p) = self.processes[i] {
                if let ProcessState::Zombie {
                    exit,
                    released: false,
                } = p.state
                {
                    self.memory.destroy(
                        self.scheduler
                            .stopped(p.task)
                            .map_err(|_| Error::Scheduler)?,
                    )?;
                    self.processes[i].as_mut().expect("zombie").state = ProcessState::Zombie {
                        exit,
                        released: true,
                    };
                }
            }
        }
        match selected {
            Dispatch::Idle => Ok(None),
            Dispatch::Run(task) => {
                let p = self.processes[task.slot()].expect("all tasks are processes");
                let resume = if let ProcessState::Waiting(child) = p.state {
                    match self.wait(p.pid, child)? {
                        Wait::Exited(exit) => Some(exit.status()),
                        Wait::Pending => return Err(Error::State),
                    }
                } else {
                    None
                };
                self.memory.activate(Some(p.space))?;
                Ok(Some(Boot {
                    pid: p.pid,
                    task,
                    space: p.space,
                    entry: p.entry,
                    stack: p.stack,
                    resume,
                }))
            }
        }
    }
    pub fn tick(&mut self) -> Result<(), Error> {
        self.scheduler
            .advance_tick()
            .map_err(|_| Error::Scheduler)?;
        for i in 0..TASKS {
            if let Some(p) = self.processes[i] {
                if let Ok(State::Stopped(reason)) = self.scheduler.state(p.task) {
                    if !matches!(p.state, ProcessState::Zombie { .. }) {
                        self.exit(p.pid, Exit::Stopped(reason))?;
                    }
                }
            }
        }
        Ok(())
    }
    pub fn fault(&mut self, pid: Pid, address: u64, access: Access) -> Result<(), Error> {
        let p = self.process(pid)?;
        if matches!(p.state, ProcessState::Zombie { .. }) {
            return Err(Error::State);
        }
        self.memory
            .resolve(p.space, address, access)
            .map(|_| ())
            .map_err(|e| Error::Memory(e.error))
    }
    pub fn read_user(&mut self, pid: Pid, address: u64, out: &mut [u8]) -> Result<usize, Error> {
        let p = self.process(pid)?;
        Ok(self.memory.read(p.space, address, out)?)
    }
    pub fn syscall(&mut self, call: super::Call, io: &mut impl DeviceIo) -> SysResult {
        super::syscall::execute(self, call, io)
    }
}
