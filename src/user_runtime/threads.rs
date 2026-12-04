//! Kernel-scheduled execution contexts. Address space, handles and I/O ownership
//! remain with the process; no thread gets a replacement Runtime or page budget.
use super::{Boot, Errno, Error, Exit, Pid, ProcessState, Runtime, Wait};
use crate::memory::{Access, Backend};
use crate::task_runtime::policy::{State, StopReason, TaskKey, TASKS};
use core::{
    matches,
    sync::atomic::{AtomicU64, Ordering},
};

static IDS: AtomicU64 = AtomicU64::new(1);
pub const THREADS_PER_PROCESS: usize = 8;

/// A selected context can have been stopped by a sibling before its trap gets
/// the Runtime lock. Such a trap must only detach, never run another syscall or
/// resolve another fault against the group's terminal state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapDisposition {
    Handle,
    Reschedule,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tid(u64);
impl Tid {
    pub const fn raw(self) -> u64 {
        self.0
    }
    pub(super) fn allocate() -> Result<Self, Error> {
        IDS.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            (n < i64::MAX as u64).then_some(n + 1)
        })
        .map(Self)
        .map_err(|_| Error::Exhausted)
    }
}

/// Raw thread entry contract: entry receives argument in rdi and must call
/// thread_exit. The caller owns the mapped stack/TLS until off-CPU join succeeds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadStart {
    pub entry: u64,
    pub stack: u64,
    pub tls: u64,
    pub argument: u64,
}

#[derive(Clone, Copy)]
pub(super) struct UserThread {
    pub tid: Tid,
    pub pid: Pid,
    pub task: TaskKey,
    pub state: ProcessState,
    pub entry: u64,
    pub stack: u64,
    pub tls: u64,
    pub argument: u64,
    pub pending: Option<super::blocking::Pending>,
    pub interrupted: Option<super::blocking::Pending>,
    pub resume: Option<i64>,
    pub retry_at: u64,
    pub diagnostic_wait: u64,
    pub joiner: Option<Tid>,
    pub joined: bool,
    pub suspended: bool,
}
impl UserThread {
    pub fn new(boot: Boot, tid: Tid) -> Self {
        Self {
            tid,
            pid: boot.pid,
            task: boot.task,
            state: ProcessState::Live,
            entry: boot.entry,
            stack: boot.stack,
            tls: boot.tls,
            argument: boot.argument,
            pending: None,
            interrupted: None,
            resume: None,
            retry_at: 0,
            diagnostic_wait: 0,
            joiner: None,
            joined: false,
            suspended: false,
        }
    }
}

impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    Runtime<B, F, V, M, C>
{
    pub fn current_task(&self) -> Option<TaskKey> {
        self.scheduler.current_on(self.current_cpu())
    }
    /// Read the selected task and its validated thread mapping together.
    pub fn current_thread(&self) -> Option<(TaskKey, Pid)> {
        let key = self.scheduler.current_on(self.current_cpu())?;
        let thread = self.threads[key.slot()].filter(|thread| thread.task == key)?;
        Some((key, thread.pid))
    }
    pub fn trap_disposition(&self) -> Result<TrapDisposition, Error> {
        let key = self.current_task().ok_or(Error::State)?;
        let thread = self.threads[key.slot()]
            .filter(|t| t.task == key)
            .ok_or(Error::Stale)?;
        let process = self.process(thread.pid)?;
        if thread.state == ProcessState::Live
            && !thread.suspended
            && self.scheduler.state(key) == Ok(State::Running)
            && !matches!(process.state, ProcessState::Zombie { .. })
        {
            Ok(TrapDisposition::Handle)
        } else {
            Ok(TrapDisposition::Reschedule)
        }
    }
    pub fn current_tid(&self) -> Option<Tid> {
        let key = self.current_task()?;
        self.threads[key.slot()]
            .filter(|t| t.task == key && !t.joined)
            .map(|t| t.tid)
    }
    pub fn lookup_tid(&self, raw: u64) -> Result<Tid, Errno> {
        self.threads
            .iter()
            .flatten()
            .find(|t| t.tid.raw() == raw && !t.joined)
            .map(|t| t.tid)
            .ok_or(Errno::NotFound)
    }
    pub(super) fn thread(&self, tid: Tid) -> Result<UserThread, Errno> {
        self.threads
            .iter()
            .flatten()
            .find(|t| t.tid == tid && !t.joined)
            .copied()
            .ok_or(Errno::NotFound)
    }
    pub(super) fn execution(&self, pid: Pid) -> Result<UserThread, Error> {
        let p = self.process(pid)?;
        let key = self
            .current_task()
            .filter(|key| self.threads[key.slot()].is_some_and(|t| t.pid == pid && t.task == *key))
            .or_else(|| {
                self.threads
                    .iter()
                    .flatten()
                    .find(|t| {
                        t.pid == pid && !t.joined && !matches!(t.state, ProcessState::Zombie { .. })
                    })
                    .map(|t| t.task)
            })
            .unwrap_or(p.task);
        self.threads[key.slot()]
            .filter(|t| t.pid == pid && t.task == key)
            .ok_or(Error::Stale)
    }
    pub(super) fn update_thread(&mut self, thread: UserThread) {
        let p = self.process(thread.pid).expect("thread process");
        if p.task == thread.task
            && !matches!(
                p.state,
                ProcessState::Zombie { .. } | ProcessState::Executing
            )
        {
            // Keep the legacy single-thread state query useful. A retired leader
            // is still the group's budget owner while its siblings are alive.
            self.processes[p.task.slot()]
                .as_mut()
                .expect("leader")
                .state = if matches!(thread.state, ProcessState::Zombie { .. }) {
                ProcessState::Live
            } else {
                thread.state
            };
        }
        self.threads[thread.task.slot()] = Some(thread);
    }
    pub fn thread_count(&self, pid: Pid) -> Result<usize, Error> {
        self.process(pid)?;
        Ok(self
            .threads
            .iter()
            .flatten()
            .filter(|t| t.pid == pid)
            .count())
    }
    pub fn create_thread(&mut self, pid: Pid, start: ThreadStart) -> Result<Tid, Errno> {
        let p = self.process(pid).map_err(super::program::as_errno)?;
        if self.dsos[p.task.slot()].is_some() {
            return Err(Errno::Busy);
        }
        let caller = self.execution(pid).map_err(super::program::as_errno)?;
        if self.current() != Some(pid)
            || caller.state != ProcessState::Live
            || matches!(p.state, ProcessState::Zombie { .. })
        {
            return Err(Errno::Permission);
        }
        if self.thread_count(pid).map_err(super::program::as_errno)? >= THREADS_PER_PROCESS {
            return Err(Errno::Again);
        }
        if start.stack & 15 != 8 || start.stack < super::USER_BASE || start.stack >= super::USER_END
        {
            return Err(Errno::Invalid);
        }
        for (address, size, access) in [
            (start.entry, 1, Access::Execute),
            (start.stack, 8, Access::Write),
        ] {
            self.memory
                .check_access(p.space, address, size, access)
                .map_err(|_| Errno::Fault)?;
        }
        if start.tls != 0 {
            self.memory
                .check_access(p.space, start.tls, 8, Access::Read)
                .map_err(|_| Errno::Fault)?;
        }
        let tid = Tid::allocate().map_err(super::program::as_errno)?;
        let task = self
            .scheduler
            .spawn_member(p.task, caller.task)
            .map_err(|_| Errno::Again)?;
        let boot = Boot {
            pid,
            task,
            space: p.space,
            entry: start.entry,
            stack: start.stack,
            resume: None,
            tls: start.tls,
            argument: start.argument,
        };
        self.threads[task.slot()] = Some(UserThread::new(boot, tid));
        let mut event =
            self.diagnostic_event(crate::diagnostics::Kind::Task, 4, [tid.raw(), 0, 0, 0]);
        event.identity = crate::diagnostics::Identity {
            namespace: task.namespace(),
            slot: task.slot() as u32,
            generation: task.generation(),
            pid: pid.raw(),
            tid: tid.raw(),
        };
        event.flags |= crate::diagnostics::TASK_VALID;
        let _ = crate::diagnostics::EVENTS.emit(event);
        Ok(tid)
    }
    pub fn exit_thread(&mut self, pid: Pid, tid: Tid, exit: Exit) -> Result<(), Errno> {
        let target = self.thread(tid)?;
        if target.pid != pid || matches!(target.state, ProcessState::Zombie { .. }) {
            return Err(Errno::Permission);
        }
        let owner = crate::diagnostics::Identity {
            namespace: target.task.namespace(),
            slot: target.task.slot() as u32,
            generation: target.task.generation(),
            pid: pid.raw(),
            tid: tid.raw(),
        };
        let _ = crate::diagnostics::TRACE.revoke(owner);
        crate::diagnostics::TRACE.revoke_target(owner);
        let _ = crate::diagnostics::PROFILE.revoke(owner);
        let mut event = self.diagnostic_event(
            crate::diagnostics::Kind::Task,
            5,
            [exit.status() as u64, 0, 0, 0],
        );
        event.identity = owner;
        event.flags |= crate::diagnostics::TASK_VALID;
        let _ = crate::diagnostics::EVENTS.emit(event);
        // Individual exit does not close shared handles, retire the group I/O
        // bucket or free the address space out from underneath a remote sibling.
        self.scheduler
            .stop(target.task, StopReason::Exited)
            .map_err(|_| Errno::Invalid)?;
        self.cancel_device_task(target.task);
        self.abandon_join(target);
        let p = self.process(pid).map_err(super::program::as_errno)?;
        self.signals[p.task.slot()].thread_exited(tid);
        let mut row = target;
        row.state = ProcessState::Zombie {
            exit,
            released: false,
        };
        row.pending = None;
        row.interrupted = None;
        row.resume = None;
        self.update_thread(row);
        if !self
            .threads
            .iter()
            .flatten()
            .any(|t| t.pid == pid && !matches!(t.state, ProcessState::Zombie { .. }))
        {
            self.exit(pid, exit).map_err(super::program::as_errno)?;
        }
        Ok(())
    }
    pub(super) fn abandon_join(&mut self, caller: UserThread) {
        if let ProcessState::Joining(tid) = caller.state {
            if let Ok(mut target) = self.thread(tid) {
                if target.joiner == Some(caller.tid) {
                    target.joiner = None;
                    self.update_thread(target);
                }
            }
        }
    }
    pub fn join_thread(&mut self, pid: Pid, tid: Tid) -> Result<Wait, Errno> {
        let mut caller = self.execution(pid).map_err(super::program::as_errno)?;
        let mut target = self.thread(tid)?;
        if target.pid != pid {
            return Err(Errno::Permission);
        }
        if caller.tid == tid || target.joiner.is_some_and(|j| j != caller.tid) {
            return Err(Errno::Busy);
        }
        if matches!(caller.state, ProcessState::Joining(held) if held != tid) {
            return Err(Errno::Busy);
        }
        if !matches!(caller.state, ProcessState::Live | ProcessState::Joining(_)) {
            return Err(Errno::Permission);
        }
        let mut cursor = target;
        for _ in 0..TASKS {
            if let ProcessState::Joining(next) = cursor.state {
                if next == caller.tid {
                    return Err(Errno::Busy);
                }
                cursor = self.thread(next)?;
            } else {
                break;
            }
        }
        if let ProcessState::Zombie {
            exit,
            released: true,
        } = target.state
        {
            let owner = self.process(pid).map_err(super::program::as_errno)?.task;
            if target.task == owner {
                target.joined = true;
                self.update_thread(target);
            } else {
                self.scheduler.reap(target.task).map_err(|_| Errno::Busy)?;
                self.threads[target.task.slot()] = None;
            }
            caller.state = ProcessState::Live;
            self.update_thread(caller);
            return Ok(Wait::Exited(exit));
        }
        self.scheduler
            .sleep(caller.task)
            .map_err(|_| Errno::Invalid)?;
        target.joiner = Some(caller.tid);
        self.update_thread(target);
        caller.state = ProcessState::Joining(tid);
        caller.diagnostic_wait = self.now();
        self.update_thread(caller);
        Ok(Wait::Pending)
    }
    pub(super) fn release_thread_contexts(&mut self) -> Result<(), Error> {
        for at in 0..TASKS {
            if let Some(mut t) = self.threads[at] {
                if let ProcessState::Zombie {
                    exit,
                    released: false,
                } = t.state
                {
                    if self.scheduler.context_stopped(t.task).is_ok() {
                        t.state = ProcessState::Zombie {
                            exit,
                            released: true,
                        };
                        self.update_thread(t);
                    }
                }
            }
        }
        for at in 0..TASKS {
            let Some(t) = self.threads[at] else { continue };
            let ready = match t.state {
                ProcessState::Joining(tid) => self.thread(tid).is_ok_and(|target| {
                    matches!(target.state, ProcessState::Zombie { released: true, .. })
                }),
                ProcessState::Waiting(child) => self.process(child).map_or(true, |c| {
                    matches!(c.state, ProcessState::Zombie { released: true, .. })
                }),
                _ => false,
            };
            if ready && self.scheduler.state(t.task) == Ok(State::Sleeping) {
                self.scheduler.wake(t.task).map_err(|_| Error::Scheduler)?;
                let _ = crate::diagnostics::METRICS.observe_domain(
                    crate::diagnostics::Metric::Wait,
                    t.task.namespace(),
                    self.now().saturating_sub(t.diagnostic_wait),
                );
            }
        }
        Ok(())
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
    pid: Pid,
    call: super::Call,
) -> super::SysResult {
    use super::SysResult;
    let [a, b, c] = call.args;
    let result = (|| -> Result<SysResult, Errno> {
        match call.number {
            28 if b == 32 && c == 0 => {
                let mut bytes = [0; 32];
                r.copy_from(pid, a, &mut bytes)?;
                let mut words = [0; 4];
                for (word, bytes) in words.iter_mut().zip(bytes.chunks_exact(8)) {
                    *word = u64::from_le_bytes(bytes.try_into().expect("word"));
                }
                r.create_thread(
                    pid,
                    ThreadStart {
                        entry: words[0],
                        stack: words[1],
                        tls: words[2],
                        argument: words[3],
                    },
                )
                .map(|tid| SysResult::Return(tid.raw() as i64))
            }
            29 if b == 0 && c == 0 => {
                r.exit_thread(
                    pid,
                    r.current_tid().ok_or(Errno::Permission)?,
                    Exit::Code(a as i32),
                )?;
                Ok(SysResult::Exited)
            }
            30 if b == 0 && c == 0 => match r.join_thread(pid, r.lookup_tid(a)?)? {
                Wait::Pending => Ok(SysResult::Switch),
                Wait::Exited(exit) => Ok(SysResult::Return(exit.status())),
            },
            31 if call.args == [0; 3] => Ok(SysResult::Return(
                r.current_tid().ok_or(Errno::Permission)?.raw() as i64,
            )),
            32 if b == 0 && c == 0 => {
                let target = r.lookup_tid(a)?;
                let current = r.current_tid();
                r.exit_thread(pid, target, Exit::Code(-(Errno::Interrupted as i32)))?;
                Ok(if current == Some(target) {
                    SysResult::Exited
                } else {
                    SysResult::Return(0)
                })
            }
            _ => Err(Errno::Invalid),
        }
    })();
    result.unwrap_or_else(SysResult::Error)
}
