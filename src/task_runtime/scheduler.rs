//! Host-prototype scheduling: bounded worker capabilities and shared work grants.
//! A grant is one interpreter/checkpoint/pipe operation, never a CPU-time claim.
use super::{AdmissionError, Dispatch, QosClass, ReadyQueue};
use std::fmt;
use std::io;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct Limits {
    pub workers: usize,
    pub interactive_reserve: usize,
    pub quantum: Duration,
    /// QosClass::ALL order; Interactive must be usize::MAX (unlimited).
    pub grants: [usize; 5],
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            workers: 48,
            interactive_reserve: 17,
            quantum: Duration::from_millis(10),
            grants: [usize::MAX, 512, 256, 128, 32],
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParentTask {
    Session,
    Task(u64),
}
#[derive(Clone, Debug)]
pub enum ExecutionParent {
    Session,
    Task(TaskContext),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskIdentity {
    pub uid: u32,
    pub session: u64,
    pub id: u64,
    pub parent: ParentTask,
    pub qos: QosClass,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeError {
    InvalidLimits,
    WorkerLimit,
    InteractiveReserved,
    QueueFull,
    InteractiveQueueReserved,
    AllocationFailed,
    StaleSession,
    Busy,
    Exhausted,
    Poisoned,
}
impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidLimits => "invalid runtime limits",
            Self::WorkerLimit => "runtime worker budget exhausted",
            Self::InteractiveReserved => "runtime worker slots reserved for Interactive",
            Self::QueueFull => "runtime ready queue full",
            Self::InteractiveQueueReserved => "runtime queue slot reserved for Interactive",
            Self::AllocationFailed => "runtime ready queue allocation failed",
            Self::StaleSession => "runtime session retired",
            Self::Busy => "runtime still owns workers or queued work",
            Self::Exhausted => "runtime identifiers exhausted",
            Self::Poisoned => "runtime lock poisoned",
        })
    }
}
impl std::error::Error for RuntimeError {}
impl From<RuntimeError> for io::Error {
    fn from(error: RuntimeError) -> Self {
        Self::new(
            match error {
                RuntimeError::WorkerLimit
                | RuntimeError::InteractiveReserved
                | RuntimeError::QueueFull
                | RuntimeError::InteractiveQueueReserved
                | RuntimeError::Busy => io::ErrorKind::WouldBlock,
                RuntimeError::StaleSession => io::ErrorKind::ConnectionAborted,
                RuntimeError::InvalidLimits => io::ErrorKind::InvalidInput,
                _ => io::ErrorKind::Other,
            },
            error,
        )
    }
}
#[derive(Clone, Debug)]
pub struct RuntimeSnapshot {
    pub session: u64,
    pub workers: [usize; 5],
    pub peak_workers: usize,
    pub queued: usize,
    pub granted: [u64; 5],
    pub throttled: [u64; 5],
    pub rejected_workers: u64,
    pub cancelled_waits: u64,
    pub limits: Limits,
}
struct Request {
    id: u64,
    granted: Arc<AtomicBool>,
}
struct State {
    session: u64,
    next_task: u64,
    next_request: u64,
    workers: [usize; 5],
    peak_workers: usize,
    queue: ReadyQueue<Request>,
    available: [usize; 5],
    refreshed: Instant,
    granted: [u64; 5],
    throttled: [u64; 5],
    rejected_workers: u64,
    cancelled_waits: u64,
}
struct Core {
    limits: Limits,
    state: Mutex<State>,
    changed: Condvar,
}
#[derive(Clone)]
pub struct Runtime {
    core: Arc<Core>,
}
impl fmt::Debug for Runtime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Runtime").finish_non_exhaustive()
    }
}
#[derive(Clone, Debug)]
pub struct TaskContext {
    runtime: Runtime,
    identity: TaskIdentity,
}
/// One owned host-worker slot. Cloning a Worker must share, not duplicate, this lease.
pub struct WorkerLease {
    context: TaskContext,
}
impl Default for Runtime {
    fn default() -> Self {
        Self::new(Limits::default()).expect("valid default runtime limits")
    }
}
impl Runtime {
    pub fn new(limits: Limits) -> Result<Self, RuntimeError> {
        if limits.workers == 0
            || limits.workers > 256
            || limits.interactive_reserve == 0
            || limits.interactive_reserve > limits.workers
            || limits.quantum.is_zero()
            || limits.quantum > Duration::from_secs(3600)
            || limits.grants[0] != usize::MAX
            || limits.grants.contains(&0)
        {
            return Err(RuntimeError::InvalidLimits);
        }
        let queue = ReadyQueue::new(
            NonZeroUsize::new(limits.workers + 1).ok_or(RuntimeError::InvalidLimits)?,
        );
        Ok(Self {
            core: Arc::new(Core {
                state: Mutex::new(State {
                    session: 1,
                    next_task: 1,
                    next_request: 1,
                    workers: [0; 5],
                    peak_workers: 0,
                    queue,
                    available: limits.grants,
                    refreshed: Instant::now(),
                    granted: [0; 5],
                    throttled: [0; 5],
                    rejected_workers: 0,
                    cancelled_waits: 0,
                }),
                limits,
                changed: Condvar::new(),
            }),
        })
    }
    pub(crate) fn same_instance(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.core, &other.core)
    }
    fn lock(&self) -> Result<MutexGuard<'_, State>, RuntimeError> {
        self.core.state.lock().map_err(|_| RuntimeError::Poisoned)
    }
    pub fn context(&self, uid: u32, qos: QosClass) -> Result<TaskContext, RuntimeError> {
        self.create(uid, qos, ParentTask::Session, None)
    }
    fn create(
        &self,
        uid: u32,
        qos: QosClass,
        parent: ParentTask,
        session: Option<u64>,
    ) -> Result<TaskContext, RuntimeError> {
        let mut state = self.lock()?;
        if session.is_some_and(|session| session != state.session) {
            return Err(RuntimeError::StaleSession);
        }
        let id = state.next_task;
        state.next_task = id.checked_add(1).ok_or(RuntimeError::Exhausted)?;
        Ok(TaskContext {
            runtime: self.clone(),
            identity: TaskIdentity {
                uid,
                session: state.session,
                id,
                parent,
                qos,
            },
        })
    }
    pub fn snapshot(&self) -> Result<RuntimeSnapshot, RuntimeError> {
        let state = self.lock()?;
        Ok(RuntimeSnapshot {
            session: state.session,
            workers: state.workers,
            peak_workers: state.peak_workers,
            queued: state.queue.queued(),
            granted: state.granted,
            throttled: state.throttled,
            rejected_workers: state.rejected_workers,
            cancelled_waits: state.cancelled_waits,
            limits: self.core.limits.clone(),
        })
    }
    /// Call only after joining session jobs, pipelines and timers. No forced reclaim.
    pub fn retire_session(&self) -> Result<u64, RuntimeError> {
        let mut state = self.lock()?;
        if state.workers.iter().sum::<usize>() != 0 || state.queue.queued() != 0 {
            return Err(RuntimeError::Busy);
        }
        state.session = state
            .session
            .checked_add(1)
            .ok_or(RuntimeError::Exhausted)?;
        state.available = self.core.limits.grants;
        state.refreshed = Instant::now();
        self.core.changed.notify_all();
        Ok(state.session)
    }
    fn dispatch(&self, state: &mut State) {
        if state.refreshed.elapsed() >= self.core.limits.quantum {
            state.available = self.core.limits.grants;
            state.refreshed = Instant::now();
        }
        loop {
            let available = state.available;
            match state
                .queue
                .dispatch_eligible(|qos| available[qos.index()] != 0)
            {
                Dispatch::Idle => break,
                Dispatch::Ready { qos, task } => {
                    let i = qos.index();
                    if qos != QosClass::Interactive {
                        state.available[i] -= 1;
                    }
                    state.granted[i] = state.granted[i].saturating_add(1);
                    task.granted.store(true, Ordering::Release);
                }
            }
        }
        self.core.changed.notify_all();
    }
}
impl TaskContext {
    pub fn identity(&self) -> TaskIdentity {
        self.identity
    }
    pub fn runtime(&self) -> Runtime {
        self.runtime.clone()
    }
    pub fn child(&self, requested: QosClass) -> Result<Self, RuntimeError> {
        // An asynchronous descendant may lower its class, never promote itself.
        self.runtime.create(
            self.identity.uid,
            requested.max(self.identity.qos),
            ParentTask::Task(self.identity.id),
            Some(self.identity.session),
        )
    }
    pub fn worker(&self) -> Result<WorkerLease, RuntimeError> {
        let mut state = self.runtime.lock()?;
        if state.session != self.identity.session {
            return Err(RuntimeError::StaleSession);
        }
        let total = state.workers.iter().sum::<usize>();
        let lower = state.workers[1..].iter().sum::<usize>();
        let error = if total >= self.runtime.core.limits.workers {
            Some(RuntimeError::WorkerLimit)
        } else if self.identity.qos != QosClass::Interactive
            && lower
                >= self.runtime.core.limits.workers - self.runtime.core.limits.interactive_reserve
        {
            Some(RuntimeError::InteractiveReserved)
        } else {
            None
        };
        if let Some(error) = error {
            state.rejected_workers = state.rejected_workers.saturating_add(1);
            return Err(error);
        }
        state.workers[self.identity.qos.index()] += 1;
        state.peak_workers = state.peak_workers.max(total + 1);
        Ok(WorkerLease {
            context: self.clone(),
        })
    }
    /// Cancellation runs outside scheduler locks; callers must hold no task/FD/pipe lock.
    pub fn checkpoint(&self, mut cancelled: impl FnMut() -> io::Result<()>) -> io::Result<()> {
        cancelled()?;
        let runtime = &self.runtime;
        let granted = Arc::new(AtomicBool::new(false));
        let mut state = runtime.lock()?;
        if state.session != self.identity.session {
            return Err(RuntimeError::StaleSession.into());
        }
        let id = state.next_request;
        state.next_request = id.checked_add(1).ok_or(RuntimeError::Exhausted)?;
        state
            .queue
            .enqueue(
                self.identity.qos,
                Request {
                    id,
                    granted: granted.clone(),
                },
            )
            .map_err(|error| match error {
                AdmissionError::Full(_) => RuntimeError::QueueFull,
                AdmissionError::InteractiveReserved(_) => RuntimeError::InteractiveQueueReserved,
                AdmissionError::AllocationFailed(_) => RuntimeError::AllocationFailed,
            })?;
        let pending = Pending {
            runtime: runtime.clone(),
            id,
        };
        runtime.dispatch(&mut state);
        if !granted.load(Ordering::Acquire) {
            let count = &mut state.throttled[self.identity.qos.index()];
            *count = count.saturating_add(1);
        }
        drop(state);
        loop {
            cancelled()?;
            let mut state = runtime.lock()?;
            if state.session != self.identity.session {
                return Err(RuntimeError::StaleSession.into());
            }
            runtime.dispatch(&mut state);
            if granted.load(Ordering::Acquire) {
                drop(state);
                drop(pending);
                return Ok(());
            }
            let remaining = runtime
                .core
                .limits
                .quantum
                .saturating_sub(state.refreshed.elapsed())
                .min(Duration::from_millis(5));
            drop(
                runtime
                    .core
                    .changed
                    .wait_timeout(state, remaining)
                    .map_err(|_| RuntimeError::Poisoned)?,
            );
        }
    }
}
struct Pending {
    runtime: Runtime,
    id: u64,
}
impl Drop for Pending {
    fn drop(&mut self) {
        if let Ok(mut state) = self.runtime.lock() {
            if state.queue.remove_if(|request| request.id == self.id) {
                state.cancelled_waits = state.cancelled_waits.saturating_add(1);
            }
            self.runtime.core.changed.notify_all();
        }
    }
}
impl Drop for WorkerLease {
    fn drop(&mut self) {
        if let Ok(mut state) = self.context.runtime.lock() {
            state.workers[self.context.identity.qos.index()] -= 1;
            self.context.runtime.core.changed.notify_all();
        }
    }
}
