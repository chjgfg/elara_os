//! Cooperative execution control, not host signals or an OS scheduler.
use crate::task_runtime::{QosClass, Runtime, TaskContext, WorkerLease};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Flags {
    paused: bool,
    cancelled: bool,
    cancel_observed: bool,
    workers: usize,
    stopped: usize,
}
enum CancellationParent {
    Independent,
    Linked(Arc<State>),
}
struct State {
    context: TaskContext,
    parent: CancellationParent,
    flags: Mutex<Flags>,
    wake: Condvar,
}
#[derive(Clone)]
pub struct Control {
    state: Arc<State>,
}
struct Slot {
    _lease: WorkerLease,
    control: Control,
    stopped: AtomicBool,
}
#[derive(Clone)]
pub struct Worker {
    slot: Arc<Slot>,
    interrupt: Option<Arc<InterruptLink>>,
}
struct InterruptLink {
    flag: Arc<AtomicBool>,
    parent: Option<Arc<InterruptLink>>,
}
#[derive(Clone)]
pub(crate) struct Interrupt {
    flag: Arc<AtomicBool>,
}
impl Interrupt {
    pub fn new() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
        }
    }
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::Release);
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlSnapshot {
    pub pause_requested: bool,
    pub cancel_requested: bool,
    pub cancellation_observed: bool,
    pub workers: usize,
    pub stopped_workers: usize,
}
fn poisoned() -> io::Error {
    io::Error::other("execution control lock poisoned")
}
impl Default for Control {
    fn default() -> Self {
        Self::new()
    }
}
impl Control {
    pub fn new() -> Self {
        Self::scheduled(
            Runtime::default()
                .context(0, QosClass::Interactive)
                .expect("fresh runtime context"),
        )
    }
    pub(crate) fn scheduled(context: TaskContext) -> Self {
        Self {
            state: Arc::new(State {
                context,
                parent: CancellationParent::Independent,
                flags: Mutex::new(Flags::default()),
                wake: Condvar::new(),
            }),
        }
    }
    pub(crate) fn scheduled_child(parent: &Self, context: TaskContext) -> Self {
        Self {
            state: Arc::new(State {
                context,
                parent: CancellationParent::Linked(parent.state.clone()),
                flags: Mutex::new(Flags::default()),
                wake: Condvar::new(),
            }),
        }
    }
    #[cfg(test)]
    pub(crate) fn child(parent: &Self) -> Self {
        let context = parent
            .state
            .context
            .child(parent.state.context.identity().qos)
            .expect("live parent context");
        Self::scheduled_child(parent, context)
    }
    pub fn context(&self) -> TaskContext {
        self.state.context.clone()
    }
    pub(crate) fn is_descendant_of(&self, ancestor: &Self) -> bool {
        let mut parent = &self.state.parent;
        while let CancellationParent::Linked(state) = parent {
            if Arc::ptr_eq(state, &ancestor.state) {
                return true;
            }
            parent = &state.parent;
        }
        false
    }
    fn ancestor_cancelled(&self) -> io::Result<bool> {
        let mut parent = &self.state.parent;
        while let CancellationParent::Linked(state) = parent {
            if state.flags.lock().map_err(|_| poisoned())?.cancelled {
                return Ok(true);
            }
            parent = &state.parent;
        }
        Ok(false)
    }
    pub fn worker(&self) -> io::Result<Worker> {
        let lease = self.state.context.worker()?;
        let mut flags = self.state.flags.lock().map_err(|_| poisoned())?;
        flags.workers = flags
            .workers
            .checked_add(1)
            .ok_or_else(|| io::Error::other("worker counter overflow"))?;
        Ok(Worker {
            slot: Arc::new(Slot {
                _lease: lease,
                control: self.clone(),
                stopped: AtomicBool::new(false),
            }),
            interrupt: None,
        })
    }
    pub fn request_pause(&self) -> io::Result<()> {
        let mut flags = self.state.flags.lock().map_err(|_| poisoned())?;
        flags.paused = true;
        self.state.wake.notify_all();
        Ok(())
    }
    pub fn resume(&self) -> io::Result<()> {
        let mut flags = self.state.flags.lock().map_err(|_| poisoned())?;
        flags.paused = false;
        self.state.wake.notify_all();
        Ok(())
    }
    pub fn cancel(&self) -> io::Result<()> {
        let mut flags = self.state.flags.lock().map_err(|_| poisoned())?;
        flags.cancelled = true;
        flags.paused = false;
        self.state.wake.notify_all();
        Ok(())
    }
    pub fn snapshot(&self) -> io::Result<ControlSnapshot> {
        let flags = self.state.flags.lock().map_err(|_| poisoned())?;
        Ok(ControlSnapshot {
            pause_requested: flags.paused,
            cancel_requested: flags.cancelled || self.ancestor_cancelled()?,
            cancellation_observed: flags.cancel_observed,
            workers: flags.workers,
            stopped_workers: flags.stopped,
        })
    }
    /// True only after every registered worker acknowledged suspension.
    pub fn wait_stopped(&self, timeout: Duration) -> io::Result<bool> {
        let deadline = Instant::now() + timeout;
        let mut flags = self.state.flags.lock().map_err(|_| poisoned())?;
        while flags.paused
            && !flags.cancelled
            && !self.ancestor_cancelled()?
            && flags.workers != 0
            && flags.stopped < flags.workers
        {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            flags = self
                .state
                .wake
                .wait_timeout(flags, remaining)
                .map_err(|_| poisoned())?
                .0;
        }
        Ok(flags.paused
            && !flags.cancelled
            && !self.ancestor_cancelled()?
            && flags.workers != 0
            && flags.stopped == flags.workers)
    }
}
impl Worker {
    pub(crate) fn with_interrupt(&self, interrupt: &Interrupt) -> Self {
        Self {
            slot: self.slot.clone(),
            interrupt: Some(Arc::new(InterruptLink { flag: interrupt.flag.clone(), parent: self.interrupt.clone() })),
        }
    }
    pub(crate) fn fork(&self) -> io::Result<Self> {
        let mut child = self.control().worker()?;
        child.interrupt = self.interrupt.clone();
        Ok(child)
    }
    pub fn control(&self) -> Control {
        self.slot.control.clone()
    }
    pub fn context(&self) -> TaskContext {
        self.slot.control.context()
    }
    pub fn checkpoint(&self) -> io::Result<()> {
        self.check_control()?;
        self.slot
            .control
            .state
            .context
            .checkpoint(|| self.check_control())
    }
    fn check_control(&self) -> io::Result<()> {
        let state = &self.slot.control.state;
        let mut flags = state.flags.lock().map_err(|_| poisoned())?;
        loop {
            if self.slot.control.ancestor_cancelled()? {
                flags.cancelled = true;
                flags.paused = false;
            }
            let mut interrupt = self.interrupt.as_ref();
            let mut interrupted = false;
            while let Some(link) = interrupt {
                interrupted |= link.flag.load(Ordering::Acquire);
                interrupt = link.parent.as_ref();
            }
            if flags.cancelled || interrupted {
                if flags.cancelled {
                    flags.cancel_observed = true;
                    state.wake.notify_all();
                }
                if self.slot.stopped.swap(false, Ordering::AcqRel) {
                    flags.stopped -= 1;
                    state.wake.notify_all();
                }
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "execution cancelled",
                ));
            }
            if !flags.paused {
                if self.slot.stopped.swap(false, Ordering::AcqRel) {
                    flags.stopped -= 1;
                    state.wake.notify_all();
                }
                return Ok(());
            }
            if !self.slot.stopped.swap(true, Ordering::AcqRel) {
                flags.stopped += 1;
                state.wake.notify_all();
            }
            flags = state
                .wake
                .wait_timeout(flags, Duration::from_millis(20))
                .map_err(|_| poisoned())?
                .0;
        }
    }
    /// Counts active waiting time; paused time is not charged to the timer.
    pub fn sleep(&self, duration: Duration) -> io::Result<()> {
        let state = &self.slot.control.state;
        let mut remaining = duration;
        self.checkpoint()?;
        loop {
            self.check_control()?;
            if remaining.is_zero() {
                return Ok(());
            }
            let flags = state.flags.lock().map_err(|_| poisoned())?;
            if flags.cancelled || flags.paused {
                drop(flags);
                continue;
            }
            let before = Instant::now();
            let waited = state
                .wake
                .wait_timeout(flags, remaining.min(Duration::from_millis(20)))
                .map_err(|_| poisoned())?;
            drop(waited);
            remaining = remaining.saturating_sub(before.elapsed());
        }
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut flags) = self.control.state.flags.lock() {
            flags.workers -= 1;
            if self.stopped.load(Ordering::Acquire) {
                flags.stopped -= 1;
            }
            self.control.state.wake.notify_all();
        }
    }
}

#[cfg(test)]
#[path = "../../tests/script/control.rs"]
mod tests;
