//! ElaraOS task table: tasks are units of work owned by this program.
//! They are never host processes; nothing here can list, signal or spawn
//! anything outside the virtual system.
use crate::filesystem::{DataRoot, FsError, JobObservation, ObservationKind, RuntimeJobState};
use std::fmt;
use crate::task_runtime::{QosClass, Runtime, RuntimeError, TaskContext, TaskIdentity, WorkerLease};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::{
    atomic::{AtomicI64, Ordering},
    Arc,
};
use std::thread;
use std::time::Duration;
use std::{format, write};

pub type TaskId = u32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitStatus {
    Success,
    Failure(i32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskState {
    Running,
    Exited(ExitStatus),
}

impl fmt::Display for TaskState {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Running => write!(output, "running"),
            Self::Exited(ExitStatus::Success) => write!(output, "exited 0"),
            Self::Exited(ExitStatus::Failure(code)) => write!(output, "exited {code}"),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum TaskError {
    UnknownTask(TaskId),
    NotCancellable(TaskId),
    WorkerUnavailable(std::io::ErrorKind),
    InvalidDuration(String),
    TableFull,
    Runtime(RuntimeError),
}

impl fmt::Display for TaskError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Runtime(error) => write!(output, "{error}"),
            Self::UnknownTask(id) => write!(output, "No task with id {id}."),
            Self::NotCancellable(id) => write!(output, "Task {id} is not a cancellable background timer."),
            Self::WorkerUnavailable(kind) => write!(output, "Cannot start task worker: {kind:?}."),
            Self::InvalidDuration(text) => write!(
                output,
                "'{text}' is not a duration; use whole seconds from 0 to 3600."
            ),
            Self::TableFull => write!(output, "The task table is full; wait for tasks to finish."),
        }
    }
}

// The worker and proc read this same state; neither acquires the task-table lock.
struct ObservedTask(AtomicI64);
impl ObservedTask {
    fn new(state: TaskState) -> Self {
        let result = Self(AtomicI64::new(i64::MAX));
        result.set(state);
        result
    }
    fn set(&self, state: TaskState) {
        self.0.store(
            match state {
                TaskState::Running => i64::MAX,
                TaskState::Exited(ExitStatus::Success) => i64::MIN,
                TaskState::Exited(ExitStatus::Failure(code)) => i64::from(code),
            },
            Ordering::Release,
        );
    }
    fn get(&self) -> TaskState {
        match self.0.load(Ordering::Acquire) {
            i64::MAX => TaskState::Running,
            i64::MIN => TaskState::Exited(ExitStatus::Success),
            code => TaskState::Exited(ExitStatus::Failure(code as i32)),
        }
    }
}
impl JobObservation for ObservedTask {
    fn kind(&self) -> ObservationKind {
        ObservationKind::LegacyTask
    }
    fn state(&self) -> Result<RuntimeJobState, FsError> {
        Ok(match self.get() {
            TaskState::Running => RuntimeJobState::Running,
            TaskState::Exited(ExitStatus::Success) => RuntimeJobState::TaskExited(0),
            TaskState::Exited(ExitStatus::Failure(code)) => RuntimeJobState::TaskExited(code),
        })
    }
}
/// Completion capability; dropping an unfinished foreground operation records failure.
pub(crate) struct ForegroundTask {
    pub(crate) id: TaskId,
    source: Arc<ObservedTask>,
    sender: Option<mpsc::Sender<ExitStatus>>,
    lease: Option<WorkerLease>,
}
impl ForegroundTask {
    pub(crate) fn finish(mut self, status: ExitStatus) {
        self.lease.take();
        self.source.set(TaskState::Exited(status));
        if let Some(sender) = self.sender.take() {
            let _ = sender.send(status);
        }
    }
}
impl Drop for ForegroundTask {
    fn drop(&mut self) {
        if let Some(sender) = self.sender.take() {
            self.source.set(TaskState::Exited(ExitStatus::Failure(1)));
            let _ = sender.send(ExitStatus::Failure(1));
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TaskClass { Background, Foreground }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminateSignal { Term, Interrupt }
impl TerminateSignal {
    fn status(self) -> ExitStatus {
        ExitStatus::Failure(match self { Self::Term => 143, Self::Interrupt => 130 })
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminationOutcome {
    AlreadyExited(ExitStatus),
    Joined(ExitStatus),
}

struct Task {
    class: TaskClass,
    context: TaskContext,
    id: TaskId,
    command: String,
    source: Arc<ObservedTask>,
    completion: Option<Receiver<ExitStatus>>,
    cancel: Option<mpsc::Sender<ExitStatus>>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Task {
    fn join_worker(&mut self) {
        if let Some(worker) = self.worker.take() {
            if worker.join().is_err() { self.source.set(TaskState::Exited(ExitStatus::Failure(1))); }
        }
    }
}
impl Drop for Task {
    fn drop(&mut self) {
        // Disconnect first: every owned timer wakes before its join. Workers
        // never need the table, descriptor, or namespace locks to finish.
        self.cancel.take();
        self.join_worker();
    }
}

pub struct TaskSnapshot {
    pub context: TaskIdentity,
    pub id: TaskId,
    pub command: String,
    pub state: TaskState,
}

pub struct TaskTable {
    runtime: Runtime,
    context: Option<TaskContext>,
    next_id: TaskId,
    tasks: Vec<Task>,
    capacity: usize,
}

pub const MAX_SLEEP_SECONDS: u64 = 3600;

pub fn parse_seconds(text: &str) -> Result<Duration, TaskError> {
    text.parse::<u64>()
        .ok()
        .filter(|seconds| *seconds <= MAX_SLEEP_SECONDS)
        .map(Duration::from_secs)
        .ok_or_else(|| TaskError::InvalidDuration(text.to_owned()))
}

impl TaskTable {
    pub fn new(capacity: usize) -> Self { Self::with_runtime(capacity, Runtime::default()) }
    pub fn with_runtime(capacity: usize, runtime: Runtime) -> Self {
        Self {
            runtime,
            context: None,
            next_id: 1,
            tasks: Vec::new(),
            capacity,
        }
    }

    pub(crate) fn runtime_parent(&self) -> crate::task_runtime::ExecutionParent {
        match &self.context { Some(context) => crate::task_runtime::ExecutionParent::Task(context.clone()), None => crate::task_runtime::ExecutionParent::Session }
    }
    pub fn runtime(&self) -> Runtime { self.runtime.clone() }
    pub(crate) fn bind_context(&mut self, context: TaskContext) -> Result<(), TaskError> {
        if !self.runtime.same_instance(&context.runtime()) { return Err(TaskError::Runtime(RuntimeError::StaleSession)); }
        self.context = Some(context);
        Ok(())
    }
    fn make_context(&self, uid: u32, qos: QosClass) -> Result<TaskContext, TaskError> {
        match &self.context {
            Some(context) => context.child(qos),
            None => self.runtime.context(uid, qos),
        }.map_err(TaskError::Runtime)
    }

    /// Start a timer task that runs in the background and exits successfully.
    pub fn spawn_sleep(&mut self, duration: Duration) -> Result<TaskId, TaskError> {
        self.spawn_sleep_configured(duration, None)
    }
    pub(crate) fn spawn_sleep_observed(
        &mut self,
        root: &DataRoot,
        uid: u32,
        duration: Duration,
    ) -> Result<TaskId, TaskError> {
        self.spawn_sleep_configured(duration, Some((root, uid)))
    }
    fn spawn_sleep_configured(
        &mut self,
        duration: Duration,
        observation: Option<(&DataRoot, u32)>,
    ) -> Result<TaskId, TaskError> {
        let task = self.begin(&format!("sleep {}", duration.as_secs()), observation, TaskClass::Background)?;
        let id = task.id;
        let source = Arc::downgrade(&task.source);
        let mut task = task;
        let sender = task.sender.take().ok_or(TaskError::TableFull)?;
        // Only the table owns the observation and the worker join capability.
        let (cancel, cancelled) = mpsc::channel();
        self.tasks.last_mut().ok_or(TaskError::TableFull)?.cancel = Some(cancel);
        let lease = task.lease.take();
        let context = self.tasks.last().ok_or(TaskError::TableFull)?.context.clone();
        let worker = thread::Builder::new().name(format!("elara-timer-{id}")).spawn(move || {
            let _lease = lease;
            let mut cancellation = None;
            let mut disconnected = false;
            let granted = context.checkpoint(|| match cancelled.try_recv() {
                Ok(status) => { cancellation = Some(status); Err(std::io::ErrorKind::ConnectionAborted.into()) }
                Err(TryRecvError::Disconnected) => { disconnected = true; Err(std::io::ErrorKind::ConnectionAborted.into()) }
                Err(TryRecvError::Empty) => Ok(()),
            });
            if disconnected { return; }
            let status = if let Some(status) = cancellation { status }
            else if granted.is_err() { ExitStatus::Failure(1) }
            else { match cancelled.recv_timeout(duration) {
                Ok(status) => status,
                Err(mpsc::RecvTimeoutError::Timeout) => ExitStatus::Success,
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            }};
            if let Some(source) = source.upgrade() { source.set(TaskState::Exited(status)); }
            let _ = sender.send(status);
        });
        match worker {
            Ok(worker) => self.tasks.last_mut().ok_or(TaskError::TableFull)?.worker = Some(worker),
            Err(error) => {
                self.tasks.pop();
                return Err(TaskError::WorkerUnavailable(error.kind()));
            }
        }
        Ok(id)
    }
    pub(crate) fn begin_observed(
        &mut self,
        root: &DataRoot,
        uid: u32,
        command: &str,
    ) -> Result<ForegroundTask, TaskError> {
        self.begin(command, Some((root, uid)), TaskClass::Foreground)
    }
    fn begin(
        &mut self,
        command: &str,
        observation: Option<(&DataRoot, u32)>,
        class: TaskClass,
    ) -> Result<ForegroundTask, TaskError> {
        self.refresh();
        self.trim_exited();
        if self
            .tasks
            .iter()
            .filter(|t| t.class == class && t.source.get() == TaskState::Running)
            .count()
            >= match class { TaskClass::Background => self.capacity, TaskClass::Foreground => 1 }
        {
            return Err(TaskError::TableFull);
        }
        let id = self.next_id;
        let next = id.checked_add(1).ok_or(TaskError::TableFull)?;
        let qos = match class { TaskClass::Background => QosClass::Utility, TaskClass::Foreground => QosClass::Interactive };
        let context = self.make_context(observation.map_or(0, |(_, uid)| uid), qos)?;
        let lease = context.worker().map_err(TaskError::Runtime)?;
        let source = Arc::new(ObservedTask::new(TaskState::Running));
        if let Some((root, uid)) = observation {
            root.observe_job(uid, u64::from(id), source.clone())
                .map_err(|_| TaskError::TableFull)?;
        }
        let (sender, receiver) = mpsc::channel();
        self.next_id = next;
        self.tasks.push(Task {
            context,
            class,
            id,
            command: command.to_owned(),
            source: source.clone(),
            completion: Some(receiver),
            cancel: None,
            worker: None,
        });
        Ok(ForegroundTask {
            id,
            source,
            sender: Some(sender),
            lease: Some(lease),
        })
    }

    /// Record a task that already finished in the foreground.
    pub fn record_finished(&mut self, command: &str, status: ExitStatus) -> Result<TaskId, TaskError> {
        let id = self.next_id;
        let next = id.checked_add(1).ok_or(TaskError::TableFull)?;
        let context = self.make_context(0, QosClass::Interactive)?;
        self.next_id = next;
        self.tasks.push(Task {
            context,
            class: TaskClass::Foreground,
            id,
            command: command.to_owned(),
            source: Arc::new(ObservedTask::new(TaskState::Exited(status))),
            completion: None,
            cancel: None,
            worker: None,
        });
        self.trim_exited();
        Ok(id)
    }

    /// Retire session records without reusing IDs. Dropping cancellation senders
    /// wakes and joins timers; workers own no file capabilities or strong sources.
    pub(crate) fn retire_session(&mut self) {
        self.context = None;
        self.tasks.clear();
    }

    /// Poll background tasks without blocking.
    pub fn refresh(&mut self) {
        for task in &mut self.tasks {
            if let Some(receiver) = &task.completion {
                match receiver.try_recv() {
                    Ok(status) => task.source.set(TaskState::Exited(status)),
                    Err(TryRecvError::Disconnected) => {
                        task.source.set(TaskState::Exited(ExitStatus::Failure(1)))
                    }
                    Err(TryRecvError::Empty) => continue,
                }
                task.completion = None;
                task.join_worker();
            }
        }
    }

    /// Block until the task exits; returns its final status.
    pub fn wait(&mut self, id: TaskId) -> Result<ExitStatus, TaskError> {
        let task = self
            .tasks
            .iter_mut()
            .find(|task| task.id == id)
            .ok_or(TaskError::UnknownTask(id))?;
        if let Some(receiver) = task.completion.take() {
            let status = receiver.recv().unwrap_or(ExitStatus::Failure(1));
            task.source.set(TaskState::Exited(status));
        }
        task.join_worker();
        match task.source.get() {
            TaskState::Exited(status) => Ok(status),
            TaskState::Running => Ok(ExitStatus::Failure(1)),
        }
    }

    pub fn snapshot(&mut self) -> Vec<TaskSnapshot> {
        self.refresh();
        self.tasks
            .iter()
            .map(|task| TaskSnapshot {
                context: task.context.identity(),
                id: task.id,
                command: task.command.clone(),
                state: task.source.get(),
            })
            .collect()
    }

    /// Terminate only this table's background timer, then join its worker. A
    /// natural timeout racing cancellation keeps its actual terminal status.
    pub fn terminate(&mut self, id: TaskId, signal: TerminateSignal) -> Result<TerminationOutcome, TaskError> {
        self.refresh();
        let task = self.tasks.iter_mut().find(|task| task.id == id).ok_or(TaskError::UnknownTask(id))?;
        if let TaskState::Exited(_) = task.source.get() {
            return self.wait(id).map(TerminationOutcome::AlreadyExited);
        }
        let cancel = task.cancel.as_ref().ok_or(TaskError::NotCancellable(id))?;
        let _ = cancel.send(signal.status());
        self.wait(id).map(TerminationOutcome::Joined)
    }

    fn trim_exited(&mut self) {
        let exited = self
            .tasks
            .iter()
            .filter(|task| task.completion.is_none())
            .count();
        let mut excess = exited.saturating_sub(self.capacity);
        self.tasks.retain(|task| {
            if excess > 0 && task.completion.is_none() {
                excess -= 1;
                false
            } else {
                true
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_seconds, ExitStatus, TaskError, TaskState, TaskTable, TerminateSignal, TerminationOutcome};
    use std::time::Duration;
    use std::{assert, assert_eq};

    #[test]
    fn background_sleep_appears_in_the_table_and_then_exits() {
        let mut table = TaskTable::new(4);
        let id = table.spawn_sleep(Duration::from_millis(50)).unwrap();
        let listed = table.snapshot();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, id);
        assert_eq!(table.wait(id).unwrap(), ExitStatus::Success);
        assert_eq!(
            table.snapshot()[0].state,
            TaskState::Exited(ExitStatus::Success)
        );
    }

    #[test]
    fn ids_increase_and_unknown_ids_are_errors() {
        let mut table = TaskTable::new(4);
        let first = table.record_finished("echo a", ExitStatus::Success).unwrap();
        let second = table.record_finished("rm missing", ExitStatus::Failure(1)).unwrap();
        assert!(second > first);
        assert_eq!(table.wait(99), Err(TaskError::UnknownTask(99)));
        assert_eq!(table.wait(second).unwrap(), ExitStatus::Failure(1));
    }

    #[test]
    fn the_running_task_count_is_bounded() {
        let mut table = TaskTable::new(1);
        table.spawn_sleep(Duration::from_secs(1)).unwrap();
        assert_eq!(
            table.spawn_sleep(Duration::from_secs(1)),
            Err(TaskError::TableFull)
        );
    }

    #[test]
    fn exited_history_is_trimmed_to_capacity() {
        let mut table = TaskTable::new(2);
        for _ in 0..5 {
            table.record_finished("echo", ExitStatus::Success).unwrap();
        }
        assert_eq!(table.snapshot().len(), 2);
    }

    #[test]
    fn observed_state_preserves_every_exit_variant() {
        for status in [ExitStatus::Success, ExitStatus::Failure(0), ExitStatus::Failure(i32::MIN), ExitStatus::Failure(i32::MAX)] {
            let mut table = TaskTable::new(2);
            let id = table.record_finished("finished", status).unwrap();
            assert_eq!(table.snapshot()[0].state, TaskState::Exited(status));
            assert_eq!(table.wait(id).unwrap(), status);
        }
    }

    #[test]
    fn foreground_timer_has_reserved_admission_when_background_is_full() {
        use super::TaskClass;
        let mut table = TaskTable::new(1);
        let background = table.begin("background", None, TaskClass::Background).unwrap();
        let foreground = table.begin("foreground", None, TaskClass::Foreground).unwrap();
        assert!(table.begin("extra", None, TaskClass::Foreground).is_err());
        assert!(table.begin("extra", None, TaskClass::Background).is_err());
        foreground.finish(ExitStatus::Success);
        background.finish(ExitStatus::Success);
    }

    #[test]
    fn exhausted_ids_do_not_wrap_or_mutate_records() {
        let mut table = TaskTable::new(1);
        table.next_id = u32::MAX;
        assert_eq!(table.record_finished("no wrap", ExitStatus::Success), Err(TaskError::TableFull));
        assert_eq!(table.spawn_sleep(Duration::ZERO), Err(TaskError::TableFull));
        assert!(table.snapshot().is_empty());
        assert_eq!(table.next_id, u32::MAX);
    }

    #[test]
    fn retiring_session_wakes_long_timer_instead_of_leaking_threads() {
        let mut table = TaskTable::new(1);
        table.spawn_sleep(Duration::from_secs(3600)).unwrap();
        let completion = table.tasks[0].completion.take().unwrap();
        table.retire_session();
        assert_eq!(completion.recv_timeout(Duration::from_secs(2)), Err(std::sync::mpsc::RecvTimeoutError::Disconnected));
        assert!(table.snapshot().is_empty());
        assert_eq!(table.spawn_sleep(Duration::ZERO).unwrap(), 2);
    }

    #[test]
    fn durations_are_whole_bounded_seconds() {
        assert_eq!(parse_seconds("2").unwrap(), Duration::from_secs(2));
        assert!(parse_seconds("-1").is_err());
        assert!(parse_seconds("1.5").is_err());
        assert!(parse_seconds("3601").is_err());
        assert!(parse_seconds("abc").is_err());
    }
    #[test]
    fn timer_termination_joins_worker_and_preserves_status_for_wait_and_repeat() {
        for (signal,code) in [(TerminateSignal::Term,143),(TerminateSignal::Interrupt,130)] {
            let mut table=TaskTable::new(1);
            let id=table.spawn_sleep(Duration::from_secs(3600)).unwrap();
            assert_eq!(table.terminate(id,signal).unwrap(),TerminationOutcome::Joined(ExitStatus::Failure(code)));
            assert!(table.tasks[0].worker.is_none(),"termination returned without joining its worker");
            assert_eq!(table.wait(id).unwrap(),ExitStatus::Failure(code));
            assert_eq!(table.terminate(id,signal).unwrap(),TerminationOutcome::AlreadyExited(ExitStatus::Failure(code)));
            assert_eq!(table.snapshot()[0].state,TaskState::Exited(ExitStatus::Failure(code)));
            let next=table.spawn_sleep(Duration::ZERO).unwrap();
            assert!(next>id);
            assert_eq!(table.wait(next).unwrap(),ExitStatus::Success);
        }
    }
    #[test]
    fn timer_termination_never_rewrites_completed_or_foreground_status() {
        let mut table=TaskTable::new(2);
        let id=table.spawn_sleep(Duration::ZERO).unwrap();
        assert_eq!(table.wait(id).unwrap(),ExitStatus::Success);
        assert!(table.tasks[0].worker.is_none());
        assert_eq!(table.terminate(id,TerminateSignal::Term).unwrap(),TerminationOutcome::AlreadyExited(ExitStatus::Success));
        let foreground=table.begin("foreground",None,super::TaskClass::Foreground).unwrap();
        assert_eq!(table.terminate(foreground.id,TerminateSignal::Term),Err(TaskError::NotCancellable(foreground.id)));
        let foreground_id=foreground.id;
        foreground.finish(ExitStatus::Failure(7));
        assert_eq!(table.wait(foreground_id).unwrap(),ExitStatus::Failure(7));
        assert_eq!(table.terminate(999,TerminateSignal::Interrupt),Err(TaskError::UnknownTask(999)));
    }
}
