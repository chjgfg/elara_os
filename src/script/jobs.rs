//! Scoped, owner-bound script jobs. These are interpreter workers, never host processes.
use super::control::{Control, Worker};
use super::modules::{ModuleCommands, ModuleFork};
use super::parser::List;
use super::runtime::{self, Context, Report};
use super::job_output::{Capture, StoredOutput};
use crate::filesystem::DataRoot;
use crate::task_runtime::{QosClass, Runtime, TaskIdentity};
use crate::users::Account;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{Scope, ScopedJoinHandle};
use std::time::Duration;
use std::{format, matches};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct JobId(u64);
impl JobId {
    pub fn parse(text: &str) -> Result<Self, String> {
        let value = text
            .strip_prefix('%')
            .ok_or("scoped job ids use %ID")?
            .parse::<u64>()
            .map_err(|_| "invalid scoped job id")?;
        if value == 0 {
            return Err("invalid scoped job id".into());
        }
        Ok(Self(value))
    }
    pub fn number(self) -> u64 {
        self.0
    }
}
pub use crate::filesystem::RuntimeJobState as JobState;
use crate::filesystem::{FsError, JobObservation};
struct ObservedJob {
    control: Control,
    terminal: Mutex<Option<JobState>>,
}
impl ObservedJob {
    fn finish(&self, state: JobState) {
        if let Ok(mut terminal) = self.terminal.lock() {
            *terminal = Some(state);
        }
    }
}
impl JobObservation for ObservedJob {
    fn state(&self) -> Result<JobState, FsError> {
        let terminal = self
            .terminal
            .lock()
            .map_err(|_| crate::filesystem::vfs::Error::Busy)?;
        if let Some(state) = *terminal {
            return Ok(state);
        }
        let flags = self.control.snapshot()?;
        Ok(if flags.cancel_requested {
            JobState::Cancelling
        } else if flags.pause_requested
            && flags.workers != 0
            && flags.workers == flags.stopped_workers
        {
            JobState::Stopped
        } else if flags.pause_requested {
            JobState::PauseRequested
        } else if flags.stopped_workers != 0 {
            JobState::Resuming
        } else {
            JobState::Running
        })
    }
}
struct ObserveExit(Arc<ObservedJob>);
impl Drop for ObserveExit {
    fn drop(&mut self) {
        if let Ok(mut terminal) = self.0.terminal.lock() {
            if terminal.is_none() {
                *terminal = Some(JobState::Panicked);
            }
        }
    }
}
pub struct Snapshot {
    pub id: JobId,
    pub label: String,
    pub state: JobState,
    pub owner_uid: u32,
    pub context: TaskIdentity,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PauseOutcome {
    Stopped,
    Requested,
    Finished,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestOutcome {
    Requested,
    Finished,
}
pub enum Waited {
    Finished { report: Report, cancelled: bool },
    Panicked,
}
pub struct Spawn {
    pub context: Context,
    pub program: List,
    pub label: String,
    pub budget: Arc<runtime::Budget>,
}
enum Phase {
    Running,
    Finished { report: Report, cancelled: bool, output: StoredOutput },
    Panicked,
}
struct Record<'scope> {
    observation: Arc<ObservedJob>,
    label: String,
    control: Control,
    phase: Phase,
    handle: Option<ScopedJoinHandle<'scope, ()>>,
}
struct Registry<'scope> {
    next: u64,
    records: BTreeMap<JobId, Record<'scope>>,
    reaping: BTreeMap<JobId, Control>,
}
struct Core<'scope, 'env> {
    runtime: Runtime,
    session: AtomicU64,
    scope: &'scope Scope<'scope, 'env>,
    registry: Mutex<Registry<'scope>>,
    changed: Condvar,
    owner: AtomicU32,
    closing: AtomicBool,
    capacity: usize,
}
pub struct JobTable<'scope, 'env> {
    core: Arc<Core<'scope, 'env>>,
}
impl Clone for JobTable<'_, '_> {
    fn clone(&self) -> Self {
        Self {
            core: self.core.clone(),
        }
    }
}
impl<'scope, 'env> JobTable<'scope, 'env> {
    pub fn new(scope: &'scope Scope<'scope, 'env>, uid: u32, capacity: usize) -> Self {
        Self::with_runtime(scope, uid, capacity, Runtime::default())
    }
    pub fn with_runtime(
        scope: &'scope Scope<'scope, 'env>,
        uid: u32,
        capacity: usize,
        runtime: Runtime,
    ) -> Self {
        let session = runtime.snapshot().expect("fresh job runtime").session;
        Self {
            core: Arc::new(Core {
                runtime,
                session: AtomicU64::new(session),
                scope,
                registry: Mutex::new(Registry {
                    next: 1,
                    records: BTreeMap::new(),
                    reaping: BTreeMap::new(),
                }),
                changed: Condvar::new(),
                owner: AtomicU32::new(uid),
                closing: AtomicBool::new(false),
                capacity: capacity.min(16),
            }),
        }
    }
    pub fn runtime(&self) -> Runtime {
        self.core.runtime.clone()
    }
    fn authorize(&self, uid: u32) -> Result<(), String> {
        if self.core.owner.load(Ordering::Acquire) == uid {
            Ok(())
        } else {
            Err("job table actor mismatch".into())
        }
    }
    fn refresh(registry: &mut Registry<'scope>) {
        for record in registry.records.values_mut() {
            if matches!(record.phase, Phase::Running)
                && record
                    .handle
                    .as_ref()
                    .is_some_and(ScopedJoinHandle::is_finished)
            {
                record.phase = Phase::Panicked;
            }
        }
    }
    fn state(record: &Record<'scope>) -> Result<JobState, String> {
        Ok(match &record.phase {
            Phase::Finished {
                cancelled: true, ..
            } => JobState::Cancelled,
            Phase::Finished { report, .. } => JobState::Exited(report.status),
            Phase::Panicked => JobState::Panicked,
            Phase::Running => record.observation.state().map_err(|e| e.to_string())?,
        })
    }
    fn descendants_pending(registry: &Registry<'scope>, ancestor: &Control) -> bool {
        registry.records.values().any(|record| {
            record.control.is_descendant_of(ancestor)
                && (matches!(record.phase, Phase::Running)
                    || record
                        .handle
                        .as_ref()
                        .is_some_and(|handle| !handle.is_finished()))
        }) || registry
            .reaping
            .values()
            .any(|control| control.is_descendant_of(ancestor))
    }
    pub fn spawn(
        &self,
        root: &'env DataRoot,
        user: &Account,
        request: Spawn,
        modules: &dyn ModuleCommands,
    ) -> Result<JobId, String> {
        self.spawn_inner(root, user, request, modules, None)
    }
    pub(crate) fn spawn_child(
        &self,
        root: &'env DataRoot,
        user: &Account,
        request: Spawn,
        modules: &dyn ModuleCommands,
        parent: &Worker,
    ) -> Result<JobId, String> {
        self.spawn_inner(root, user, request, modules, Some(parent))
    }
    fn spawn_inner(
        &self,
        root: &'env DataRoot,
        user: &Account,
        request: Spawn,
        modules: &dyn ModuleCommands,
        parent: Option<&Worker>,
    ) -> Result<JobId, String> {
        let Spawn {
            context,
            program,
            label,
            budget,
        } = request;
        self.authorize(user.session_uid())?;
        let mut registry = self
            .core
            .registry
            .lock()
            .map_err(|_| "job registry poisoned")?;
        self.authorize(user.session_uid())?;
        if self.core.closing.load(Ordering::Acquire) {
            return Err("job environment is closing".into());
        }
        if registry.records.len() + registry.reaping.len() >= self.core.capacity {
            return Err("job table full; wait/reap completed jobs before spawning more".into());
        }
        let id = JobId(registry.next);
        let next = registry
            .next
            .checked_add(1)
            .ok_or("job ids exhausted; no wrap/reuse")?;
        // Reserve admission under the registry lock before granting module
        // capabilities; fork is a nonblocking clone, never a script callback.
        let scheduling_context = match parent {
            Some(parent) => parent.context().child(QosClass::Utility),
            None => match modules.runtime_parent() {
                super::modules::RuntimeParent::Task(context) => context.child(QosClass::Utility),
                super::modules::RuntimeParent::Session => {
                    let runtime = match modules.task_runtime() {
                        super::modules::RuntimeBinding::Available(runtime) => runtime,
                        super::modules::RuntimeBinding::Unavailable => self.core.runtime.clone(),
                    };
                    runtime.context(user.session_uid(), QosClass::Utility)
                }
            },
        }
        .map_err(|e| e.to_string())?;
        let control = match parent {
            Some(parent) => Control::scheduled_child(&parent.control(), scheduling_context),
            None => Control::scheduled(scheduling_context),
        };
        let worker = control.worker().map_err(|e| e.to_string())?;
        let mut modules = match modules.fork(root, user, worker.clone())? {
            ModuleFork::Ready(modules) => modules,
            ModuleFork::Unsupported => {
                return Err("module context does not support scoped workers".into())
            }
        };
        let observation = Arc::new(ObservedJob {
            control: control.clone(),
            terminal: Mutex::new(None),
        });
        let mut output = StoredOutput::prepare(root, user)?;
        root.observe_job(user.session_uid(), id.number(), observation.clone())
            .map_err(|e| e.to_string())?;
        registry.next = next;
        registry.records.insert(
            id,
            Record {
                observation: observation.clone(),
                label,
                control: control.clone(),
                phase: Phase::Running,
                handle: None,
            },
        );
        let jobs = self.clone();
        let actor = user.clone();
        let spawned = std::thread::Builder::new()
            .name(format!("elara-job-{}", id.0))
            .spawn_scoped(self.core.scope, move || {
                let _exit = ObserveExit(observation.clone());
                let mut context = context;
                let mut report = output.execute(|outputs| runtime::execute_job_to(
                    &program,
                    root,
                    &actor,
                    &mut context,
                    modules.as_mut(),
                    runtime::JobRun {
                        jobs: jobs.clone(),
                        worker,
                        id,
                        budget,
                    },
                    outputs,
                ));
                let cancelled = control
                    .snapshot()
                    .map(|flags| flags.cancellation_observed)
                    .unwrap_or(false);
                if cancelled {
                    report.status = 130;
                    // Cancellation completes as a tree. A parent wait must not
                    // leave descendants finalizing until table-wide shutdown.
                    jobs.join_cancelled_descendants(&control)
                        .expect("cancelled descendant join failed");
                }
                if let Ok(mut registry) = jobs.core.registry.lock() {
                    if let Some(record) = registry.records.get_mut(&id) {
                        observation.finish(if cancelled {
                            JobState::Cancelled
                        } else {
                            JobState::Exited(report.status)
                        });
                        record.phase = Phase::Finished { report, cancelled, output };
                    }
                    jobs.core.changed.notify_all();
                }
            });
        match spawned {
            Ok(handle) => {
                registry
                    .records
                    .get_mut(&id)
                    .ok_or("job entry missing")?
                    .handle = Some(handle);
                Ok(id)
            }
            Err(error) => {
                registry.records.remove(&id);
                Err(error.to_string())
            }
        }
    }
    pub fn snapshot(&self, uid: u32) -> Result<Vec<Snapshot>, String> {
        self.authorize(uid)?;
        let mut registry = self
            .core
            .registry
            .lock()
            .map_err(|_| "job registry poisoned")?;
        Self::refresh(&mut registry);
        registry
            .records
            .iter()
            .map(|(id, record)| {
                Ok(Snapshot {
                    id: *id,
                    label: record.label.clone(),
                    state: Self::state(record)?,
                    owner_uid: uid,
                    context: record.control.context().identity(),
                })
            })
            .collect()
    }
    fn control(&self, uid: u32, id: JobId) -> Result<(Control, bool), String> {
        self.authorize(uid)?;
        let mut registry = self
            .core
            .registry
            .lock()
            .map_err(|_| "job registry poisoned")?;
        Self::refresh(&mut registry);
        let record = registry
            .records
            .get(&id)
            .ok_or_else(|| format!("no scoped job %{}", id.0))?;
        Ok((
            record.control.clone(),
            !matches!(record.phase, Phase::Running),
        ))
    }
    pub fn pause(&self, uid: u32, id: JobId) -> Result<PauseOutcome, String> {
        let (control, finished) = self.control(uid, id)?;
        if finished {
            return Ok(PauseOutcome::Finished);
        }
        control.request_pause().map_err(|e| e.to_string())?;
        if control
            .wait_stopped(Duration::from_secs(1))
            .map_err(|e| e.to_string())?
        {
            return Ok(PauseOutcome::Stopped);
        }
        let (_, finished) = self.control(uid, id)?;
        Ok(if finished {
            PauseOutcome::Finished
        } else {
            PauseOutcome::Requested
        })
    }
    pub fn resume(&self, uid: u32, id: JobId) -> Result<RequestOutcome, String> {
        let (control, finished) = self.control(uid, id)?;
        if finished {
            return Ok(RequestOutcome::Finished);
        }
        control.resume().map_err(|e| e.to_string())?;
        Ok(RequestOutcome::Requested)
    }
    pub fn cancel(&self, uid: u32, id: JobId) -> Result<RequestOutcome, String> {
        let (control, finished) = self.control(uid, id)?;
        if finished {
            return Ok(RequestOutcome::Finished);
        }
        control.cancel().map_err(|e| e.to_string())?;
        Ok(RequestOutcome::Requested)
    }
    pub fn wait(
        &self,
        uid: u32,
        id: JobId,
        current: Option<JobId>,
        worker: Option<&Worker>,
    ) -> Result<Waited, String> {
        let mut stdout = Capture(Vec::new());
        let mut stderr = Capture(Vec::new());
        let mut result = self.wait_to(uid, id, current, worker, &mut stdout, &mut stderr)?;
        if let Waited::Finished { report, .. } = &mut result {
            report.stdout = stdout.0;
            report.stderr = stderr.0;
        }
        Ok(result)
    }
    /// Drain completed output without materializing a report-sized byte vector.
    #[allow(clippy::too_many_arguments)]
    pub fn wait_to(
        &self,
        uid: u32,
        id: JobId,
        current: Option<JobId>,
        worker: Option<&Worker>,
        stdout: &mut dyn std::io::Write,
        stderr: &mut dyn std::io::Write,
    ) -> Result<Waited, String> {
        self.authorize(uid)?;
        if current == Some(id) {
            return Err("a job cannot wait on itself".into());
        }
        loop {
            if let Some(worker) = worker {
                worker.checkpoint().map_err(|e| e.to_string())?;
            }
            let mut registry = self
                .core
                .registry
                .lock()
                .map_err(|_| "job registry poisoned")?;
            Self::refresh(&mut registry);
            let Some(record) = registry.records.get(&id) else {
                if registry.reaping.contains_key(&id) {
                    drop(
                        self.core
                            .changed
                            .wait_timeout(registry, Duration::from_millis(20))
                            .map_err(|_| "job registry poisoned")?,
                    );
                    continue;
                }
                return Err(format!("no scoped job %{}", id.0));
            };
            if !matches!(record.phase, Phase::Running) {
                let mut record = registry.records.remove(&id).ok_or("job disappeared")?;
                let handle = record.handle.take();
                if handle.is_some() {
                    registry.reaping.insert(id, record.control.clone());
                }
                drop(registry);
                let panicked = if let Some(handle) = handle {
                    let panicked = handle.join().is_err();
                    let mut registry = self
                        .core
                        .registry
                        .lock()
                        .map_err(|_| "job registry poisoned")?;
                    registry.reaping.remove(&id);
                    self.core.changed.notify_all();
                    panicked
                } else {
                    false
                };
                if panicked {
                    return Ok(Waited::Panicked);
                }
                return match record.phase {
                    Phase::Finished { mut report, cancelled, output } => {
                        output.replay(stdout, stderr, worker)?;
                        stderr.write_all(&report.stderr).map_err(|e| e.to_string())?;
                        stdout.write_all(&report.stdout).map_err(|e| e.to_string())?;
                        report.stdout.clear();
                        report.stderr.clear();
                        Ok(Waited::Finished { report, cancelled })
                    }
                    Phase::Panicked => Ok(Waited::Panicked),
                    Phase::Running => Err("job completion state inconsistent".into()),
                };
            }
            let waited = self
                .core
                .changed
                .wait_timeout(registry, Duration::from_millis(20))
                .map_err(|_| "job registry poisoned")?;
            drop(waited);
        }
    }
    fn join_cancelled_descendants(&self, ancestor: &Control) -> Result<(), String> {
        loop {
            let mut registry = self
                .core
                .registry
                .lock()
                .map_err(|_| "job registry poisoned")?;
            Self::refresh(&mut registry);
            let pending = Self::descendants_pending(&registry, ancestor);
            if !pending {
                return Ok(());
            }
            // Keep completed records available to explicit wait/reap. Wait with
            // no registry lock held while descendants release filesystem leases.
            drop(
                self.core
                    .changed
                    .wait_timeout(registry, Duration::from_millis(20))
                    .map_err(|_| "job registry poisoned")?,
            );
        }
    }
    pub fn shutdown(&self) -> Result<usize, String> {
        self.core.closing.store(true, Ordering::Release);
        let entries: Vec<_> = {
            let registry = self
                .core
                .registry
                .lock()
                .map_err(|_| "job registry poisoned")?;
            registry
                .records
                .iter()
                .map(|(id, record)| (*id, record.control.clone()))
                .collect()
        };
        for (_, control) in &entries {
            control.cancel().map_err(|e| e.to_string())?;
        }
        let uid = self.core.owner.load(Ordering::Acquire);
        let mut reaped = 0;
        for (id, _) in entries {
            self.wait_to(uid, id, None, None, &mut std::io::sink(), &mut std::io::sink())?;
            reaped += 1;
        }
        loop {
            let registry = self
                .core
                .registry
                .lock()
                .map_err(|_| "job registry poisoned")?;
            if registry.reaping.is_empty() {
                break;
            }
            drop(
                self.core
                    .changed
                    .wait_timeout(registry, Duration::from_millis(20))
                    .map_err(|_| "job registry poisoned")?,
            );
        }
        Ok(reaped)
    }
    pub fn complete_owner_switch(&self, uid: u32) -> Result<(), String> {
        let registry = self
            .core
            .registry
            .lock()
            .map_err(|_| "job registry poisoned")?;
        if !self.core.closing.load(Ordering::Acquire)
            || !registry.records.is_empty()
            || !registry.reaping.is_empty()
        {
            return Err("job owner switch requires completed shutdown".into());
        }
        let generation = self
            .core
            .runtime
            .snapshot()
            .map_err(|e| e.to_string())?
            .session;
        let generation = if generation == self.core.session.load(Ordering::Acquire) {
            self.core
                .runtime
                .retire_session()
                .map_err(|e| e.to_string())?
        } else {
            generation
        };
        self.core.session.store(generation, Ordering::Release);
        self.core.owner.store(uid, Ordering::Release);
        self.core.closing.store(false, Ordering::Release);
        Ok(())
    }
    pub fn switch_owner(&self, uid: u32) -> Result<usize, String> {
        let count = self.shutdown()?;
        self.complete_owner_switch(uid)?;
        Ok(count)
    }
}

#[cfg(test)]
mod observation_tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::{assert_eq, panic};
    #[test]
    fn cancellation_join_includes_descendants_transferred_to_reaping() {
        let ancestor = Control::new();
        let descendant = Control::child(&ancestor);
        let independent = Control::new();
        let mut registry = Registry {
            next: 1,
            records: BTreeMap::new(),
            reaping: BTreeMap::new(),
        };
        assert!(!JobTable::descendants_pending(&registry, &ancestor));
        registry.reaping.insert(JobId(1), descendant);
        registry.reaping.insert(JobId(2), independent);
        assert!(JobTable::descendants_pending(&registry, &ancestor));
    }
    #[test]
    fn proc_jobs_observer_requires_pause_ack_and_keeps_terminal_state() {
        let control = Control::new();
        let worker = control.worker().unwrap();
        let source = Arc::new(ObservedJob {
            control: control.clone(),
            terminal: Mutex::new(None),
        });
        assert_eq!(source.state().unwrap(), JobState::Running);
        control.request_pause().unwrap();
        assert_eq!(source.state().unwrap(), JobState::PauseRequested);
        std::thread::scope(|scope| {
            let handle = scope.spawn(move || worker.checkpoint());
            assert!(control.wait_stopped(Duration::from_secs(1)).unwrap());
            assert_eq!(source.state().unwrap(), JobState::Stopped);
            control.cancel().unwrap();
            assert_eq!(source.state().unwrap(), JobState::Cancelling);
            assert!(handle.join().unwrap().is_err());
        });
        source.finish(JobState::Cancelled);
        drop(ObserveExit(source.clone()));
        assert_eq!(source.state().unwrap(), JobState::Cancelled);
        let panic_source = Arc::new(ObservedJob {
            control: Control::new(),
            terminal: Mutex::new(None),
        });
        let observed = panic_source.clone();
        assert!(std::panic::catch_unwind(move || {
            let _exit = ObserveExit(observed);
            panic!("test worker panic");
        })
        .is_err());
        assert_eq!(panic_source.state().unwrap(), JobState::Panicked);
    }
}
