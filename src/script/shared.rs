//! Shared real module resources for scoped script workers; no cloned fake task/FD tables.
use super::control::Worker;
use super::fd::FdSession;
use super::modules::{
    CommandOutput, Dispatch, InputUse, ModuleCommands, ModuleFork, Request, SystemModules,
};
use super::runtime::ExecutionMode;
use crate::filesystem::DataRoot;
use crate::logging::Logger;
use crate::tasks::{self, ExitStatus, TaskTable};
use crate::users::Account;
use std::{format, matches};
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct Resources {
    runtime: crate::task_runtime::Runtime,
    tasks: Arc<Mutex<TaskTable>>,
    files: Arc<Mutex<FdSession>>,
    pub logger: Arc<Logger>,
    domain: Option<crate::filesystem::ApplicationDomain>,
}
impl Resources {
    pub fn new(uid: u32, logger: Arc<Logger>, task_capacity: usize) -> Result<Self, String> {
        Self::with_runtime(uid, logger, task_capacity, crate::task_runtime::Runtime::default())
    }
    pub fn with_runtime(uid: u32, logger: Arc<Logger>, task_capacity: usize, runtime: crate::task_runtime::Runtime) -> Result<Self, String> {
        Ok(Self {
            tasks: Arc::new(Mutex::new(TaskTable::with_runtime(task_capacity, runtime.clone()))),
            runtime,
            files: Arc::new(Mutex::new(FdSession::new(uid).map_err(|e| e.to_string())?)),
            logger,
            domain: None,
        })
    }
    pub fn runtime(&self) -> crate::task_runtime::Runtime { self.runtime.clone() }
    pub(crate) fn for_application(user: &Account, logger: Arc<Logger>, runtime: crate::task_runtime::Runtime) -> Result<Self, String> {
        let mut resources = Self::with_runtime(user.session_uid(), logger, 16, runtime)?;
        resources.domain = Some(user.application_domain().ok_or("missing application domain")?.clone());
        Ok(resources)
    }
    pub fn switch_owner(&self, uid: u32) -> Result<usize, String> {
        // Same task -> descriptors lock order as command dispatch. Acquire both
        // before changing either resource so a poisoned lock cannot half-switch.
        let mut tasks = self.tasks.lock().map_err(|_| "task resource lock poisoned")?;
        let mut files = self.files.lock().map_err(|_| "descriptor resource lock poisoned")?;
        tasks.retire_session();
        self.runtime.retire_session().map_err(|e| e.to_string())?;
        Ok(files.switch_owner(uid))
    }
}
pub struct SharedModules<'a> {
    root: &'a DataRoot,
    user: Account,
    resources: Resources,
    worker: Option<Worker>,
    execution: Option<crate::task_runtime::TaskContext>,
    active_task: Option<crate::filesystem::TaskScopeId>,
}
impl<'a> SharedModules<'a> {
    pub fn new(root: &'a DataRoot, user: &Account, resources: &Resources) -> Self {
        Self {
            root,
            user: user.clone(),
            resources: resources.clone(),
            worker: None,
            execution: None,
            active_task: None,
        }
    }
    pub(super) fn with_worker(mut self, worker: Option<Worker>) -> Self {
        self.worker = worker;
        self
    }
    fn result(status: u8, stdout: String) -> Dispatch {
        Dispatch::Handled(CommandOutput {
            status,
            stdout: stdout.into_bytes(),
            stderr: Vec::new(),
            input_use: InputUse::Untouched,
        })
    }
}
impl ModuleCommands for SharedModules<'_> {
    fn execute_stream_as(&mut self, actor: &Account, request: super::modules::StreamRequest<'_>) -> Result<super::modules::StreamDispatch, String> {
        use super::modules::StreamDispatch;
        if !actor.same_execution_domain(&self.user) || actor.application_domain() != self.resources.domain.as_ref() { return Err("module session mismatch".into()); }
        self.root.validate_application(actor).map_err(|e| e.to_string())?;
        if super::fs_commands::handles(request.name) {
            if actor.application_domain().is_some() && request.name == "fsstat" { return Err("application domain cannot use administrative modules".into()); }
            return super::fs_commands::execute_to(self.root, actor, request.cwd, request.name, request.args, request.creation, request.stdout, request.stderr, request.worker).map(StreamDispatch::Handled);
        }
        if request.name == "fd" {
            let prepared = self.resources.files.lock().map_err(|_| "descriptor resource lock poisoned")?
                .prepare_transfer(actor, request.args, request.output_limit)?;
            if let super::fd_stream::Preparation::Ready(transfer) = prepared {
                // No registry/task/FD-table lock may span pipe input or output.
                let mut files = SharedFiles(self.resources.files.clone());
                return transfer.run(&mut files, request.input, request.stdout, request.stderr, request.worker).map(StreamDispatch::Handled);
            }
        }
        Ok(StreamDispatch::Buffered { input: self.input_policy(request.name, request.args), output_limit: super::runtime::MAX_OUTPUT })
    }

    fn input_policy(&self, name: &str, args: &[String]) -> super::modules::InputPolicy { super::modules::system_input_policy(name, args) }
    fn runtime_parent(&self) -> super::modules::RuntimeParent {
        match &self.execution { Some(context) => super::modules::RuntimeParent::Task(context.clone()), None => super::modules::RuntimeParent::Session }
    }
    fn task_runtime(&self) -> super::modules::RuntimeBinding { super::modules::RuntimeBinding::Available(self.resources.runtime()) }
    fn bind_task(&mut self, context: crate::task_runtime::TaskContext) -> Result<(), String> {
        if context.identity().uid != self.user.session_uid() || !self.resources.runtime.same_instance(&context.runtime()) {
            return Err("runtime actor/session mismatch".into());
        }
        self.execution = Some(context);
        Ok(())
    }
    fn execute_as(&mut self, actor: &Account, request: Request<'_>) -> Result<Dispatch, String> {
        if !actor.same_execution_domain(&self.user) { return Err("module session mismatch".into()); }
        let old = std::mem::replace(&mut self.user, actor.clone());
        let result = self.execute(request);
        self.user = old;
        result
    }

    fn task_finished(&mut self, id: crate::filesystem::TaskScopeId) -> Result<(), String> {
        self.resources.files.lock().map_err(|_| "descriptor resource lock poisoned")?.finish_scope(id);
        self.active_task = None; Ok(())
    }
    fn fork<'a>(
        &self,
        root: &'a DataRoot,
        user: &Account,
        worker: Worker,
    ) -> Result<ModuleFork<'a>, String> {
        if !std::ptr::eq(self.root, root)
            || !self.user.same_execution_domain(user)
            || user.application_domain() != self.resources.domain.as_ref()
            || (matches!(user.identity, crate::users::Identity::Login) && self.user != *user)
        {
            return Err("module fork rejected: root/actor mismatch".into());
        }
        Ok(ModuleFork::Ready(Box::new(SharedModules {
            root,
            user: user.clone(),
            resources: self.resources.clone(),
            execution: Some(worker.context()),
            worker: Some(worker),
            active_task: None,
        })))
    }
    fn script_finished(
        &mut self,
        name: &str,
        status: u8,
        steps: usize,
        mode: &ExecutionMode,
    ) -> Result<(), String> {
        self.resources
            .logger
            .record(
                self.root,
                &self.user.name,
                &format!("script: {name}; status {status}; steps {steps}; mode {mode:?}"),
            )
            .map_err(|e| e.to_string())
    }
    fn execute(&mut self, request: Request<'_>) -> Result<Dispatch, String> {
        if self.user.application_domain() != self.resources.domain.as_ref() {
            return Err("module resource domain mismatch".into());
        }
        self.root.validate_application(&self.user).map_err(|e| e.to_string())?;
        if let Some(scope) = request.creation.scope { self.active_task = Some(scope.id()); }
        if let Some(worker) = &self.worker {
            worker.checkpoint().map_err(|e| e.to_string())?;
        }
        // Joining applications must never hold caller task or FD locks.
        if request.name == "app" && request.args.first().is_some_and(|s| s == "run") {
            return super::application::run_controlled(
                self.root, &self.user, request.cwd, &request.args[1..], self.worker.clone(), self.execution.clone(), self.resources.runtime(),
            ).map(Dispatch::Handled);
        }
        if request.name == "runtime" {
            if self.user.application_domain().is_some() { return Err("application domain cannot inspect session runtime".into()); }
            if !request.args.is_empty() { return Err("Usage: runtime".into()); }
            let snapshot = self.resources.runtime.snapshot().map_err(|e| e.to_string())?;
            let mut text = format!("runtime: cooperative host grants; session={} workers={}/{} peak={} queued={} rejected={} cancelled-waits={} quantum-us={} interactive-reserve={}\n",
                snapshot.session, snapshot.workers.iter().sum::<usize>(), snapshot.limits.workers, snapshot.peak_workers,
                snapshot.queued, snapshot.rejected_workers, snapshot.cancelled_waits, snapshot.limits.quantum.as_micros(), snapshot.limits.interactive_reserve);
            for (index, qos) in crate::task_runtime::QosClass::ALL.into_iter().enumerate() {
                text.push_str(&format!("qos={qos} workers={} grants={} throttled={} grants-per-quantum={}\n",
                    snapshot.workers[index], snapshot.granted[index], snapshot.throttled[index], snapshot.limits.grants[index]));
            }
            return Ok(Self::result(0, text));
        }
        if request.name == "sleep" {
            let (seconds, background) = match request.args {
                [seconds] => (seconds, false),
                [seconds, mode] if mode == "bg" => (seconds, true),
                _ => return Err("Usage: sleep <seconds> [bg]".into()),
            };
            let duration = tasks::parse_seconds(seconds).map_err(|e| e.to_string())?;
            if !background {
                let id = if let Some(worker) = &self.worker {
                    worker.sleep(duration).map_err(|e| e.to_string())?;
                    let mut tasks = self.resources.tasks.lock().map_err(|_| "task resource lock poisoned")?;
                    tasks.bind_context(worker.context()).map_err(|e| e.to_string())?;
                    tasks.record_finished(&format!("sleep {seconds}"), ExitStatus::Success).map_err(|e| e.to_string())?
                } else {
                    let mut tasks = self.resources.tasks.lock().map_err(|_| "task resource lock poisoned")?;
                    if let Some(context) = &self.execution { tasks.bind_context(context.clone()).map_err(|e| e.to_string())?; }
                    let task = tasks.begin_observed(self.root, self.user.session_uid(), &format!("sleep {seconds}"))
                        .map_err(|e| e.to_string())?;
                    let id = task.id;
                    drop(tasks);
                    std::thread::sleep(duration);
                    task.finish(ExitStatus::Success);
                    id
                };
                return Ok(Self::result(0, format!("[{id}] exited 0
")));
            }
            if self.worker.is_some() {
                return Err("script jobs cannot create detached legacy timers; use sleep N & in the scoped job environment".into());
            }
        }
        if request.name == "wait" {
            if self.worker.is_some() {
                return Err("legacy task wait is foreground-only; scoped jobs use wait %ID".into());
            }
            let [id] = request.args else {
                return Err("Usage: wait <task-id>".into());
            };
            let id = id.parse::<tasks::TaskId>().map_err(|_| "invalid task id")?;
            let status = self
                .resources
                .tasks
                .lock()
                .map_err(|_| "task resource lock poisoned")?
                .wait(id)
                .map_err(|e| e.to_string())?;
            let (code, raw) = match status {
                ExitStatus::Success => (0, 0),
                ExitStatus::Failure(code) => (u8::try_from(code).unwrap_or(1), code),
            };
            return Ok(Self::result(code, format!("[{id}] exited {raw}\n")));
        }
        if request.name == "kill" && self.worker.is_some() {
            return Err("legacy timer termination is foreground-only; scoped jobs use kill %ID".into());
        }
        // Fixed lock order. Timers only need their own channel to exit, so
        // synchronous legacy termination cannot depend on these resource locks.
        let mut tasks = self
            .resources
            .tasks
            .lock()
            .map_err(|_| "task resource lock poisoned")?;
        if let Some(context) = &self.execution { tasks.bind_context(context.clone()).map_err(|e| e.to_string())?; }
        let mut files = self
            .resources
            .files
            .lock()
            .map_err(|_| "descriptor resource lock poisoned")?;
        SystemModules {
            root: self.root,
            user: &self.user,
            tasks: &mut tasks,
            logger: &self.resources.logger,
            files: &mut files,
        }
        .execute(request)
    }
}

impl Drop for SharedModules<'_> {
    fn drop(&mut self) {
        if self.worker.is_some() { if let Some(id) = self.active_task.take() { if let Ok(mut files) = self.resources.files.lock() { files.finish_scope(id); } } }
    }
}

struct SharedFiles(Arc<Mutex<FdSession>>);
impl super::fd_stream::FileIo for SharedFiles {
    fn read(&mut self, handle: crate::filesystem::FileHandle, offset: Option<u64>, count: usize) -> Result<Vec<u8>, crate::filesystem::FsError> {
        let mut files = self.0.lock().map_err(|_| crate::filesystem::FsError::Io(std::io::Error::other("descriptor resource lock poisoned")))?;
        super::fd_stream::FileIo::read(&mut *files, handle, offset, count)
    }
    fn write(&mut self, handle: crate::filesystem::FileHandle, offset: Option<u64>, bytes: &[u8]) -> Result<usize, crate::filesystem::FsError> {
        let mut files = self.0.lock().map_err(|_| crate::filesystem::FsError::Io(std::io::Error::other("descriptor resource lock poisoned")))?;
        super::fd_stream::FileIo::write(&mut *files, handle, offset, bytes)
    }
}
