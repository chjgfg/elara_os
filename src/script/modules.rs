//! Stable module-command boundary. The interpreter does not implement tasks/users/logging.
use super::runtime::MAX_OUTPUT;
use crate::filesystem::DataRoot;
use crate::logging::{self, Logger};
use crate::tasks::{self, ExitStatus, TaskTable};
use crate::users::{self, Account};
use crate::virtual_path::VirtualPath;
use std::io::Write;
use std::{format, matches, writeln};

pub struct Request<'a> {
    pub creation: crate::filesystem::CreationOptions<'a>,
    pub name: &'a str,
    pub args: &'a [String],
    pub stdin: &'a [u8],
    pub cwd: &'a VirtualPath,
}
pub enum InputUse {
    Untouched,
    Consumed(usize),
}
pub struct CommandOutput {
    pub status: u8,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub input_use: InputUse,
}
pub enum Dispatch {
    Handled(CommandOutput),
    Unsupported,
}
pub enum ModuleFork<'a> {
    Ready(Box<dyn ModuleCommands + Send + 'a>),
    Unsupported,
}
pub use crate::task_runtime::ExecutionParent as RuntimeParent;
pub enum RuntimeBinding { Available(crate::task_runtime::Runtime), Unavailable }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputPolicy { Unused, Buffered { byte_limit: usize } }
pub struct StreamRequest<'a> {
    pub cwd: &'a VirtualPath,
    pub creation: crate::filesystem::CreationOptions<'a>,
    pub name: &'a str,
    pub args: &'a [String],
    pub input: super::data_io::Input<'static>,
    pub stdout: &'a mut dyn Write,
    pub stderr: &'a mut dyn Write,
    pub output_limit: Option<usize>,
    pub worker: Option<&'a super::control::Worker>,
}
pub enum StreamDispatch {
    Handled(u8),
    Buffered { input: InputPolicy, output_limit: usize },
}
pub fn system_input_policy(name: &str, args: &[String]) -> InputPolicy {
    if name == "fd" && (matches!(args, [action, _] if action == "write")
        || matches!(args, [action, _, _] if action == "writeat")) {
        InputPolicy::Buffered { byte_limit: MAX_OUTPUT }
    } else { InputPolicy::Unused }
}
pub trait ModuleCommands {
    /// Buffered means no input was read and no effect occurred. Output budget is explicit.
    fn execute_stream_as(&mut self, _actor: &Account, request: StreamRequest<'_>) -> Result<StreamDispatch, String> {
        Ok(StreamDispatch::Buffered { input: self.input_policy(request.name, request.args), output_limit: MAX_OUTPUT })
    }
    fn input_policy(&self, _name: &str, _args: &[String]) -> InputPolicy { InputPolicy::Buffered { byte_limit: MAX_OUTPUT } }
    fn runtime_parent(&self) -> RuntimeParent { RuntimeParent::Session }
    fn task_runtime(&self) -> RuntimeBinding { RuntimeBinding::Unavailable }
    fn bind_task(&mut self, _context: crate::task_runtime::TaskContext) -> Result<(), String> { Ok(()) }
    fn task_finished(&mut self, _id: crate::filesystem::TaskScopeId) -> Result<(), String> {
        Ok(())
    }
    fn execute(&mut self, request: Request<'_>) -> Result<Dispatch, String>;
    fn execute_as(&mut self, actor: &Account, request: Request<'_>) -> Result<Dispatch, String> {
        if !matches!(actor.identity, crate::users::Identity::Login) {
            return Err("module does not support explicit execution credentials".into());
        }
        self.execute(request)
    }

    /// Nonblocking capability clone, invoked only after scoped-job admission.
    /// Must not run scripts, perform module I/O, or re-enter the job registry.
    fn fork<'a>(
        &self,
        _root: &'a DataRoot,
        _user: &Account,
        _worker: super::control::Worker,
    ) -> Result<ModuleFork<'a>, String> {
        Ok(ModuleFork::Unsupported)
    }
    /// Optional audit sink; never receives the script text or positional values.
    fn script_finished(
        &mut self,
        _name: &str,
        _status: u8,
        _steps: usize,
        _mode: &super::runtime::ExecutionMode,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// Borrow the same task table, logger, identity and filesystem used by the outer shell.
pub struct SystemModules<'a> {
    pub root: &'a DataRoot,
    pub user: &'a Account,
    pub tasks: &'a mut TaskTable,
    pub logger: &'a Logger,
    pub files: &'a mut super::fd::FdSession,
}
impl ModuleCommands for SystemModules<'_> {
    fn execute_stream_as(&mut self, actor: &Account, request: StreamRequest<'_>) -> Result<StreamDispatch, String> {
        if !actor.same_execution_domain(self.user) { return Err("module session mismatch".into()); }
        self.root.validate_application(actor).map_err(|e| e.to_string())?;
        if super::fs_commands::handles(request.name) {
            if actor.application_domain().is_some() && request.name == "fsstat" { return Err("application domain cannot use administrative modules".into()); }
            return super::fs_commands::execute_to(self.root, actor, request.cwd, request.name, request.args, request.creation, request.stdout, request.stderr, request.worker).map(StreamDispatch::Handled);
        }
        if request.name == "fd" {
            if let super::fd_stream::Preparation::Ready(transfer) = self.files.prepare_transfer(actor, request.args, request.output_limit)? {
                return transfer.run(self.files, request.input, request.stdout, request.stderr, request.worker).map(StreamDispatch::Handled);
            }
        }
        Ok(StreamDispatch::Buffered { input: self.input_policy(request.name, request.args), output_limit: MAX_OUTPUT })
    }
    fn input_policy(&self, name: &str, args: &[String]) -> InputPolicy { system_input_policy(name, args) }
    fn runtime_parent(&self) -> RuntimeParent { self.tasks.runtime_parent() }
    fn task_runtime(&self) -> RuntimeBinding { RuntimeBinding::Available(self.tasks.runtime()) }
    fn bind_task(&mut self, context: crate::task_runtime::TaskContext) -> Result<(), String> {
        if context.identity().uid != self.user.session_uid() { return Err("runtime actor mismatch".into()); }
        self.tasks.bind_context(context).map_err(|e| e.to_string())
    }
    fn execute_as(&mut self, actor: &Account, request: Request<'_>) -> Result<Dispatch, String> {
        if !actor.same_execution_domain(self.user) {
            return Err("module session mismatch".into());
        }
        SystemModules {
            root: self.root,
            user: actor,
            tasks: self.tasks,
            logger: self.logger,
            files: self.files,
        }
        .execute(request)
    }

    fn task_finished(&mut self, id: crate::filesystem::TaskScopeId) -> Result<(), String> {
        self.files.finish_scope(id);
        Ok(())
    }
    fn script_finished(
        &mut self,
        name: &str,
        status: u8,
        steps: usize,
        mode: &super::runtime::ExecutionMode,
    ) -> Result<(), String> {
        self.logger
            .record(
                self.root,
                &self.user.name,
                &format!("script: {name}; status {status}; steps {steps}; mode {mode:?}"),
            )
            .map_err(|e| e.to_string())
    }
    fn execute(&mut self, request: Request<'_>) -> Result<Dispatch, String> {
        if self.user.application_domain().is_some() && !matches!(request.name,
            "fd" | "mv" | "cp" | "stat" | "find" | "du" | "wc" | "sleep" | "wait") {
            return Err("application domain cannot use administrative modules".into());
        }
        self.root.validate_application(self.user).map_err(|e| e.to_string())?;
        let Request {
            creation,
            name,
            args,
            stdin,
            cwd,
        } = request;
        let mut out = Vec::new();
        let mut status = 0;
        match name {
            "app" if args.first().is_some_and(|argument| argument == "run") => {
                let parent = match self.tasks.runtime_parent() { RuntimeParent::Session => None, RuntimeParent::Task(context) => Some(context) };
                return super::application::run_controlled(self.root, self.user, cwd, &args[1..], None, parent, self.tasks.runtime()).map(Dispatch::Handled);
            }
            "app" | "cache" => {
                return super::resources::execute(self.root, self.user, cwd, name, args)
                    .map(Dispatch::Handled)
            }
            "vfs" => {
                return super::vfs::execute(self.root, self.user, cwd, args).map(Dispatch::Handled)
            }
            "chmod" | "chgrp" | "getfacl" | "setfacl" | "groupadd" | "groupmem" | "groups" => {
                return super::access::execute(self.root, self.user, cwd, name, args)
                    .map(Dispatch::Handled)
            }
            "owned" => {
                return super::owned::execute(self.root, self.user, cwd, args, creation)
                    .map(Dispatch::Handled)
            }
            "mv" | "cp" | "stat" | "find" | "du" | "fsstat" => {
                return super::fs_commands::execute(
                    self.root, self.user, cwd, name, args, creation,
                )
                .map(Dispatch::Handled);
            }
            "fd" => {
                return self
                    .files
                    .execute_with_options(self.root, self.user, cwd, args, stdin, creation)
                    .map(Dispatch::Handled)
            }
            "wc" => {
                let (mode, paths) = super::count::options(args);
                let mut bytes = Vec::new();
                let input_use = if paths.is_empty() {
                    if stdin.len() > MAX_OUTPUT {
                        return Err("module input exceeds 64 KiB".into());
                    }
                    bytes.extend_from_slice(stdin);
                    InputUse::Consumed(stdin.len())
                } else {
                    for path in paths {
                        let path = cwd.resolve(path).map_err(|e| e.to_string())?;
                        crate::permissions::check(
                            self.user,
                            &path,
                            crate::permissions::Access::Read,
                        )
                        .map_err(|e| e.to_string())?;
                        let data = self
                            .root
                            .read_file_as(self.user, &path.to_string(), MAX_OUTPUT as u64)
                            .map_err(|e| e.to_string())?;
                        if data.len() > MAX_OUTPUT.saturating_sub(bytes.len()) {
                            return Err("module input exceeds 64 KiB".into());
                        }
                        bytes.extend_from_slice(&data);
                    }
                    InputUse::Untouched
                };
                let mut counter = super::count::Counter::new(mode);
                counter.feed(&bytes)?;
                let count = counter.value();
                writeln!(out, "{count}").map_err(|e| e.to_string())?;
                return Ok(Dispatch::Handled(CommandOutput {
                    status: 0,
                    stdout: out,
                    stderr: Vec::new(),
                    input_use,
                }));
            }
            "ps" => {
                if !args.is_empty() {
                    return Err("ps takes no arguments".into());
                }
                writeln!(out, "ID    STATE      COMMAND  QOS UID SESSION TASK PARENT").map_err(|e| e.to_string())?;
                for task in self.tasks.snapshot() {
                    writeln!(
                        out,
                        "{:<5} {:<10} {}  {} {} {} {} {:?}",
                        task.id,
                        task.state.to_string(),
                        task.command, task.context.qos, task.context.uid, task.context.session, task.context.id, task.context.parent
                    )
                    .map_err(|e| e.to_string())?;
                }
            }
            "sleep" => {
                let (seconds, background) = match args {
                    [seconds] => (seconds, false),
                    [seconds, mode] if mode == "bg" => (seconds, true),
                    _ => return Err("Usage: sleep <seconds> [bg]".into()),
                };
                let duration = tasks::parse_seconds(seconds).map_err(|e| e.to_string())?;
                if background {
                    if self.user.application_domain().is_some() {
                        return Err("applications use scoped sleep N &; detached timers are not granted".into());
                    }
                    let id = self
                        .tasks
                        .spawn_sleep_observed(self.root, self.user.session_uid(), duration)
                        .map_err(|e| e.to_string())?;
                    writeln!(out, "[{id}] started: sleep {seconds}").map_err(|e| e.to_string())?;
                } else {
                    let task = self.tasks.begin_observed(self.root, self.user.session_uid(), &format!("sleep {seconds}"))
                        .map_err(|e| e.to_string())?;
                    let id = task.id;
                    std::thread::sleep(duration);
                    task.finish(ExitStatus::Success);
                    writeln!(out, "[{id}] exited 0").map_err(|e| e.to_string())?;
                }
            }
            "wait" => {
                let [id] = args else {
                    return Err("Usage: wait <task-id>".into());
                };
                let id = id.parse().map_err(|_| "invalid task id")?;
                match self.tasks.wait(id).map_err(|e| e.to_string())? {
                    ExitStatus::Success => {
                        writeln!(out, "[{id}] exited 0").map_err(|e| e.to_string())?
                    }
                    ExitStatus::Failure(code) => {
                        status = u8::try_from(code).unwrap_or(1);
                        writeln!(out, "[{id}] exited {code}").map_err(|e| e.to_string())?;
                    }
                }
            }
            "kill" => {
                let (signal,id) = match args {
                    [id] => (tasks::TerminateSignal::Term,id),
                    [signal,id] if signal == "-TERM" => (tasks::TerminateSignal::Term,id),
                    [signal,id] if signal == "-INT" => (tasks::TerminateSignal::Interrupt,id),
                    _ => return Err("Usage: kill [-TERM|-INT] TASK_ID; scoped jobs also support -STOP/-CONT with %ID".into()),
                };
                let id=id.parse::<tasks::TaskId>().ok().filter(|id|*id!=0).ok_or("invalid task id")?;
                let (label,exit)=match self.tasks.terminate(id,signal).map_err(|e|e.to_string())? {
                    tasks::TerminationOutcome::AlreadyExited(exit)=>("already exited",exit),
                    tasks::TerminationOutcome::Joined(exit)=>("joined",exit),
                };
                writeln!(out,"[{id}] {label}: {}",tasks::TaskState::Exited(exit)).map_err(|e|e.to_string())?;
            }
            "users" => {
                if !args.is_empty() {
                    return Err("users takes no arguments".into());
                }
                for user in users::load(self.root).map_err(|e| e.to_string())? {
                    writeln!(out, "{:<16} uid {:<6} {}", user.name, user.uid, user.home)
                        .map_err(|e| e.to_string())?;
                    if out.len() > MAX_OUTPUT {
                        return Err("module output exceeds 64 KiB".into());
                    }
                }
            }
            "log" => {
                if !self.user.is_admin() {
                    return Err(format!(
                        "Permission denied: cannot read {}.",
                        logging::LOG_PATH
                    ));
                }
                let count = match args {
                    [] => logging::DEFAULT_TAIL,
                    [count] => count
                        .parse::<usize>()
                        .ok()
                        .filter(|n| (1..=1000).contains(n))
                        .ok_or("Usage: log [1-1000]")?,
                    _ => return Err("Usage: log [1-1000]".into()),
                };
                for entry in self
                    .logger
                    .tail(self.root, count)
                    .map_err(|e| e.to_string())?
                {
                    writeln!(out, "{entry}").map_err(|e| e.to_string())?;
                    if out.len() > MAX_OUTPUT {
                        return Err("module output exceeds 64 KiB".into());
                    }
                }
            }
            _ => return Ok(Dispatch::Unsupported),
        }
        if out.len() > MAX_OUTPUT {
            return Err("module output exceeds 64 KiB".into());
        }
        Ok(Dispatch::Handled(CommandOutput {
            status,
            stdout: out,
            stderr: Vec::new(),
            input_use: InputUse::Untouched,
        }))
    }
}
