//! Interpreter stages use the same bounded executor as primitive stages.
use super::*;
use crate::script::modules::ModuleFork;
use crate::script::streaming::{
    self, Attempt, BufferedReason, Preparation, StageResult, StageTask,
};

struct PureModules;
impl ModuleCommands for PureModules {
    fn input_policy(&self, _: &str, _: &[String]) -> super::super::modules::InputPolicy {
        super::super::modules::InputPolicy::Unused
    }
    fn execute(&mut self, _: Request<'_>) -> Result<Dispatch, String> {
        // Only used after a complete conservative proof that no module call is reachable.
        Err("module operation is unavailable in a pure interpreter stage".into())
    }
}

fn pure_command(command: &Command, context: &Context, depth: usize) -> bool {
    if depth >= 32 {
        return false;
    }
    if command
        .words
        .iter()
        .chain(command.redirects.iter().map(|r| &r.path))
        .chain(command.redirects.iter().filter_map(|r| r.here.as_ref()))
        .any(|word| {
            word.parts
                .iter()
                .any(|p| p.quote != Quote::Single && p.text.contains("$("))
        })
    {
        return false;
    }
    if let Some(body) = &command.group {
        return pure_list(body, context, depth + 1);
    }
    let Some(word) = command.words.iter().find(|word| assignment(word).is_none()) else {
        return true;
    };
    let Some(name) = word.bare() else {
        return false;
    };
    if let Some(body) = context.functions.get(name) {
        return pure_list(body, context, depth + 1);
    }
    matches!(
        name,
        ":" | "true"
            | "false"
            | "echo"
            | "printf"
            | "pwd"
            | "id"
            | "whoami"
            | "status"
            | "cd"
            | "cat"
            | "wc"
            | "ls"
            | "umask"
            | "mkdir"
            | "touch"
            | "rm"
            | "rmdir"
            | "set"
            | "unset"
            | "local"
            | "export"
            | "test"
            | "["
            | "exit"
            | "return"
            | "break"
            | "continue"
    )
}
fn pure_list(list: &List, context: &Context, depth: usize) -> bool {
    if depth >= 32 {
        return false;
    }
    list.iter().all(|node| match node {
        Node::Chain { first, rest } => std::iter::once(first)
            .chain(rest.iter().map(|(_, p)| p))
            .all(|p| {
                p.commands
                    .iter()
                    .all(|c| pure_command(c, context, depth + 1))
            }),
        Node::If {
            branches,
            otherwise,
        } => {
            branches
                .iter()
                .all(|(a, b)| pure_list(a, context, depth + 1) && pure_list(b, context, depth + 1))
                && pure_list(otherwise, context, depth + 1)
        }
        // Loop/case word expansion can execute substitutions. With no clonable
        // module environment we conservatively decline rather than guess.
        Node::While {
            condition, body, ..
        } => pure_list(condition, context, depth + 1) && pure_list(body, context, depth + 1),
        Node::For { .. } | Node::Case { .. } | Node::Background { .. } | Node::Function { .. } => {
            false
        }
    })
}

impl Engine<'_, '_, '_> {
    pub(super) fn attempt_interpreter_stream(
        &mut self,
        pipeline: &Pipeline,
    ) -> Result<PipelineAttempt, String> {
        let count = pipeline.commands.len();
        if count > streaming::MAX_WORKERS {
            return Ok(PipelineAttempt::Buffered(BufferedReason::StageQuota));
        }
        let reservation = match streaming::reserve(count, self.work_class) {
            Ok(reservation) => reservation,
            Err(reason) => return Ok(PipelineAttempt::Buffered(reason)),
        };
        let root = self.root;
        let user = self.user.clone();
        let context = self.ctx.clone();
        let modules = &*self.modules;
        let worker = self.worker.clone();
        let budget = self.budget.clone();
        let jobs = self.jobs.clone();
        let current_job = self.current_job;
        let depth = self.depth;
        if depth >= 32 {
            return Err("call depth exceeds 32".into());
        }
        let work_class = self.work_class;
        let suppress_errexit = self.suppress_errexit;
        let mut sink = self.stdout.clone();
        let mut errors = self.stderr.clone();
        let attempt = streaming::execute_tasks(
            count,
            self.stdin.clone(),
            worker.as_ref(),
            &mut sink,
            &mut errors,
            reservation,
            |workers| {
                let mut tasks: Vec<StageTask<'_>> = Vec::new();
                for (index, command) in pipeline.commands.iter().enumerate() {
                    let modules = match modules
                        .fork(root, &user, workers[index].clone())
                        .map_err(std::io::Error::other)?
                    {
                        ModuleFork::Ready(modules) => modules,
                        ModuleFork::Unsupported if pure_command(command, &context, 0) => {
                            Box::new(PureModules)
                        }
                        ModuleFork::Unsupported => {
                            return Ok(Preparation::Buffered(BufferedReason::ModuleIsolation))
                        }
                    };
                    let command = command.clone();
                    let mut context = context.clone();
                    context.exit_trap = None;
                    let user = user.clone();
                    let budget = budget.clone();
                    let jobs = jobs.clone();
                    tasks.push(Box::new(move |input, writer, errors, worker| {
                        let mut modules = modules;
                        let mut engine = Engine {
                            root,
                            user,
                            ctx: &mut context,
                            modules: modules.as_mut(),
                            worker: Some(worker),
                            work_class,
                            budget,
                            jobs,
                            current_job,
                            substitution_status: None,
                            abort_expansion: false,
                            suppress_errexit,
                            errexit_eligible: true,
                            reserved_prefix_bytes: 0,
                            reserved_prefix_names: BTreeMap::new(),
                            depth: depth + 1,
                            stdin: input.clone(),
                            stdout: DataOutput::sink(writer),
                            stderr: DataOutput::sink(errors),
                            report: Report {
                                completion: Completion::Finished,
                                status: 0,
                                stdout: Vec::new(),
                                stderr: Vec::new(),
                                steps: 0,
                                mode: ExecutionMode::InProcessBuffered {
                                    byte_limit: MAX_OUTPUT,
                                },
                                pipelines: Vec::new(),
                            },
                        };
                        let result = engine.tick().and_then(|()| {
                            engine.command(
                                &command,
                                &input,
                                if index == 0 {
                                    InputOrigin::Inherited
                                } else {
                                    InputOrigin::Pipeline
                                },
                            )
                        });
                        let result = engine.finish_trap(result.map(|(flow, _)| flow));
                        let mut status = match result {
                            Ok(Flow::Next(code) | Flow::Exit(code) | Flow::Abort(code)) => code,
                            Ok(_) => {
                                let _ = engine.stderr.write_bytes(
                                    b"Error: invalid control flow across pipeline boundary\n",
                                );
                                2
                            }
                            Err(message) => {
                                // A closed downstream is reported as status 141.
                                // Do not publish a diagnostic that live stderr
                                // delivery can no longer retract afterwards.
                                if engine.stdout.failure() != super::super::data_io::Failure::Io(std::io::ErrorKind::BrokenPipe)
                                    && engine.stderr.failure() == super::super::data_io::Failure::Healthy {
                                    let _ = engine.stderr.write_bytes(format!("Error: {message}\n").as_bytes());
                                }
                                2
                            }
                        };
                        let mut stderr = engine.stderr.take();
                        if engine.stdout.failure()
                            == super::super::data_io::Failure::Io(std::io::ErrorKind::BrokenPipe)
                        {
                            status = 141;
                            stderr.clear();
                        }
                        StageResult {
                            status,
                            stderr,
                            steps: engine.report.steps,
                            nested: engine.report.pipelines,
                        }
                    }));
                }
                Ok(Preparation::Ready(tasks))
            },
        )
        .map_err(|error| error.to_string())?;
        match attempt {
            Attempt::Buffered(reason) => Ok(PipelineAttempt::Buffered(reason)),
            Attempt::Executed(completion) => self.finish_stream(pipeline, completion),
        }
    }
}
