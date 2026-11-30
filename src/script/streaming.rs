//! Concurrent bounded pipelines for stream-capable builtins. Explicit fallback for interpreter/module operations.
use super::control::{Interrupt, Worker};
use super::data_io::Input as DataInput;
use super::lexer::{Op, Quote};
use super::parser::Pipeline;
use super::pipe;
use crate::filesystem::{DataRoot, FileMode, OpenFile};
use crate::permissions::{self, Access};
use crate::users::Account;
use crate::virtual_path::VirtualPath;
use std::io::{self, Read, Write};
use std::sync::Mutex;
use std::{format, matches, vec};

pub const MAX_WORKERS: usize = 16;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkClass {
    Foreground,
    Utility,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BufferedReason {
    InterpreterCommand,
    ComplexExpansion,
    ExpansionPreflight,
    AtomicOutputRedirect,
    StageQuota,
    WorkerQuota,
    WorkerPoolPoisoned,
    ModuleIsolation,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Strategy {
    Streaming {
        chunk_bytes: usize,
        queued_chunks: usize,
        workers: usize,
    },
    Buffered {
        reason: BufferedReason,
        byte_limit: usize,
    },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StageOutcome {
    Exited(u8),
    Panicked,
    NotStarted,
}
#[derive(Clone, Debug)]
pub enum QueueSnapshot {
    Known(pipe::Stats),
    Unavailable(String),
}
#[derive(Clone, Debug)]
pub struct Trace {
    pub strategy: Strategy,
    pub stage_statuses: Vec<StageOutcome>,
    pub queues: Vec<QueueSnapshot>,
    pub inherited_input_consumed: usize,
}
pub enum Plan {
    Streaming,
    Buffered(BufferedReason),
}
#[derive(Clone, Copy)]
pub enum Builtin {
    Echo,
    Printf,
    Cat,
    Wc,
    Pwd,
    Whoami,
    Status(u8),
}
pub struct Stage {
    pub builtin: Builtin,
    pub args: Vec<String>,
    pub cwd: VirtualPath,
    pub input_file: Option<String>,
}
pub struct Output {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub statuses: Vec<StageOutcome>,
    pub queues: Vec<QueueSnapshot>,
    pub consumed: usize,
    pub steps: usize,
    pub nested: Vec<Trace>,
}
pub enum Completion {
    Complete(Output),
    Failed { error: io::Error, partial: Output },
}

pub fn builtin(name: &str) -> Option<Builtin> {
    match name {
        "echo" => Some(Builtin::Echo),
        "printf" => Some(Builtin::Printf),
        "cat" => Some(Builtin::Cat),
        "wc" => Some(Builtin::Wc),
        "pwd" => Some(Builtin::Pwd),
        "whoami" => Some(Builtin::Whoami),
        "true" | ":" => Some(Builtin::Status(0)),
        "false" => Some(Builtin::Status(1)),
        _ => None,
    }
}
pub fn plan(pipeline: &Pipeline) -> Plan {
    if pipeline.commands.len() > MAX_WORKERS {
        return Plan::Buffered(BufferedReason::StageQuota);
    }
    for command in &pipeline.commands {
        if command.group.is_some() || command.pipe_stderr {
            return Plan::Buffered(BufferedReason::InterpreterCommand);
        }
        if command.redirects.iter().any(|r| r.op != Op::Input) {
            return Plan::Buffered(BufferedReason::AtomicOutputRedirect);
        }
        if command
            .words
            .first()
            .and_then(|word| word.bare())
            .and_then(builtin)
            .is_none()
        {
            return Plan::Buffered(BufferedReason::InterpreterCommand);
        }
        for word in command
            .words
            .iter()
            .chain(command.redirects.iter().map(|r| &r.path))
        {
            if word.parts.iter().any(|part| {
                matches!(part.quote, Quote::Bare | Quote::Double)
                    && (part.text.contains("$(") || part.text.contains("${"))
            }) {
                return Plan::Buffered(BufferedReason::ComplexExpansion);
            }
        }
    }
    Plan::Streaming
}
struct Pool {
    used: usize,
    utility: usize,
}
static POOL: Mutex<Pool> = Mutex::new(Pool {
    used: 0,
    utility: 0,
});
pub struct Reservation {
    count: usize,
    class: WorkClass,
}
pub fn reserve(count: usize, class: WorkClass) -> Result<Reservation, BufferedReason> {
    let mut pool = POOL
        .lock()
        .map_err(|_| BufferedReason::WorkerPoolPoisoned)?;
    if count > MAX_WORKERS.saturating_sub(pool.used)
        || (class == WorkClass::Utility && count > 8usize.saturating_sub(pool.utility))
    {
        return Err(BufferedReason::WorkerQuota);
    }
    pool.used += count;
    if class == WorkClass::Utility {
        pool.utility += count;
    }
    Ok(Reservation { count, class })
}
impl Drop for Reservation {
    fn drop(&mut self) {
        if let Ok(mut pool) = POOL.lock() {
            pool.used -= self.count;
            if self.class == WorkClass::Utility {
                pool.utility -= self.count;
            }
        }
    }
}

fn display_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}
struct Source {
    kind: SourceKind,
    worker: Worker,
}
enum SourceKind {
    Shared(DataInput<'static>),
    File { file: OpenFile, remaining: u64 },
    Empty,
}
impl Source {
    fn file(
        root: &DataRoot,
        user: &Account,
        cwd: &VirtualPath,
        path: &str,
        worker: Worker,
    ) -> io::Result<Self> {
        worker.checkpoint()?;
        let path = cwd.resolve(path).map_err(display_error)?;
        permissions::check(user, &path, Access::Read).map_err(display_error)?;
        let file = root
            .open_file_as(user, &path.to_string(), FileMode::READ)
            .map_err(display_error)?;
        let remaining = file.info().map_err(display_error)?.length;
        Ok(Self {
            kind: SourceKind::File { file, remaining },
            worker,
        })
    }
}
impl Read for Source {
    fn read(&mut self, target: &mut [u8]) -> io::Result<usize> {
        self.worker.checkpoint()?;
        match &mut self.kind {
            SourceKind::Shared(input) => input.read(target),
            SourceKind::File { file, remaining } => {
                if *remaining == 0 || target.is_empty() {
                    return Ok(0);
                }
                let limit = target
                    .len()
                    .min(usize::try_from((*remaining).min(4096)).map_err(display_error)?);
                let bytes = file.read(limit).map_err(display_error)?;
                target[..bytes.len()].copy_from_slice(&bytes);
                *remaining -= bytes.len() as u64;
                Ok(bytes.len())
            }
            SourceKind::Empty => Ok(0),
        }
    }
}
fn copy(input: &mut impl Read, output: &mut (impl Write + ?Sized)) -> io::Result<()> {
    let mut bytes = [0; 4096];
    loop {
        let count = input.read(&mut bytes)?;
        if count == 0 {
            return Ok(());
        }
        output.write_all(&bytes[..count])?;
    }
}
enum Piece {
    Text(String),
    String,
    Integer,
}
pub(crate) fn format_to(args: &[String], output: &mut (impl Write + ?Sized)) -> io::Result<()> {
    let Some((pattern, values)) = args.split_first() else {
        return Err(io::Error::other("printf requires a format"));
    };
    let mut pieces = Vec::new();
    let mut literal = String::new();
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => literal.push(match chars.next() {
                Some('n') => '\n',
                Some('t') => '\t',
                Some('\\') => '\\',
                _ => return Err(io::Error::other("unsupported printf escape")),
            }),
            '%' => match chars.next() {
                Some('%') => literal.push('%'),
                Some(c @ ('s' | 'd')) => {
                    if !literal.is_empty() {
                        pieces.push(Piece::Text(std::mem::take(&mut literal)));
                    }
                    pieces.push(if c == 's' {
                        Piece::String
                    } else {
                        Piece::Integer
                    });
                }
                _ => return Err(io::Error::other("printf supports only %s, %d and %%")),
            },
            _ => literal.push(c),
        }
    }
    if !literal.is_empty() {
        pieces.push(Piece::Text(literal));
    }
    let consumes = pieces.iter().any(|piece| !matches!(piece, Piece::Text(_)));
    if !consumes && !values.is_empty() {
        return Err(io::Error::other("printf has unused arguments"));
    }
    let mut at = 0;
    loop {
        for piece in &pieces {
            match piece {
                Piece::Text(text) => output.write_all(text.as_bytes())?,
                Piece::String => {
                    output.write_all(values.get(at).map_or("", String::as_str).as_bytes())?;
                    at += 1;
                }
                Piece::Integer => {
                    let value = values
                        .get(at)
                        .map_or("0", String::as_str)
                        .parse::<i64>()
                        .map_err(|_| io::Error::other("printf %d requires an integer"))?;
                    output.write_all(value.to_string().as_bytes())?;
                    at += 1;
                }
            }
        }
        if at >= values.len() || !consumes {
            return Ok(());
        }
    }
}
fn run(
    stage: &Stage,
    root: &DataRoot,
    user: &Account,
    mut input: Source,
    writer: &mut dyn Write,
    worker: &Worker,
) -> io::Result<u8> {
    worker.checkpoint()?;
    let (wc_mode, wc_paths) = super::count::options(&stage.args);
    let consumes = matches!(stage.builtin, Builtin::Cat) && stage.args.is_empty()
        || matches!(stage.builtin, Builtin::Wc) && wc_paths.is_empty();
    if !consumes {
        input = Source {
            kind: SourceKind::Empty,
            worker: worker.clone(),
        };
    }
    match stage.builtin {
        Builtin::Echo => {
            let (newline, args) = if stage.args.first().is_some_and(|arg| arg == "-n") {
                (false, &stage.args[1..])
            } else {
                (true, stage.args.as_slice())
            };
            for (at, arg) in args.iter().enumerate() {
                if at != 0 {
                    writer.write_all(b" ")?;
                }
                writer.write_all(arg.as_bytes())?;
            }
            if newline {
                writer.write_all(b"\n")?;
            }
        }
        Builtin::Printf => format_to(&stage.args, writer)?,
        Builtin::Cat => {
            if stage.args.is_empty() {
                copy(&mut input, writer)?;
            } else {
                for path in &stage.args {
                    let mut file = Source::file(root, user, &stage.cwd, path, worker.clone())?;
                    copy(&mut file, writer)?;
                }
            }
        }
        Builtin::Wc => {
            let mut counter = super::count::Counter::new(wc_mode);
            let mut consume = |source: &mut Source| -> io::Result<()> {
                let mut bytes = [0; 4096];
                loop {
                    let n = source.read(&mut bytes)?;
                    if n == 0 {
                        break;
                    }
                    counter.feed(&bytes[..n]).map_err(display_error)?;
                }
                Ok(())
            };
            if wc_paths.is_empty() {
                consume(&mut input)?;
            } else {
                for path in wc_paths {
                    let mut file = Source::file(root, user, &stage.cwd, path, worker.clone())?;
                    consume(&mut file)?;
                }
            }
            writer.write_all(format!("{}\n", counter.value()).as_bytes())?;
        }
        Builtin::Pwd | Builtin::Whoami => {
            if !stage.args.is_empty() {
                return Err(io::Error::other("pwd/whoami take no arguments"));
            }
            let value = if matches!(stage.builtin, Builtin::Pwd) {
                stage.cwd.to_string()
            } else {
                user.name.clone()
            };
            writer.write_all(format!("{value}\n").as_bytes())?;
        }
        Builtin::Status(status) => {
            if !stage.args.is_empty() {
                return Err(io::Error::other("true/false/: take no arguments"));
            }
            return Ok(status);
        }
    }
    Ok(0)
}
pub(crate) struct StageResult {
    pub status: u8,
    pub stderr: Vec<u8>,
    pub steps: usize,
    pub nested: Vec<Trace>,
}
pub(crate) type StageTask<'a> =
    Box<dyn FnOnce(DataInput<'static>, &mut dyn Write, &mut dyn Write, Worker) -> StageResult + Send + 'a>;
pub(crate) enum Preparation<'a> {
    Ready(Vec<StageTask<'a>>),
    Buffered(BufferedReason),
}
pub(crate) enum Attempt {
    Executed(Completion),
    Buffered(BufferedReason),
}

fn error(error: io::Error) -> StageResult {
    match error.kind() {
        io::ErrorKind::BrokenPipe => StageResult {
            status: 141,
            stderr: Vec::new(),
            steps: 0,
            nested: Vec::new(),
        },
        io::ErrorKind::ConnectionAborted => StageResult {
            status: 130,
            stderr: Vec::new(),
            steps: 0,
            nested: Vec::new(),
        },
        _ => StageResult {
            status: 1,
            stderr: format!("Error: {error}\n").into_bytes(),
            steps: 0,
            nested: Vec::new(),
        },
    }
}

pub fn execute(
    stages: Vec<Stage>,
    root: &DataRoot,
    user: &Account,
    stdin: &[u8],
    worker: Option<&Worker>,
    output_limit: usize,
    reservation: Reservation,
) -> io::Result<Completion> {
    if stdin.len() > 65536 || output_limit > 65536 {
        return Err(io::Error::other("invalid streaming capture budget"));
    }
    struct Capture {
        bytes: Vec<u8>,
        limit: usize,
    }
    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() > self.limit.saturating_sub(self.bytes.len()) {
                return Err(io::Error::other("64 KiB output limit exceeded"));
            }
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut sink = Capture {
        bytes: Vec::new(),
        limit: output_limit,
    };
    let mut completion = execute_io(
        stages,
        root,
        user,
        DataInput::bytes(stdin.to_vec()),
        worker,
        &mut sink,
        reservation,
    )?;
    match &mut completion {
        Completion::Complete(output)
        | Completion::Failed {
            partial: output, ..
        } => output.stdout = sink.bytes,
    }
    Ok(completion)
}

/// Stream the final data to the caller; status and queues remain bounded reports.
pub fn execute_io(
    stages: Vec<Stage>,
    root: &DataRoot,
    user: &Account,
    stdin: DataInput<'static>,
    worker: Option<&Worker>,
    sink: &mut dyn Write,
    reservation: Reservation,
) -> io::Result<Completion> {
    let capture = super::data_io::Output::capture(65536);
    let mut errors = capture.clone();
    let mut result = execute_io_to(stages, root, user, stdin, worker, sink, &mut errors, reservation)?;
    match &mut result {
        Completion::Complete(output) | Completion::Failed { partial: output, .. } => output.stderr = capture.take(),
    }
    Ok(result)
}

// Keep both caller capabilities explicit, matching the interpreter sink entry.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_io_to(
    stages: Vec<Stage>, root: &DataRoot, user: &Account, stdin: DataInput<'static>,
    worker: Option<&Worker>, sink: &mut dyn Write, errors: &mut dyn Write, reservation: Reservation,
) -> io::Result<Completion> {
    if stages.is_empty() || stages.len() > MAX_WORKERS || stages.len() != reservation.count {
        return Err(io::Error::other("invalid streaming stage count"));
    }
    for stage in &stages {
        if stage.args.len() > 1024 || stage.args.iter().map(String::len).sum::<usize>() > 65536 {
            return Err(io::Error::other("streaming argument budget exceeded"));
        }
    }
    let count = stages.len();
    let attempt = execute_tasks(count, stdin, worker, sink, errors, reservation, |_| {
        let tasks: Vec<StageTask<'_>> = stages
            .into_iter()
            .map(|stage| {
                Box::new(move |input, writer: &mut dyn Write, _: &mut dyn Write, worker: Worker| {
                    let input = match &stage.input_file {
                        Some(path) => {
                            drop(input);
                            Source::file(root, user, &stage.cwd, path, worker.clone())
                        }
                        None => Ok(Source {
                            kind: SourceKind::Shared(input),
                            worker: worker.clone(),
                        }),
                    };
                    match input.and_then(|input| run(&stage, root, user, input, writer, &worker)) {
                        Ok(status) => StageResult {
                            status,
                            stderr: Vec::new(),
                            steps: 0,
                            nested: Vec::new(),
                        },
                        Err(e) => error(e),
                    }
                }) as StageTask<'_>
            })
            .collect();
        Ok(Preparation::Ready(tasks))
    })?;
    match attempt {
        Attempt::Executed(completion) => Ok(completion),
        Attempt::Buffered(_) => Err(io::Error::other(
            "primitive preparation unexpectedly declined",
        )),
    }
}

/// Prepare all capabilities before any stage starts. Once started, failure never replays.
pub(crate) fn execute_tasks<'a>(
    count: usize,
    stdin: DataInput<'static>,
    worker: Option<&Worker>,
    sink: &mut dyn Write,
    errors: &mut dyn Write,
    reservation: Reservation,
    prepare: impl FnOnce(&[Worker]) -> io::Result<Preparation<'a>>,
) -> io::Result<Attempt> {
    if count == 0 || count > MAX_WORKERS || count != reservation.count {
        return Err(io::Error::other("invalid streaming stage count"));
    }
    let control = worker.map(Worker::control).unwrap_or_default();
    let interrupt = Interrupt::new();
    let root_worker = match worker {
        Some(worker) => worker.clone(),
        None => control.worker()?,
    }
    .with_interrupt(&interrupt);
    let workers: Vec<Worker> = (0..count)
        .map(|_| root_worker.fork())
        .collect::<io::Result<_>>()?;
    let tasks = match prepare(&workers)? {
        Preparation::Ready(tasks) if tasks.len() == count => tasks,
        Preparation::Ready(_) => return Err(io::Error::other("pipeline task count mismatch")),
        Preparation::Buffered(reason) => return Ok(Attempt::Buffered(reason)),
    };
    let config = pipe::Config::default();
    let before_input = stdin.consumed();
    let mut inputs: Vec<Option<DataInput<'static>>> = (0..count).map(|_| None).collect();
    let mut writers: Vec<Option<Box<dyn Write + Send>>> = Vec::new();
    let mut probes = Vec::new();
    inputs[0] = Some(stdin.clone());
    let (sender, consumer, output_probe) = super::output_mux::bounded();
    for index in 0..count {
        if index + 1 < count {
            let (reader, writer, probe) = pipe::bounded(config, workers[index + 1].clone(), workers[index].clone())?;
            inputs[index + 1] = Some(DataInput::reader(reader));
            writers.push(Some(Box::new(writer)));
            probes.push(probe);
        } else {
            writers.push(Some(Box::new(sender.writer(super::output_mux::Channel::Stdout, workers[index].clone()))));
        }
    }
    let (stdout, results, mut failure) = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        let mut failure = None;
        for (index, task) in tasks.into_iter().enumerate() {
            let (Some(input), Some(mut writer)) = (inputs[index].take(), writers[index].take())
            else {
                failure = Some(io::Error::other("pipeline endpoint missing"));
                interrupt.cancel();
                break;
            };
            let worker = workers[index].clone();
            let mut errors = sender.writer(super::output_mux::Channel::Stderr, worker.clone());
            let spawned = std::thread::Builder::new()
                .name("elara-pipe".into())
                .spawn_scoped(scope, move || {
                    let result = task(input, writer.as_mut(), &mut errors, worker);
                    match writer.flush().and_then(|()| errors.flush()) {
                        Ok(()) => result,
                        Err(e) if result.status == 0 => error(e),
                        Err(_) => result,
                    }
                });
            match spawned {
                Ok(handle) => handles.push((index, handle)),
                Err(error) => {
                    interrupt.cancel();
                    failure = Some(error);
                    break;
                }
            }
        }
        drop(workers);
        drop(inputs);
        drop(writers);
        drop(sender);
        let stdout = Vec::new();
        if failure.is_none() {
            loop {
                match consumer.receive(&root_worker) {
                    Ok(None) => break,
                    Ok(Some(event)) => {
                        let result = match event.channel {
                            super::output_mux::Channel::Stdout => sink.write_all(&event.bytes),
                            super::output_mux::Channel::Stderr => errors.write_all(&event.bytes),
                        };
                        if let Err(error) = result {
                            failure = Some(error);
                            interrupt.cancel();
                            break;
                        }
                    }
                    Err(error) => {
                        failure = Some(error);
                        interrupt.cancel();
                        break;
                    }
                }
            }
        }
        drop(consumer);
        let mut results = Vec::new();
        for (index, handle) in handles {
            match handle.join() {
                Ok(result) => results.push((index, Some(result))),
                Err(_) => {
                    interrupt.cancel();
                    failure.get_or_insert_with(|| io::Error::other("pipeline worker panicked"));
                    results.push((index, None));
                }
            }
        }
        (stdout, results, failure)
    });
    let mut statuses = vec![StageOutcome::NotStarted; count];
    let mut steps = 0;
    let mut nested = Vec::new();
    for (index, result) in results {
        match result {
            Some(result) => {
                steps += result.steps;
                nested.extend(result.nested);
                statuses[index] = StageOutcome::Exited(result.status);
                if failure.is_none() {
                    if let Err(error) = errors.write_all(&result.stderr) { failure = Some(error); }
                }
            }
            None => statuses[index] = StageOutcome::Panicked,
        }
    }
    let mut queues: Vec<_> = probes
        .into_iter()
        .map(|probe| match probe.stats() {
            Ok(stats) => QueueSnapshot::Known(stats),
            Err(error) => QueueSnapshot::Unavailable(error.to_string()),
        })
        .collect();
    queues.push(match output_probe.stats() {
        Ok(stats) => QueueSnapshot::Known(stats),
        Err(error) => QueueSnapshot::Unavailable(error.to_string()),
    });
    let output = Output {
        stdout,
        stderr: Vec::new(),
        statuses,
        queues,
        consumed: stdin.consumed().saturating_sub(before_input),
        steps,
        nested,
    };
    Ok(Attempt::Executed(match failure {
        Some(error) => Completion::Failed {
            error,
            partial: output,
        },
        None => Completion::Complete(output),
    }))
}
