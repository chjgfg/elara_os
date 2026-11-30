//! Script entry point; filesystem and other system modules are used through their interfaces.
mod access;
mod application;
mod vfs;
mod resources;
pub mod arithmetic;
pub mod common;
pub mod contract;
pub mod control;
mod count;
mod expansion;
pub mod fd;
mod fd_stream;
mod fs_commands;
mod globbing;
pub mod interactive;
pub mod jobs;
mod job_output;
pub mod lexer;
pub mod modules;
mod owned;
mod output_mux;
pub mod parser;
pub mod prompt;
pub mod editor;
pub mod data_io;
pub mod heredoc;
pub mod pattern;
pub mod pipe;
pub mod runtime;
pub mod shared;
pub mod streaming;
use crate::filesystem::DataRoot;
use crate::permissions::{self, Access};
use crate::users::Account;
pub use runtime::Context;
use std::format;

pub(super) enum PreparedIdentity { Inherit, Executed(Account) }

pub(super) struct Prepared {
    pub identity: PreparedIdentity,
    pub ast: parser::List,
    pub parameters: Vec<String>,
    pub check: bool,
    pub explicit_parameters: bool,
}

/// Parse and authorize the complete child script before executing it. The runtime
/// reuses its engine for nested calls; this entrypoint is only for API callers.
pub fn run_with_modules(
    root: &DataRoot,
    user: &Account,
    context: &mut Context,
    args: &[String],
    modules: &mut dyn modules::ModuleCommands,
) -> Result<runtime::Report, lexer::Error> {
    let prepared = prepare(root, user, context, args)?;
    if prepared.check {
        return Ok(runtime::Report {
            completion: runtime::Completion::Finished,
            pipelines: Vec::new(),
            status: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            steps: 0,
            mode: runtime::ExecutionMode::InProcessBuffered {
                byte_limit: runtime::MAX_OUTPUT,
            },
        });
    }
    Ok(runtime::execute(
        &prepared.ast,
        root,
        user,
        context,
        &prepared.parameters,
        modules,
    ))
}

pub(super) fn prepare(
    root: &DataRoot,
    user: &Account,
    context: &Context,
    args: &[String],
) -> Result<Prepared, lexer::Error> {
    if args.len() > 1024 || args.iter().map(String::len).sum::<usize>() > lexer::MAX_BYTES {
        return Err(lexer::Error::new(0, "script argument limit exceeded"));
    }
    let (args, common_profile) = match args {
        [flag, profile, rest @ ..] if flag == "--profile" && profile == "common-v1" => (rest, true),
        [flag, ..] if flag == "--profile" => return Err(lexer::Error::new(0, "unsupported shell profile; use common-v1")),
        _ => (args, false),
    };
    let (source, parameters, check, explicit_parameters) = match args {
        [option, source, rest @ ..] if option == "-c" => {
            let mut parameters = rest.to_vec();
            if parameters.is_empty() {
                parameters.push("sh".into());
            }
            (source.clone(), parameters, false, !rest.is_empty())
        }
        [option, path, rest @ ..] if option == "-n" => (
            read(root, user, context, path)?,
            parameters(path, rest),
            true,
            !rest.is_empty(),
        ),
        [path, rest @ ..] if !path.starts_with('-') => (
            read(root, user, context, path)?,
            parameters(path, rest),
            false,
            !rest.is_empty(),
        ),
        _ => {
            return Err(lexer::Error::new(
                0,
                "Usage: sh [--profile common-v1] [-n] <script> [args...] | sh [--profile common-v1] -c <text> [name [args...]]",
            ))
        }
    };
    Ok(Prepared {
        identity: PreparedIdentity::Inherit,
        ast: if common_profile { common::parse(&source).map_err(|error| lexer::Error::new(0, error.to_string()))? } else { parser::parse(&source)? },
        parameters,
        check,
        explicit_parameters,
    })
}
/// Explicit virtual execution: unlike sh/source, require a managed x-authorized
/// image. Parse the captured bytes, never reopen the pathname after authorization.
pub(super) fn prepare_executable(
    root: &DataRoot, user: &Account, context: &Context, args: &[String],
) -> Result<Prepared, lexer::Error> {
    if args.len() > 1024 || args.iter().map(String::len).sum::<usize>() > lexer::MAX_BYTES {
        return Err(lexer::Error::new(0, "script argument limit exceeded"));
    }
    let [path, rest @ ..] = args else {
        return Err(lexer::Error::new(0, "Usage: exec <managed-file> [args...] (virtual scripts only)"));
    };
    if path.starts_with('-') {
        return Err(lexer::Error::new(0, "exec does not accept options or host programs"));
    }
    let resolved = context.cwd.resolve(path).map_err(|e| lexer::Error::new(0, e.to_string()))?;
    let image = root.load_executable_as(user, &resolved.to_string(), lexer::MAX_BYTES as u64)
        .map_err(|e| lexer::Error::new(0, e.to_string()))?;
    let source = std::str::from_utf8(image.bytes())
        .map_err(|e| lexer::Error::new(0, format!("executable must be UTF-8: {e}")))?;
    Ok(Prepared {
        ast: parser::parse(source)?, parameters: parameters(path, rest),
        identity: PreparedIdentity::Executed(image.execution_account(root, user).map_err(|e| lexer::Error::new(0, e.to_string()))?),
        check: false, explicit_parameters: true,
    })
}

fn parameters(path: &str, args: &[String]) -> Vec<String> {
    let mut parameters = Vec::new();
    parameters.push(path.into());
    parameters.extend_from_slice(args);
    parameters
}
fn read(
    root: &DataRoot,
    user: &Account,
    context: &Context,
    path: &str,
) -> Result<String, lexer::Error> {
    let path = context
        .cwd
        .resolve(path)
        .map_err(|e| lexer::Error::new(0, e.to_string()))?;
    permissions::check(user, &path, Access::Read)
        .map_err(|e| lexer::Error::new(0, e.to_string()))?;
    let bytes = root
        .read_file_as(user, &path.to_string(), lexer::MAX_BYTES as u64)
        .map_err(|e| lexer::Error::new(0, e.to_string()))?;
    if bytes.len() > lexer::MAX_BYTES {
        return Err(lexer::Error::new(0, "script exceeds 64 KiB"));
    }
    String::from_utf8(bytes).map_err(|e| lexer::Error::new(0, format!("script must be UTF-8: {e}")))
}
