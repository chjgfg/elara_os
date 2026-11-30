//! Complete prompt submissions, using the same grammar as scripts before any effects.
use super::interactive::{self, Line, PromptInput};
use super::lexer::{Error, ErrorKind, IncompleteKind, MAX_BYTES};
use std::io::{self, BufRead, Write};
use std::{format, matches, write};

pub const MAX_LINES: usize = 1024;

pub enum State {
    Complete(Line),
    Incomplete(Error),
    Invalid(Error),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recovery {
    NextProgram,
    EndSession,
}
pub enum Input {
    End,
    Cancelled,
    Ready { source: String, parsed: Line },
    Rejected { message: String, recovery: Recovery },
}

pub fn probe(source: &str) -> State {
    match interactive::prepare(source) {
        Ok(parsed) => State::Complete(parsed),
        Err(error) if matches!(error.kind, ErrorKind::Incomplete(_)) => {
            // A physical newline can continue a block or pipeline, but cannot repair
            // an unfinished redirect or function argument list. An escaped newline
            // explicitly requests another physical line even if removing it parses.
            if error.kind != ErrorKind::Incomplete(IncompleteKind::Escape)
                && source.len() < MAX_BYTES
            {
                let ended = format!("{source}\n");
                if let Err(ended_error) = interactive::prepare(&ended) {
                    if !matches!(ended_error.kind, ErrorKind::Incomplete(_)) {
                        return State::Invalid(ended_error);
                    }
                }
            }
            State::Incomplete(error)
        }
        Err(error) => State::Invalid(error),
    }
}
fn rejected(message: impl Into<String>, recovery: Recovery) -> Input {
    Input::Rejected {
        message: message.into(),
        recovery,
    }
}

pub fn read<R: BufRead, W: Write>(
    input: &mut R,
    output: &mut W,
    interactive: bool,
) -> io::Result<Input> {
    read_using(|continuation| {
        if interactive && continuation {
            write!(output, "> ")?;
            output.flush()?;
        }
        interactive::read_prompt(input)
    })
}

pub fn read_using<F>(mut next: F) -> io::Result<Input>
where
    F: FnMut(bool) -> io::Result<PromptInput>,
{
    let mut source = match next(false)? {
        PromptInput::End => return Ok(Input::End),
        PromptInput::Cancelled => return Ok(Input::Cancelled),
        PromptInput::Rejected(message) => return Ok(rejected(message, Recovery::NextProgram)),
        PromptInput::Program(source) => source,
    };
    let mut lines = 1;
    loop {
        let error = match probe(&source) {
            State::Complete(parsed) => return Ok(Input::Ready { source, parsed }),
            State::Invalid(error) => {
                let recovery = if error.kind == ErrorKind::Limit {
                    Recovery::EndSession
                } else {
                    Recovery::NextProgram
                };
                return Ok(rejected(error.to_string(), recovery));
            }
            State::Incomplete(error) => error,
        };
        if lines == MAX_LINES {
            return Ok(rejected(
                "prompt program exceeds 1024 lines; session closed",
                Recovery::EndSession,
            ));
        }
        let line = match next(true)? {
            PromptInput::Cancelled => return Ok(Input::Cancelled),
            // No further bytes remain: preserve status 2 and let ordinary EOF
            // perform the existing exit/trap/worker cleanup on the next read.
            PromptInput::End => {
                return Ok(rejected(
                    format!("unexpected end of input: {error}"),
                    Recovery::NextProgram,
                ))
            }
            PromptInput::Rejected(message) => {
                return Ok(rejected(
                    format!("{message}; incomplete program discarded, session closed"),
                    Recovery::EndSession,
                ))
            }
            PromptInput::Program(line) => line,
        };
        if source.len().saturating_add(1).saturating_add(line.len()) > MAX_BYTES {
            // There is no bounded proof where a damaged submission ends. Closing
            // avoids executing its remaining body as unrelated top-level commands.
            return Ok(rejected(
                "prompt program exceeds 64 KiB; session closed",
                Recovery::EndSession,
            ));
        }
        source.push('\n');
        source.push_str(&line);
        lines += 1;
    }
}
