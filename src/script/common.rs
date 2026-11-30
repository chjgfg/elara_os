//! Convert the shared profile AST directly, without reparsing in the rich grammar.
use super::contract::{self, Error, Profile};
use super::lexer::{Op, Part, Quote, Word};
use super::parser::{Command, List, Node, Pipeline, Redirect};
use std::vec;

pub fn parse(source: &str) -> Result<List, Error> {
    // A stored single-line command may carry the EOL consumed by Ring3's UART
    // reader. No other trimming is allowed: a second physical line is rejected.
    let source = source
        .strip_suffix("\r\n")
        .or_else(|| source.strip_suffix('\n'))
        .unwrap_or(source);
    let program = contract::parse(source.as_bytes(), Profile::Common)?;
    let literal = |word: contract::Word| -> Result<Word, Error> {
        Ok(Word {
            parts: vec![Part {
                quote: Quote::Single,
                text: program.word(word).ok_or(Error::Encoding)?.into(),
            }],
        })
    };
    let mut commands = Vec::new();
    for command in &program.commands[..program.count as usize] {
        let mut words = Vec::new();
        for word in &command.args[..command.argc as usize] {
            words.push(literal(*word)?);
        }
        let mut redirects = Vec::new();
        if command.input.present() {
            redirects.push(Redirect {
                op: Op::Input,
                path: literal(command.input)?,
                fd: 0,
                here: None,
            });
        }
        if command.output.present() {
            redirects.push(Redirect {
                op: if command.append == 0 {
                    Op::Output
                } else {
                    Op::Append
                },
                path: literal(command.output)?,
                fd: 1,
                here: None,
            });
        }
        commands.push(Command {
            words,
            redirects,
            group: None,
            pipe_stderr: false,
        });
    }
    if commands.is_empty() {
        Ok(Vec::new())
    } else {
        Ok(vec![Node::Chain {
            first: Pipeline { commands },
            rest: Vec::new(),
        }])
    }
}
