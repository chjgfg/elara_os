//! Shared, allocation-free grammar for the common and Ring3-native profiles.
#![forbid(unsafe_code)]

pub const COMMON: &str = "elara-shell/common-v1";
pub const NATIVE: &str = "elara-shell/ring3-v1";
pub const MAX_BYTES: usize = 511;
pub const MAX_STAGES: usize = 3;
pub const MAX_ARGS: usize = 16;
const MAX_TOKENS: usize = 48;
const ABSENT: u16 = u16::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Common,
    Ring3,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Error {
    Syntax = 1,
    Incomplete = 2,
    Unsupported = 3,
    Limit = 4,
    Encoding = 5,
}
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Syntax => "invalid common shell syntax",
            Self::Incomplete => "incomplete common shell input",
            Self::Unsupported => "unsupported by the selected shell profile",
            Self::Limit => "common shell resource limit exceeded",
            Self::Encoding => "common shell input must be UTF-8 without control bytes",
        })
    }
}
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Word {
    pub start: u16,
    pub len: u16,
}
impl Word {
    pub const NONE: Self = Self {
        start: ABSENT,
        len: 0,
    };
    pub fn present(self) -> bool {
        self.start != ABSENT
    }
}
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Command {
    pub args: [Word; MAX_ARGS],
    pub argc: u8,
    pub append: u8,
    pub input: Word,
    pub output: Word,
}
impl Command {
    const EMPTY: Self = Self {
        args: [Word::NONE; MAX_ARGS],
        argc: 0,
        append: 0,
        input: Word::NONE,
        output: Word::NONE,
    };
}
#[derive(Clone, Debug)]
#[repr(C)]
pub struct Program {
    pub arena: [u8; MAX_BYTES + 1],
    pub commands: [Command; MAX_STAGES],
    pub count: u8,
    pub background: u8,
}
impl Program {
    fn raw_word(&self, word: Word) -> Option<&[u8]> {
        if !word.present() {
            return None;
        }
        self.arena
            .get(word.start as usize..word.start as usize + word.len as usize)
    }
    pub fn word(&self, word: Word) -> Option<&str> {
        core::str::from_utf8(self.raw_word(word)?).ok()
    }
    fn put(&mut self, at: &mut usize, byte: u8) -> Result<(), Error> {
        *self.arena.get_mut(*at).ok_or(Error::Limit)? = byte;
        *at += 1;
        Ok(())
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Word,
    Pipe,
    Input,
    Output,
    Append,
    Background,
}
#[derive(Clone, Copy)]
struct Token {
    kind: Kind,
    word: Word,
}
const EMPTY_TOKEN: Token = Token {
    kind: Kind::Word,
    word: Word::NONE,
};

/// Complete parsing precedes any capability open, process start or command effect.
pub fn parse(source: &[u8], profile: Profile) -> Result<Program, Error> {
    if source.len() > MAX_BYTES {
        return Err(Error::Limit);
    }
    if !valid_utf8(source)
        || source.iter().any(|b| {
            *b < 32 && *b != b'\t' && !(profile == Profile::Ring3 && *b == b'\n') || *b == 127
        })
    {
        return Err(Error::Encoding);
    }
    let mut program = Program {
        arena: [0; MAX_BYTES + 1],
        commands: [Command::EMPTY; MAX_STAGES],
        count: 0,
        background: 0,
    };
    let mut tokens = [EMPTY_TOKEN; MAX_TOKENS];
    let (mut at, mut used, mut count) = (0, 0, 0);
    while at < source.len() {
        if source[at] == b' ' || source[at] == b'\t' || source[at] == b'\n' {
            at += 1;
            continue;
        }
        if source[at] == b'#' {
            while at < source.len() && source[at] != b'\n' {
                at += 1;
            }
            continue;
        }
        if source[at] == 92 && source.get(at + 1) == Some(&b'\n') {
            at += 2;
            continue;
        }
        let kind = match source[at] {
            b'|' => Kind::Pipe,
            b'<' => Kind::Input,
            b'>' => Kind::Output,
            b'&' => Kind::Background,
            _ => Kind::Word,
        };
        let mut token = Token {
            kind,
            word: Word::NONE,
        };
        if kind != Kind::Word {
            at += 1;
            if kind == Kind::Output && source.get(at) == Some(&b'>') {
                token.kind = Kind::Append;
                at += 1;
            }
            if source
                .get(at)
                .is_some_and(|b| *b == b'&' || *b == b'|' || *b == b'<' || *b == b'>')
            {
                return Err(Error::Unsupported);
            }
            if kind == Kind::Background && profile == Profile::Common {
                return Err(Error::Unsupported);
            }
        } else {
            let start = used;
            let mut quote = 0;
            let mut quoted = false;
            while at < source.len() {
                let byte = source[at];
                if quote == 0
                    && (byte == b' '
                        || byte == b'\t'
                        || byte == b'\n'
                        || byte == b'|'
                        || byte == b'<'
                        || byte == b'>'
                        || byte == b'&')
                {
                    break;
                }
                at += 1;
                if quote != 39 && byte == 92 {
                    let next = *source.get(at).ok_or(Error::Incomplete)?;
                    if next == b'\n' {
                        at += 1;
                        continue;
                    }
                    if quote == b'"' && next != b'"' && next != 92 && next != b'$' && next != b'`' {
                        program.put(&mut used, 92)?;
                    }
                    program.put(&mut used, next)?;
                    at += 1;
                    quoted = true;
                    continue;
                }
                if quote != 0 {
                    if byte == quote {
                        quote = 0;
                        continue;
                    }
                    if quote == b'"' && (byte == b'$' || byte == b'`') {
                        return Err(Error::Unsupported);
                    }
                    program.put(&mut used, byte)?;
                } else if byte == 39 || byte == b'"' {
                    quote = byte;
                    quoted = true;
                } else {
                    if b";$`(){}*?[]~".contains(&byte) {
                        return Err(Error::Unsupported);
                    }
                    program.put(&mut used, byte)?;
                }
            }
            if quote != 0 {
                return Err(Error::Incomplete);
            }
            if !quoted
                && used > start
                && program.arena[start..used].iter().all(u8::is_ascii_digit)
                && source.get(at).is_some_and(|b| *b == b'<' || *b == b'>')
            {
                return Err(Error::Unsupported);
            }
            token.word = Word {
                start: start as u16,
                len: (used - start) as u16,
            };
            program.put(&mut used, 0)?;
        }
        *tokens.get_mut(count).ok_or(Error::Limit)? = token;
        count += 1;
    }
    if count == 0 {
        return Ok(program);
    }
    let (mut stage, mut token) = (0, 0);
    while token < count {
        let current = tokens[token];
        let command = &mut program.commands[stage];
        match current.kind {
            Kind::Word => {
                let slot = command
                    .args
                    .get_mut(command.argc as usize)
                    .ok_or(Error::Limit)?;
                *slot = current.word;
                command.argc += 1;
            }
            Kind::Pipe => {
                if command.argc == 0 {
                    return Err(Error::Syntax);
                }
                if stage + 1 == MAX_STAGES {
                    return Err(Error::Limit);
                }
                stage += 1;
            }
            Kind::Background => {
                if token + 1 != count || command.argc == 0 {
                    return Err(Error::Syntax);
                }
                program.background = 1;
            }
            Kind::Input | Kind::Output | Kind::Append => {
                token += 1;
                let path = tokens
                    .get(token)
                    .filter(|_| token < count)
                    .ok_or(Error::Incomplete)?;
                if path.kind != Kind::Word {
                    return Err(Error::Syntax);
                }
                if current.kind == Kind::Input {
                    if command.output.present() {
                        return Err(Error::Unsupported);
                    }
                    if command.input.present() {
                        return Err(Error::Unsupported);
                    }
                    command.input = path.word;
                } else {
                    if command.output.present() {
                        return Err(Error::Unsupported);
                    }
                    command.output = path.word;
                    command.append = u8::from(current.kind == Kind::Append);
                }
            }
        }
        token += 1;
    }
    if program.commands[stage].argc == 0 {
        return Err(Error::Incomplete);
    }
    program.count = (stage + 1) as u8;
    if profile == Profile::Common {
        for command in &program.commands[..program.count as usize] {
            let name = program.raw_word(command.args[0]).ok_or(Error::Encoding)?;
            let valid = match name {
                b"echo" => true,
                b"cat" => command.argc <= 2,
                b"cd" => command.argc == 2,
                b"pwd" | b"true" | b"false" | b"status" => command.argc == 1,
                b"exit" => {
                    command.argc == 1
                        || command.argc == 2
                            && program.raw_word(command.args[1]).is_some_and(|s| {
                                !s.is_empty()
                                    && s.iter()
                                        .try_fold(0u8, |n, byte| {
                                            if !byte.is_ascii_digit() {
                                                return None;
                                            }
                                            n.checked_mul(10)?.checked_add(byte - b'0')
                                        })
                                        .is_some()
                            })
                }
                _ => false,
            };
            if !valid {
                return Err(Error::Unsupported);
            }
        }
    }
    Ok(program)
}

// Scalar validation keeps the freestanding parser small without unsafe string
// construction. The host word() API still returns only checked UTF-8 slices.
fn valid_utf8(mut bytes: &[u8]) -> bool {
    while let Some((&first, rest)) = bytes.split_first() {
        if first < 128 {
            bytes = rest;
            continue;
        }
        let (count, low, high) = match first {
            0xc2..=0xdf => (1, 0x80, 0xbf),
            0xe0 => (2, 0xa0, 0xbf),
            0xe1..=0xec | 0xee..=0xef => (2, 0x80, 0xbf),
            0xed => (2, 0x80, 0x9f),
            0xf0 => (3, 0x90, 0xbf),
            0xf1..=0xf3 => (3, 0x80, 0xbf),
            0xf4 => (3, 0x80, 0x8f),
            _ => return false,
        };
        let Some(tail) = rest.get(..count) else {
            return false;
        };
        if tail[0] < low || tail[0] > high || tail[1..].iter().any(|b| *b < 0x80 || *b > 0xbf) {
            return false;
        }
        bytes = &rest[count..];
    }
    true
}
#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::assert_eq;
    #[test]
    fn scalar_utf8_matches_standard_validation_at_all_short_boundaries() {
        for n in 0..=u16::MAX {
            let bytes = n.to_be_bytes();
            assert_eq!(
                valid_utf8(&bytes),
                core::str::from_utf8(&bytes).is_ok(),
                "{n:x}"
            );
        }
        for first in 0x80..=0xff {
            for second in 0..=0xff {
                for suffix in [&[0x80][..], &[0xbf], &[0x80, 0x80], &[0xbf, 0xbf]] {
                    let mut bytes = std::vec![first, second];
                    bytes.extend_from_slice(suffix);
                    assert_eq!(
                        valid_utf8(&bytes),
                        core::str::from_utf8(&bytes).is_ok(),
                        "{bytes:x?}"
                    );
                }
            }
        }
    }
    #[test]
    fn native_continuations_preserve_quotes_and_common_rejects_physical_newlines() {
        let source = b"echo 'a\nb' |\ncat";
        let p = parse(source, Profile::Ring3).unwrap();
        assert_eq!(p.word(p.commands[0].args[1]), Some("a\nb"));
        assert_eq!(p.count, 2);
        assert_eq!(parse(source, Profile::Common).unwrap_err(), Error::Encoding);
        let source = b"echo a\\\nb | # continued comment\ncat";
        let p = parse(source, Profile::Ring3).unwrap();
        assert_eq!(p.word(p.commands[0].args[1]), Some("ab"));
        assert_eq!(p.count, 2);
    }
}
