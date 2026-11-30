//! Here-documents are collected by the lexer, before their data can become commands.
use super::lexer::{Error, IncompleteKind, Kind, Op, Part, Quote, Token, Word};
use std::matches;

fn word(text: &str, quoted: bool) -> Result<Word, Error> {
    if quoted {
        return Ok(Word {
            parts: std::vec![Part {
                quote: Quote::Single,
                text: text.into()
            }],
        });
    }
    let mut parts: Vec<Part> = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let (quote, c) = if c == '\\' {
            match chars.peek() {
                Some('\n') => {
                    chars.next();
                    continue;
                }
                Some('$' | '\\' | '`') => (Quote::Literal, chars.next().expect("peeked")),
                _ => (Quote::Double, c),
            }
        } else if c == '`' {
            return Err(Error::new(
                0,
                "backtick substitution is not supported; use $(...)",
            ));
        } else {
            (Quote::Double, c)
        };
        if let Some(last) = parts.last_mut().filter(|p| p.quote == quote) {
            last.text.push(c);
        } else {
            parts.push(Part {
                quote,
                text: c.to_string(),
            });
        }
    }
    Ok(Word { parts })
}

/// Return the first byte after all bodies belonging to the current command line.
pub(super) fn collect(
    tokens: &mut [Token],
    scanned: &mut usize,
    source: &str,
    mut at: usize,
) -> Result<usize, Error> {
    let mut i = *scanned;
    while i < tokens.len() {
        let strip = match tokens[i].kind {
            Kind::Operator(Op::Here) => false,
            Kind::Operator(Op::HereStrip) => true,
            _ => {
                i += 1;
                continue;
            }
        };
        let Some(Token {
            kind: Kind::Word(delimiter),
            ..
        }) = tokens.get(i + 1)
        else {
            return Err(Error::new(
                tokens[i].byte,
                "here-document delimiter expected",
            ));
        };
        let quoted = delimiter.parts.iter().any(|p| p.quote != Quote::Bare);
        let delimiter: String = delimiter.parts.iter().map(|p| p.text.as_str()).collect();
        if delimiter.contains('\n') {
            return Err(Error::new(
                tokens[i].byte,
                "here-document delimiter must occupy one line",
            ));
        }
        if delimiter.contains("$(") || delimiter.contains("${") {
            return Err(Error::new(
                tokens[i].byte,
                "literal here-document delimiter required",
            ));
        }
        let (body, end) = read_body(source, at, &delimiter, strip, tokens[i].byte)?;
        at = end;
        tokens[i + 1].kind = Kind::HereDocument(word(&body, quoted)?);
        i += 2;
    }
    *scanned = tokens.len();
    Ok(at)
}

pub(super) fn pending(tokens: &[Token], scanned: usize) -> bool {
    tokens[scanned..]
        .iter()
        .any(|t| matches!(t.kind, Kind::Operator(Op::Here | Op::HereStrip)))
}

/// Shared scanner for expansion boundaries: body quotes and parentheses are data.
pub(super) fn delimiter(source: &str, start: usize) -> Result<(String, bool, usize), Error> {
    let mut at = start + 2;
    let strip = source[at..].starts_with('-');
    if strip {
        at += 1;
    }
    while source[at..].starts_with([' ', '\t']) {
        at += 1;
    }
    let mut text = String::new();
    let mut quote = None;
    let mut any = false;
    let mut chars = source[at..].char_indices().peekable();
    let mut end = at;
    while let Some((offset, c)) = chars.next() {
        if quote.is_none() && (c.is_whitespace() || ";|&<>(){}".contains(c)) {
            break;
        }
        any = true;
        end = at + offset + c.len_utf8();
        if c == '\\' && quote != Some('\'') {
            let Some((offset, next)) = chars.next() else {
                return Err(Error::incomplete(
                    start,
                    IncompleteKind::HereDocument,
                    "unclosed here-document delimiter",
                ));
            };
            if next != '\n' {
                text.push(next);
            }
            end = at + offset + next.len_utf8();
        } else if quote == Some(c) {
            quote = None;
        } else if quote.is_none() && ['\'', '"'].contains(&c) {
            quote = Some(c);
        } else {
            text.push(c);
        }
    }
    if !any || quote.is_some() {
        return Err(Error::incomplete(
            start,
            IncompleteKind::HereDocument,
            "here-document delimiter expected",
        ));
    }
    if source[end..].starts_with('(') && text.ends_with('$') {
        return Err(Error::new(
            start,
            "literal here-document delimiter required",
        ));
    }
    Ok((text, strip, end))
}
pub(super) fn read_body(
    source: &str,
    mut at: usize,
    delimiter: &str,
    strip: bool,
    byte: usize,
) -> Result<(String, usize), Error> {
    let mut body = String::new();
    loop {
        if at >= source.len() {
            return Err(Error::incomplete(
                byte,
                IncompleteKind::HereDocument,
                "unclosed here-document",
            ));
        }
        let end = source[at..].find('\n').map_or(source.len(), |n| at + n);
        let line = &source[at..end];
        let line = if strip {
            line.trim_start_matches('\t')
        } else {
            line
        };
        at = (end + usize::from(end < source.len())).min(source.len());
        if line == delimiter {
            return Ok((body, at));
        }
        body.push_str(line);
        if end < source.len() {
            body.push('\n');
        }
    }
}
