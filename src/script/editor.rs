//! Session-local line editing. The terminal adapter never reads authentication input.
use super::interactive::PromptInput;
use super::lexer::MAX_BYTES;
use crate::filesystem::{DataRoot, EntryKind};
use crate::users::Account;
use crate::virtual_path::VirtualPath;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal;
use std::collections::VecDeque;
use std::io::{self, Write};
use std::{format, matches, write};
use unicode_width::UnicodeWidthChar;

pub const HISTORY_ENTRIES: usize = 128;
pub const HISTORY_BYTES: usize = 64 * 1024;
const COMPLETIONS: usize = 128;
const COMMANDS: &[&str] = &[
    "echo", "printf", "cat", "wc", "pwd", "cd", "whoami", "ls", "mkdir", "touch", "rm", "rmdir",
    "export", "test", "exit", "true", "false", "ps", "runtime", "sleep", "wait", "users", "log",
    "fd", "mv", "cp", "stat", "find", "du", "fsstat", "owned", "vfs", "app", "cache", "umask",
    "chmod", "chgrp", "getfacl", "setfacl", "groups", "id", "sh", "exec", "source", "su", "passwd",
    "useradd", "clear", "help", "info", "local", "unset", "set", "trap", "jobs", "fg", "bg",
    "kill",
];

#[derive(Default)]
pub struct Editor {
    history: VecDeque<String>,
    history_bytes: usize,
    functions: Vec<String>,
}
#[derive(Default)]
struct Line {
    text: String,
    cursor: usize,
    selected: Option<usize>,
    draft: String,
}
impl Line {
    fn insert(&mut self, text: &str) -> bool {
        if text.len() > MAX_BYTES.saturating_sub(self.text.len())
            || text.chars().any(|c| c.is_control() && c != '\n')
        {
            return false;
        }
        self.text.insert_str(self.cursor, text);
        self.cursor += text.len();
        true
    }
    fn left(&mut self) {
        self.cursor = self.text[..self.cursor]
            .char_indices()
            .next_back()
            .map_or(0, |(i, _)| i);
    }
    fn right(&mut self) {
        self.cursor += self.text[self.cursor..]
            .chars()
            .next()
            .map_or(0, char::len_utf8);
    }
    fn backspace(&mut self) {
        let end = self.cursor;
        self.left();
        self.text.drain(self.cursor..end);
    }
    fn delete(&mut self) {
        let start = self.cursor;
        self.right();
        self.text.drain(start..self.cursor);
        self.cursor = start;
    }
    fn history(&mut self, history: &VecDeque<String>, up: bool) {
        if history.is_empty() {
            return;
        }
        self.selected = if up {
            match self.selected {
                None => {
                    self.draft.clone_from(&self.text);
                    Some(history.len() - 1)
                }
                Some(i) => Some(i.saturating_sub(1)),
            }
        } else {
            match self.selected {
                Some(i) if i + 1 < history.len() => Some(i + 1),
                Some(_) => None,
                None => return,
            }
        };
        self.text
            .clone_from(self.selected.map_or(&self.draft, |i| &history[i]));
        self.cursor = self.text.len();
    }
    // A horizontal viewport prevents terminal wrapping even for a 64 KiB line.
    fn view(&self, columns: usize) -> (String, usize) {
        let columns = columns.max(1);
        let mut start = self.cursor;
        let mut before = 0;
        for (i, c) in self.text[..self.cursor].char_indices().rev() {
            let width = width(c);
            if before + width >= columns {
                break;
            }
            before += width;
            start = i;
        }
        let mut used = 0;
        let visible = self.text[start..]
            .chars()
            .take_while(|&c| {
                used += width(c);
                used <= columns
            })
            .map(|c| if c == '\n' { '↵' } else { c })
            .collect();
        (visible, before)
    }
}
fn width(c: char) -> usize {
    if c == '\n' {
        1
    } else {
        c.width().unwrap_or(0)
    }
}

impl Editor {
    pub fn set_functions<'a>(&mut self, names: impl Iterator<Item = &'a str>) {
        self.functions = names
            .take(super::runtime::MAX_FUNCTIONS)
            .map(str::to_owned)
            .collect();
    }
    /// Memory only; leading-space and credential/assignment submissions opt out.
    pub fn remember(&mut self, source: &str) {
        if source.is_empty()
            || source.starts_with(char::is_whitespace)
            || source.len() > HISTORY_BYTES
            || source.contains('=')
            || source
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .any(|word| {
                    matches!(
                        word.to_ascii_lowercase().as_str(),
                        "passwd"
                            | "su"
                            | "useradd"
                            | "password"
                            | "secret"
                            | "token"
                            | "credential"
                    )
                })
            || self.history.back().is_some_and(|last| last == source)
        {
            return;
        }
        while self.history.len() >= HISTORY_ENTRIES
            || self.history_bytes + source.len() > HISTORY_BYTES
        {
            if let Some(old) = self.history.pop_front() {
                self.history_bytes -= old.len();
            }
        }
        self.history_bytes += source.len();
        self.history.push_back(source.into());
    }
    pub fn clear(&mut self) {
        self.history.clear();
        self.history_bytes = 0;
        self.functions.clear();
    }
    pub fn read_program<W: Write>(
        &self,
        output: &mut W,
        prompt: &str,
        root: &DataRoot,
        user: &Account,
        cwd: &VirtualPath,
    ) -> io::Result<super::prompt::Input> {
        // One raw-mode lifetime for the complete submission, including continuation
        // parsing. Control keys cannot become host-console signals between lines.
        let guard = RawMode::enter()?;
        let result = super::prompt::read_using(|continuation| {
            self.read_line(
                output,
                if continuation { "> " } else { prompt },
                root,
                user,
                cwd,
            )
        });
        guard.restore()?;
        result
    }
    pub fn read_line<W: Write>(
        &self,
        output: &mut W,
        prompt: &str,
        root: &DataRoot,
        user: &Account,
        cwd: &VirtualPath,
    ) -> io::Result<PromptInput> {
        // RAII restores the caller's console mode on Enter, EOF, Ctrl-C and I/O errors.
        #[cfg(windows)]
        if !crossterm::ansi_support::supports_ansi() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "terminal requires ANSI support",
            ));
        }
        let guard = RawMode::enter()?;
        let mut line = Line::default();
        let mut columns = usize::from(terminal::size()?.0).max(4);
        draw(output, prompt, &line, columns)?;
        let mut dirty = false;
        let result = (|| loop {
            if dirty && !event::poll(std::time::Duration::ZERO)? {
                draw(output, prompt, &line, columns)?;
                dirty = false;
            }
            let key = match event::read()? {
                Event::Key(key) if key.kind != KeyEventKind::Release => key,
                Event::Paste(text) => {
                    dirty |= line.insert(&text.replace("\r\n", "\n"));
                    continue;
                }
                Event::Resize(width, _) => {
                    columns = usize::from(width).max(4);
                    dirty = true;
                    continue;
                }
                _ => continue,
            };
            dirty = true;
            if key.modifiers.contains(KeyModifiers::CONTROL) {
                match key.code {
                    KeyCode::Char('c') => {
                        draw(output, prompt, &line, columns)?;
                        return Ok(PromptInput::Cancelled);
                    }
                    KeyCode::Char('d' | 'z') if line.text.is_empty() => {
                        return Ok(PromptInput::End)
                    }
                    KeyCode::Char('d') => line.delete(),
                    KeyCode::Char('a') => line.cursor = 0,
                    KeyCode::Char('e') => line.cursor = line.text.len(),
                    KeyCode::Char('u') => {
                        line.text.drain(..line.cursor);
                        line.cursor = 0;
                    }
                    KeyCode::Char('k') => {
                        line.text.truncate(line.cursor);
                    }
                    _ => {}
                }
                continue;
            }
            match key.code {
                KeyCode::Enter => {
                    draw(output, prompt, &line, columns)?;
                    return Ok(PromptInput::Program(line.text));
                }
                KeyCode::Left => line.left(),
                KeyCode::Right => line.right(),
                KeyCode::Home => line.cursor = 0,
                KeyCode::End => line.cursor = line.text.len(),
                KeyCode::Backspace => line.backspace(),
                KeyCode::Delete => line.delete(),
                KeyCode::Up => line.history(&self.history, true),
                KeyCode::Down => line.history(&self.history, false),
                KeyCode::Tab => {
                    let candidates = complete(&mut line, root, user, cwd, &self.functions);
                    if candidates.len() > 1 {
                        for candidate in candidates {
                            write!(output, "\r\n{candidate}")?;
                        }
                        write!(output, "\r\n")?;
                    }
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::ALT) => {
                    line.insert(&c.to_string());
                }
                _ => {}
            }
        })();
        // Explicit restoration reports errors; Drop covers all earlier error exits.
        guard.restore()?;
        write!(output, "\r\n")?;
        output.flush()?;
        result
    }
}
struct RawMode {
    changed: bool,
}
impl RawMode {
    fn enter() -> io::Result<Self> {
        let changed = !terminal::is_raw_mode_enabled()?;
        if changed {
            terminal::enable_raw_mode()?;
        }
        Ok(Self { changed })
    }
    fn restore(mut self) -> io::Result<()> {
        if self.changed {
            terminal::disable_raw_mode()?;
            self.changed = false;
        }
        Ok(())
    }
}
impl Drop for RawMode {
    fn drop(&mut self) {
        if self.changed {
            let _ = terminal::disable_raw_mode();
        }
    }
}
fn draw<W: Write>(output: &mut W, prompt: &str, line: &Line, columns: usize) -> io::Result<()> {
    // Keep an exceptionally long virtual cwd from consuming the whole viewport.
    let mut available = columns / 2;
    let mut prompt: String = prompt
        .chars()
        .rev()
        .take_while(|&c| {
            if width(c) > available {
                return false;
            }
            available -= width(c);
            true
        })
        .collect();
    prompt = prompt.chars().rev().collect();
    let prompt_width = prompt.chars().map(width).sum::<usize>();
    let (visible, cursor) = line.view(columns.saturating_sub(prompt_width + 1));
    write!(
        output,
        "\r\x1b[2K{prompt}{visible}\x1b[{}G",
        prompt_width + cursor + 1
    )?;
    output.flush()
}
fn completion_token(prefix: &str) -> Option<(usize, String)> {
    let (mut start, mut value, mut quote, mut escaped) = (0, String::new(), None, false);
    for (index, c) in prefix.char_indices() {
        if escaped {
            value.push(c);
            escaped = false;
            continue;
        }
        if c == '\\' && quote != Some('\'') {
            escaped = true;
            continue;
        }
        if Some(c) == quote {
            quote = None;
            continue;
        }
        if quote.is_none() && (c == '\'' || c == '"') {
            quote = Some(c);
            continue;
        }
        if quote != Some('\'') && (c == '$' || c == '`') {
            return None;
        }
        if quote.is_none() && (c.is_whitespace() || ";|&(){}<>".contains(c)) {
            value.clear();
            start = index + c.len_utf8();
        } else {
            value.push(c);
        }
    }
    if escaped {
        return None;
    }
    Some((start, value))
}
fn escape_completion(value: &str) -> String {
    let mut result = String::new();
    for c in value.chars() {
        if !c.is_alphanumeric() && !"/_-.".contains(c) {
            result.push('\\');
        }
        result.push(c);
    }
    result
}
fn complete(
    line: &mut Line,
    root: &DataRoot,
    user: &Account,
    cwd: &VirtualPath,
    functions: &[String],
) -> Vec<String> {
    if line.text[line.cursor..]
        .chars()
        .next()
        .is_some_and(|c| !c.is_whitespace() && !";|&(){}<>".contains(c))
    {
        return Vec::new();
    }
    let prefix = &line.text[..line.cursor];
    let Some((start, token)) = completion_token(prefix) else {
        return Vec::new();
    };
    let command_position = prefix[..start]
        .trim_end()
        .chars()
        .next_back()
        .is_none_or(|c| ";|&({".contains(c));
    let mut candidates: Vec<String> = Vec::new();
    let (mut bytes, mut truncated) = (0, false);
    let mut add = |candidate: String| {
        if candidates.len() >= COMPLETIONS || candidate.len() > 8192usize.saturating_sub(bytes) {
            truncated = true;
        } else {
            bytes += candidate.len();
            candidates.push(candidate);
        }
    };
    if command_position && !token.contains('/') {
        for candidate in COMMANDS
            .iter()
            .copied()
            .chain(functions.iter().map(String::as_str))
            .filter(|c| c.starts_with(&token))
        {
            add(format!("{} ", escape_completion(candidate)));
        }
    }
    let (directory, name) = token
        .rsplit_once('/')
        .map_or(("", token.as_str()), |(dir, name)| (dir, name));
    let path = cwd.resolve(if directory.is_empty() {
        if token.starts_with('/') {
            "/"
        } else {
            "."
        }
    } else {
        directory
    });
    if let Ok(path) = path {
        if let Ok(entries) = root.list_as(user, &path.to_string()) {
            for entry in entries {
                let Some(entry_name) = entry.name.to_str() else {
                    continue;
                };
                if !entry_name.starts_with(name) || entry_name.chars().any(char::is_control) {
                    continue;
                }
                let base = if token.contains('/') {
                    format!("{directory}/")
                } else {
                    String::new()
                };
                let suffix = if matches!(entry.kind, EntryKind::Directory) {
                    "/"
                } else {
                    " "
                };
                let candidate = format!(
                    "{}{suffix}",
                    escape_completion(&format!("{base}{entry_name}"))
                );
                add(candidate);
            }
        }
    }
    candidates.sort();
    candidates.dedup();
    // An omitted candidate may disagree with every retained prefix.
    if truncated {
        return candidates;
    }
    let Some(first) = candidates.first() else {
        return candidates;
    };
    let mut common: String = first
        .chars()
        .enumerate()
        .take_while(|(i, c)| {
            candidates
                .iter()
                .all(|candidate| candidate.chars().nth(*i) == Some(*c))
        })
        .map(|(_, c)| c)
        .collect();
    // Never leave a dangling escape when two differently escaped names diverge.
    if common.chars().rev().take_while(|c| *c == '\\').count() % 2 == 1 {
        common.pop();
    }
    if common.len() >= escape_completion(&token).len()
        && common.len() <= MAX_BYTES.saturating_sub(line.text.len() - (line.cursor - start))
    {
        line.text.replace_range(start..line.cursor, &common);
        line.cursor = start + common.len();
    }
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{assert, assert_eq};
    #[test]
    fn unicode_movement_insertion_and_deletion_preserve_boundaries() {
        let mut line = Line::default();
        assert!(line.insert("a中🙂b"));
        line.left();
        line.backspace();
        assert_eq!(line.text, "a中b");
        line.left();
        line.delete();
        line.insert("文");
        assert_eq!(line.text, "a文b");
        assert_eq!(line.view(5), ("a文b".into(), 3));
    }
    #[test]
    fn history_restores_draft_and_has_two_independent_quotas() {
        let mut editor = Editor::default();
        editor.remember("echo first");
        editor.remember("echo second");
        let mut line = Line::default();
        line.insert("draft");
        line.history(&editor.history, true);
        assert_eq!(line.text, "echo second");
        line.history(&editor.history, true);
        assert_eq!(line.text, "echo first");
        line.history(&editor.history, false);
        line.history(&editor.history, false);
        assert_eq!(line.text, "draft");
        for i in 0..200 {
            editor.remember(&format!("echo {i}"));
        }
        assert_eq!(editor.history.len(), HISTORY_ENTRIES);
        editor.remember(&"x".repeat(HISTORY_BYTES));
        assert_eq!(editor.history.len(), 1);
        assert_eq!(editor.history_bytes, HISTORY_BYTES);
    }
    #[test]
    fn secrets_opt_out_duplicates_and_identity_clear_do_not_persist() {
        let mut editor = Editor::default();
        for source in [
            "passwd root",
            "su root",
            "X=hidden",
            " echo private",
            "echo token secret",
        ] {
            editor.remember(source);
        }
        assert!(editor.history.is_empty());
        editor.remember("echo visible");
        editor.remember("echo visible");
        assert_eq!(editor.history.len(), 1);
        editor.clear();
        assert_eq!(editor.history_bytes, 0);
        assert!(editor.history.is_empty());
    }
    #[test]
    fn line_capacity_control_characters_and_viewport_are_bounded() {
        let mut line = Line::default();
        assert!(!line.insert("\x1b[2J"));
        assert!(line.insert(&"中".repeat(MAX_BYTES / 3)));
        assert!(!line.insert("xx"));
        let (view, cursor) = line.view(16);
        assert!(view.chars().map(width).sum::<usize>() <= 16 && cursor < 16);
        assert!(line.text.is_char_boundary(line.cursor));
    }
    #[test]
    fn completion_truncation_does_not_invent_a_common_prefix() {
        let path = crate::test_support::fresh_path("editor-truncated");
        crate::initialization::prepare(&path).unwrap();
        let root = DataRoot::open(&path).unwrap();
        crate::users::ensure_passwd(&root).unwrap();
        let accounts = crate::users::load(&root).unwrap();
        let user = crate::users::lookup(&accounts, "root").unwrap();
        for n in 0..COMPLETIONS {
            std::fs::write(path.join(format!("tmp/aa{n:03}")), b"").unwrap();
        }
        std::fs::write(path.join("tmp/az"), b"").unwrap();
        let mut line = Line::default();
        line.insert("cat /tmp/a");
        assert_eq!(
            complete(&mut line, &root, user, &VirtualPath::root(), &[]).len(),
            COMPLETIONS
        );
        assert_eq!(
            line.text, "cat /tmp/a",
            "omitted candidates must prevent automatic expansion"
        );
    }
    #[test]
    fn completion_uses_only_authorized_virtual_paths_and_safe_word_suffixes() {
        let path = crate::test_support::fresh_path("editor");
        crate::initialization::prepare(&path).unwrap();
        let root = DataRoot::open(&path).unwrap();
        crate::users::ensure_passwd(&root).unwrap();
        let accounts = crate::users::load(&root).unwrap();
        let user = crate::users::lookup(&accounts, "root").unwrap();
        std::fs::write(path.join("tmp/completion-file"), b"ok").unwrap();
        std::fs::create_dir(path.join("tmp/completion-dir")).unwrap();
        let cwd = VirtualPath::root();
        let mut line = Line::default();
        line.insert("whoa");
        complete(&mut line, &root, user, &cwd, &[]);
        assert_eq!(line.text, "whoami ");
        let mut line = Line::default();
        line.insert("cat /tmp/completion-f");
        complete(&mut line, &root, user, &cwd, &[]);
        assert_eq!(line.text, "cat /tmp/completion-file ");
        let mut line = Line::default();
        line.insert("cd /tmp/completion-d");
        complete(&mut line, &root, user, &cwd, &[]);
        assert_eq!(line.text, "cd /tmp/completion-dir/");
        let mut line = Line::default();
        line.insert("cat /tmp/completion-");
        complete(&mut line, &root, user, &cwd, &[]);
        assert_eq!(line.text, "cat /tmp/completion-");
        let mut line = Line::default();
        line.insert("cat /../");
        complete(&mut line, &root, user, &cwd, &[]);
        assert_eq!(line.text, "cat /../");
        let mut line = Line::default();
        line.insert("cat\u{2003}/tmp/completion-f");
        complete(&mut line, &root, user, &cwd, &[]);
        assert_eq!(line.text, "cat\u{2003}/tmp/completion-file ");
        std::fs::write(path.join("tmp/name with $dollar"), b"ok").unwrap();
        let mut line = Line::default();
        line.insert("cat /tmp/name");
        complete(&mut line, &root, user, &cwd, &[]);
        assert_eq!(super::super::parser::parse(&line.text).unwrap().len(), 1);
        assert_eq!(line.text, r"cat /tmp/name\ with\ \$dollar ");
        let mut line = Line::default();
        line.insert("cat '/tmp/name w");
        complete(&mut line, &root, user, &cwd, &[]);
        assert_eq!(line.text, r"cat /tmp/name\ with\ \$dollar ");
        let mut line = Line::default();
        line.insert("true | my_f");
        complete(&mut line, &root, user, &cwd, &["my_function".into()]);
        assert_eq!(line.text, "true | my_function ");
        let mut line = Line::default();
        line.insert("cat /tmp/completion-");
        assert_eq!(complete(&mut line, &root, user, &cwd, &[]).len(), 2);
    }
}
