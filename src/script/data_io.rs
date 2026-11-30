//! Cloneable output descriptions: descriptor copies share the destination and offset.
//! Captures remain bounded; data sinks do not materialize the stream.
use crate::filesystem::OpenFile;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::{format, matches};

#[derive(Clone)]
pub struct Output<'a>(Rc<RefCell<Destination<'a>>>, Rc<Cell<Failure>>);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Healthy,
    Capacity,
    Closed,
    Io(io::ErrorKind),
    RedirectedIo(io::ErrorKind),
}
enum Destination<'a> {
    Capture { bytes: Vec<u8>, limit: usize },
    File(OpenFile),
    Sink(&'a mut dyn Write),
    Closed,
}
impl<'a> Output<'a> {
    pub fn failure(&self) -> Failure {
        self.1.get()
    }
    pub fn remaining(&self) -> Option<usize> {
        match &*self.0.borrow() {
            Destination::Capture { bytes, limit } => Some(limit.saturating_sub(bytes.len())),
            _ => None,
        }
    }
    pub fn capture(limit: usize) -> Self {
        Self(
            Rc::new(RefCell::new(Destination::Capture {
                bytes: Vec::new(),
                limit,
            })),
            Rc::new(Cell::new(Failure::Healthy)),
        )
    }
    pub fn file(file: OpenFile) -> Self {
        Self(
            Rc::new(RefCell::new(Destination::File(file))),
            Rc::new(Cell::new(Failure::Healthy)),
        )
    }
    pub fn sink(writer: &'a mut dyn Write) -> Self {
        Self(
            Rc::new(RefCell::new(Destination::Sink(writer))),
            Rc::new(Cell::new(Failure::Healthy)),
        )
    }
    pub fn closed() -> Self {
        Self(
            Rc::new(RefCell::new(Destination::Closed)),
            Rc::new(Cell::new(Failure::Healthy)),
        )
    }
    pub fn take(&self) -> Vec<u8> {
        match &mut *self.0.borrow_mut() {
            Destination::Capture { bytes, .. } => std::mem::take(bytes),
            _ => Vec::new(),
        }
    }
    pub fn write_bytes(&self, bytes: &[u8]) -> Result<(), String> {
        let mut writer = self.clone();
        writer.write_all(bytes).map_err(|error| error.to_string())
    }
}

/// A shared input description, including logical consumption and bounded lookahead.
#[derive(Clone)]
pub struct Input<'a>(Arc<Mutex<Source<'a>>>);
struct Source<'a> {
    reader: Box<dyn Read + Send + 'a>,
    pending: VecDeque<u8>,
    eof: bool,
    consumed: usize,
}
impl Default for Input<'_> {
    fn default() -> Self {
        Self::bytes(Vec::new())
    }
}
impl<'a> Input<'a> {
    pub fn reader(reader: impl Read + Send + 'a) -> Self {
        Self(Arc::new(Mutex::new(Source {
            reader: Box::new(reader),
            pending: VecDeque::new(),
            eof: false,
            consumed: 0,
        })))
    }
    pub fn bytes(bytes: Vec<u8>) -> Self {
        Self::reader(io::Cursor::new(bytes))
    }
    pub fn file(file: OpenFile) -> Self {
        Self::reader(FileReader(file))
    }
    pub fn closed() -> Self {
        Self::reader(ClosedInput)
    }
    pub fn consumed(&self) -> usize {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .consumed
    }
    /// Compatibility boundary for modules that explicitly request a bounded slice.
    /// Prefetch never logically consumes bytes; failure keeps the lookahead intact.
    pub fn peek_bounded(&self, limit: usize) -> Result<Vec<u8>, String> {
        let mut state = self.0.lock().map_err(|_| "input description poisoned")?;
        while !state.eof && state.pending.len() <= limit {
            let mut bytes = [0; 4096];
            let room = bytes
                .len()
                .min(limit.saturating_add(1).saturating_sub(state.pending.len()));
            if room == 0 {
                break;
            }
            let n = state
                .reader
                .read(&mut bytes[..room])
                .map_err(|e| e.to_string())?;
            if n == 0 {
                state.eof = true;
                break;
            }
            state.pending.extend(&bytes[..n]);
        }
        if state.pending.len() > limit {
            return Err(
                "buffered module input exceeds 64 KiB; streaming capability required".into(),
            );
        }
        Ok(state.pending.iter().copied().collect())
    }
    pub fn consume(&self, count: usize) -> Result<(), String> {
        let mut state = self.0.lock().map_err(|_| "input description poisoned")?;
        if count > state.pending.len() {
            return Err("invalid buffered stdin consumption".into());
        }
        state.pending.drain(..count);
        state.consumed = state.consumed.saturating_add(count);
        Ok(())
    }
}
impl Read for Input<'_> {
    fn read(&mut self, target: &mut [u8]) -> io::Result<usize> {
        if target.is_empty() {
            return Ok(0);
        }
        let mut state = self
            .0
            .lock()
            .map_err(|_| io::Error::other("input description poisoned"))?;
        let n = if !state.pending.is_empty() {
            let n = target.len().min(state.pending.len());
            for byte in &mut target[..n] {
                *byte = state.pending.pop_front().expect("bounded");
            }
            n
        } else if state.eof {
            0
        } else {
            let n = state.reader.read(target)?;
            if n == 0 {
                state.eof = true;
            }
            n
        };
        state.consumed = state.consumed.saturating_add(n);
        Ok(n)
    }
}
struct FileReader(OpenFile);
impl Read for FileReader {
    fn read(&mut self, target: &mut [u8]) -> io::Result<usize> {
        let bytes = self
            .0
            .read(target.len().min(4096))
            .map_err(|e| io::Error::other(e.to_string()))?;
        target[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len())
    }
}
struct ClosedInput;
impl Read for ClosedInput {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("input descriptor is closed"))
    }
}
impl Write for Output<'_> {
    fn write(&mut self, source: &[u8]) -> io::Result<usize> {
        let result = match &mut *self.0.borrow_mut() {
            Destination::Capture { bytes, limit } => {
                if source.len() > limit.saturating_sub(bytes.len()) {
                    self.1.set(Failure::Capacity);
                    return Err(io::Error::other(format!(
                        "{} KiB output limit exceeded",
                        *limit / 1024
                    )));
                }
                bytes.extend_from_slice(source);
                Ok(source.len())
            }
            Destination::File(file) => match file.write(source) {
                Ok(count) => Ok(count),
                Err(error) => {
                    // A failed explicit redirection is a command failure. The
                    // caller's sink is still usable for subsequent commands.
                    self.1.set(Failure::RedirectedIo(io::ErrorKind::Other));
                    Err(io::Error::other(error.to_string()))
                }
            },
            Destination::Sink(sink) => sink.write(source),
            Destination::Closed => {
                self.1.set(Failure::Closed);
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "descriptor is closed",
                ))
            }
        };
        if (result
            .as_ref()
            .is_err_and(|error| error.kind() != io::ErrorKind::Interrupted)
            || matches!(result, Ok(0)) && !source.is_empty())
            && self.1.get() == Failure::Healthy
        {
            self.1.set(Failure::Io(match &result {
                Err(error) => error.kind(),
                _ => io::ErrorKind::WriteZero,
            }));
        }
        result
    }
    fn flush(&mut self) -> io::Result<()> {
        match &mut *self.0.borrow_mut() {
            Destination::Sink(sink) => sink.flush(),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{assert, assert_eq, vec};
    #[test]
    fn duplicate_binds_existing_destination_and_capture_never_grows_past_limit() {
        let mut stdout = Output::capture(8);
        let stderr = stdout.clone();
        stdout = Output::capture(8);
        stdout.write_bytes(b"out").unwrap();
        stderr.write_bytes(b"err").unwrap();
        assert_eq!(stdout.take(), b"out");
        assert_eq!(stderr.take(), b"err");
        assert!(stdout.write_bytes(&[0; 9]).is_err());
        assert!(stdout.take().is_empty());
    }
    #[test]
    fn external_sink_receives_large_data_without_capture_and_closed_fd_fails() {
        let mut bytes = Vec::new();
        {
            let sink = Output::sink(&mut bytes);
            sink.write_bytes(&vec![b'x'; 131072]).unwrap();
            assert!(sink.take().is_empty());
        }
        assert_eq!(bytes.len(), 131072);
        assert!(Output::closed().write_bytes(b"x").is_err());
    }
    #[test]
    fn failed_lookahead_keeps_bytes_and_shared_offset_without_replay() {
        let input = Input::bytes(b"abcdef".to_vec());
        assert!(input.peek_bounded(3).is_err());
        assert_eq!(input.consumed(), 0);
        assert_eq!(input.peek_bounded(6).unwrap(), b"abcdef");
        assert_eq!(input.peek_bounded(6).unwrap(), b"abcdef");
        input.consume(2).unwrap();
        let mut clone = input.clone();
        let mut bytes = Vec::new();
        clone.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"cdef");
        assert_eq!(input.consumed(), 6);
        assert!(input.peek_bounded(6).unwrap().is_empty());
    }
    #[test]
    fn lookahead_read_error_retains_already_fetched_bytes() {
        struct FailsOnce(u8);
        impl Read for FailsOnce {
            fn read(&mut self, target: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => {
                        target[0] = b'x';
                        Ok(1)
                    }
                    2 => Err(io::Error::other("injected read error")),
                    _ => Ok(0),
                }
            }
        }
        let input = Input::reader(FailsOnce(0));
        assert!(input.peek_bounded(10).is_err());
        assert_eq!(input.consumed(), 0);
        assert_eq!(input.peek_bounded(10).unwrap(), b"x");
        let mut byte = [0];
        input.clone().read_exact(&mut byte).unwrap();
        assert_eq!(byte, [b'x']);
        assert_eq!(input.consumed(), 1);
    }
}
