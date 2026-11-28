//! Fixed-size, root-local totals. The ledger is not metered by itself.
//! Transfer results stay unchanged if observation fails; that failure is sticky
//! and explicit. Invalid/torn records are refused, never reset to zero.
use super::{CounterAccuracy, PayloadIo};
use cap_std::fs::{Dir, OpenOptions};
use ring::digest::{digest, SHA256};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::{Arc, Mutex};

pub const IO_CHANNEL_NAMES: [&str; 10] = [
    "host_payload",
    "block_image",
    "log_body",
    "log_journal",
    "log_metadata",
    "transaction",
    "catalog",
    "application_version",
    "lease",
    "root_grant",
];
const MAGIC: &[u8] = b"ELARA_DURABLE_IO_V1\n";
const SLOT: usize = MAGIC.len() + 8 + 10 * 8 * 8 + 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DurableIoSnapshot {
    pub sequence: u64,
    pub channels: [PayloadIo; 10],
    pub in_flight: [u64; 10],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DurableIoState {
    /// Synchronous application transfers since this ledger was first installed.
    /// Not device IO or an estimate of pre-installation history.
    Synchronized(DurableIoSnapshot),
    /// Includes live transfers or a process that died before finishing its
    /// durable ticket. No automatic clearing or claim of complete bytes.
    InFlight(DurableIoSnapshot),
    /// No zero fallback: original transfer still returned its original result.
    Unconfirmed(io::ErrorKind),
}

struct State {
    file: File,
    failed: Option<io::ErrorKind>,
}
pub(super) struct DurableIo(Mutex<State>);
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid durable IO ledger; preserved",
    )
}
fn encode(value: &DurableIoSnapshot) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    bytes.extend_from_slice(&value.sequence.to_le_bytes());
    for (p, pending) in value.channels.iter().zip(value.in_flight) {
        for n in [
            p.read_calls,
            p.write_calls,
            p.bytes_read,
            p.bytes_written,
            p.read_errors,
            p.write_errors,
            u64::from(p.accuracy == CounterAccuracy::Saturated),
            pending,
        ] {
            bytes.extend_from_slice(&n.to_le_bytes());
        }
    }
    bytes.extend_from_slice(digest(&SHA256, &bytes).as_ref());
    bytes
}
fn decode(bytes: &[u8]) -> io::Result<DurableIoSnapshot> {
    if bytes.len() != SLOT
        || !bytes.starts_with(MAGIC)
        || digest(&SHA256, &bytes[..SLOT - 32]).as_ref() != &bytes[SLOT - 32..]
    {
        return Err(invalid());
    }
    let mut words = bytes[MAGIC.len()..SLOT - 32].chunks_exact(8).map(|b| {
        let mut word = [0; 8];
        word.copy_from_slice(b);
        u64::from_le_bytes(word)
    });
    let mut result = DurableIoSnapshot {
        sequence: words.next().ok_or_else(invalid)?,
        channels: [PayloadIo::default(); 10],
        in_flight: [0; 10],
    };
    for (p, pending) in result.channels.iter_mut().zip(&mut result.in_flight) {
        p.read_calls = words.next().ok_or_else(invalid)?;
        p.write_calls = words.next().ok_or_else(invalid)?;
        p.bytes_read = words.next().ok_or_else(invalid)?;
        p.bytes_written = words.next().ok_or_else(invalid)?;
        p.read_errors = words.next().ok_or_else(invalid)?;
        p.write_errors = words.next().ok_or_else(invalid)?;
        p.accuracy = match words.next() {
            Some(0) => CounterAccuracy::Exact,
            Some(1) => CounterAccuracy::Saturated,
            _ => return Err(invalid()),
        };
        *pending = words.next().ok_or_else(invalid)?;
    }
    Ok(result)
}
fn read(file: &File) -> io::Result<DurableIoSnapshot> {
    if file.metadata()?.len() != (2 * SLOT) as u64 {
        return Err(invalid());
    }
    let mut bytes = std::vec![0;2*SLOT];
    let mut f = file;
    f.seek(SeekFrom::Start(0))?;
    f.read_exact(&mut bytes)?;
    let a = decode(&bytes[..SLOT])?;
    let b = decode(&bytes[SLOT..])?;
    let (old, new) = if a.sequence < b.sequence {
        (a, b)
    } else {
        (b, a)
    };
    if old.sequence.checked_add(1) != Some(new.sequence) {
        return Err(invalid());
    }
    for (a, b) in old.channels.iter().zip(&new.channels) {
        if a.read_calls > b.read_calls
            || a.write_calls > b.write_calls
            || a.bytes_read > b.bytes_read
            || a.bytes_written > b.bytes_written
            || a.read_errors > b.read_errors
            || a.write_errors > b.write_errors
            || (a.accuracy == CounterAccuracy::Saturated
                && b.accuracy != CounterAccuracy::Saturated)
        {
            return Err(invalid());
        }
    }
    Ok(new)
}
fn locked<T>(file: &File, operation: impl FnOnce(&File) -> io::Result<T>) -> io::Result<T> {
    file.lock()?;
    let value = operation(file);
    let unlock = file.unlock();
    match (value, unlock) {
        (Ok(v), Ok(())) => Ok(v),
        (Err(e), _) | (_, Err(e)) => Err(e),
    }
}
pub(super) fn add(p: &mut PayloadIo, d: PayloadIo) {
    for (target, delta) in [
        (&mut p.read_calls, d.read_calls),
        (&mut p.write_calls, d.write_calls),
        (&mut p.bytes_read, d.bytes_read),
        (&mut p.bytes_written, d.bytes_written),
        (&mut p.read_errors, d.read_errors),
        (&mut p.write_errors, d.write_errors),
    ] {
        match target.checked_add(delta) {
            Some(n) => *target = n,
            None => {
                *target = u64::MAX;
                p.accuracy = CounterAccuracy::Saturated;
            }
        }
    }
    if d.accuracy == CounterAccuracy::Saturated {
        p.accuracy = CounterAccuracy::Saturated;
    }
}
pub(super) fn transfer_delta(is_read: bool, result: &io::Result<usize>) -> PayloadIo {
    let mut delta = PayloadIo::default();
    if is_read {
        delta.read_calls = 1;
        match result {
            Ok(n) => delta.bytes_read = *n as u64,
            Err(_) => delta.read_errors = 1,
        }
    } else {
        delta.write_calls = 1;
        match result {
            Ok(n) => delta.bytes_written = *n as u64,
            Err(_) => delta.write_errors = 1,
        }
    }
    delta
}
impl DurableIo {
    pub(super) fn open(dir: &Dir) -> io::Result<Arc<Self>> {
        // A zero-byte coordination object has no partially initialized contents.
        // Hold it before checking/creating the ledger so simultaneous first opens
        // cannot observe a creator's not-yet-published initial slots.
        let lock_name = crate::config::PRIVATE_IO_LOCK;
        let init = match dir.open_with(
            lock_name,
            OpenOptions::new().read(true).write(true).create_new(true),
        ) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let m = dir.symlink_metadata(lock_name)?;
                if super::backend::linked(&m) || !m.is_file() || m.len() != 0 {
                    return Err(invalid());
                }
                dir.open_with(lock_name, OpenOptions::new().read(true).write(true))?
            }
            Err(error) => return Err(error),
        }
        .into_std();
        init.lock()?;
        let name = crate::config::PRIVATE_IO_LEDGER;
        let create = match dir.symlink_metadata(name) {
            Ok(m) if super::backend::linked(&m) || !m.is_file() => return Err(invalid()),
            Ok(_) => false,
            Err(e) if e.kind() == io::ErrorKind::NotFound => true,
            Err(e) => return Err(e),
        };
        let file = if create {
            match dir.open_with(
                name,
                OpenOptions::new().read(true).write(true).create_new(true),
            ) {
                Ok(f) => {
                    let f = f.into_std();
                    locked(&f, |file| {
                        let mut value = DurableIoSnapshot {
                            sequence: 0,
                            channels: [PayloadIo::default(); 10],
                            in_flight: [0; 10],
                        };
                        let mut bytes = encode(&value);
                        value.sequence = 1;
                        bytes.extend_from_slice(&encode(&value));
                        let mut writer = file;
                        writer.write_all(&bytes)?;
                        file.sync_all()
                    })?;
                    f
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => dir
                    .open_with(name, OpenOptions::new().read(true).write(true))?
                    .into_std(),
                Err(e) => return Err(e),
            }
        } else {
            dir.open_with(name, OpenOptions::new().read(true).write(true))?
                .into_std()
        };
        locked(&file, read)?;
        init.unlock()?;
        Ok(Arc::new(Self(Mutex::new(State { file, failed: None }))))
    }
    fn update(
        &self,
        operation: impl FnOnce(&mut DurableIoSnapshot) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(error) = state.failed {
            return Err(io::Error::new(error, "durable IO accounting unavailable"));
        }
        let result = locked(&state.file, |file| {
            let mut value = read(file)?;
            operation(&mut value)?;
            value.sequence = value.sequence.checked_add(1).ok_or_else(invalid)?;
            let mut writer = file;
            writer.seek(SeekFrom::Start((value.sequence % 2) * SLOT as u64))?;
            writer.write_all(&encode(&value))?;
            file.sync_data()
        });
        if let Err(e) = &result {
            state.failed = Some(e.kind());
        }
        result
    }
    fn record(&self, channel: usize, delta: PayloadIo) -> io::Result<()> {
        self.update(|value| {
            add(&mut value.channels[channel], delta);
            Ok(())
        })
    }
    pub(super) fn begin(&self, channel: usize) -> io::Result<()> {
        self.update(|value| {
            value.in_flight[channel] = value.in_flight[channel]
                .checked_add(1)
                .ok_or_else(invalid)?;
            Ok(())
        })
    }
    pub(super) fn record_grant(&self, delta: PayloadIo) -> io::Result<()> {
        self.record(9, delta)
    }
    pub(super) fn finish(&self, channel: usize, delta: PayloadIo) {
        let _ = self.update(|value| {
            value.in_flight[channel] = value.in_flight[channel]
                .checked_sub(1)
                .ok_or_else(invalid)?;
            add(&mut value.channels[channel], delta);
            Ok(())
        });
    }
    pub(super) fn snapshot(&self) -> DurableIoState {
        let state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(error) = state.failed {
            return DurableIoState::Unconfirmed(error);
        }
        match locked(&state.file, |file| {
            let value = read(file)?;
            file.sync_data()?;
            Ok(value)
        }) {
            Ok(v) if v.in_flight.iter().any(|n| *n != 0) => DurableIoState::InFlight(v),
            Ok(v) => DurableIoState::Synchronized(v),
            Err(e) => DurableIoState::Unconfirmed(e.kind()),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/filesystem/accounting_persistent.rs"]
mod tests;

// Namespace operations perform many small protocol reads. One durable group
// covers the whole gate instead of issuing two flushes for every marker/EOF.
// The thread-local map selects a group; tickets carry an Arc so moving a
// metered device cannot accidentally finish a different thread's group.
struct BatchState {
    delta: [PayloadIo; 9],
    active: u64,
    broken: bool,
    open: bool,
}
std::thread_local! {
    // The initializer is const; this toolchain also lints the macro expansion.
    #[allow(clippy::missing_const_for_thread_local)]
    static BATCHES: std::cell::RefCell<std::collections::BTreeMap<usize,Arc<Mutex<BatchState>>>> = const { std::cell::RefCell::new(std::collections::BTreeMap::new()) };
}
enum CommitTarget {
    Standalone,
    Batch(Arc<Mutex<BatchState>>),
}
#[derive(Clone, Copy)]
enum Attempt {
    Ready,
    Executing,
}
pub(super) struct Transfer {
    ledger: Arc<DurableIo>,
    channel: usize,
    target: CommitTarget,
    delta: PayloadIo,
    attempt: Attempt,
}
impl Transfer {
    pub(super) fn attempt(&mut self) -> io::Result<()> {
        if std::matches!(self.attempt, Attempt::Executing) {
            return Err(io::Error::other("previous backend transfer did not return"));
        }
        if let CommitTarget::Batch(batch) = &self.target {
            let state = batch
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !state.open || state.broken {
                return Err(io::Error::other("namespace IO batch is unconfirmed"));
            }
        }
        self.attempt = Attempt::Executing;
        Ok(())
    }
    pub(super) fn record(&mut self, read: bool, result: &io::Result<usize>) {
        add(&mut self.delta, transfer_delta(read, result));
        self.attempt = Attempt::Ready;
    }
}
impl Drop for Transfer {
    fn drop(&mut self) {
        match &self.target {
            CommitTarget::Standalone if std::matches!(self.attempt, Attempt::Ready) => {
                self.ledger.finish(self.channel, self.delta)
            }
            CommitTarget::Standalone => {} // durable ticket deliberately remains
            CommitTarget::Batch(batch) => {
                let mut state = batch
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.active -= 1;
                if std::matches!(self.attempt, Attempt::Executing) || !state.open {
                    state.broken = true;
                }
                add(&mut state.delta[self.channel], self.delta);
            }
        }
    }
}
pub(super) struct DurableBatch {
    ledger: Arc<DurableIo>,
    state: Arc<Mutex<BatchState>>,
    // The map membership must be removed on the same thread that installed it.
    _thread: std::marker::PhantomData<std::rc::Rc<()>>,
}
impl Drop for DurableBatch {
    fn drop(&mut self) {
        let key = Arc::as_ptr(&self.ledger) as usize;
        BATCHES.with(|batches| {
            batches.borrow_mut().remove(&key);
        });
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.open = false;
        if state.broken || state.active != 0 || std::thread::panicking() {
            return;
        }
        let delta = state.delta;
        drop(state);
        let _ = self.ledger.update(|value| {
            for (i, delta) in delta.into_iter().enumerate() {
                value.in_flight[i] = value.in_flight[i].checked_sub(1).ok_or_else(invalid)?;
                add(&mut value.channels[i], delta);
            }
            Ok(())
        });
    }
}
impl DurableIo {
    pub(super) fn batch(self: &Arc<Self>) -> io::Result<DurableBatch> {
        let key = Arc::as_ptr(self) as usize;
        if BATCHES.with(|batches| batches.borrow().contains_key(&key)) {
            return Err(io::Error::other("reentrant namespace IO batch"));
        }
        self.update(|value| {
            for count in &mut value.in_flight[..9] {
                *count = count.checked_add(1).ok_or_else(invalid)?;
            }
            Ok(())
        })?;
        let state = Arc::new(Mutex::new(BatchState {
            delta: [PayloadIo::default(); 9],
            active: 0,
            broken: false,
            open: true,
        }));
        BATCHES.with(|batches| {
            batches.borrow_mut().insert(key, state.clone());
        });
        Ok(DurableBatch {
            ledger: self.clone(),
            state,
            _thread: std::marker::PhantomData,
        })
    }
    pub(super) fn transfer(self: &Arc<Self>, channel: usize) -> io::Result<Transfer> {
        let key = Arc::as_ptr(self) as usize;
        let batch = BATCHES.with(|batches| batches.borrow().get(&key).cloned());
        let target = match batch {
            Some(batch) if channel < 9 => {
                {
                    let mut state = batch
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if !state.open || state.broken {
                        return Err(io::Error::other("namespace IO batch is unconfirmed"));
                    }
                    state.active = state.active.checked_add(1).ok_or_else(invalid)?;
                }
                CommitTarget::Batch(batch)
            }
            _ => {
                self.begin(channel)?;
                CommitTarget::Standalone
            }
        };
        Ok(Transfer {
            ledger: self.clone(),
            channel,
            target,
            delta: PayloadIo::default(),
            attempt: Attempt::Ready,
        })
    }
}
