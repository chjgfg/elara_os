//! Readiness is a protocol event, separate from a startup performance target.
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(PartialEq, Eq)]
enum Observation {
    Locked,
    Bytes(Vec<u8>),
}

fn observe(path: &Path) -> io::Result<Observation> {
    match fs::read(path) {
        Ok(bytes) => Ok(Observation::Bytes(bytes)),
        // Windows denies the read while the writer holds its byte-range lock.
        // Contention is not progress and never extends the deadline.
        Err(error)
            if error.kind() == io::ErrorKind::WouldBlock || (std::cfg!(windows) && error.raw_os_error() == Some(33)) =>
        {
            Ok(Observation::Locked)
        }
        Err(error) => Err(error),
    }
}

pub(crate) struct ProgressDeadline {
    ledger: PathBuf,
    observed: Observation,
    idle: Duration,
    deadline: Instant,
}

impl ProgressDeadline {
    pub(crate) fn new(root: &Path, idle: Duration) -> io::Result<Self> {
        let ledger = root.join(".elara-io-ledger");
        let observed = observe(&ledger)?;
        Ok(Self {
            ledger,
            observed,
            idle,
            deadline: Instant::now() + idle,
        })
    }

    pub(crate) fn pending(&mut self) -> io::Result<bool> {
        // Only work committed by this fixture can extend the idle interval.
        // Polling does not call DataRoot or generate ledger progress itself.
        let current = observe(&self.ledger)?;
        if current != Observation::Locked && current != self.observed {
            self.observed = current;
            self.deadline = Instant::now() + self.idle;
        }
        Ok(Instant::now() < self.deadline)
    }
}
