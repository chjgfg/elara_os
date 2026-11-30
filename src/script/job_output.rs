//! Job output is either an explicitly bounded capture or an authorized disk spool.
//! No consumer must run concurrently for a background producer to finish.
use super::control::Worker;
use super::runtime::{Report, MAX_OUTPUT};
use crate::filesystem::{CreationOptions, DataRoot, FileMode, OpenFile, TaskScope, Umask};
use crate::users::Account;
use std::cell::Cell;
use std::format;
use std::io::{self, Write};

pub const MAX_SPOOL_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) enum CaptureReason {
    ApplicationWithoutSpoolGrant,
}
pub(crate) enum StoredOutput {
    Captured(CaptureReason),
    Spooled(Box<Spool>),
}
pub(crate) struct Spool {
    stdout: Option<OpenFile>,
    stderr: Option<OpenFile>,
    scope: Option<TaskScope>,
}
impl StoredOutput {
    pub(crate) fn prepare(root: &DataRoot, actor: &Account) -> Result<Self, String> {
        // An application grant does not imply access to the login session's /tmp.
        if actor.application_domain().is_some() {
            return Ok(Self::Captured(CaptureReason::ApplicationWithoutSpoolGrant));
        }
        let scope = root.begin_task_as(actor).map_err(|e| e.to_string())?;
        let mut spool = Spool {
            stdout: None,
            stderr: None,
            scope: Some(scope),
        };
        let scope = spool.scope.as_ref().expect("new scope");
        let options = CreationOptions {
            scope: Some(scope),
            umask: Umask::new(0o077).map_err(|e| e.to_string())?,
        };
        for (name, file) in [("out", &mut spool.stdout), ("err", &mut spool.stderr)] {
            let path = format!("/tmp/.shell-job-{}-{name}", scope.id().value());
            *file = Some(
                root.open_file_with_options(actor, &path, FileMode::CREATE, options)
                    .map_err(|e| e.to_string())?,
            );
        }
        Ok(Self::Spooled(Box::new(spool)))
    }
    pub(crate) fn execute(
        &mut self,
        run: impl FnOnce(Option<(&mut dyn Write, &mut dyn Write)>) -> Report,
    ) -> Report {
        match self {
            Self::Captured(_) => run(None),
            Self::Spooled(spool) => {
                let used = Cell::new(0);
                let mut stdout = SpoolWriter {
                    file: spool.stdout.as_ref().expect("stdout"),
                    used: &used,
                };
                let mut stderr = SpoolWriter {
                    file: spool.stderr.as_ref().expect("stderr"),
                    used: &used,
                };
                run(Some((&mut stdout, &mut stderr)))
            }
        }
    }
    pub(crate) fn replay<'a>(
        self,
        stdout: &'a mut dyn Write,
        stderr: &'a mut dyn Write,
        worker: Option<&Worker>,
    ) -> Result<(), String> {
        if let Self::Spooled(spool) = self {
            for (file, sink) in [
                (spool.stderr.as_ref().expect("stderr"), stderr),
                (spool.stdout.as_ref().expect("stdout"), stdout),
            ] {
                let mut offset = 0;
                loop {
                    if let Some(worker) = worker {
                        worker.checkpoint().map_err(|e| e.to_string())?;
                    }
                    let bytes = file.read_at(offset, 4096).map_err(|e| e.to_string())?;
                    if bytes.is_empty() {
                        break;
                    }
                    sink.write_all(&bytes).map_err(|e| e.to_string())?;
                    offset += bytes.len() as u64;
                }
            }
        }
        Ok(())
    }
}
impl Drop for Spool {
    fn drop(&mut self) {
        // Close capabilities before exact lease cleanup, including on sink errors.
        self.stdout.take();
        self.stderr.take();
        if let Some(scope) = self.scope.take() {
            let _ = scope.finish();
        }
    }
}
struct SpoolWriter<'a> {
    file: &'a OpenFile,
    used: &'a Cell<u64>,
}
impl Write for SpoolWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let size = bytes.len().min(4096);
        if size as u64 > MAX_SPOOL_BYTES.saturating_sub(self.used.get()) {
            return Err(io::Error::other(
                "background output exceeds 64 MiB disk spool budget",
            ));
        }
        let count = self
            .file
            .write(&bytes[..size])
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.used.set(self.used.get() + count as u64);
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
pub(crate) struct Capture(pub Vec<u8>);
impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_OUTPUT.saturating_sub(self.0.len()) {
            return Err(io::Error::other(
                "output capture exceeds 64 KiB; use data sinks",
            ));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::script::control::Control;
    use std::{assert, assert_eq, panic};

    fn fixture() -> (DataRoot, Account) {
        let path = crate::test_support::fresh_path("job-output");
        crate::initialization::prepare(&path).unwrap();
        let root = DataRoot::open(&path).unwrap();
        crate::users::ensure_passwd(&root).unwrap();
        let accounts = crate::users::load(&root).unwrap();
        let user = crate::users::lookup(&accounts, "root").unwrap().clone();
        (root, user)
    }
    fn assert_retired(root: &DataRoot) {
        for entry in std::fs::read_dir(root.root().join("tmp")).unwrap() {
            assert!(!entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".shell-job-"));
        }
        assert_eq!(root.recover_tasks().unwrap().deferred, 0);
    }
    #[test]
    fn replay_error_and_cancellation_both_retire_the_spool() {
        struct Reject;
        impl Write for Reject {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("sink rejected"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (root, actor) = fixture();
        for cancelled in [false, true] {
            let output = StoredOutput::prepare(&root, &actor).unwrap();
            let StoredOutput::Spooled(spool) = &output else {
                panic!("login jobs require spool");
            };
            spool.stdout.as_ref().unwrap().write(b"bytes").unwrap();
            let control = Control::new();
            let worker = control.worker().unwrap();
            if cancelled {
                control.cancel().unwrap();
            }
            let error = output
                .replay(&mut Reject, &mut io::sink(), Some(&worker))
                .unwrap_err();
            assert!(
                if cancelled {
                    error.contains("execution cancelled")
                } else {
                    error.contains("sink rejected")
                },
                "{error}"
            );
            assert_retired(&root);
        }
    }
    #[test]
    fn spool_channels_share_one_disk_budget_and_capture_keeps_its_own_limit() {
        let (root, actor) = fixture();
        let output = StoredOutput::prepare(&root, &actor).unwrap();
        let StoredOutput::Spooled(spool) = &output else {
            panic!("login jobs require spool");
        };
        let used = Cell::new(MAX_SPOOL_BYTES - 3);
        let mut stdout = SpoolWriter {
            file: spool.stdout.as_ref().unwrap(),
            used: &used,
        };
        let mut stderr = SpoolWriter {
            file: spool.stderr.as_ref().unwrap(),
            used: &used,
        };
        stdout.write_all(b"ab").unwrap();
        assert!(stderr.write_all(b"cd").is_err());
        assert_eq!(used.get(), MAX_SPOOL_BYTES - 1);
        assert!(spool
            .stderr
            .as_ref()
            .unwrap()
            .read_at(0, 16)
            .unwrap()
            .is_empty());
        drop(output);
        assert_retired(&root);
        let mut capture = Capture(Vec::new());
        capture.write_all(&std::vec![0; MAX_OUTPUT]).unwrap();
        assert!(capture.write_all(b"x").is_err());
        assert_eq!(capture.0.len(), MAX_OUTPUT);
    }
}
