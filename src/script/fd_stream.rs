//! Chunked operations on an already authorized, generation-checked descriptor.
use super::control::Worker;
use super::data_io::Input;
use crate::filesystem::{FileHandle, FsError};
use std::io::{Read, Write};
use std::{format, writeln};

pub(super) enum Operation {
    Read { count: u64, offset: Option<u64> },
    Write { offset: Option<u64> },
}
pub(super) struct Transfer {
    pub handle: FileHandle,
    pub operation: Operation,
}
pub(super) enum Preparation {
    Ready(Transfer),
    Buffered,
}
pub(super) trait FileIo {
    fn read(
        &mut self,
        handle: FileHandle,
        offset: Option<u64>,
        count: usize,
    ) -> Result<Vec<u8>, FsError>;
    fn write(
        &mut self,
        handle: FileHandle,
        offset: Option<u64>,
        bytes: &[u8],
    ) -> Result<usize, FsError>;
}
impl Transfer {
    pub fn run(
        &self,
        files: &mut dyn FileIo,
        mut input: Input<'static>,
        output: &mut dyn Write,
        errors: &mut dyn Write,
        worker: Option<&Worker>,
    ) -> Result<u8, String> {
        let mut done = 0u64;
        loop {
            if let Some(worker) = worker {
                worker.checkpoint().map_err(|e| e.to_string())?;
            }
            match self.operation {
                Operation::Read { count, offset } => {
                    if done == count {
                        return Ok(0);
                    }
                    let offset = offset
                        .map(|at| at.checked_add(done).ok_or("fd read offset overflow"))
                        .transpose()?;
                    let bytes = files
                        .read(self.handle, offset, (count - done).min(4096) as usize)
                        .map_err(|e| e.to_string())?;
                    if bytes.is_empty() {
                        return Ok(0);
                    }
                    done += bytes.len() as u64;
                    output.write_all(&bytes).map_err(|e| e.to_string())?;
                }
                Operation::Write { offset } => {
                    let mut bytes = [0; 4096];
                    let count = input.read(&mut bytes).map_err(|e| e.to_string())?;
                    if count == 0 {
                        writeln!(output, "{done}").map_err(|e| e.to_string())?;
                        return Ok(0);
                    }
                    let mut at = 0;
                    while at < count {
                        let position = offset
                            .map(|start| start.checked_add(done).ok_or("fd write offset overflow"))
                            .transpose()?;
                        match files.write(self.handle, position, &bytes[at..count]) {
                            Ok(0) => {
                                return Err(format!("fd write made no progress after {done} bytes"))
                            }
                            Ok(n) if n <= count - at => {
                                at += n;
                                done += n as u64;
                            }
                            Ok(_) => return Err("fd write returned invalid byte count".into()),
                            Err(FsError::WritePositionUnconfirmed { bytes, error }) => {
                                done += bytes as u64;
                                writeln!(output, "{done}").map_err(|e| e.to_string())?;
                                writeln!(errors, "Error: {done} bytes were written, but position is unconfirmed: {error}; no retry performed").map_err(|e| e.to_string())?;
                                return Ok(1);
                            }
                            Err(error) => {
                                return Err(format!("fd write stopped after {done} bytes: {error}"))
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{assert, assert_eq, io};
    #[test]
    fn unconfirmed_write_reports_progress_once_and_never_retries() {
        struct Unconfirmed(usize);
        impl FileIo for Unconfirmed {
            fn read(
                &mut self,
                _: FileHandle,
                _: Option<u64>,
                _: usize,
            ) -> Result<Vec<u8>, FsError> {
                Err(FsError::InvalidHandle)
            }
            fn write(&mut self, _: FileHandle, _: Option<u64>, _: &[u8]) -> Result<usize, FsError> {
                self.0 += 1;
                Err(FsError::WritePositionUnconfirmed {
                    bytes: 3,
                    error: io::Error::other("injected position error"),
                })
            }
        }
        let path = crate::test_support::fresh_path("fd-stream");
        crate::initialization::prepare(&path).unwrap();
        let root = crate::filesystem::DataRoot::open(&path).unwrap();
        crate::users::ensure_passwd(&root).unwrap();
        let accounts = crate::users::load(&root).unwrap();
        let user = crate::users::lookup(&accounts, "root").unwrap();
        let mut session = super::super::fd::FdSession::new(user.uid).unwrap();
        let opened = session
            .execute(
                &root,
                user,
                &crate::virtual_path::VirtualPath::root(),
                &["open".into(), "/tmp/test".into(), "create".into()],
                b"",
            )
            .unwrap();
        let token = String::from_utf8(opened.stdout).unwrap();
        let Preparation::Ready(transfer) = session
            .prepare_transfer(user, &["write".into(), token.trim().into()], None)
            .unwrap()
        else {
            std::panic!("write must prepare a stream");
        };
        let input = Input::bytes(b"abcdef".to_vec());
        let mut output = Vec::new();
        let mut errors = Vec::new();
        let mut files = Unconfirmed(0);
        assert_eq!(
            transfer
                .run(&mut files, input.clone(), &mut output, &mut errors, None)
                .unwrap(),
            1
        );
        assert_eq!(files.0, 1);
        assert_eq!(input.consumed(), 6);
        assert_eq!(output, b"3\n");
        assert!(String::from_utf8(errors)
            .unwrap()
            .contains("no retry performed"));
    }
}
