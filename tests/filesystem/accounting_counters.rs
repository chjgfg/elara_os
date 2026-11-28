use super::{CounterAccuracy, HostIo, PayloadIo};
use std::io::{self, Read, Write};
use std::io::{Cursor, Seek, SeekFrom};
use std::sync::Mutex;
use std::{assert, assert_eq};

struct ShortIo(bool);
impl Read for ShortIo {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.0 {
            return Err(io::Error::other("read after partial progress"));
        }
        self.0 = true;
        output[..2].copy_from_slice(b"ab");
        Ok(2)
    }
}
impl Write for ShortIo {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        if self.0 {
            return Err(io::Error::other("write after partial progress"));
        }
        self.0 = true;
        Ok(2)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn accounting_counters_keep_short_progress_before_backend_error() {
    let io = HostIo::default();
    let mut bytes = Vec::new();
    assert!(io.meter(ShortIo(false)).read_to_end(&mut bytes).is_err());
    assert_eq!(bytes, b"ab");
    assert!(io.meter(ShortIo(false)).write_all(b"abcdef").is_err());
    let stats = io.snapshot();
    assert_eq!(stats.bytes_read, 2);
    assert_eq!(stats.bytes_written, 2);
    assert_eq!(stats.read_calls, 2);
    assert_eq!(stats.write_calls, 2);
    assert_eq!(stats.read_errors, 1);
    assert_eq!(stats.write_errors, 1);
    assert_eq!(stats.accuracy, CounterAccuracy::Exact);
}

#[test]
fn accounting_counters_saturate_explicitly_without_wrapping_or_failing_io() {
    let io = HostIo { value: Mutex::new(PayloadIo {
        bytes_written: u64::MAX - 1,
        ..PayloadIo::default()
    }), durable: None };
    assert_eq!(io.meter(ShortIo(false)).write(b"abcd").unwrap(), 2);
    let stats = io.snapshot();
    assert_eq!(stats.bytes_written, u64::MAX);
    assert_eq!(stats.accuracy, CounterAccuracy::Saturated);
    let mut sink = io.meter(io::sink());
    assert_eq!(sink.write(b"z").unwrap(), 1);
    assert_eq!(io.snapshot().accuracy, CounterAccuracy::Saturated);
}

struct FailingSync(Cursor<Vec<u8>>);
impl Read for FailingSync {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.0.read(bytes)
    }
}
impl Write for FailingSync {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
impl Seek for FailingSync {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.0.seek(position)
    }
}
impl crate::filesystem::vfs::block_store::Device for FailingSync {
    fn sync(&mut self) -> io::Result<()> {
        Err(io::Error::other("sync rejected"))
    }
    fn resize(&mut self, _: u64) -> io::Result<()> {
        Err(io::Error::other("resize rejected"))
    }
}

#[test]
fn accounting_device_wrapper_preserves_sync_resize_errors_and_written_bytes() {
    use crate::filesystem::vfs::block_store::Device;
    let io = HostIo::default();
    let mut device = io.meter(FailingSync(Cursor::new(Vec::new())));
    device.write_all(b"abc").unwrap();
    assert!(device.sync().is_err());
    assert!(device.resize(4096).is_err());
    device.seek(SeekFrom::Start(0)).unwrap();
    let mut bytes = [0; 3];
    device.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"abc");
    let stats = io.snapshot();
    assert_eq!(stats.bytes_written, 3);
    assert_eq!(stats.bytes_read, 3);
    assert_eq!(stats.write_errors, 0);
}
