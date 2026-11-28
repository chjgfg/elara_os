//! Root capability grants have immutable, separately scoped transfer evidence.
use super::*;
use crate::filesystem::{DataRoot, FsError};
use crate::users::Account;
use cap_std::{ambient_authority, fs::Dir};
use std::io::{self, Read, Write};
use std::{assert, assert_eq, fs, matches, vec};

fn admin() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn marker_bytes() -> u64 {
    ROOTFS_DEFAULTS.marker_contents.len() as u64
}
fn open() -> DataRoot {
    DataRoot::open(&crate::test_support::marked_root("accounting-grant")).unwrap()
}
fn grant() -> RootGrantMeter {
    RootGrantMeter::new(RootGrantIoScope::DirectOpenRootMarkerValidation)
}
fn handoff(path: &std::path::Path, meter: &RootGrantMeter) -> Result<DataRoot, FsError> {
    DataRoot::from_granted_directory(
        path.to_path_buf(),
        Dir::open_ambient_dir(path, ambient_authority()).unwrap(),
        meter,
    )
}

#[test]
fn accounting_root_grant_direct_open_counts_only_its_bounded_marker_validation() {
    let root = open();
    assert_eq!(
        root.root_grant_io.scope,
        RootGrantIoScope::DirectOpenRootMarkerValidation
    );
    assert_eq!(
        root.root_grant_io.io,
        PayloadIo {
            read_calls: 2,
            bytes_read: marker_bytes(),
            ..Default::default()
        }
    );
    for io in [
        &root.host_io,
        &root.block_io,
        &root.log_body_io,
        &root.log_journal_io,
        &root.log_metadata_io,
        &root.transaction_io,
        &root.catalog_io,
        &root.application_version_io,
        &root.lease_io,
    ] {
        assert_eq!(io.snapshot(), PayloadIo::default());
    }
}

#[test]
fn accounting_root_grant_clone_keeps_frozen_evidence_after_family_transfers() {
    let root = open();
    let clone = root.clone_file_domain().unwrap();
    let expected = root.root_grant_io;
    root.create_file("/tmp/value").unwrap();
    clone.read_file("/tmp/value", 32).unwrap();
    assert!(clone.host_io.snapshot().read_calls > 0);
    assert!(root.transaction_io.snapshot().bytes_read > 0);
    assert_eq!(root.root_grant_io, expected);
    assert_eq!(clone.root_grant_io, expected);
    let independent = DataRoot::open(root.root()).unwrap();
    assert!(!std::sync::Arc::ptr_eq(&root.family, &independent.family));
    assert_eq!(independent.root_grant_io, expected);
    assert_eq!(independent.host_io.snapshot(), PayloadIo::default());
}

#[test]
fn accounting_root_grant_report_preserves_snapshot_and_admin_gate() {
    let root = open();
    let expected = root.root_grant_io;
    let before = root.transaction_io.snapshot();
    let user = Account {
        uid: 1000,
        name: "guest".into(),
        ..admin()
    };
    assert!(matches!(
        root.accounting_as(&user),
        Err(FsError::OwnershipDenied)
    ));
    assert_eq!(root.transaction_io.snapshot(), before);
    for report in [
        root.accounting_as(&admin()).unwrap(),
        root.accounting_with_transaction_controls_as(&admin())
            .unwrap(),
    ] {
        assert_eq!(report.root_grant_io, expected);
    }
    assert_eq!(root.root_grant_io, expected);
}

#[test]
fn accounting_root_grant_invalid_marker_keeps_limit_plus_one_transfers() {
    let path = crate::test_support::marked_root("accounting-grant-invalid");
    let marker = path.join(ROOTFS_DEFAULTS.marker_filename);
    let bytes = vec![b'x'; 4096];
    fs::write(&marker, &bytes).unwrap();
    let meter = grant();
    assert!(matches!(handoff(&path, &meter), Err(FsError::UnmarkedRoot)));
    assert_eq!(
        meter.snapshot().io,
        PayloadIo {
            read_calls: 1,
            bytes_read: marker_bytes() + 1,
            ..Default::default()
        }
    );
    assert_eq!(fs::read(marker).unwrap(), bytes);
}

#[test]
fn accounting_root_grant_missing_marker_refuses_before_content_io() {
    let path = crate::test_support::marked_root("accounting-grant-missing");
    fs::rename(
        path.join(ROOTFS_DEFAULTS.marker_filename),
        path.join("saved.marker"),
    )
    .unwrap();
    let meter = grant();
    assert!(matches!(handoff(&path, &meter), Err(FsError::UnmarkedRoot)));
    assert_eq!(meter.snapshot().io, PayloadIo::default());
}

#[test]
fn accounting_root_grant_directory_marker_refuses_before_content_io() {
    let path = crate::test_support::marked_root("accounting-grant-directory");
    let marker = path.join(ROOTFS_DEFAULTS.marker_filename);
    fs::rename(&marker, path.join("saved.marker")).unwrap();
    fs::create_dir(&marker).unwrap();
    let meter = grant();
    assert!(matches!(handoff(&path, &meter), Err(FsError::UnmarkedRoot)));
    assert_eq!(meter.snapshot().io, PayloadIo::default());
    assert!(marker.is_dir());
}

#[test]
fn accounting_root_grant_later_directory_failure_does_not_erase_marker_reads() {
    let path = crate::test_support::marked_root("accounting-grant-late");
    fs::rename(path.join("srv"), path.join("srv.saved")).unwrap();
    let meter = grant();
    assert!(handoff(&path, &meter).is_err());
    assert_eq!(
        meter.snapshot().io,
        PayloadIo {
            read_calls: 2,
            bytes_read: marker_bytes(),
            ..Default::default()
        }
    );
    assert!(!path.join("srv").exists());
}

struct PartialFailure {
    progress: bool,
}
impl Read for PartialFailure {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.progress {
            return Err(io::Error::other("read after progress"));
        }
        output[..3].copy_from_slice(b"abc");
        self.progress = true;
        Ok(3)
    }
}
impl Write for PartialFailure {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        if self.progress {
            return Err(io::Error::other("write after progress"));
        }
        self.progress = true;
        Ok(3)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn accounting_root_grant_failed_reader_retains_actual_progress_and_error() {
    let meter = grant();
    let error = meter
        .read_marker(PartialFailure { progress: false })
        .unwrap_err();
    assert_eq!(error.to_string(), "read after progress");
    assert_eq!(
        meter.snapshot().io,
        PayloadIo {
            read_calls: 2,
            bytes_read: 3,
            read_errors: 1,
            ..Default::default()
        }
    );
}

#[test]
fn accounting_root_grant_failed_writer_retains_actual_progress_and_error() {
    let meter = grant();
    let error = meter
        .write_marker(PartialFailure { progress: false })
        .unwrap_err();
    assert_eq!(error.to_string(), "write after progress");
    assert_eq!(
        meter.snapshot().io,
        PayloadIo {
            write_calls: 2,
            bytes_written: 3,
            write_errors: 1,
            ..Default::default()
        }
    );
}
