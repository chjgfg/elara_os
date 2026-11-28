//! Exercise the original bootstrap gates with the same grant meter handoff.
use super::*;
use crate::filesystem::{PayloadIo, RootGrantAccounting};
use std::{assert, assert_eq, fs, matches, vec};

fn meter() -> RootGrantMeter {
    RootGrantMeter::new(RootGrantIoScope::PreparedRootMarkerTransfersAndValidation)
}
fn expected(reads: u64, writes: u64) -> RootGrantAccounting {
    RootGrantAccounting {
        scope: RootGrantIoScope::PreparedRootMarkerTransfersAndValidation,
        io: PayloadIo {
            read_calls: reads * 2,
            write_calls: writes,
            bytes_read: reads * ROOTFS_DEFAULTS.marker_contents.len() as u64,
            bytes_written: writes * ROOTFS_DEFAULTS.marker_contents.len() as u64,
            ..Default::default()
        },
    }
}
fn path() -> std::path::PathBuf {
    crate::test_support::fresh_path("accounting-bootstrap")
}

#[test]
fn accounting_bootstrap_fresh_root_includes_write_and_final_validation() {
    let path = path();
    let (root, state) = prepare_open(&path).unwrap();
    assert!(matches!(state, InitState::CreatedNewRoot(_)));
    assert_eq!(
        root.accounting_as(&admin()).unwrap().root_grant_io,
        expected(1, 1)
    );
    assert_eq!(
        fs::read(path.join(ROOTFS_DEFAULTS.marker_filename)).unwrap(),
        ROOTFS_DEFAULTS.marker_contents
    );
}
fn admin() -> crate::users::Account {
    crate::users::Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}

#[test]
fn accounting_bootstrap_owned_root_includes_both_real_validation_reads() {
    let path = path();
    let (first, _) = prepare_open(&path).unwrap();
    let first_report = first.accounting_as(&admin()).unwrap().root_grant_io;
    let (second, state) = prepare_open(&path).unwrap();
    assert_eq!(state, InitState::AlreadyReady);
    assert_eq!(
        second.accounting_as(&admin()).unwrap().root_grant_io,
        expected(2, 0)
    );
    assert_eq!(first_report, expected(1, 1));
    assert_eq!(
        first.accounting_as(&admin()).unwrap().root_grant_io,
        first_report
    );
    let direct = DataRoot::open(&path)
        .unwrap()
        .accounting_as(&admin())
        .unwrap()
        .root_grant_io;
    assert_eq!(
        direct.scope,
        RootGrantIoScope::DirectOpenRootMarkerValidation
    );
    assert_eq!(direct.io, expected(1, 0).io);
}

#[test]
fn accounting_bootstrap_claimed_empty_root_retains_its_grant_provenance() {
    let path = path();
    fs::create_dir(&path).unwrap();
    let (root, state) = prepare_open(&path).unwrap();
    assert!(matches!(state, InitState::ClaimedEmptyRoot(_)));
    assert_eq!(
        root.accounting_as(&admin()).unwrap().root_grant_io,
        expected(1, 1)
    );
}

#[test]
fn accounting_bootstrap_completed_owned_root_does_not_rewrite_marker() {
    let path = path();
    prepare(&path).unwrap();
    fs::rename(path.join("srv"), path.join("srv.saved")).unwrap();
    fs::write(path.join("root/keep"), b"preserve").unwrap();
    let (root, state) = prepare_open(&path).unwrap();
    assert_eq!(state, InitState::CompletedOwnedRoot(1));
    assert_eq!(
        root.accounting_as(&admin()).unwrap().root_grant_io,
        expected(2, 0)
    );
    assert_eq!(fs::read(path.join("root/keep")).unwrap(), b"preserve");
}

#[test]
fn accounting_bootstrap_corrupt_marker_keeps_bounded_reads_without_repair() {
    let path = path();
    prepare(&path).unwrap();
    let marker = path.join(ROOTFS_DEFAULTS.marker_filename);
    let bytes = vec![b'x'; 4096];
    fs::write(&marker, &bytes).unwrap();
    let grant = meter();
    assert!(matches!(
        prepare_open_checked(&path, &grant, |_, _| {}),
        Err(FsError::UnmarkedRoot)
    ));
    assert_eq!(
        grant.snapshot().io,
        PayloadIo {
            read_calls: 1,
            bytes_read: ROOTFS_DEFAULTS.marker_contents.len() as u64 + 1,
            ..Default::default()
        }
    );
    assert_eq!(fs::read(marker).unwrap(), bytes);
}

#[test]
fn accounting_bootstrap_unowned_nonempty_root_refuses_without_marker_io() {
    let path = path();
    fs::create_dir(&path).unwrap();
    fs::write(path.join("keep"), b"preserve").unwrap();
    let grant = meter();
    assert!(matches!(
        prepare_open_checked(&path, &grant, |_, _| {}),
        Err(FsError::UnmarkedRoot)
    ));
    assert_eq!(grant.snapshot().io, PayloadIo::default());
    assert!(!path.join(ROOTFS_DEFAULTS.marker_filename).exists());
    assert!(!path.join("boot").exists());
    assert_eq!(fs::read(path.join("keep")).unwrap(), b"preserve");
}

#[test]
fn accounting_bootstrap_directory_marker_fails_before_content_io() {
    let path = path();
    fs::create_dir(&path).unwrap();
    fs::create_dir(path.join(ROOTFS_DEFAULTS.marker_filename)).unwrap();
    let grant = meter();
    assert!(matches!(
        prepare_open_checked(&path, &grant, |_, _| {}),
        Err(FsError::UnmarkedRoot)
    ));
    assert_eq!(grant.snapshot().io, PayloadIo::default());
}

#[test]
fn accounting_bootstrap_handoff_revalidation_keeps_both_reads_on_late_failure() {
    let path = path();
    prepare(&path).unwrap();
    let grant = meter();
    let result = prepare_open_checked(&path, &grant, |_, name| {
        if name == "bin" {
            fs::write(path.join(ROOTFS_DEFAULTS.marker_filename), b"bad").unwrap();
        }
    });
    assert!(matches!(result, Err(FsError::UnmarkedRoot)));
    assert_eq!(
        grant.snapshot().io,
        PayloadIo {
            read_calls: 4,
            bytes_read: ROOTFS_DEFAULTS.marker_contents.len() as u64 + 3,
            ..Default::default()
        }
    );
    assert_eq!(
        fs::read(path.join(ROOTFS_DEFAULTS.marker_filename)).unwrap(),
        b"bad"
    );
}
