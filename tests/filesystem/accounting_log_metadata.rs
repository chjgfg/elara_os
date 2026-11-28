//! Direct log control transfers; shared manifest staging belongs to transaction_io.
use super::*;
use crate::filesystem::{CounterAccuracy, LogMetadataIoScope, PayloadIo};
use crate::users::Account;
use std::{assert, assert_eq, fs, matches, vec};

fn setup() -> (DataRoot, LogPolicy) {
    let root =
        DataRoot::open(&crate::test_support::marked_root("accounting-log-metadata")).unwrap();
    let policy = LogPolicy::new(64, 1).unwrap();
    (root, policy)
}
fn sample(root: &DataRoot) -> PayloadIo {
    let actor = Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    };
    let snapshot = root.accounting_as(&actor).unwrap();
    assert_eq!(
        snapshot.log_metadata_io_scope,
        LogMetadataIoScope::ProcessFamilyLogMetadataSinceOpen
    );
    assert_eq!(snapshot.log_metadata_io.accuracy, CounterAccuracy::Exact);
    assert_eq!(snapshot.host_payload_io, PayloadIo::default());
    assert_eq!(snapshot.block_image_io, PayloadIo::default());
    snapshot.log_metadata_io
}
fn path(root: &DataRoot, name: &str) -> PathBuf {
    root.root().join(store_path()).join(name)
}

#[test]
fn accounting_log_metadata_initialization_append_and_read_scopes_are_exact() {
    let (root, policy) = setup();
    assert_eq!(sample(&root), PayloadIo::default());
    root.initialize_log(policy).unwrap();
    let initial = sample(&root);
    assert_eq!(
        initial.bytes_written,
        (STORE_MAGIC.len() + MAINTENANCE_MAGIC.len()) as u64
    );
    assert_eq!(initial.write_calls, 2);
    let manifest_bytes = fs::read(path(&root, "manifest")).unwrap().len() as u64;
    root.append_log(policy, b"first\n").unwrap();
    let after = sample(&root);
    assert_eq!(
        after.bytes_read - initial.bytes_read,
        STORE_MAGIC.len() as u64 + manifest_bytes
    );
    assert_eq!(after.bytes_written, initial.bytes_written);
    assert_eq!(root.log_tail(policy, 1).unwrap(), ["first"]);
    let tail = sample(&root);
    assert_eq!(
        tail.bytes_read - after.bytes_read,
        STORE_MAGIC.len() as u64 + manifest_bytes
    );
    root.log_stats(policy).unwrap();
    let stats = sample(&root);
    assert_eq!(
        stats.bytes_read - tail.bytes_read,
        STORE_MAGIC.len() as u64 + manifest_bytes
    );
    assert_eq!(sample(&root), stats);
    assert_eq!(stats.read_errors, 0);
    assert_eq!(stats.write_errors, 0);
    assert!(root.transaction_io.snapshot().bytes_written > 0);
    assert_eq!(stats.bytes_written, initial.bytes_written);
}

#[test]
fn accounting_log_metadata_clone_shares_and_independent_open_resets() {
    let (root, policy) = setup();
    root.initialize_log(policy).unwrap();
    root.append_log(policy, b"first\n").unwrap();
    let clone = root.clone_file_domain().unwrap();
    let other = DataRoot::open(root.root()).unwrap();
    assert_eq!(sample(&other), PayloadIo::default());
    let before = sample(&root);
    clone.log_tail(policy, 1).unwrap();
    assert!(sample(&root).bytes_read > before.bytes_read);
    assert_eq!(sample(&root), sample(&clone));
    assert_eq!(sample(&other), PayloadIo::default());
    other.log_stats(policy).unwrap();
    assert!(sample(&other).bytes_read > 0);
    assert_eq!(sample(&other).bytes_written, 0);
    assert_eq!(sample(&root), sample(&clone));
}

#[test]
fn accounting_log_metadata_bad_and_oversize_manifest_keeps_bounded_reads() {
    for bytes in [b"broken".to_vec(), vec![b'x'; 1100]] {
        let (root, policy) = setup();
        root.initialize_log(policy).unwrap();
        let file = path(&root, "manifest");
        fs::write(&file, &bytes).unwrap();
        let before = sample(&root);
        let body = root.log_body_io.snapshot();
        assert!(matches!(
            root.log_tail(policy, 1),
            Err(FsError::CorruptLogStore)
        ));
        let after = sample(&root);
        assert_eq!(
            after.bytes_read - before.bytes_read,
            (STORE_MAGIC.len() + bytes.len().min(1025)) as u64
        );
        assert_eq!(after.bytes_written, before.bytes_written);
        assert_eq!(after.read_errors, 0);
        assert_eq!(root.log_body_io.snapshot(), body);
        assert_eq!(fs::read(file).unwrap(), bytes);
    }
}

#[test]
fn accounting_log_metadata_bad_owner_keeps_transfer_and_original_rejection() {
    for bytes in [b"bad".to_vec(), vec![b'x'; STORE_MAGIC.len() + 10]] {
        let (root, policy) = setup();
        root.initialize_log(policy).unwrap();
        let file = path(&root, "store.owner");
        fs::write(&file, &bytes).unwrap();
        let before = sample(&root);
        assert!(matches!(
            root.log_stats(policy),
            Err(FsError::UnownedLogStore)
        ));
        let after = sample(&root);
        assert_eq!(
            after.bytes_read - before.bytes_read,
            bytes.len().min(STORE_MAGIC.len() + 1) as u64
        );
        assert_eq!(after.bytes_written, before.bytes_written);
        assert_eq!(after.read_errors, 0);
        assert_eq!(fs::read(file).unwrap(), bytes);
    }
}

#[test]
fn accounting_log_metadata_pending_rotation_and_recovery_keep_marker_transfers() {
    for fault in [LogFault::AfterGeneration, LogFault::AfterManifest] {
        let (root, policy) = setup();
        root.initialize_log(policy).unwrap();
        root.append_log(policy, b"first\n").unwrap();
        let before = sample(&root);
        let result = root.append_log_with_fault(policy, b"next\n", fault);
        match fault {
            LogFault::AfterGeneration => assert!(result.is_err()),
            LogFault::AfterManifest => assert!(matches!(
                result.unwrap().cleanup,
                CleanupStatus::Deferred(_)
            )),
            _ => unreachable!(),
        }
        let failed = sample(&root);
        assert_eq!(
            failed.bytes_written - before.bytes_written,
            MAINTENANCE_MAGIC.len() as u64
        );
        let manifest_bytes = fs::read(path(&root, "manifest")).unwrap().len() as u64;
        root.initialize_log(policy).unwrap();
        let recovered = sample(&root);
        assert_eq!(
            recovered.bytes_read - failed.bytes_read,
            STORE_MAGIC.len() as u64 + manifest_bytes + MAINTENANCE_MAGIC.len() as u64
        );
        assert_eq!(recovered.bytes_written, failed.bytes_written);
        assert!(!path(&root, "maintenance").exists());
        let lines = root.log_tail(policy, 10).unwrap();
        if fault == LogFault::AfterGeneration {
            assert_eq!(lines, ["first"]);
        } else {
            assert_eq!(lines, ["first", "next"]);
        }
    }
}

#[test]
fn accounting_log_metadata_bad_maintenance_keeps_read_without_body_io() {
    let (root, policy) = setup();
    root.initialize_log(policy).unwrap();
    let bytes = b"invalid maintenance";
    fs::write(path(&root, "maintenance"), bytes).unwrap();
    let manifest_bytes = fs::read(path(&root, "manifest")).unwrap().len() as u64;
    let before = sample(&root);
    let body = root.log_body_io.snapshot();
    assert!(matches!(
        root.append_log(policy, b"record\n"),
        Err(FsError::CorruptLogStore)
    ));
    let after = sample(&root);
    assert_eq!(
        after.bytes_read - before.bytes_read,
        STORE_MAGIC.len() as u64 + manifest_bytes + bytes.len() as u64
    );
    assert_eq!(after.bytes_written, before.bytes_written);
    assert_eq!(after.read_errors, 0);
    assert_eq!(root.log_body_io.snapshot(), body);
    assert_eq!(fs::read(path(&root, "maintenance")).unwrap(), bytes);
}

#[test]
fn accounting_log_metadata_legacy_and_invalid_records_do_not_invent_transfers() {
    let (root, policy) = setup();
    fs::write(root.root().join(VIEW), b"legacy\n").unwrap();
    assert_eq!(
        root.initialize_log(policy).unwrap(),
        LogMode::LegacyReadOnly
    );
    root.log_stats(policy).unwrap();
    assert_eq!(root.log_tail(policy, 1).unwrap(), ["legacy"]);
    assert!(root.append_log(policy, b"blocked\n").is_err());
    assert!(root.append_log(policy, b"invalid").is_err());
    assert_eq!(sample(&root), PayloadIo::default());
}

#[test]
fn accounting_log_metadata_nonfiles_reject_before_their_content_io() {
    for name in ["store.owner", "manifest", "maintenance"] {
        let (root, policy) = setup();
        root.initialize_log(policy).unwrap();
        let manifest_bytes = fs::read(path(&root, "manifest")).unwrap().len() as u64;
        let file = path(&root, name);
        if file.exists() {
            fs::rename(&file, file.with_extension("saved")).unwrap();
        }
        fs::create_dir(&file).unwrap();
        let before = sample(&root);
        let body = root.log_body_io.snapshot();
        let error = root.append_log(policy, b"record\n").unwrap_err();
        let expected = match name {
            "store.owner" => {
                assert!(matches!(error, FsError::UnownedLogStore));
                0
            }
            "manifest" => {
                assert!(matches!(error, FsError::CorruptLogStore));
                STORE_MAGIC.len() as u64
            }
            _ => {
                assert!(matches!(error, FsError::CorruptLogStore));
                STORE_MAGIC.len() as u64 + manifest_bytes
            }
        };
        let after = sample(&root);
        assert_eq!(after.bytes_read - before.bytes_read, expected);
        assert_eq!(after.bytes_written, before.bytes_written);
        assert_eq!(after.read_errors, 0);
        assert_eq!(root.log_body_io.snapshot(), body);
        assert!(file.is_dir());
    }
}
