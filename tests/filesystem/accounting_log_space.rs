use super::super::{store_path, LogFault, MAINTENANCE_MAGIC, STORE_MAGIC, VIEW};
use super::*;
use crate::filesystem::PayloadIo;
use crate::users::Account;
use std::path::{Path, PathBuf};
use std::{assert, assert_eq, fs, matches, panic, vec};

fn admin() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn setup() -> (DataRoot, LogPolicy) {
    (
        DataRoot::open(&crate::test_support::marked_root("accounting-log-space")).unwrap(),
        LogPolicy::new(64, 1).unwrap(),
    )
}
fn sample(root: &DataRoot, policy: LogPolicy) -> Result<LogSpaceAccounting, FsError> {
    let guard = root.namespace_guard()?;
    root.log_space_locked(policy, &guard)
}
fn managed(root: &DataRoot, policy: LogPolicy) -> ManifestLogSpace {
    let LogSpaceAccounting::CurrentManifest(space) = sample(root, policy).unwrap() else {
        panic!("expected selected managed log")
    };
    space
}
fn path(root: &DataRoot, name: impl AsRef<Path>) -> PathBuf {
    root.root().join(store_path()).join(name)
}
fn length(root: &DataRoot, name: impl AsRef<Path>) -> u64 {
    fs::metadata(path(root, name)).unwrap().len()
}
fn size(records: u64, logical_bytes: u64) -> ProtocolSpace {
    ProtocolSpace {
        records,
        logical_bytes,
    }
}
fn initialized() -> (DataRoot, LogPolicy) {
    let (root, policy) = setup();
    root.initialize_log(policy).unwrap();
    root.append_log(policy, b"first\n").unwrap();
    (root, policy)
}

#[test]
fn accounting_log_space_absent_and_legacy_are_explicit_without_adoption() {
    let (root, policy) = setup();
    assert_eq!(
        sample(&root, policy).unwrap(),
        LogSpaceAccounting::NoManagedStore
    );
    fs::write(root.root().join(VIEW), b"ordinary legacy\n").unwrap();
    assert_eq!(
        root.accounting_with_log_as(&admin(), policy)
            .unwrap()
            .log_space,
        LogSpaceAccounting::NoManagedStore
    );
    assert_eq!(root.log_body_io.snapshot(), PayloadIo::default());
    assert_eq!(root.log_metadata_io.snapshot(), PayloadIo::default());
    assert!(!path(&root, "").exists());
    assert_eq!(
        fs::read(root.root().join(VIEW)).unwrap(),
        b"ordinary legacy\n"
    );
}

#[test]
fn accounting_log_space_current_records_and_report_are_exact() {
    let (root, policy) = initialized();
    let space = managed(&root, policy);
    assert_eq!(space.scope, LogSpaceScope::CurrentManifestLogRecords);
    assert_eq!(space.policy, policy);
    assert_eq!(space.active_generation, 1);
    assert!(!space.manifest_pending);
    assert!(!space.maintenance_pending);
    assert_eq!(
        space.payloads,
        size(1, length(&root, "generation-1/payload"))
    );
    assert_eq!(
        space.journals,
        size(1, length(&root, "generation-1/journal"))
    );
    assert_eq!(
        space.control,
        size(2, length(&root, "store.owner") + length(&root, "manifest"))
    );
    assert_eq!(
        space.generation_markers,
        size(1, LOG_GENERATION_TX_MAGIC.len() as u64)
    );
    assert_eq!(space.committed_body_bytes, 6);
    assert_eq!(
        space.total,
        size(
            5,
            space.payloads.logical_bytes
                + space.journals.logical_bytes
                + space.control.logical_bytes
                + space.generation_markers.logical_bytes
        )
    );
    let report = root.accounting_with_log_as(&admin(), policy).unwrap();
    assert_eq!(report.log_space, LogSpaceAccounting::CurrentManifest(space));
    assert_eq!(report.log_body_io, root.log_body_io.snapshot());
    assert_eq!(report.log_journal_io, root.log_journal_io.snapshot());
    assert_eq!(report.log_metadata_io, root.log_metadata_io.snapshot());
}

#[test]
fn accounting_log_space_rotated_manifest_only_ignores_unknown_and_orphan() {
    let (root, policy) = initialized();
    let mut record = vec![b'x'; 59];
    record.push(b'\n');
    root.append_log(policy, &record).unwrap();
    let space = managed(&root, policy);
    assert_eq!(space.active_generation, 2);
    assert_eq!(space.payloads, size(2, 66));
    assert_eq!(space.committed_body_bytes, 66);
    assert_eq!(space.journals.records, 2);
    assert_eq!(space.generation_markers.records, 2);
    assert_eq!(space.total.records, 8);
    fs::create_dir(path(&root, "generation-999")).unwrap();
    fs::write(path(&root, "generation-999/journal"), b"untrusted").unwrap();
    fs::write(path(&root, "unknown"), b"unknown").unwrap();
    fs::write(path(&root, "generation-2/unknown"), b"unknown").unwrap();
    assert_eq!(managed(&root, policy), space);
    assert_eq!(
        fs::read(path(&root, "generation-999/journal")).unwrap(),
        b"untrusted"
    );
}

#[test]
fn accounting_log_space_bad_retained_archive_aborts_the_whole_report() {
    let (root, policy) = initialized();
    let mut record = vec![b'x'; 59];
    record.push(b'\n');
    root.append_log(policy, &record).unwrap();
    assert_eq!(managed(&root, policy).payloads.records, 2);
    fs::write(path(&root, "generation-1/payload"), b"broken\n").unwrap();
    let before = root.log_body_io.snapshot();
    assert!(matches!(
        root.accounting_with_log_as(&admin(), policy),
        Err(FsError::CorruptLogStore)
    ));
    assert!(root.log_body_io.snapshot().bytes_read > before.bytes_read);
    assert_eq!(
        fs::read(path(&root, "generation-1/payload")).unwrap(),
        b"broken\n"
    );
}

#[test]
fn accounting_log_space_uncommitted_suffix_is_counted_without_repair() {
    let (root, policy) = initialized();
    for (name, bytes) in [
        ("payload", b"first\npartial".to_vec()),
        ("journal", {
            let mut bytes = fs::read(path(&root, "generation-1/journal")).unwrap();
            bytes.extend_from_slice(b"partial");
            bytes
        }),
    ] {
        fs::write(path(&root, Path::new("generation-1").join(name)), bytes).unwrap();
    }
    let payload = fs::read(path(&root, "generation-1/payload")).unwrap();
    let journal = fs::read(path(&root, "generation-1/journal")).unwrap();
    let space = managed(&root, policy);
    assert_eq!(space.payloads, size(1, payload.len() as u64));
    assert_eq!(space.journals, size(1, journal.len() as u64));
    assert_eq!(space.committed_body_bytes, 6);
    assert_eq!(
        fs::read(path(&root, "generation-1/payload")).unwrap(),
        payload
    );
    assert_eq!(
        fs::read(path(&root, "generation-1/journal")).unwrap(),
        journal
    );
}

#[test]
fn accounting_log_space_pending_manifest_and_maintenance_are_observed_not_finished() {
    for fault in [LogFault::AfterGeneration, LogFault::AfterManifest] {
        let (root, policy) = initialized();
        let _ = root.append_log_with_fault(policy, b"next\n", fault);
        let manifest = fs::read(path(&root, "manifest")).unwrap();
        let space = managed(&root, policy);
        assert!(space.maintenance_pending);
        assert_eq!(space.control.records, 3);
        assert_eq!(
            space.control.logical_bytes,
            STORE_MAGIC.len() as u64 + manifest.len() as u64 + MAINTENANCE_MAGIC.len() as u64
        );
        assert_eq!(space.manifest_pending, fault == LogFault::AfterManifest);
        assert_eq!(
            space.active_generation,
            if fault == LogFault::AfterManifest {
                2
            } else {
                1
            }
        );
        assert_eq!(fs::read(path(&root, "manifest")).unwrap(), manifest);
        assert!(path(&root, "maintenance").exists());
        assert!(path(&root, "generation-2").exists());
    }
}

#[test]
fn accounting_log_space_optional_generation_marker_is_not_invented() {
    let (root, policy) = initialized();
    let before = managed(&root, policy);
    fs::rename(
        path(&root, "generation-1/transaction.owner"),
        path(&root, "generation-1/saved-owner"),
    )
    .unwrap();
    let after = managed(&root, policy);
    assert_eq!(after.generation_markers, size(0, 0));
    assert_eq!(before.total.records - after.total.records, 1);
    assert_eq!(
        before.total.logical_bytes - after.total.logical_bytes,
        LOG_GENERATION_TX_MAGIC.len() as u64
    );
}

#[test]
fn accounting_log_space_corrupt_records_reject_and_keep_failed_read_charges() {
    for name in [
        "store.owner",
        "manifest",
        "maintenance",
        "generation-1/payload",
        "generation-1/journal",
        "generation-1/transaction.owner",
    ] {
        let (root, policy) = initialized();
        fs::write(path(&root, name), b"bad").unwrap();
        let before = root.log_metadata_io.snapshot().bytes_read
            + root.log_body_io.snapshot().bytes_read
            + root.log_journal_io.snapshot().bytes_read
            + root.transaction_io.snapshot().bytes_read;
        assert!(sample(&root, policy).is_err(), "{name}");
        let after = root.log_metadata_io.snapshot().bytes_read
            + root.log_body_io.snapshot().bytes_read
            + root.log_journal_io.snapshot().bytes_read
            + root.transaction_io.snapshot().bytes_read;
        assert!(after > before, "{name}");
        assert_eq!(fs::read(path(&root, name)).unwrap(), b"bad");
    }
}

#[test]
fn accounting_log_space_nonfiles_and_missing_references_reject() {
    for name in [
        "store.owner",
        "manifest",
        "maintenance",
        "generation-1",
        "generation-1/payload",
        "generation-1/journal",
        "generation-1/transaction.owner",
    ] {
        let (root, policy) = initialized();
        let file = path(&root, name);
        if file.exists() {
            fs::rename(&file, file.with_extension("saved")).unwrap();
        }
        if name != "generation-1" {
            fs::create_dir(&file).unwrap();
        }
        assert!(sample(&root, policy).is_err(), "{name}");
    }
}

#[test]
fn accounting_log_space_policy_mismatch_and_bounded_oversize_reject() {
    let (root, policy) = initialized();
    let before = root.log_body_io.snapshot();
    assert!(matches!(
        sample(&root, LogPolicy::new(128, 1).unwrap()),
        Err(FsError::InvalidLogPolicy)
    ));
    assert_eq!(root.log_body_io.snapshot(), before);
    fs::write(path(&root, "manifest"), vec![b'x'; 1100]).unwrap();
    let before = root.log_metadata_io.snapshot().bytes_read;
    assert!(matches!(
        sample(&root, policy),
        Err(FsError::CorruptLogStore)
    ));
    assert_eq!(
        root.log_metadata_io.snapshot().bytes_read - before,
        STORE_MAGIC.len() as u64 + 1025
    );
}

#[test]
fn accounting_log_space_validation_self_io_is_exact_and_separate() {
    let (root, policy) = initialized();
    let guard = root.namespace_guard().unwrap();
    let body = root.log_body_io.snapshot();
    let journal = root.log_journal_io.snapshot();
    let metadata = root.log_metadata_io.snapshot();
    let transaction = root.transaction_io.snapshot();
    let catalog = root.catalog_io.snapshot();
    let LogSpaceAccounting::CurrentManifest(space) = root.log_space_locked(policy, &guard).unwrap()
    else {
        panic!("expected managed log space")
    };
    assert_eq!(
        root.log_body_io.snapshot().bytes_read - body.bytes_read,
        space.payloads.logical_bytes
    );
    assert_eq!(
        root.log_journal_io.snapshot().bytes_read - journal.bytes_read,
        2 * space.journals.logical_bytes
    );
    assert_eq!(
        root.log_metadata_io.snapshot().bytes_read - metadata.bytes_read,
        space.control.logical_bytes
    );
    assert_eq!(
        root.transaction_io.snapshot().bytes_read - transaction.bytes_read,
        space.generation_markers.logical_bytes
    );
    assert_eq!(root.catalog_io.snapshot(), catalog);
    assert_eq!(root.host_io.snapshot(), PayloadIo::default());
    assert_eq!(
        root.log_body_io.snapshot().bytes_written,
        body.bytes_written
    );
    assert_eq!(
        root.log_journal_io.snapshot().bytes_written,
        journal.bytes_written
    );
    assert_eq!(
        root.log_metadata_io.snapshot().bytes_written,
        metadata.bytes_written
    );
    assert_eq!(
        root.transaction_io.snapshot().bytes_written,
        transaction.bytes_written
    );
}

#[test]
fn accounting_log_space_independent_open_resamples_persistent_space() {
    let (root, policy) = initialized();
    let expected = managed(&root, policy);
    let other = DataRoot::open(root.root()).unwrap();
    assert_eq!(other.log_body_io.snapshot(), PayloadIo::default());
    assert_eq!(managed(&other, policy), expected);
    assert_eq!(other.log_body_io.snapshot().bytes_written, 0);
}

#[test]
fn accounting_log_space_default_is_unselected_and_does_not_validate_logs() {
    let (root, _) = initialized();
    fs::write(path(&root, "manifest"), b"bad").unwrap();
    let before = (
        root.log_body_io.snapshot(),
        root.log_journal_io.snapshot(),
        root.log_metadata_io.snapshot(),
    );
    assert_eq!(
        root.accounting_as(&admin()).unwrap().log_space,
        LogSpaceAccounting::NotSelected
    );
    assert_eq!(
        (
            root.log_body_io.snapshot(),
            root.log_journal_io.snapshot(),
            root.log_metadata_io.snapshot()
        ),
        before
    );
}

#[test]
fn accounting_log_space_foreign_guard_and_nonadmin_fail_before_log_io() {
    let (root, policy) = initialized();
    let (other, _) = setup();
    let guard = other.namespace_guard().unwrap();
    let before = root.log_metadata_io.snapshot();
    assert!(matches!(
        root.log_space_locked(policy, &guard),
        Err(FsError::InvalidRoot)
    ));
    let mut user = admin();
    user.uid = 1000;
    assert!(matches!(
        root.accounting_with_log_as(&user, policy),
        Err(FsError::OwnershipDenied)
    ));
    assert_eq!(root.log_metadata_io.snapshot(), before);
}
