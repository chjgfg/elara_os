//! Pending read accounting is independent of archive/ledger readers.
use super::*;
use crate::filesystem::{CounterAccuracy, PayloadIo};
use std::{assert, assert_eq, fs, matches};

#[test]
fn accounting_intent_update_v1_v2_reads_are_exact_and_canonical_failure_is_retained() {
    let root = DataRoot::open(&crate::test_support::marked_root(
        "accounting-update-intent",
    ))
    .unwrap();
    let guard = root.namespace_guard().unwrap();
    root.ensure_owner_store(&guard).unwrap();
    let old = default_ledger();
    let mut new = old.clone();
    new.active = 2;
    new.previous = Some(1);
    new.next = 3;
    let intent = UpdateIntent {
        phase: Phase::Preparing,
        resource: ResourceId(1),
        target: "/opt/metered".into(),
        old,
        new,
        old_stage: stage_name(ResourceId(1), 1, "old"),
        new_stage: stage_name(ResourceId(1), 2, "new"),
        old_archive_digest: None,
        new_archive_digest: None,
        tree: None,
    };
    for magic in [UPDATE_MAGIC_V1, UPDATE_MAGIC] {
        let bytes = encode(magic, &intent).unwrap();
        fs::write(root.root().join(pending_path()), &bytes).unwrap();
        let before = root.transaction_io.snapshot();
        let read = read_pending(&root).unwrap();
        assert_eq!(encode(magic, &read).unwrap(), bytes);
        let after = root.transaction_io.snapshot();
        assert_eq!(after.bytes_read - before.bytes_read, bytes.len() as u64);
        assert!(after.read_calls > before.read_calls);
        assert_eq!(after.bytes_written, before.bytes_written);
        assert_eq!(after.read_errors, before.read_errors);
        assert_eq!(after.accuracy, CounterAccuracy::Exact);
        let mut noncanonical = bytes;
        noncanonical.push(b' ');
        fs::write(root.root().join(pending_path()), &noncanonical).unwrap();
        let before = root.transaction_io.snapshot();
        assert!(matches!(
            read_pending(&root),
            Err(FsError::InvalidOwnershipRecord)
        ));
        assert_eq!(
            root.transaction_io.snapshot().bytes_read - before.bytes_read,
            noncanonical.len() as u64
        );
        assert_eq!(
            root.transaction_io.snapshot().read_errors,
            before.read_errors
        );
        assert_eq!(
            fs::read(root.root().join(pending_path())).unwrap(),
            noncanonical
        );
    }
    assert_eq!(root.host_io.snapshot(), PayloadIo::default());
}

#[test]
fn accounting_intent_update_other_record_reader_is_not_charged_as_intent() {
    let root = DataRoot::open(&crate::test_support::marked_root(
        "accounting-update-record",
    ))
    .unwrap();
    let guard = root.namespace_guard().unwrap();
    root.ensure_owner_store(&guard).unwrap();
    let path = ledger_path(ResourceId(1));
    let bytes = encode_ledger(&default_ledger()).unwrap();
    fs::write(root.root().join(&path), &bytes).unwrap();
    let before = root.transaction_io.snapshot();
    assert_eq!(read_bytes(&root, &path, MAX_RECORD).unwrap(), bytes);
    assert_eq!(root.transaction_io.snapshot(), before);
    assert_eq!(root.host_io.snapshot(), PayloadIo::default());
}
