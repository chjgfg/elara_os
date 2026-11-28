//! Real log APIs: body transfers remain observable after protocol failures.
use super::*;
use crate::filesystem::{CounterAccuracy, LogIoScope, LogJournalIoScope, PayloadIo};
use crate::users::Account;
use std::{assert, assert_eq, matches};

fn setup() -> (DataRoot, LogPolicy) {
    let root = DataRoot::open(&crate::test_support::marked_root("accounting-logs")).unwrap();
    let policy = LogPolicy::new(64, 1).unwrap();
    root.initialize_log(policy).unwrap();
    (root, policy)
}
fn actor() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn sample(root: &DataRoot) -> PayloadIo {
    let snapshot = root.accounting_as(&actor()).unwrap();
    assert_eq!(
        snapshot.log_body_io_scope,
        LogIoScope::ProcessFamilyLogApiBodySinceOpen
    );
    assert_eq!(snapshot.log_body_io.accuracy, CounterAccuracy::Exact);
    assert_eq!(snapshot.host_payload_io, PayloadIo::default());
    assert_eq!(snapshot.block_image_io, PayloadIo::default());
    snapshot.log_body_io
}

fn journal_sample(root: &DataRoot) -> PayloadIo {
    let snapshot = root.accounting_as(&actor()).unwrap();
    assert_eq!(
        snapshot.log_journal_io_scope,
        LogJournalIoScope::ProcessFamilyLogJournalSinceOpen
    );
    assert_eq!(snapshot.log_journal_io.accuracy, CounterAccuracy::Exact);
    snapshot.log_journal_io
}

#[test]
fn accounting_logs_append_tail_stats_and_queries_count_actual_body_only() {
    let (root, policy) = setup();
    let initial = sample(&root);
    let journal_initial = journal_sample(&root);
    assert_eq!((initial.bytes_read, initial.bytes_written), (0, 0));
    root.append_log(policy, b"first\n").unwrap();
    let append = sample(&root);
    let journal_append = journal_sample(&root);
    assert_eq!(append.bytes_written, 6);
    assert_eq!(append.bytes_read, 0);
    assert_eq!(append.write_calls, 1);
    assert_eq!(
        journal_append.bytes_written - journal_initial.bytes_written,
        super::proof(b"first\n").len() as u64
    );
    assert!(journal_append.bytes_read > journal_initial.bytes_read);
    assert_eq!(root.log_tail(policy, 1).unwrap(), ["first"]);
    let journal_after_tail = journal_sample(&root);
    assert!(journal_after_tail.bytes_read > journal_append.bytes_read);
    assert_eq!(sample(&root).bytes_read, 6);
    assert_eq!(root.log_stats(policy).unwrap().retained_body_bytes, 6);
    let journal_after_stats = journal_sample(&root);
    assert!(journal_after_stats.bytes_read > journal_after_tail.bytes_read);
    assert_eq!(sample(&root).bytes_read, 12);
    root.append_log(policy, b"next\n").unwrap();
    let after = sample(&root);
    assert_eq!((after.bytes_read, after.bytes_written), (18, 11));
    assert_eq!(sample(&root), after);
    assert_eq!(after.write_errors, 0);
    assert_eq!(after.read_errors, 0);
}

#[test]
fn accounting_logs_clone_shares_counter_but_new_open_starts_a_family() {
    let (root, policy) = setup();
    root.append_log(policy, b"first\n").unwrap();
    let clone = root.clone_file_domain().unwrap();
    let other = DataRoot::open(root.root()).unwrap();
    assert_eq!(sample(&other), PayloadIo::default());
    assert_eq!(clone.log_tail(policy, 1).unwrap(), ["first"]);
    assert_eq!(sample(&root), sample(&clone));
    assert_eq!(sample(&root).bytes_read, 6);
    assert_eq!(sample(&other).bytes_read, 0);
    other.log_tail(policy, 1).unwrap();
    assert_eq!(sample(&other).bytes_read, 6);
    assert_eq!(sample(&other).bytes_written, 0);
    let other_journal = journal_sample(&other);
    assert!(other_journal.bytes_read > 0);
    assert_eq!(other_journal.bytes_written, 0);
    let family_journal = journal_sample(&root);
    assert!(family_journal.bytes_read > 0);
    assert!(family_journal.bytes_written > 0);
    assert_eq!(journal_sample(&clone), family_journal);
    assert_eq!(journal_sample(&other), other_journal);
}

#[test]
fn accounting_logs_partial_append_keeps_transfers_without_claiming_an_io_error() {
    let (root, policy) = setup();
    root.append_log(policy, b"first\n").unwrap();
    let before = sample(&root);
    let journal_before = journal_sample(&root);
    let error = root.append_log_with_fault(policy, b"uncommitted\n", LogFault::PartialAppend);
    assert!(matches!(
        error,
        Err(FsError::LogAppendUnconfirmed {
            progress: LogWriteProgress::Known(6),
            ..
        })
    ));
    let after = sample(&root);
    let journal_after = journal_sample(&root);
    assert_eq!(after.bytes_written - before.bytes_written, 6);
    assert_eq!(after.bytes_read - before.bytes_read, 6);
    assert_eq!(after.write_calls - before.write_calls, 1);
    assert_eq!(after.write_errors, 0);
    assert!(journal_after.bytes_read > journal_before.bytes_read);
    assert_eq!(journal_after.bytes_written, journal_before.bytes_written);
    assert_eq!(root.log_tail(policy, 10).unwrap(), ["first"]);
    assert_eq!(sample(&root).bytes_read - after.bytes_read, 12);
    root.initialize_log(policy).unwrap();
    assert_eq!(sample(&root).bytes_written, after.bytes_written);
    assert_eq!(std::fs::read(root.root().join(VIEW)).unwrap(), b"first\n");
}

#[test]
fn accounting_logs_unpublished_and_partial_generations_are_never_refunded() {
    for (fault, written) in [
        (LogFault::AfterGeneration, 12),
        (LogFault::PartialGeneration, 6),
    ] {
        let (root, policy) = setup();
        root.append_log(policy, b"first\n").unwrap();
        let before = sample(&root);
        let journal_before = journal_sample(&root);
        assert!(root
            .append_log_with_fault(policy, b"unpublished\n", fault)
            .is_err());
        let failed = sample(&root);
        let journal_failed = journal_sample(&root);
        assert_eq!(failed.bytes_written - before.bytes_written, written);
        assert_eq!(failed.bytes_read - before.bytes_read, 6);
        assert!(journal_failed.bytes_read > journal_before.bytes_read);
        assert!(journal_failed.bytes_written > journal_before.bytes_written);
        root.initialize_log(policy).unwrap();
        assert_eq!(root.log_tail(policy, 10).unwrap(), ["first"]);
        assert_eq!(sample(&root).bytes_written, failed.bytes_written);
    }
}

#[test]
fn accounting_logs_corrupt_or_oversize_bodies_keep_actual_read_bytes() {
    for (bytes, expected) in [(b"other\n".to_vec(), 6), (std::vec![b'x'; 65], 65)] {
        let (root, policy) = setup();
        root.append_log(policy, b"first\n").unwrap();
        let payload = root.root().join("var/log/.elara-logs/generation-1/payload");
        std::fs::write(&payload, &bytes).unwrap();
        let before = sample(&root);
        assert!(matches!(
            root.log_tail(policy, 1),
            Err(FsError::CorruptLogStore)
        ));
        let after = sample(&root);
        assert_eq!(after.bytes_read - before.bytes_read, expected);
        assert_eq!(after.bytes_written, before.bytes_written);
        assert_eq!(after.read_errors, 0);
        assert_eq!(std::fs::read(payload).unwrap(), bytes);
    }
}

#[test]
fn accounting_logs_legacy_tail_and_rejection_before_body_io_are_distinct() {
    let root = DataRoot::open(&crate::test_support::marked_root("accounting-legacy-log")).unwrap();
    let policy = LogPolicy::new(64, 1).unwrap();
    std::fs::write(root.root().join(VIEW), b"legacy\n").unwrap();
    assert_eq!(
        root.initialize_log(policy).unwrap(),
        LogMode::LegacyReadOnly
    );
    root.log_stats(policy).unwrap();
    assert_eq!(sample(&root), PayloadIo::default());
    assert!(root.log_tail(policy, 0).is_err());
    assert!(root.append_log(policy, b"blocked\n").is_err());
    assert_eq!(sample(&root), PayloadIo::default());
    assert_eq!(root.log_tail(policy, 1).unwrap(), ["legacy"]);
    assert_eq!(sample(&root).bytes_read, 7);
    assert_eq!(sample(&root).bytes_written, 0);
    let (managed, policy) = setup();
    managed.append_log(policy, b"first\n").unwrap();
    std::fs::write(
        managed
            .root()
            .join("var/log/.elara-logs/generation-1/journal"),
        b"bad",
    )
    .unwrap();
    let before = sample(&managed);
    let journal_before = journal_sample(&managed);
    assert!(managed.log_tail(policy, 1).is_err());
    assert_eq!(sample(&managed), before);
    assert!(journal_sample(&managed).bytes_read > journal_before.bytes_read);
}

#[test]
fn accounting_logs_rotation_counts_new_body_once_and_stats_reads_all_retained() {
    let (root, policy) = setup();
    let record = b"abcdefghijklmnopqrstuvwxyz12345\n";
    let mut rotations = 0;
    let journal_before = journal_sample(&root);
    for index in 1..=5 {
        let before = journal_sample(&root);
        let rotated = root.append_log(policy, record).unwrap().rotated;
        let after = journal_sample(&root);
        if rotated {
            let new_generation = (rotations + 2) as u64;
            let expected = super::journal_header(new_generation).len()
                + super::proof(b"").len()
                + super::proof(record).len();
            assert_eq!(after.bytes_written - before.bytes_written, expected as u64);
        }
        rotations += usize::from(rotated);
        assert_eq!(sample(&root).bytes_written, index * record.len() as u64);
    }
    assert_eq!(rotations, 2);
    let before = sample(&root);
    let stats = root.log_stats(policy).unwrap();
    assert_eq!(stats.retained_body_bytes, 96);
    assert_eq!(sample(&root).bytes_read - before.bytes_read, 96);
    let journal_after = journal_sample(&root);
    assert!(journal_after.bytes_written > journal_before.bytes_written);
    assert!(journal_after.bytes_read > journal_before.bytes_read);
}
