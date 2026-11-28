//! Real shared transaction owner and private staging transfers.
use crate::filesystem::transaction::{self, NamespaceGuard, TX_MAGIC};
use crate::filesystem::{AccountingSnapshot, CounterAccuracy, DataRoot, TransactionIoScope};
use crate::users::{Account, Identity};
use std::path::Path;
use std::{assert, assert_eq, assert_ne};

fn admin() -> Account {
    Account {
        identity: Identity::Login,
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}

fn report(root: &DataRoot) -> AccountingSnapshot {
    root.accounting_as(&admin()).unwrap()
}

#[test]
fn accounting_transaction_owner_and_partial_protocol_stage_keep_real_transfers() {
    let mut root =
        DataRoot::open(&crate::test_support::marked_root("accounting-transactions")).unwrap();
    let store = transaction::ensure_store(&root).unwrap();
    let guard = NamespaceGuard::from_locked(&root, transaction::lock_store(&store).unwrap()).unwrap();
    let before = root.transaction_io.snapshot();
    root.publish_protocol_locked(Path::new("tmp/protocol-committed"), b"commit", true, &guard)
        .unwrap();
    let committed = root.transaction_io.snapshot();
    assert_eq!(
        committed.bytes_written - before.bytes_written,
        TX_MAGIC.len() as u64 + 6
    );
    assert_eq!(root.host_io.snapshot().bytes_written, 0);
    drop(guard);

    root.transaction_fault = crate::filesystem::types::TransactionFault::PartialProtocolStage;
    let guard = NamespaceGuard::from_locked(&root, transaction::lock_store(&store).unwrap()).unwrap();
    let before_failure = root.transaction_io.snapshot();
    assert!(root
        .publish_protocol_locked(Path::new("tmp/protocol-partial"), b"abcdef", true, &guard,)
        .is_err());
    let failed = root.transaction_io.snapshot();
    assert_eq!(failed.bytes_written - before_failure.bytes_written, 3);
    assert_eq!(failed.write_errors, 0);
    assert_eq!(failed.accuracy, CounterAccuracy::Exact);
    assert!(root.root().join("tmp/protocol-committed").exists());
    assert!(!root.root().join("tmp/protocol-partial").exists());
    drop(guard);

    let first = report(&root);
    let second = report(&root);
    assert_eq!(
        first.transaction_io_scope,
        TransactionIoScope::ProcessFamilySharedTransactionSinceOpen
    );
    assert!(first.transaction_io.bytes_written >= failed.bytes_written);
    assert!(second.transaction_io.bytes_read > first.transaction_io.bytes_read);
    assert_eq!(first.host_payload_io, second.host_payload_io);
    assert_eq!(first.log_body_io, second.log_body_io);
}

#[test]
fn accounting_transaction_counter_follows_family_clones_and_isolates_new_opens() {
    let path = crate::test_support::marked_root("accounting-transaction-family");
    let root = DataRoot::open(&path).unwrap();
    let clone = root.clone_file_domain().unwrap();
    let other = DataRoot::open(&path).unwrap();
    let store = transaction::ensure_store(&root).unwrap();
    let _lock = transaction::lock_store(&store).unwrap();
    store.create_dir("txn-accounting-family").unwrap();
    let stage = store.open_dir("txn-accounting-family").unwrap();
    let before = root.transaction_io.snapshot();

    transaction::write_transaction_owner(&root.transaction_io, &store, &stage).unwrap();

    let after = root.transaction_io.snapshot();
    assert_eq!(
        after.bytes_written - before.bytes_written,
        TX_MAGIC.len() as u64
    );
    assert_eq!(clone.transaction_io.snapshot(), after);
    assert_eq!(other.transaction_io.snapshot(), Default::default());
    assert_ne!(after, before);
}

#[test]
fn accounting_transactions_query_reports_the_counter_and_records_guard_reads() {
    let root = DataRoot::open(&crate::test_support::marked_root(
        "accounting-transaction-query",
    ))
    .unwrap();
    let first = report(&root);
    let second = report(&root);
    assert_eq!(
        second.transaction_io_scope,
        TransactionIoScope::ProcessFamilySharedTransactionSinceOpen
    );
    assert!(second.transaction_io.bytes_read > first.transaction_io.bytes_read);
    assert!(second.transaction_io.read_calls > first.transaction_io.read_calls);
    assert_ne!(second.transaction_io, Default::default());
    assert!(second.transaction_io.bytes_written > 0);
}
