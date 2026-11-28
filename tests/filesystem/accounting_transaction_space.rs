//! Fixed control records keep their production gates and never adopt stages.
use super::*;
use crate::filesystem::{transaction, CounterAccuracy, PayloadIo};
use crate::users::Account;
use std::{assert, assert_eq, fs, matches, panic, vec};

fn admin() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn setup() -> DataRoot {
    DataRoot::open(&crate::test_support::marked_root(
        "accounting-transaction-space",
    ))
    .unwrap()
}
fn selected(value: TransactionControlSpaceAccounting) -> TransactionControlSpace {
    match value {
        TransactionControlSpaceAccounting::Current(space) => space,
        TransactionControlSpaceAccounting::NotSelected => panic!("expected selected controls"),
    }
}
fn sample(root: &DataRoot, guard: &NamespaceGuard<'_>) -> TransactionControlSpace {
    selected(collect(root, guard).unwrap())
}
fn seed(root: &DataRoot, guard: &NamespaceGuard<'_>) {
    let (store, name) = root.create_protocol_stage(guard).unwrap();
    let stage = store.open_dir(&name).unwrap();
    write_transaction_owner(&root.transaction_io, &store, &stage).unwrap();
}
fn read_delta(root: &DataRoot, before: PayloadIo, expected: u64) {
    let after = root.transaction_io.snapshot();
    assert_eq!(after.bytes_read - before.bytes_read, expected);
    assert!(after.read_calls > before.read_calls);
    assert_eq!(after.bytes_written, before.bytes_written);
    assert_eq!(after.read_errors, before.read_errors);
    assert_eq!(after.accuracy, CounterAccuracy::Exact);
}

#[test]
fn accounting_transaction_space_fresh_store_is_two_records_without_seed_creation() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    let before = root.transaction_io.snapshot();
    let space = sample(&root, &guard);
    assert_eq!(
        space.scope,
        TransactionControlSpaceScope::CurrentTransactionStoreControlRecords
    );
    assert_eq!(
        space.store_owner,
        ProtocolSpace {
            records: 1,
            logical_bytes: ROOTFS_DEFAULTS.transaction_store_magic.len() as u64,
        }
    );
    assert_eq!(
        space.replace_owner,
        TransactionReplaceOwnerSpace::NotPublished
    );
    assert_eq!(
        space.held_namespace_lock,
        ProtocolSpace {
            records: 1,
            logical_bytes: 0,
        }
    );
    assert_eq!(space.total.records, 2);
    assert_eq!(space.total.logical_bytes, space.store_owner.logical_bytes);
    assert!(!root.root().join(store_path()).join(REPLACE_OWNER).exists());
    read_delta(&root, before, space.store_owner.logical_bytes);
}

#[test]
fn accounting_transaction_space_published_seed_and_total_are_exact_without_stage_recovery() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    seed(&root, &guard);
    let store = root.root().join(store_path());
    fs::create_dir(store.join("txn-123-456")).unwrap();
    fs::write(store.join("txn-123-456/transaction.owner"), TX_MAGIC).unwrap();
    fs::write(store.join("txn-123-456/payload"), b"not selected").unwrap();
    fs::write(store.join("unknown"), b"keep unknown").unwrap();
    let before = root.transaction_io.snapshot();
    let space = sample(&root, &guard);
    assert_eq!(
        space.replace_owner,
        TransactionReplaceOwnerSpace::Published(ProtocolSpace {
            records: 1,
            logical_bytes: TX_MAGIC.len() as u64,
        })
    );
    assert_eq!(space.total.records, 3);
    assert_eq!(
        space.total.logical_bytes,
        ROOTFS_DEFAULTS.transaction_store_magic.len() as u64 + TX_MAGIC.len() as u64
    );
    read_delta(&root, before, space.total.logical_bytes);
    assert_eq!(fs::read(store.join("unknown")).unwrap(), b"keep unknown");
    assert_eq!(
        fs::read(store.join("txn-123-456/payload")).unwrap(),
        b"not selected"
    );
}

#[test]
fn accounting_transaction_space_lock_uses_held_handle_length_without_content_io() {
    let root = setup();
    drop(transaction::ensure_store(&root).unwrap());
    let lock = root.root().join(store_path()).join("store.lock");
    fs::write(&lock, b"lock content has no protocol meaning").unwrap();
    let guard = root.namespace_guard().unwrap();
    let before = root.transaction_io.snapshot();
    let space = sample(&root, &guard);
    assert_eq!(space.held_namespace_lock.records, 1);
    assert_eq!(space.held_namespace_lock.logical_bytes, 36);
    assert_eq!(
        space.total.logical_bytes,
        space.store_owner.logical_bytes + 36
    );
    read_delta(&root, before, space.store_owner.logical_bytes);
    drop(guard);
    assert_eq!(
        fs::read(lock).unwrap(),
        b"lock content has no protocol meaning"
    );
}

#[test]
fn accounting_transaction_space_bad_store_owner_rejects_and_preserves_actual_reads() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    let path = root.root().join(store_path()).join(STORE_MARKER);
    fs::write(&path, b"bad").unwrap();
    let before = root.transaction_io.snapshot();
    assert!(matches!(
        collect(&root, &guard),
        Err(FsError::UnownedTransactionStore)
    ));
    read_delta(&root, before, 3);
    assert_eq!(fs::read(path).unwrap(), b"bad");
}

#[test]
fn accounting_transaction_space_bad_seed_is_bounded_and_not_absent() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    let path = root.root().join(store_path()).join(REPLACE_OWNER);
    let bytes = vec![b'x'; TX_MAGIC.len() + 128];
    fs::write(&path, &bytes).unwrap();
    let before = root.transaction_io.snapshot();
    assert!(collect(&root, &guard).is_err());
    read_delta(
        &root,
        before,
        ROOTFS_DEFAULTS.transaction_store_magic.len() as u64 + TX_MAGIC.len() as u64 + 1,
    );
    assert_eq!(fs::read(path).unwrap(), bytes);
}

#[test]
fn accounting_transaction_space_directory_seed_fails_before_seed_content_read() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    let path = root.root().join(store_path()).join(REPLACE_OWNER);
    fs::create_dir(&path).unwrap();
    let before = root.transaction_io.snapshot();
    assert!(collect(&root, &guard).is_err());
    read_delta(
        &root,
        before,
        ROOTFS_DEFAULTS.transaction_store_magic.len() as u64,
    );
    assert!(path.is_dir());
}

#[test]
fn accounting_transaction_space_missing_store_owner_is_not_zero_space() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    let path = root.root().join(store_path()).join(STORE_MARKER);
    fs::remove_file(&path).unwrap();
    let before = root.transaction_io.snapshot();
    assert!(matches!(
        collect(&root, &guard),
        Err(FsError::UnownedTransactionStore)
    ));
    assert_eq!(root.transaction_io.snapshot(), before);
    assert!(!path.exists());
}

#[test]
fn accounting_transaction_space_foreign_guard_rejects_before_io() {
    let root = setup();
    let other = setup();
    let guard = other.namespace_guard().unwrap();
    let before = root.transaction_io.snapshot();
    assert!(matches!(collect(&root, &guard), Err(FsError::InvalidRoot)));
    assert_eq!(root.transaction_io.snapshot(), before);
}

#[test]
fn accounting_transaction_space_default_is_unselected_and_does_not_validate_seed() {
    let root = setup();
    let _ = root.namespace_guard().unwrap();
    let path = root.root().join(store_path()).join(REPLACE_OWNER);
    fs::write(&path, b"bad optional seed").unwrap();
    assert_eq!(
        root.accounting_as(&admin())
            .unwrap()
            .transaction_control_space,
        TransactionControlSpaceAccounting::NotSelected
    );
    assert!(root
        .accounting_with_transaction_controls_as(&admin())
        .is_err());
    assert_eq!(fs::read(path).unwrap(), b"bad optional seed");
}

#[test]
fn accounting_transaction_space_report_contains_own_reads_and_selection() {
    let root = setup();
    let report = root
        .accounting_with_transaction_controls_as(&admin())
        .unwrap();
    let space = selected(report.transaction_control_space);
    assert_eq!(space.total.records, 2);
    assert_eq!(report.transaction_io, root.transaction_io.snapshot());
    assert_eq!(
        report.application_version_space,
        crate::filesystem::ApplicationVersionSpaceAccounting::NotSelected
    );
    let before = root.transaction_io.snapshot();
    let next = root
        .accounting_with_transaction_controls_as(&admin())
        .unwrap();
    assert_eq!(selected(next.transaction_control_space), space);
    assert!(next.transaction_io.bytes_read > before.bytes_read);
}

#[test]
fn accounting_transaction_space_nonadmin_fails_before_store_creation() {
    let root = setup();
    let mut user = admin();
    user.name = "guest".into();
    user.uid = 1000;
    let before = root.transaction_io.snapshot();
    assert!(matches!(
        root.accounting_with_transaction_controls_as(&user),
        Err(FsError::OwnershipDenied)
    ));
    assert_eq!(root.transaction_io.snapshot(), before);
    assert!(!root.root().join(store_path()).exists());
}

#[test]
fn accounting_transaction_space_reopen_resamples_persistent_records_with_fresh_io() {
    let root = setup();
    {
        let guard = root.namespace_guard().unwrap();
        seed(&root, &guard);
    }
    let first = root
        .accounting_with_transaction_controls_as(&admin())
        .unwrap();
    let clone = root.clone_file_domain().unwrap();
    let other = DataRoot::open(root.root()).unwrap();
    assert_eq!(other.transaction_io.snapshot(), PayloadIo::default());
    let second = other
        .accounting_with_transaction_controls_as(&admin())
        .unwrap();
    assert_eq!(
        first.transaction_control_space,
        second.transaction_control_space
    );
    assert_eq!(
        clone.transaction_io.snapshot(),
        root.transaction_io.snapshot()
    );
    assert!(second.transaction_io.bytes_read > 0);
}
