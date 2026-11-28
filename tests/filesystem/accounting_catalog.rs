//! Count direct catalog transfers at the production parsing/recovery boundaries.
use super::*;
use crate::filesystem::{CatalogIoScope, CounterAccuracy, PayloadIo};
use std::{assert, assert_eq, fs, matches, unreachable, vec};

fn admin() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn setup() -> DataRoot {
    DataRoot::open(&crate::test_support::marked_root("accounting-catalog")).unwrap()
}
fn file(root: &DataRoot, name: &str) -> std::path::PathBuf {
    root.root().join(store_path()).join(name)
}
fn length(root: &DataRoot, name: &str) -> u64 {
    fs::read(file(root, name)).map_or(0, |bytes| bytes.len() as u64)
}
fn untouched_other_channels(root: &DataRoot) {
    for value in [
        root.host_io.snapshot(),
        root.block_io.snapshot(),
        root.log_body_io.snapshot(),
        root.log_journal_io.snapshot(),
        root.log_metadata_io.snapshot(),
    ] {
        assert_eq!(value, PayloadIo::default());
    }
}

#[test]
fn accounting_catalog_legacy_reads_and_initial_marker_write_are_exact() {
    let root = setup();
    assert_eq!(root.catalog_io.snapshot(), PayloadIo::default());
    let guard = root.namespace_guard().unwrap();
    let store = root.ensure_owner_store(&guard).unwrap();
    let initialized = root.catalog_io.snapshot();
    assert_eq!(
        initialized.bytes_written,
        super::super::ownership::STORE_MAGIC.len() as u64
    );
    assert_eq!(initialized.write_calls, 1);
    assert_eq!(initialized.accuracy, CounterAccuracy::Exact);
    assert!(root.transaction_io.snapshot().bytes_written > length(&root, FILE_CATALOG));
    let before = root.catalog_io.snapshot();
    root.owner_store_state().unwrap().unwrap();
    assert_eq!(
        root.catalog_io.snapshot().bytes_read - before.bytes_read,
        length(&root, STORE_OWNER)
    );
    let before = root.catalog_io.snapshot();
    root.load_owner_catalog(&store).unwrap();
    assert_eq!(
        root.catalog_io.snapshot().bytes_read - before.bytes_read,
        length(&root, STORE_OWNER) + length(&root, FILE_CATALOG)
    );
    let access = AccessCatalog::default().encode().unwrap();
    fs::write(file(&root, ACCESS_CATALOG), &access).unwrap();
    let before = root.catalog_io.snapshot();
    root.read_legacy_access_catalog(&store).unwrap();
    assert_eq!(
        root.catalog_io.snapshot().bytes_read - before.bytes_read,
        access.len() as u64
    );
    assert_eq!(
        root.catalog_io.snapshot().bytes_written,
        initialized.bytes_written
    );
    untouched_other_channels(&root);
}

#[test]
fn accounting_catalog_joint_publication_is_only_transaction_io() {
    let root = setup();
    root.upgrade_catalog_as(&admin()).unwrap();
    let store = root.existing_owner_store().unwrap().unwrap();
    let before = root.catalog_io.snapshot();
    let transaction = root.transaction_io.snapshot();
    let (files, access) = root.joint_catalogs(&store).unwrap();
    assert_eq!(
        root.catalog_io.snapshot().bytes_read - before.bytes_read,
        length(&root, JOINT_NAME)
    );
    assert_eq!(root.transaction_io.snapshot(), transaction);
    let guard = root.namespace_guard().unwrap();
    root.publish_joint_catalogs_locked(&files, &access, &guard)
        .unwrap();
    assert_eq!(
        root.catalog_io.snapshot().bytes_written,
        before.bytes_written
    );
    assert!(root.transaction_io.snapshot().bytes_written > transaction.bytes_written);
    assert_eq!(
        before.bytes_written,
        super::super::ownership::STORE_MAGIC.len() as u64
    );
    untouched_other_channels(&root);
}

#[test]
fn accounting_catalog_clone_shares_and_independent_open_resets() {
    let root = setup();
    root.upgrade_catalog_as(&admin()).unwrap();
    let clone = root.clone_file_domain().unwrap();
    let other = DataRoot::open(root.root()).unwrap();
    assert_eq!(other.catalog_io.snapshot(), PayloadIo::default());
    let before = root.catalog_io.snapshot();
    clone.owner_store_state().unwrap().unwrap();
    assert_eq!(
        root.catalog_io.snapshot().bytes_read - before.bytes_read,
        length(&root, STORE_OWNER)
    );
    assert_eq!(root.catalog_io.snapshot(), clone.catalog_io.snapshot());
    assert_eq!(other.catalog_io.snapshot(), PayloadIo::default());
    other.owner_store_state().unwrap().unwrap();
    assert_eq!(
        other.catalog_io.snapshot().bytes_read,
        length(&root, STORE_OWNER)
    );
    assert_eq!(other.catalog_io.snapshot().bytes_written, 0);
    assert_eq!(root.catalog_io.snapshot(), clone.catalog_io.snapshot());
}

#[test]
fn accounting_catalog_bad_store_owner_is_bounded_and_not_a_read_error() {
    for bytes in [vec![], b"bad".to_vec(), vec![b'x'; 70]] {
        let root = setup();
        let guard = root.namespace_guard().unwrap();
        root.ensure_owner_store(&guard).unwrap();
        fs::write(file(&root, STORE_OWNER), &bytes).unwrap();
        let before = root.catalog_io.snapshot();
        assert!(matches!(
            root.owner_store_state(),
            Err(FsError::UnownedOwnershipStore)
        ));
        let after = root.catalog_io.snapshot();
        assert_eq!(
            after.bytes_read - before.bytes_read,
            bytes.len().min(33) as u64
        );
        assert!(after.read_calls > before.read_calls);
        assert_eq!(after.read_errors, before.read_errors);
        assert_eq!(after.bytes_written, before.bytes_written);
        assert_eq!(fs::read(file(&root, STORE_OWNER)).unwrap(), bytes);
    }
}

#[test]
fn accounting_catalog_bad_and_oversize_records_keep_bounded_reads() {
    for (name, limit) in [
        (FILE_CATALOG, MAX_CATALOG_BYTES),
        (ACCESS_CATALOG, MAX_ACCESS_BYTES),
        (JOINT_NAME, ROOTFS_DEFAULTS.max_transaction_bytes),
        (MIGRATION_NAME, ROOTFS_DEFAULTS.max_transaction_bytes),
    ] {
        for bytes in [b"broken".to_vec(), vec![b'x'; limit + 7]] {
            let root = setup();
            let guard = root.namespace_guard().unwrap();
            let store = root.ensure_owner_store(&guard).unwrap();
            fs::write(file(&root, name), &bytes).unwrap();
            let before = root.catalog_io.snapshot();
            let result = match name {
                FILE_CATALOG => root.load_owner_catalog(&store).map(|_| ()),
                ACCESS_CATALOG => root.read_legacy_access_catalog(&store).map(|_| ()),
                JOINT_NAME => root.joint_catalogs(&store).map(|_| ()),
                MIGRATION_NAME => root
                    .finish_catalog_migration_locked(&guard, CatalogFault::None)
                    .map(|_| ()),
                _ => unreachable!(),
            };
            if bytes.len() > limit {
                assert!(matches!(result, Err(FsError::OwnershipCapacity)), "{name}");
            } else {
                assert!(
                    matches!(result, Err(FsError::InvalidOwnershipRecord)),
                    "{name}"
                );
            }
            let marker = if name == FILE_CATALOG || name == MIGRATION_NAME {
                length(&root, STORE_OWNER)
            } else {
                0
            };
            let after = root.catalog_io.snapshot();
            assert_eq!(
                after.bytes_read - before.bytes_read,
                marker + bytes.len().min(limit + 1) as u64,
                "{name}"
            );
            assert_eq!(after.read_errors, before.read_errors);
            assert_eq!(after.bytes_written, before.bytes_written);
            assert_eq!(fs::read(file(&root, name)).unwrap(), bytes);
        }
    }
}

#[test]
fn accounting_catalog_type_and_permission_rejection_precede_content_io() {
    for name in [
        STORE_OWNER,
        FILE_CATALOG,
        ACCESS_CATALOG,
        JOINT_NAME,
        MIGRATION_NAME,
    ] {
        let root = setup();
        let guard = root.namespace_guard().unwrap();
        let store = root.ensure_owner_store(&guard).unwrap();
        let path = file(&root, name);
        if path.is_file() {
            fs::remove_file(&path).unwrap();
        }
        fs::create_dir(&path).unwrap();
        let before = root.catalog_io.snapshot();
        let result = if name == STORE_OWNER {
            root.owner_store_state().map(|_| ())
        } else {
            root.read_catalog_bytes(&store, Path::new(name), 128)
                .map(|_| ())
        };
        assert!(result.is_err(), "{name}");
        assert_eq!(root.catalog_io.snapshot(), before, "{name}");
    }
    let root = setup();
    root.upgrade_catalog_as(&admin()).unwrap();
    let before = root.catalog_io.snapshot();
    let mut user = admin();
    user.uid = 1000;
    assert!(matches!(
        root.accounting_as(&user),
        Err(FsError::OwnershipDenied)
    ));
    assert!(matches!(
        root.upgrade_catalog_as(&user),
        Err(FsError::OwnershipDenied)
    ));
    assert_eq!(root.catalog_io.snapshot(), before);
}

#[test]
fn accounting_catalog_each_migration_checkpoint_counts_recovery_comparisons() {
    for present_access in [false, true] {
        for fault in [
            CatalogFault::AfterIntent,
            CatalogFault::AfterJoint,
            CatalogFault::AfterMarker,
            CatalogFault::AfterFilesRetired,
            CatalogFault::AfterAccessRetired,
        ] {
            let root = setup();
            let guard = root.namespace_guard().unwrap();
            root.ensure_owner_store(&guard).unwrap();
            if present_access {
                fs::write(
                    file(&root, ACCESS_CATALOG),
                    AccessCatalog::default().encode().unwrap(),
                )
                .unwrap();
            }
            let prepared_before = root.catalog_io.snapshot();
            let prepared_reads = 2 * length(&root, STORE_OWNER)
                + length(&root, FILE_CATALOG)
                + length(&root, ACCESS_CATALOG);
            assert!(root.upgrade_catalog_locked(&guard, fault).is_err());
            if matches!(fault, CatalogFault::AfterIntent) {
                assert_eq!(
                    root.catalog_io.snapshot().bytes_read - prepared_before.bytes_read,
                    prepared_reads
                );
                assert_eq!(
                    root.catalog_io.snapshot().bytes_written,
                    prepared_before.bytes_written
                );
            }
            let before = root.catalog_io.snapshot();
            let expected = 2 * length(&root, STORE_OWNER)
                + length(&root, MIGRATION_NAME)
                + length(&root, FILE_CATALOG)
                + length(&root, ACCESS_CATALOG)
                + length(&root, JOINT_NAME);
            root.finish_catalog_migration_locked(&guard, CatalogFault::None)
                .unwrap();
            let after = root.catalog_io.snapshot();
            assert_eq!(after.bytes_read - before.bytes_read, expected);
            assert_eq!(after.bytes_written, before.bytes_written);
            assert_eq!(after.read_errors, 0);
            assert_eq!(after.write_errors, 0);
            assert_eq!(
                fs::read(file(&root, STORE_OWNER)).unwrap(),
                JOINT_STORE_MAGIC
            );
            for name in [FILE_CATALOG, ACCESS_CATALOG, MIGRATION_NAME] {
                assert!(!file(&root, name).exists(), "{name}");
            }
            drop(guard);
            root.recover_transactions().unwrap();
            root.upgrade_catalog_as(&admin()).unwrap();
            assert_eq!(
                root.catalog_io.snapshot().bytes_written,
                before.bytes_written
            );
        }
    }
}

#[test]
fn accounting_catalog_failed_recovery_keeps_transfers_and_foreign_bytes() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    root.ensure_owner_store(&guard).unwrap();
    assert!(root
        .upgrade_catalog_locked(&guard, CatalogFault::AfterIntent)
        .is_err());
    let mut bytes = fs::read(file(&root, FILE_CATALOG)).unwrap();
    bytes[0] ^= 1;
    fs::write(file(&root, FILE_CATALOG), &bytes).unwrap();
    let expected =
        2 * length(&root, STORE_OWNER) + length(&root, MIGRATION_NAME) + bytes.len() as u64;
    let before = root.catalog_io.snapshot();
    assert!(matches!(
        root.finish_catalog_migration_locked(&guard, CatalogFault::None),
        Err(FsError::OwnershipRecoveryBlocked)
    ));
    let after = root.catalog_io.snapshot();
    assert_eq!(after.bytes_read - before.bytes_read, expected);
    assert_eq!(after.read_errors, before.read_errors);
    assert_eq!(after.bytes_written, before.bytes_written);
    assert_eq!(fs::read(file(&root, FILE_CATALOG)).unwrap(), bytes);
    assert!(file(&root, MIGRATION_NAME).is_file());
    assert!(!file(&root, JOINT_NAME).exists());
}

#[test]
fn accounting_catalog_report_includes_its_own_reads_without_payload_io() {
    let root = setup();
    assert_eq!(
        root.accounting_as(&admin()).unwrap().catalog_io,
        PayloadIo::default()
    );
    root.upgrade_catalog_as(&admin()).unwrap();
    let before = root.catalog_io.snapshot();
    let report = root.accounting_as(&admin()).unwrap();
    assert_eq!(
        report.catalog_io_scope,
        CatalogIoScope::ProcessFamilyNamespaceCatalogSinceOpen
    );
    assert_eq!(report.catalog_io, root.catalog_io.snapshot());
    assert!(report.catalog_io.bytes_read > before.bytes_read);
    assert_eq!(report.catalog_io.bytes_written, before.bytes_written);
    let next = root.accounting_as(&admin()).unwrap();
    assert_eq!(
        next.catalog_io.bytes_read - report.catalog_io.bytes_read,
        report.catalog_io.bytes_read - before.bytes_read
    );
    assert_eq!(next.catalog_io.bytes_written, before.bytes_written);
    assert_eq!(next.catalog_io.accuracy, CounterAccuracy::Exact);
    untouched_other_channels(&root);
}
