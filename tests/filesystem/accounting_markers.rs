//! Count actual object-marker transfers without counting hard links as copies.
use super::*;
use crate::filesystem::{CounterAccuracy, DeleteCondition, HostFileKind, PayloadIo};
use std::{assert, assert_eq, fs, matches, unreachable, vec};

fn setup() -> DataRoot {
    DataRoot::open(&crate::test_support::marked_root(
        "accounting-object-marker",
    ))
    .unwrap()
}
fn info() -> OwnedFileInfo {
    OwnedFileInfo {
        kind: HostFileKind::Regular,
        id: ObjectId(7),
        storage_generation: 3,
        path: "/tmp/metered".into(),
        owner: FileOwner {
            uid: 1000,
            gid: 1000,
        },
        mode: VirtualMode::new(0o600).unwrap(),
        storage_class: OwnedStorageClass::Temporary,
        delete_condition: DeleteCondition::OwnerRequest,
    }
}
fn seed(root: &DataRoot, info: &OwnedFileInfo) {
    let guard = root.namespace_guard().unwrap();
    root.ensure_owner_store(&guard).unwrap();
    fs::write(root.root().join(marker(info)), object_magic(info)).unwrap();
    fs::write(root.root().join(payload(info)), b"payload").unwrap();
}
fn read_delta(root: &DataRoot, before: PayloadIo, bytes: usize) {
    let after = root.catalog_io.snapshot();
    assert_eq!(after.bytes_read - before.bytes_read, bytes as u64);
    assert!(after.read_calls > before.read_calls);
    assert_eq!(after.read_errors, before.read_errors);
    assert_eq!(after.bytes_written, before.bytes_written);
    assert_eq!(after.write_calls, before.write_calls);
    assert_eq!(after.accuracy, CounterAccuracy::Exact);
}

#[test]
fn accounting_marker_owned_stage_writes_both_markers_once_and_payload_separately() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    root.ensure_owner_store(&guard).unwrap();
    let info = info();
    let transaction = root.transaction_io.snapshot();
    let catalog = root.catalog_io.snapshot();
    let host = root.host_io.snapshot();
    let stage = root
        .prepare_owned_payload(&info, b"abcdef", &guard)
        .unwrap();
    let after = root.transaction_io.snapshot();
    assert_eq!(
        after.bytes_written - transaction.bytes_written,
        (OWNED_TX_MAGIC.len() + object_magic(&info).len()) as u64
    );
    assert_eq!(after.write_calls - transaction.write_calls, 2);
    assert_eq!(after.write_errors, transaction.write_errors);
    assert_eq!(
        root.host_io.snapshot().bytes_written - host.bytes_written,
        6
    );
    assert_eq!(root.catalog_io.snapshot(), catalog);
    let path = root.root().join(tx_path()).join(stage);
    assert_eq!(fs::read(path.join(TX_OWNER)).unwrap(), OWNED_TX_MAGIC);
    assert_eq!(
        fs::read(path.join("object.owner")).unwrap(),
        object_magic(&info)
    );
    assert_eq!(fs::read(path.join("payload")).unwrap(), b"abcdef");
}

#[test]
fn accounting_marker_install_reads_stage_and_existing_marker_without_copy_writes() {
    for existing in [false, true] {
        let root = setup();
        let guard = root.namespace_guard().unwrap();
        root.ensure_owner_store(&guard).unwrap();
        let info = info();
        let stage = root
            .prepare_owned_payload(&info, b"abcdef", &guard)
            .unwrap();
        if existing {
            root.dir
                .hard_link(
                    tx_path().join(&stage).join("object.owner"),
                    &root.dir,
                    marker(&info),
                )
                .unwrap();
        }
        let transaction = root.transaction_io.snapshot();
        let catalog = root.catalog_io.snapshot();
        let host = root.host_io.snapshot();
        root.install_owned_payload(&info, &stage, &guard).unwrap();
        let after = root.transaction_io.snapshot();
        assert_eq!(
            after.bytes_read - transaction.bytes_read,
            (OWNED_TX_MAGIC.len() + object_magic(&info).len()) as u64
        );
        assert_eq!(after.bytes_written, transaction.bytes_written);
        assert_eq!(after.write_calls, transaction.write_calls);
        read_delta(
            &root,
            catalog,
            object_magic(&info).len() * if existing { 2 } else { 1 },
        );
        assert_eq!(root.host_io.snapshot(), host);
        assert_eq!(
            fs::read(root.root().join(payload(&info))).unwrap(),
            b"abcdef"
        );
    }
}

#[test]
fn accounting_marker_bad_stage_retains_expected_plus_one_read_without_publication() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    root.ensure_owner_store(&guard).unwrap();
    let info = info();
    let stage = root
        .prepare_owned_payload(&info, b"abcdef", &guard)
        .unwrap();
    let bytes = vec![b'x'; object_magic(&info).len() + 9];
    let path = root
        .root()
        .join(tx_path())
        .join(&stage)
        .join("object.owner");
    fs::write(&path, &bytes).unwrap();
    let transaction = root.transaction_io.snapshot();
    let catalog = root.catalog_io.snapshot();
    let host = root.host_io.snapshot();
    assert!(matches!(
        root.install_owned_payload(&info, &stage, &guard),
        Err(FsError::InvalidOwnershipRecord)
    ));
    let after = root.transaction_io.snapshot();
    assert_eq!(
        after.bytes_read - transaction.bytes_read,
        (OWNED_TX_MAGIC.len() + object_magic(&info).len() + 1) as u64
    );
    assert_eq!(after.read_errors, transaction.read_errors);
    assert_eq!(after.bytes_written, transaction.bytes_written);
    assert_eq!(root.catalog_io.snapshot(), catalog);
    assert_eq!(root.host_io.snapshot(), host);
    assert!(!root.root().join(payload(&info)).exists());
    assert!(!root.root().join(marker(&info)).exists());
    assert_eq!(fs::read(path).unwrap(), bytes);
}

#[test]
fn accounting_marker_verify_storage_reads_only_marker_not_payload() {
    let root = setup();
    let info = info();
    seed(&root, &info);
    let catalog = root.catalog_io.snapshot();
    let transaction = root.transaction_io.snapshot();
    root.verify_storage(&info).unwrap();
    read_delta(&root, catalog, object_magic(&info).len());
    assert_eq!(root.transaction_io.snapshot(), transaction);
    assert_eq!(root.host_io.snapshot(), PayloadIo::default());
}

#[test]
fn accounting_marker_invalid_and_oversize_storage_keeps_bounded_bytes() {
    for bytes in [vec![], b"invalid".to_vec(), vec![b'x'; 160]] {
        let root = setup();
        let info = info();
        seed(&root, &info);
        fs::write(root.root().join(marker(&info)), &bytes).unwrap();
        let before = root.catalog_io.snapshot();
        let result = root.verify_storage(&info);
        if bytes.len() > 128 {
            assert!(matches!(result, Err(FsError::OwnershipCapacity)));
        } else {
            assert!(matches!(result, Err(FsError::InvalidOwnershipRecord)));
        }
        read_delta(&root, before, bytes.len().min(129));
        assert_eq!(fs::read(root.root().join(marker(&info))).unwrap(), bytes);
        assert_eq!(
            fs::read(root.root().join(payload(&info))).unwrap(),
            b"payload"
        );
    }
}

#[test]
fn accounting_marker_type_and_missing_rejections_precede_content_reads() {
    let root = setup();
    let info = info();
    seed(&root, &info);
    let path = root.root().join(marker(&info));
    fs::remove_file(&path).unwrap();
    let before = root.catalog_io.snapshot();
    assert!(root.verify_storage(&info).is_err());
    assert_eq!(root.catalog_io.snapshot(), before);
    fs::create_dir(&path).unwrap();
    assert!(matches!(
        root.verify_storage(&info),
        Err(FsError::InvalidOwnershipRecord)
    ));
    assert_eq!(root.catalog_io.snapshot(), before);
    assert_eq!(root.host_io.snapshot(), PayloadIo::default());
}

#[test]
fn accounting_marker_retirement_failure_and_retry_retain_both_reads() {
    let root = setup();
    let info = info();
    seed(&root, &info);
    let before = root.catalog_io.snapshot();
    let transaction = root.transaction_io.snapshot();
    assert!(matches!(
        root.retire_owned_storage(&info, OwnershipFault::AfterOldPayloadRemoval),
        Err(FsError::Io(_))
    ));
    read_delta(&root, before, object_magic(&info).len());
    assert!(!root.root().join(payload(&info)).exists());
    assert!(root.root().join(marker(&info)).is_file());
    root.retire_owned_storage(&info, OwnershipFault::None)
        .unwrap();
    read_delta(&root, before, 2 * object_magic(&info).len());
    assert!(!root.root().join(marker(&info)).exists());
    assert_eq!(root.transaction_io.snapshot(), transaction);
}

#[test]
fn accounting_marker_clone_shares_direct_reads_and_independent_open_resets() {
    let root = setup();
    let info = info();
    seed(&root, &info);
    let clone = root.clone_file_domain().unwrap();
    let other = DataRoot::open(root.root()).unwrap();
    assert_eq!(other.catalog_io.snapshot(), PayloadIo::default());
    let before = root.catalog_io.snapshot();
    clone.verify_storage(&info).unwrap();
    read_delta(&root, before, object_magic(&info).len());
    assert_eq!(clone.catalog_io.snapshot(), root.catalog_io.snapshot());
    other.verify_storage(&info).unwrap();
    assert_eq!(
        other.catalog_io.snapshot().bytes_read,
        object_magic(&info).len() as u64
    );
    assert_eq!(other.catalog_io.snapshot().bytes_written, 0);
    assert_eq!(clone.catalog_io.snapshot(), root.catalog_io.snapshot());
}

#[test]
fn accounting_marker_space_query_includes_binding_reads_in_its_own_catalog_io() {
    let root = setup();
    let admin = Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    };
    root.upgrade_catalog_as(&admin).unwrap();
    root.create_owned_file(
        &admin,
        "/tmp/query",
        b"payload",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    let OwnershipState::Managed(info) = root.owned_file_info("/tmp/query").unwrap() else {
        unreachable!()
    };
    let guard = root.namespace_guard().unwrap();
    let before = root.catalog_io.snapshot();
    let host = root.host_io.snapshot();
    let transaction = root.transaction_io.snapshot();
    let space = root.host_payload_space_locked(&guard).unwrap();
    assert_eq!(space.total.logical_bytes, 7);
    let store = root.root().join(store_path());
    let expected = 2 * fs::read(store.join("store.owner")).unwrap().len()
        + fs::read(store.join("namespace.catalog")).unwrap().len()
        + object_magic(&info).len();
    read_delta(&root, before, expected);
    assert_eq!(root.host_io.snapshot(), host);
    assert_eq!(root.transaction_io.snapshot(), transaction);
    drop(guard);
    let report = root.accounting_as(&admin).unwrap();
    assert_eq!(report.catalog_io, root.catalog_io.snapshot());
    assert_eq!(report.host_payload_io, host);
}
