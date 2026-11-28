//! The two linked directory-marker names are two reads, not copy writes.
use super::*;
use crate::filesystem::{CounterAccuracy, PayloadIo};
use std::{assert, assert_eq, format, fs, matches, unreachable, vec};

fn user(uid: u32) -> Account {
    Account {
        identity: Default::default(),
        name: format!("u{uid}"),
        uid,
        home: format!("/home/u{uid}"),
    }
}
fn setup() -> (DataRoot, DirectoryInfo, AccessCatalog) {
    let root = DataRoot::open(&crate::test_support::marked_root(
        "accounting-directory-marker",
    ))
    .unwrap();
    root.create_directory_as(
        &user(1000),
        "/tmp/metered",
        super::super::CreationOptions {
            umask: super::super::Umask::new(0o077).unwrap(),
            scope: None,
        },
    )
    .unwrap();
    let catalog = root.load_access_catalog().unwrap();
    let info = catalog.directories.get("/tmp/metered").unwrap();
    (root, info, catalog)
}
fn read_delta(root: &DataRoot, before: PayloadIo, bytes: usize) {
    let after = root.catalog_io.snapshot();
    assert_eq!(after.bytes_read - before.bytes_read, bytes as u64);
    assert!(after.read_calls > before.read_calls);
    assert_eq!(after.read_errors, before.read_errors);
    assert_eq!(after.bytes_written, before.bytes_written);
    assert_eq!(after.accuracy, CounterAccuracy::Exact);
}

#[test]
fn accounting_marker_directory_reads_both_names_without_content_writes() {
    let (root, info, catalog) = setup();
    let _guard = root.namespace_guard().unwrap();
    let before = root.catalog_io.snapshot();
    let transaction = root.transaction_io.snapshot();
    root.directory_access_locked(&user(1000), &info, 5, &catalog)
        .unwrap();
    read_delta(&root, before, 2 * directory_magic(info.id).len());
    assert_eq!(root.transaction_io.snapshot(), transaction);
    assert_eq!(root.host_io.snapshot(), PayloadIo::default());
}

#[test]
fn accounting_marker_directory_permission_rejection_precedes_marker_io() {
    let (root, info, catalog) = setup();
    let _guard = root.namespace_guard().unwrap();
    let before = root.catalog_io.snapshot();
    assert!(matches!(
        root.directory_access_locked(&user(1001), &info, 5, &catalog),
        Err(FsError::OwnershipDenied)
    ));
    assert_eq!(root.catalog_io.snapshot(), before);
}

#[test]
fn accounting_marker_directory_bad_public_short_circuits_and_keeps_bounded_bytes() {
    for bytes in [vec![], b"invalid".to_vec(), vec![b'x'; 160]] {
        let (root, info, catalog) = setup();
        let _guard = root.namespace_guard().unwrap();
        let public = root.root().join("tmp/metered").join(DIRECTORY_MARKER);
        fs::write(&public, &bytes).unwrap();
        let before = root.catalog_io.snapshot();
        let result = root.directory_access_locked(&user(1000), &info, 5, &catalog);
        if bytes.len() > 128 {
            assert!(matches!(result, Err(FsError::OwnershipCapacity)));
        } else {
            assert!(matches!(result, Err(FsError::OwnershipBindingUnconfirmed)));
        }
        read_delta(&root, before, bytes.len().min(129));
        assert_eq!(fs::read(public).unwrap(), bytes);
    }
}

#[test]
fn accounting_marker_directory_private_mismatch_keeps_public_and_private_bytes() {
    let (root, info, catalog) = setup();
    let _guard = root.namespace_guard().unwrap();
    let private = root.root().join(directory_owner(info.id));
    fs::remove_file(&private).unwrap();
    fs::write(&private, b"bad").unwrap();
    let before = root.catalog_io.snapshot();
    assert!(matches!(
        root.directory_access_locked(&user(1000), &info, 5, &catalog),
        Err(FsError::OwnershipBindingUnconfirmed)
    ));
    read_delta(&root, before, directory_magic(info.id).len() + 3);
    assert_eq!(fs::read(private).unwrap(), b"bad");
}

#[test]
fn accounting_marker_directory_equal_bytes_still_require_same_marker_identity() {
    let (root, info, catalog) = setup();
    let _guard = root.namespace_guard().unwrap();
    let private = root.root().join(directory_owner(info.id));
    fs::remove_file(&private).unwrap();
    fs::write(&private, directory_magic(info.id)).unwrap();
    let before = root.catalog_io.snapshot();
    assert!(matches!(
        root.directory_access_locked(&user(1000), &info, 5, &catalog),
        Err(FsError::OwnershipBindingUnconfirmed)
    ));
    read_delta(&root, before, 2 * directory_magic(info.id).len());
}

#[test]
fn accounting_marker_directory_recovery_counts_existing_private_before_rejecting() {
    let mut root = DataRoot::open(&crate::test_support::marked_root(
        "accounting-directory-recovery",
    ))
    .unwrap();
    root.access_fault = AccessFault::BeforeDirectoryPublish;
    assert!(matches!(
        root.create_directory_as(&user(1000), "/tmp/pending", Default::default()),
        Err(FsError::AccessCommitPending(_))
    ));
    let store = root.existing_owner_store().unwrap().unwrap();
    let bytes = fs::read(root.root().join(store_path()).join("access.pending")).unwrap();
    let intent: Intent = serde_json::from_slice(&bytes).unwrap();
    let Change::Create { id, .. } = intent.change else {
        unreachable!()
    };
    let private = root.root().join(directory_owner(id));
    fs::write(&private, b"bad").unwrap();
    let tx = super::super::transaction::ensure_store(&root).unwrap();
    let guard =
        NamespaceGuard::from_locked(&root, super::super::transaction::lock_store(&tx).unwrap()).unwrap();
    let before = root.catalog_io.snapshot();
    assert!(matches!(
        root.recover_access_intent_locked(&store, &guard),
        Err(FsError::OwnershipRecoveryBlocked)
    ));
    // Recovery reads the V1 store owner and access catalog before the marker.
    let access =
        fs::read(root.root().join(store_path()).join("access.catalog")).map_or(0, |b| b.len());
    read_delta(
        &root,
        before,
        super::super::ownership::STORE_MAGIC.len() + access + 3,
    );
    assert_eq!(fs::read(private).unwrap(), b"bad");
    assert_eq!(
        fs::read(root.root().join(store_path()).join("access.pending")).unwrap(),
        bytes
    );
}

#[cfg(windows)]
#[test]
fn accounting_marker_directory_unicode_alias_probe_counts_one_marker_read() {
    let root =
        DataRoot::open(&crate::test_support::marked_root("accounting-marker-alias")).unwrap();
    root.create_directory_as(&user(1000), "/tmp/Marker-Ä", Default::default())
        .unwrap();
    let _guard = root.namespace_guard().unwrap();
    let catalog = root.load_access_catalog().unwrap();
    let before = root.catalog_io.snapshot();
    let info = root
        .directory_at_locked("/tmp/Marker-ä", &catalog)
        .unwrap()
        .unwrap();
    read_delta(&root, before, directory_magic(info.id).len());
}
