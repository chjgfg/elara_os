//! Exact update-tree verification and interrupted cleanup marker transfers.
use super::*;
use crate::filesystem::{CounterAccuracy, PayloadIo};
use std::{assert, assert_eq, fs, matches};

fn admin() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn setup() -> (DataRoot, Snapshot, ResourceId) {
    let root = DataRoot::open(&crate::test_support::marked_root(
        "accounting-update-marker",
    ))
    .unwrap();
    root.create_directory_as(&admin(), "/tmp/app", Default::default())
        .unwrap();
    root.create_directory_as(&admin(), "/tmp/app/sub", Default::default())
        .unwrap();
    root.create_owned_file(
        &admin(),
        "/tmp/app/f",
        b"content",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    let store = root.existing_owner_store().unwrap().unwrap();
    let files = root.load_owner_catalog(&store).unwrap();
    let access = root.load_access_catalog().unwrap();
    let id = ResourceId(access.directories.get("/tmp/app").unwrap().id);
    let snapshot = Snapshot::new(&files, &access).unwrap();
    (root, snapshot, id)
}
fn read_delta(root: &DataRoot, before: PayloadIo, bytes: usize) {
    let after = root.catalog_io.snapshot();
    assert_eq!(after.bytes_read - before.bytes_read, bytes as u64);
    assert!(after.read_calls > before.read_calls);
    assert_eq!(after.read_errors, before.read_errors);
    assert_eq!(after.bytes_written, before.bytes_written);
    assert_eq!(after.accuracy, CounterAccuracy::Exact);
}
fn file(snapshot: &Snapshot) -> crate::filesystem::OwnedFileInfo {
    snapshot
        .catalogs()
        .unwrap()
        .0
        .entries
        .get("/tmp/app/f")
        .unwrap()
}
fn total_markers(snapshot: &Snapshot) -> usize {
    let (files, access) = snapshot.catalogs().unwrap();
    access
        .directories
        .values()
        .map(|info| directory_magic(info.id).len())
        .sum::<usize>()
        + files
            .entries
            .values()
            .map(|info| object_magic(&info).len())
            .sum::<usize>()
}
fn unlink_public(root: &DataRoot) {
    fs::remove_file(root.root().join("tmp/app/f")).unwrap();
    for path in ["tmp/app/sub", "tmp/app"] {
        fs::remove_file(
            root.root()
                .join(path)
                .join(super::super::super::access::DIRECTORY_MARKER),
        )
        .unwrap();
        fs::remove_dir(root.root().join(path)).unwrap();
    }
}

#[test]
fn accounting_marker_update_subtree_verification_counts_each_direct_marker_once() {
    let (root, snapshot, _) = setup();
    let guard = root.namespace_guard().unwrap();
    let before = root.catalog_io.snapshot();
    let transaction = root.transaction_io.snapshot();
    let host = root.host_io.snapshot();
    verify_subtree(&root, "/tmp/app", Path::new("tmp/app"), &snapshot, &guard).unwrap();
    read_delta(&root, before, total_markers(&snapshot));
    assert_eq!(root.transaction_io.snapshot(), transaction);
    assert_eq!(root.host_io.snapshot(), host);
}

#[test]
fn accounting_marker_update_whole_tree_verification_counts_each_direct_marker_once() {
    let (root, snapshot, _) = setup();
    let guard = root.namespace_guard().unwrap();
    let before = root.catalog_io.snapshot();
    verify_tree(
        &root,
        "/tmp/app",
        Path::new("tmp/app"),
        &snapshot,
        false,
        &guard,
    )
    .unwrap();
    read_delta(&root, before, total_markers(&snapshot));
}

#[test]
fn accounting_marker_update_bad_tree_keeps_read_bytes_and_preserves_evidence() {
    for whole in [false, true] {
        let (root, snapshot, _) = setup();
        let guard = root.namespace_guard().unwrap();
        let public = root
            .root()
            .join("tmp/app")
            .join(super::super::super::access::DIRECTORY_MARKER);
        fs::write(&public, b"bad").unwrap();
        let before = root.catalog_io.snapshot();
        let result = if whole {
            verify_tree(
                &root,
                "/tmp/app",
                Path::new("tmp/app"),
                &snapshot,
                false,
                &guard,
            )
        } else {
            verify_subtree(&root, "/tmp/app", Path::new("tmp/app"), &snapshot, &guard)
        };
        assert!(matches!(result, Err(FsError::OwnershipRecoveryBlocked)));
        read_delta(&root, before, 3);
        assert_eq!(fs::read(public).unwrap(), b"bad");
        assert!(root.root().join(payload(&file(&snapshot))).is_file());
    }
}

#[test]
fn accounting_marker_update_child_file_cleanup_counts_private_marker_without_copy() {
    let (root, snapshot, id) = setup();
    let _guard = root.namespace_guard().unwrap();
    let before = root.catalog_io.snapshot();
    let transaction = root.transaction_io.snapshot();
    let host = root.host_io.snapshot();
    cleanup_child(&root, "/tmp/app", Path::new("tmp/app"), &snapshot, "f", id).unwrap();
    read_delta(&root, before, object_magic(&file(&snapshot)).len());
    assert!(!root.root().join(marker(&file(&snapshot))).exists());
    assert!(!root.root().join(payload(&file(&snapshot))).exists());
    assert_eq!(root.transaction_io.snapshot(), transaction);
    assert_eq!(root.host_io.snapshot(), host);
}

#[test]
fn accounting_marker_update_child_directory_cleanup_counts_private_marker() {
    let (root, snapshot, id) = setup();
    let _guard = root.namespace_guard().unwrap();
    let info = snapshot
        .catalogs()
        .unwrap()
        .1
        .directories
        .get("/tmp/app/sub")
        .unwrap();
    let before = root.catalog_io.snapshot();
    cleanup_child(
        &root,
        "/tmp/app",
        Path::new("tmp/app"),
        &snapshot,
        "sub",
        id,
    )
    .unwrap();
    read_delta(&root, before, directory_magic(info.id).len());
    assert!(!root
        .root()
        .join(super::super::super::access::directory_owner(info.id))
        .exists());
}

#[test]
fn accounting_marker_update_interrupted_whole_cleanup_counts_remaining_private_markers() {
    let (root, snapshot, id) = setup();
    let guard = root.namespace_guard().unwrap();
    unlink_public(&root);
    let before = root.catalog_io.snapshot();
    let transaction = root.transaction_io.snapshot();
    let host = root.host_io.snapshot();
    cleanup_tree_objects(
        &root,
        "/tmp/app",
        Path::new("tmp/app"),
        &snapshot,
        id,
        &guard,
    )
    .unwrap();
    let sub = snapshot
        .catalogs()
        .unwrap()
        .1
        .directories
        .get("/tmp/app/sub")
        .unwrap();
    read_delta(
        &root,
        before,
        object_magic(&file(&snapshot)).len() + directory_magic(sub.id).len(),
    );
    assert!(!root.root().join(marker(&file(&snapshot))).exists());
    assert!(!root
        .root()
        .join(super::super::super::access::directory_owner(sub.id))
        .exists());
    assert!(root
        .root()
        .join(super::super::super::access::directory_owner(id.value()))
        .is_file());
    assert_eq!(root.transaction_io.snapshot(), transaction);
    assert_eq!(root.host_io.snapshot(), host);
}

#[test]
fn accounting_marker_update_rejected_cleanup_keeps_actual_marker_bytes() {
    for whole in [false, true] {
        let (root, snapshot, id) = setup();
        let guard = root.namespace_guard().unwrap();
        if whole {
            unlink_public(&root);
        }
        let info = file(&snapshot);
        fs::write(root.root().join(marker(&info)), b"bad").unwrap();
        let before = root.catalog_io.snapshot();
        let result = if whole {
            cleanup_tree_objects(
                &root,
                "/tmp/app",
                Path::new("tmp/app"),
                &snapshot,
                id,
                &guard,
            )
        } else {
            cleanup_child(&root, "/tmp/app", Path::new("tmp/app"), &snapshot, "f", id)
        };
        assert!(matches!(result, Err(FsError::OwnershipRecoveryBlocked)));
        read_delta(&root, before, 3);
        assert_eq!(fs::read(root.root().join(marker(&info))).unwrap(), b"bad");
        assert!(root.root().join(payload(&info)).is_file());
    }
}
