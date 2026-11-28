use super::*;
use crate::filesystem::{FileMode, OwnershipState, VirtualMode};
use crate::users::Account;
use std::{assert, assert_eq, fs, matches, unreachable};

fn admin() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn setup() -> DataRoot {
    DataRoot::open(&crate::test_support::marked_root("accounting-namespace")).unwrap()
}
fn put(root: &DataRoot) -> super::super::OwnedFileInfo {
    root.create_owned_file(
        &admin(),
        "/root/a",
        b"payload",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    let OwnershipState::Managed(info) = root.owned_file_info("/root/a").unwrap() else {
        unreachable!()
    };
    info
}
fn directory(root: &DataRoot) -> super::super::DirectoryInfo {
    root.create_directory_as(&admin(), "/tmp/managed", Default::default())
        .unwrap();
    root.load_access_catalog()
        .unwrap()
        .directories
        .get("/tmp/managed")
        .unwrap()
}
fn sample(root: &DataRoot) -> Result<NamespaceControlSpace, FsError> {
    let guard = root.namespace_guard()?;
    root.namespace_control_space_locked(&guard)
}
fn size(records: u64, logical_bytes: u64) -> ProtocolSpace {
    ProtocolSpace {
        records,
        logical_bytes,
    }
}
fn len(root: &DataRoot, path: impl AsRef<std::path::Path>) -> u64 {
    fs::metadata(root.root().join(path)).unwrap().len()
}
fn legacy(root: &DataRoot, access: bool) -> ProtocolSpace {
    let store = super::super::ownership::store_path();
    size(
        2 + u64::from(access),
        len(root, store.join("store.owner"))
            + len(root, store.join("catalog"))
            + if access {
                len(root, store.join("access.catalog"))
            } else {
                0
            },
    )
}

#[test]
fn accounting_namespace_absent_is_zero_without_adopting_unknown_files() {
    let root = setup();
    fs::write(root.root().join("root/owner-1-1"), b"not-managed").unwrap();
    let report = root.accounting_as(&admin()).unwrap();
    assert_eq!(
        report.namespace_control_space.scope,
        NamespaceControlSpaceScope::CurrentNamespaceControlRecords
    );
    assert_eq!(report.namespace_control_space.total, size(0, 0));
    assert!(!root
        .root()
        .join(super::super::ownership::store_path())
        .exists());
    assert_eq!(
        fs::read(root.root().join("root/owner-1-1")).unwrap(),
        b"not-managed"
    );
}

#[test]
fn accounting_namespace_legacy_counts_only_active_catalogs_and_one_marker_per_generation() {
    let root = setup();
    let info = put(&root);
    root.hardlink_as(&admin(), "/root/a", "/root/z").unwrap();
    let before = sample(&root).unwrap();
    assert_eq!(before.catalogs, legacy(&root, false));
    assert_eq!(before.file_markers, size(1, len(&root, marker(&info))));
    assert_eq!(before.directory_markers, size(0, 0));
    assert_eq!(
        before.total,
        before.catalogs.combine(before.file_markers).unwrap()
    );
    let store = root.root().join(super::super::ownership::store_path());
    fs::write(store.join("owner-999-1"), b"unregistered-marker").unwrap();
    fs::write(store.join("unknown.protocol"), b"not-a-protocol").unwrap();
    assert_eq!(sample(&root).unwrap(), before);
    assert_eq!(
        fs::read(store.join("owner-999-1")).unwrap(),
        b"unregistered-marker"
    );
}

#[test]
fn accounting_namespace_legacy_present_empty_access_catalog_is_a_real_record() {
    let root = setup();
    put(&root);
    let absent = sample(&root).unwrap();
    let access = root
        .root()
        .join(super::super::ownership::store_path())
        .join("access.catalog");
    fs::write(&access, AccessCatalog::default().encode().unwrap()).unwrap();
    let present = sample(&root).unwrap();
    assert_eq!(present.catalogs, legacy(&root, true));
    assert_eq!(present.catalogs.records, absent.catalogs.records + 1);
    assert_eq!(
        present.catalogs.logical_bytes,
        absent.catalogs.logical_bytes + fs::metadata(&access).unwrap().len()
    );
}

#[test]
fn accounting_namespace_joint_catalog_is_one_record_and_survives_independent_reopen() {
    let root = setup();
    put(&root);
    directory(&root);
    root.upgrade_catalog_as(&admin()).unwrap();
    let store = super::super::ownership::store_path();
    let expected = size(
        2,
        len(&root, store.join("store.owner")) + len(&root, store.join("namespace.catalog")),
    );
    let report = root.accounting_as(&admin()).unwrap();
    assert_eq!(report.namespace_control_space.catalogs, expected);
    assert_eq!(report.namespace_control_space, sample(&root).unwrap());
    assert_eq!(
        sample(&root.clone_file_domain().unwrap()).unwrap(),
        report.namespace_control_space
    );
    assert_eq!(
        sample(&DataRoot::open(root.root()).unwrap()).unwrap(),
        report.namespace_control_space
    );
    assert!(!root.root().join(store.join("catalog")).exists());
}

#[test]
fn accounting_namespace_directory_public_hardlink_is_not_a_second_record() {
    let root = setup();
    let info = directory(&root);
    let before = sample(&root).unwrap();
    assert_eq!(before.catalogs, legacy(&root, true));
    assert_eq!(
        before.directory_markers,
        size(1, len(&root, directory_owner(info.id)))
    );
    assert_eq!(
        before.total,
        before.catalogs.combine(before.directory_markers).unwrap()
    );
    assert_eq!(
        root.accounting_as(&admin())
            .unwrap()
            .host_managed_payload_space
            .total
            .logical_bytes,
        0
    );
}

#[test]
fn accounting_namespace_checks_already_counted_aliases() {
    let root = setup();
    put(&root);
    root.hardlink_as(&admin(), "/root/a", "/root/z").unwrap();
    fs::remove_file(root.root().join("root/z")).unwrap();
    fs::write(root.root().join("root/z"), b"payload").unwrap();
    assert!(matches!(
        sample(&root),
        Err(FsError::OwnershipBindingUnconfirmed)
    ));
}

#[test]
fn accounting_namespace_equal_directory_bytes_do_not_replace_identity_gate() {
    let root = setup();
    let info = directory(&root);
    let private = root.root().join(directory_owner(info.id));
    let bytes = fs::read(&private).unwrap();
    fs::remove_file(&private).unwrap();
    fs::write(&private, &bytes).unwrap();
    assert!(matches!(
        sample(&root),
        Err(FsError::OwnershipBindingUnconfirmed)
    ));
    assert!(matches!(
        root.accounting_as(&admin()),
        Err(FsError::OwnershipBindingUnconfirmed)
    ));
    assert_eq!(fs::read(private).unwrap(), bytes);
}

#[test]
fn accounting_namespace_bad_file_marker_is_an_error_not_zero_or_repaired() {
    let root = setup();
    let info = put(&root);
    let private = root.root().join(marker(&info));
    fs::write(&private, b"bad").unwrap();
    assert!(matches!(
        sample(&root),
        Err(FsError::InvalidOwnershipRecord)
    ));
    assert_eq!(fs::read(private).unwrap(), b"bad");
}

#[test]
fn accounting_namespace_bad_store_and_catalog_propagate_errors() {
    for record in ["store.owner", "catalog", "access.catalog"] {
        let root = setup();
        directory(&root);
        let path = root
            .root()
            .join(super::super::ownership::store_path())
            .join(record);
        fs::write(&path, b"bad").unwrap();
        assert!(sample(&root).is_err(), "{record}");
        assert_eq!(fs::read(path).unwrap(), b"bad");
    }
}

#[test]
fn accounting_namespace_current_marker_does_not_claim_retained_payload_or_orphan_marker() {
    let root = setup();
    let old = put(&root);
    let handle = root
        .open_file_as(&admin(), "/root/a", FileMode::READ)
        .unwrap();
    root.replace_owned_file(&admin(), "/root/a", b"new")
        .unwrap();
    let current = sample(&root).unwrap();
    assert_eq!(current.file_markers.records, 1);
    let orphan = root.root().join(marker(&old));
    assert!(!orphan.exists());
    fs::write(&orphan, super::super::ownership::object_magic(&old)).unwrap();
    assert_eq!(sample(&root).unwrap(), current);
    assert_eq!(
        root.accounting_as(&admin())
            .unwrap()
            .host_managed_payload_space
            .family_retained
            .logical_bytes,
        7
    );
    drop(handle);
    assert_eq!(sample(&root).unwrap(), current);
}

#[test]
fn accounting_namespace_sampler_charges_its_reads_and_keeps_other_channels_unchanged() {
    let root = setup();
    let file = put(&root);
    let dir = directory(&root);
    let guard = root.namespace_guard().unwrap();
    let before = root.catalog_io.snapshot();
    let host = root.host_io.snapshot();
    let transaction = root.transaction_io.snapshot();
    let lease = root.lease_io.snapshot();
    root.namespace_control_space_locked(&guard).unwrap();
    let store = super::super::ownership::store_path();
    let expected = 2 * len(&root, store.join("store.owner"))
        + len(&root, store.join("catalog"))
        + 2 * len(&root, store.join("access.catalog"))
        + len(&root, marker(&file))
        + 2 * len(&root, directory_owner(dir.id));
    let after = root.catalog_io.snapshot();
    assert_eq!(after.bytes_read - before.bytes_read, expected);
    assert_eq!(after.bytes_written, before.bytes_written);
    assert_eq!(root.host_io.snapshot(), host);
    assert_eq!(root.transaction_io.snapshot(), transaction);
    assert_eq!(root.lease_io.snapshot(), lease);
    drop(guard);
    let report = root.accounting_as(&admin()).unwrap();
    assert_eq!(report.catalog_io, root.catalog_io.snapshot());
}

#[test]
fn accounting_namespace_guard_rejects_another_root_before_sampling() {
    let root = setup();
    let other = setup();
    put(&root);
    let guard = other.namespace_guard().unwrap();
    let before = root.catalog_io.snapshot();
    assert!(root.namespace_control_space_locked(&guard).is_err());
    assert_eq!(root.catalog_io.snapshot(), before);
}

#[test]
fn accounting_namespace_checked_sums_refuse_overflow_without_mutating() {
    for mut value in [size(u64::MAX, 0), size(0, u64::MAX)] {
        let before = value;
        assert!(matches!(value.add(1), Err(FsError::UsageOverflow)));
        assert_eq!(value, before);
    }
}
