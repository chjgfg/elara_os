use super::*;
use crate::filesystem::{PayloadIo, ResourceLimits};
use std::{assert, assert_eq, format, fs, matches, panic, vec};

const ID: ResourceId = ResourceId(1);
fn admin() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn setup() -> DataRoot {
    let root = DataRoot::open(&crate::test_support::marked_root(
        "accounting-version-space",
    ))
    .unwrap();
    let guard = root.namespace_guard().unwrap();
    root.ensure_owner_store(&guard).unwrap();
    drop(guard);
    root
}
fn package() -> Package {
    Package {
        entries: vec![
            Entry {
                suffix: String::new(),
                mode: VirtualMode::new(0o700).unwrap(),
                content: Content::Directory,
            },
            Entry {
                suffix: "/value".into(),
                mode: VirtualMode::new(0o600).unwrap(),
                content: Content::File(b"archive".to_vec()),
            },
            Entry {
                suffix: "/empty".into(),
                mode: VirtualMode::new(0o600).unwrap(),
                content: Content::File(Vec::new()),
            },
        ],
        bytes: 7,
    }
}
fn registered() -> DataRoot {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    stage_archive(&root, ID, 1, &package(), "old", UpdateFault::None, &guard).unwrap();
    let mut ledger = default_ledger();
    ledger.archive_versions = vec![1];
    ledger.archive_format = Some(ArchiveFormat::WitnessedV3);
    write_ledger(&root, ID, &ledger, &guard).unwrap();
    drop(guard);
    root
}
fn sample_root(root: &DataRoot) -> Result<ApplicationVersionRecordSpace, FsError> {
    let guard = root.namespace_guard()?;
    sample(root, ID, &guard)
}
fn size(records: u64, logical_bytes: u64) -> ProtocolSpace {
    ProtocolSpace {
        records,
        logical_bytes,
    }
}
fn length(root: &DataRoot, path: impl AsRef<Path>) -> u64 {
    fs::metadata(root.root().join(path)).unwrap().len()
}
fn installed() -> DataRoot {
    let root = setup();
    for (source, bytes) in [
        ("/root/old", b"old".as_slice()),
        ("/root/new", b"new-body".as_slice()),
    ] {
        root.create_directory_as(&admin(), source, CreationOptions::default())
            .unwrap();
        root.create_owned_file(
            &admin(),
            &format!("{source}/value"),
            bytes,
            VirtualMode::new(0o600).unwrap(),
        )
        .unwrap();
    }
    root.install_application_as(
        &admin(),
        "/root/old",
        "/opt/space-demo",
        ResourceLimits {
            bytes: 8192,
            objects: 32,
        },
    )
    .unwrap();
    root.upgrade_catalog_as(&admin()).unwrap();
    root.update_application_as(&admin(), "/root/new", "/opt/space-demo")
        .unwrap();
    root
}

#[test]
fn accounting_version_space_implicit_ledger_is_explicit_and_creates_nothing() {
    let root = setup();
    let before = root.application_version_io.snapshot();
    let space = sample_root(&root).unwrap();
    assert!(space.implicit_ledger);
    assert_eq!(space.active_version, 1);
    assert_eq!(space.previous_version, None);
    assert_eq!(space.ledgers, size(0, 0));
    assert_eq!(space.total, size(0, 0));
    assert_eq!(root.application_version_io.snapshot(), before);
    assert!(!root.root().join(ledger_path(ID)).exists());
}

#[test]
fn accounting_version_space_each_role_and_total_are_exact() {
    let root = registered();
    let base = archive_path(ID, 1);
    let space = sample_root(&root).unwrap();
    assert!(!space.implicit_ledger);
    assert_eq!(space.resource, ID);
    assert_eq!(space.archives, 1);
    assert_eq!(space.ledgers, size(1, length(&root, ledger_path(ID))));
    assert_eq!(
        space.archive_owners,
        size(1, length(&root, base.join(OWNER)))
    );
    assert_eq!(
        space.archive_manifests,
        size(1, length(&root, base.join(MANIFEST)))
    );
    assert_eq!(space.archive_payloads, size(2, 7));
    assert_eq!(
        space.total,
        size(
            5,
            space.ledgers.logical_bytes
                + space.archive_owners.logical_bytes
                + space.archive_manifests.logical_bytes
                + 7
        )
    );
}

#[test]
fn accounting_version_space_ledger_index_ignores_orphans_unknown_and_witness_aliases() {
    let root = registered();
    let before = sample_root(&root).unwrap();
    let guard = root.namespace_guard().unwrap();
    stage_archive(&root, ID, 9, &package(), "old", UpdateFault::None, &guard).unwrap();
    drop(guard);
    fs::write(
        root.root().join(version_root()).join("unknown"),
        b"do not adopt",
    )
    .unwrap();
    fs::write(
        root.root().join(archive_path(ID, 1)).join("payload-999"),
        b"unknown member",
    )
    .unwrap();
    assert_eq!(sample_root(&root).unwrap(), before);
    assert!(root.root().join(archive_path(ID, 9)).exists());
}

#[test]
fn accounting_version_space_multiple_registered_archives_are_counted_once_each() {
    let root = registered();
    let guard = root.namespace_guard().unwrap();
    stage_archive(&root, ID, 2, &package(), "new", UpdateFault::None, &guard).unwrap();
    let mut ledger = read_ledger_readonly(&root, ID).unwrap();
    ledger.active = 2;
    ledger.previous = Some(1);
    ledger.next = 3;
    ledger.archive_versions.push(2);
    write_ledger(&root, ID, &ledger, &guard).unwrap();
    drop(guard);
    let space = sample_root(&root).unwrap();
    assert_eq!(space.archives, 2);
    assert_eq!(space.previous_version, Some(1));
    assert_eq!(space.active_version, 2);
    assert_eq!(space.archive_payloads, size(4, 14));
    assert_eq!(space.archive_owners.records, 2);
    assert_eq!(space.archive_manifests.records, 2);
    assert_eq!(space.total.records, 9);
}

#[test]
fn accounting_version_space_corrupt_ledger_is_not_zero_or_rewritten() {
    let root = registered();
    fs::write(root.root().join(ledger_path(ID)), b"corrupt").unwrap();
    assert!(matches!(
        sample_root(&root),
        Err(FsError::InvalidOwnershipRecord)
    ));
    assert_eq!(
        fs::read(root.root().join(ledger_path(ID))).unwrap(),
        b"corrupt"
    );
}

#[test]
fn accounting_version_space_legacy_previous_is_explicitly_unconfirmed() {
    let root = setup();
    let mut ledger = default_ledger();
    ledger.active = 2;
    ledger.previous = Some(1);
    ledger.next = 3;
    let guard = root.namespace_guard().unwrap();
    write_ledger(&root, ID, &ledger, &guard).unwrap();
    drop(guard);
    assert!(matches!(
        sample_root(&root),
        Err(FsError::OwnershipBindingUnconfirmed)
    ));
}

#[test]
fn accounting_version_space_missing_reference_fails_without_retirement() {
    let root = registered();
    let path = root.root().join(archive_path(ID, 1)).join("payload-1");
    fs::rename(&path, path.with_extension("saved")).unwrap();
    assert!(sample_root(&root).is_err());
    assert_eq!(
        read_ledger_readonly(&root, ID).unwrap().archive_versions,
        vec![1]
    );
}

#[test]
fn accounting_version_space_bad_owner_and_digest_fail_with_metered_reads() {
    for name in [OWNER, "payload-1"] {
        let root = registered();
        let path = root.root().join(archive_path(ID, 1)).join(name);
        fs::write(&path, b"invalid").unwrap();
        let before = root.application_version_io.snapshot();
        assert!(matches!(
            sample_root(&root),
            Err(FsError::InvalidOwnershipRecord)
        ));
        assert!(root.application_version_io.snapshot().bytes_read > before.bytes_read);
        assert_eq!(fs::read(path).unwrap(), b"invalid");
    }
}

#[test]
fn accounting_version_space_same_bytes_detached_witness_is_rejected() {
    let root = registered();
    let path = root.root().join(archives::witness(ID, 1, OWNER));
    let original = fs::read(&path).unwrap();
    fs::rename(&path, path.with_extension("saved")).unwrap();
    fs::write(&path, &original).unwrap();
    assert!(matches!(
        sample_root(&root),
        Err(FsError::OwnershipBindingUnconfirmed)
    ));
    assert_eq!(fs::read(path).unwrap(), original);
}

#[test]
fn accounting_version_space_legacy_archive_is_not_adopted_by_v2_ledger() {
    let root = registered();
    let path = root.root().join(archive_path(ID, 1)).join(MANIFEST);
    let mut bytes = fs::read(&path).unwrap();
    bytes.splice(..VERSION_MAGIC.len(), VERSION_MAGIC_V2.iter().copied());
    fs::write(&path, &bytes).unwrap();
    assert!(matches!(
        sample_root(&root),
        Err(FsError::OwnershipBindingUnconfirmed)
    ));
    assert_eq!(fs::read(path).unwrap(), bytes);
}

#[test]
fn accounting_version_space_validation_io_charges_each_actual_read() {
    let root = registered();
    let guard = root.namespace_guard().unwrap();
    let before = root.application_version_io.snapshot();
    let space = sample(&root, ID, &guard).unwrap();
    let after = root.application_version_io.snapshot();
    assert_eq!(
        after.bytes_read - before.bytes_read,
        space.ledgers.logical_bytes
            + space.archive_owners.logical_bytes
            + 3 * space.archive_manifests.logical_bytes
            + 7
    );
    assert!(after.read_calls > before.read_calls);
    assert_eq!(after.bytes_written, before.bytes_written);
    assert_eq!(after.read_errors, before.read_errors);
}

#[test]
fn accounting_version_space_report_is_explicit_and_includes_own_io() {
    let root = installed();
    let ordinary = root.accounting_as(&admin()).unwrap();
    assert_eq!(
        ordinary.application_version_space,
        ApplicationVersionSpaceAccounting::NotSelected
    );
    let selected = root
        .accounting_with_application_versions_as(&admin())
        .unwrap();
    let ApplicationVersionSpaceAccounting::Registered(space) = selected.application_version_space
    else {
        panic!("expected registered version space")
    };
    assert_eq!(
        space.scope,
        ApplicationVersionSpaceScope::RegisteredApplicationVersionRecords
    );
    assert_eq!(space.applications.len(), 1);
    assert_eq!(space.applications[0].archives, 2);
    assert_eq!(space.total, space.applications[0].total);
    assert_eq!(space.applications[0].archive_payloads, size(2, 11));
    assert_eq!(
        selected.application_version_io,
        root.application_version_io.snapshot()
    );
    assert!(
        selected.application_version_io.bytes_read > ordinary.application_version_io.bytes_read
    );
    let mut denied = admin();
    denied.uid = 1234;
    let before = root.application_version_io.snapshot();
    assert!(matches!(
        root.accounting_with_application_versions_as(&denied),
        Err(FsError::OwnershipDenied)
    ));
    assert_eq!(root.application_version_io.snapshot(), before);
}

#[test]
fn accounting_version_space_empty_selection_and_fresh_process_family_are_explicit() {
    let root = setup();
    let report = root
        .accounting_with_application_versions_as(&admin())
        .unwrap();
    let ApplicationVersionSpaceAccounting::Registered(space) = report.application_version_space
    else {
        panic!("expected selected empty space")
    };
    assert_eq!(space.total, size(0, 0));
    assert!(space.applications.is_empty());
    assert_eq!(report.application_version_io, PayloadIo::default());
    let root = installed();
    let first = root
        .accounting_with_application_versions_as(&admin())
        .unwrap();
    let reopened = DataRoot::open(root.root()).unwrap();
    let second = reopened
        .accounting_with_application_versions_as(&admin())
        .unwrap();
    assert_eq!(
        first.application_version_space,
        second.application_version_space
    );
}

#[test]
fn accounting_version_space_all_registered_applications_contribute_to_aggregate() {
    let root = installed();
    root.install_application_as(
        &admin(),
        "/root/old",
        "/opt/second",
        ResourceLimits {
            bytes: 8192,
            objects: 32,
        },
    )
    .unwrap();
    let report = root
        .accounting_with_application_versions_as(&admin())
        .unwrap();
    let ApplicationVersionSpaceAccounting::Registered(space) = report.application_version_space
    else {
        panic!("expected registered version space")
    };
    assert_eq!(space.applications.len(), 2);
    assert!(space.applications[1].implicit_ledger);
    root.update_application_as(&admin(), "/root/new", "/opt/second")
        .unwrap();
    let report = root
        .accounting_with_application_versions_as(&admin())
        .unwrap();
    let ApplicationVersionSpaceAccounting::Registered(space) = report.application_version_space
    else {
        panic!("expected registered version space")
    };
    assert!(!space.applications[1].implicit_ledger);
    assert!(space.applications[1].total.logical_bytes > 0);
    assert_eq!(
        space.total,
        space.applications[0]
            .total
            .combine(space.applications[1].total)
            .unwrap()
    );
}

#[test]
fn accounting_version_space_retired_trees_are_marked_excluded_without_cleanup() {
    let root = installed();
    let old = root
        .open_file_as(
            &admin(),
            "/opt/space-demo/value",
            crate::filesystem::FileMode::READ,
        )
        .unwrap();
    root.update_application_as(&admin(), "/root/old", "/opt/space-demo")
        .unwrap();
    let id = root
        .load_access_catalog()
        .unwrap()
        .resources
        .values()
        .find(|r| r.kind == ResourceKind::Application)
        .unwrap()
        .id;
    let before = read_ledger_readonly(&root, id).unwrap();
    assert!(!before.retired_trees.is_empty());
    let guard = root.namespace_guard().unwrap();
    let space = sample(&root, id, &guard).unwrap();
    assert_eq!(
        space.excluded_retired_tree_registrations,
        before.retired_trees.len() as u64
    );
    assert_eq!(
        space.total,
        space
            .ledgers
            .combine(space.archive_owners)
            .unwrap()
            .combine(space.archive_manifests)
            .unwrap()
            .combine(space.archive_payloads)
            .unwrap()
    );
    assert_eq!(read_ledger_readonly(&root, id).unwrap(), before);
    drop(guard);
    assert_eq!(old.read_at(0, 16).unwrap(), b"new-body");
}

#[test]
fn accounting_version_space_persisted_v1_without_previous_has_only_ledger_bytes() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    write_ledger(&root, ID, &default_ledger(), &guard).unwrap();
    let space = sample(&root, ID, &guard).unwrap();
    assert!(!space.implicit_ledger);
    assert_eq!(space.ledgers, size(1, length(&root, ledger_path(ID))));
    assert_eq!(space.total, space.ledgers);
    assert_eq!(space.archives, 0);
}

#[test]
fn accounting_version_space_foreign_guard_is_rejected_before_content_io() {
    let root = registered();
    let other = setup();
    let guard = other.namespace_guard().unwrap();
    let before = root.application_version_io.snapshot();
    assert!(sample(&root, ID, &guard).is_err());
    assert_eq!(root.application_version_io.snapshot(), before);
}
