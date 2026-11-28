//! Original task-status gates remain authoritative for space evidence.
use super::*;
use crate::filesystem::{
    scope, ApplicationVersionSpaceAccounting, FileMode, LogPolicy, LogSpaceAccounting,
    OpenLeaseControlSpaceAccounting, TaskLeaseState, TaskScopeId,
    TransactionControlSpaceAccounting, VirtualMode,
};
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
    let root = DataRoot::open(&crate::test_support::marked_root("accounting-task-space")).unwrap();
    let guard = root.namespace_guard().unwrap();
    root.ensure_owner_store(&guard).unwrap();
    drop(guard);
    root
}
fn selected(v: TaskLeaseSpaceAccounting) -> TaskLeaseSpace {
    match v {
        TaskLeaseSpaceAccounting::Registered(s) => s,
        TaskLeaseSpaceAccounting::NotSelected => panic!("not selected"),
    }
}
fn sample(root: &DataRoot) -> TaskLeaseSpace {
    selected(
        root.accounting_with_task_leases_as(&admin())
            .unwrap()
            .task_lease_space,
    )
}
fn size(records: u64, logical_bytes: u64) -> ProtocolSpace {
    ProtocolSpace {
        records,
        logical_bytes,
    }
}
fn register(root: &DataRoot, uid: u32) -> TaskScopeId {
    let guard = root.namespace_guard().unwrap();
    let old = root.load_access_catalog().unwrap();
    let mut new = old.clone();
    let id = TaskScopeId(new.next_task);
    new.next_task += 1;
    new.tasks.insert(id, uid);
    new.bump().unwrap();
    root.commit_policy_locked(old, new, None, &guard).unwrap();
    id
}
#[test]
fn accounting_task_space_empty_excludes_unknown_locks() {
    let root = setup();
    let path = root.root().join(scope::lock_path(TaskScopeId(999)));
    fs::write(&path, b"unknown").unwrap();
    let before = root.lease_io.snapshot();
    let space = sample(&root);
    assert_eq!(space.scope, TaskLeaseSpaceScope::RegisteredTaskLeaseRecords);
    assert_eq!(space.registered_rows, 0);
    assert_eq!(space.observed_total, size(0, 0));
    assert_eq!(space.validated_recoverable, size(0, 0));
    assert_eq!(space.held_content_unvalidated, size(0, 0));
    assert_eq!((space.missing, space.unconfirmed), (0, 0));
    assert_eq!(root.lease_io.snapshot(), before);
    assert_eq!(fs::read(path).unwrap(), b"unknown");
}
#[test]
fn accounting_task_space_live_is_unvalidated_without_content_reads() {
    let root = setup();
    let task = root.begin_task_as(&admin()).unwrap();
    let expected = size(1, scope::lock_magic(task.id(), 0).len() as u64);
    let before = root.lease_io.snapshot();
    for _ in 0..2 {
        let space = sample(&root);
        assert_eq!(space.registered_rows, 1);
        assert_eq!(space.held_content_unvalidated, expected);
        assert_eq!(space.validated_recoverable, size(0, 0));
        assert_eq!(space.observed_total, expected);
        assert_eq!((space.missing, space.unconfirmed), (0, 0));
    }
    assert_eq!(root.lease_io.snapshot(), before);
    assert_eq!(
        root.task_lease_state(task.id(), 0),
        TaskLeaseState::LeaseHeld
    );
    assert_eq!(root.recover_tasks().unwrap().live, 1);
    task.finish().unwrap();
    assert_eq!(sample(&root).registered_rows, 0);
}
#[test]
fn accounting_task_space_valid_orphan_reads_exactly_without_retiring() {
    let root = setup();
    let id = register(&root, 7);
    let bytes = scope::lock_magic(id, 7);
    let path = root.root().join(scope::lock_path(id));
    fs::write(&path, &bytes).unwrap();
    let before = root.lease_io.snapshot();
    let report = root.accounting_with_task_leases_as(&admin()).unwrap();
    let space = selected(report.task_lease_space);
    assert_eq!(space.validated_recoverable, size(1, bytes.len() as u64));
    assert_eq!(space.observed_total, space.validated_recoverable);
    assert_eq!(space.held_content_unvalidated, size(0, 0));
    assert_eq!(space.registered_rows, 1);
    assert_eq!((space.missing, space.unconfirmed), (0, 0));
    assert_eq!(
        report.lease_io.bytes_read - before.bytes_read,
        bytes.len() as u64
    );
    assert!(report.lease_io.read_calls > before.read_calls);
    assert_eq!(report.lease_io.bytes_written, before.bytes_written);
    assert_eq!(report.lease_io, root.lease_io.snapshot());
    assert_eq!(fs::read(path).unwrap(), bytes);
    assert!(root.load_access_catalog().unwrap().tasks.contains_key(&id));
    assert_eq!(root.recover_tasks().unwrap().deferred, 0);
    assert!(!root.load_access_catalog().unwrap().tasks.contains_key(&id));
}
#[test]
fn accounting_task_space_missing_and_wrong_type_remain_explicit() {
    let root = setup();
    let missing = register(&root, 0);
    let dir = register(&root, 0);
    fs::create_dir(root.root().join(scope::lock_path(dir))).unwrap();
    let before = root.lease_io.snapshot();
    let space = sample(&root);
    assert_eq!(space.registered_rows, 2);
    assert_eq!((space.missing, space.unconfirmed), (1, 1));
    assert_eq!(space.observed_total, size(0, 0));
    assert_eq!(root.lease_io.snapshot(), before);
    assert!(root
        .load_access_catalog()
        .unwrap()
        .tasks
        .contains_key(&missing));
    assert!(root.root().join(scope::lock_path(dir)).is_dir());
}
#[test]
fn accounting_task_space_invalid_contents_preserve_129_byte_bound() {
    let root = setup();
    let id = register(&root, 0);
    let path = root.root().join(scope::lock_path(id));
    for bytes in [scope::lock_magic(id, 99), vec![b'x'; 200], Vec::new()] {
        fs::write(&path, &bytes).unwrap();
        let before = root.lease_io.snapshot();
        let space = sample(&root);
        assert_eq!(space.registered_rows, 1);
        assert_eq!((space.missing, space.unconfirmed), (0, 1));
        assert_eq!(space.observed_total, size(0, 0));
        let after = root.lease_io.snapshot();
        assert_eq!(
            after.bytes_read - before.bytes_read,
            bytes.len().min(129) as u64
        );
        assert_eq!(after.bytes_written, before.bytes_written);
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
}
#[test]
fn accounting_task_space_bad_held_content_is_not_promoted_to_validated() {
    let root = setup();
    let id = register(&root, 0);
    let path = root.root().join(scope::lock_path(id));
    fs::write(&path, b"invalid but held").unwrap();
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.lock().unwrap();
    let before = root.lease_io.snapshot();
    let space = sample(&root);
    assert_eq!(space.held_content_unvalidated, size(1, 16));
    assert_eq!(space.validated_recoverable, size(0, 0));
    assert_eq!(space.unconfirmed, 0);
    assert_eq!(root.lease_io.snapshot(), before);
    drop(file);
    let space = sample(&root);
    assert_eq!(space.unconfirmed, 1);
    assert_eq!(space.observed_total, size(0, 0));
    assert_eq!(fs::read(path).unwrap(), b"invalid but held");
}
#[test]
fn accounting_task_space_mixed_partition_and_independent_open_resample() {
    let root = setup();
    let live = root.begin_task_as(&admin()).unwrap();
    let valid = register(&root, 42);
    let missing = register(&root, 0);
    let invalid = register(&root, 0);
    fs::write(
        root.root().join(scope::lock_path(valid)),
        scope::lock_magic(valid, 42),
    )
    .unwrap();
    fs::write(root.root().join(scope::lock_path(invalid)), b"bad").unwrap();
    let first = sample(&root);
    assert_eq!(first.registered_rows, 4);
    assert_eq!((first.missing, first.unconfirmed), (1, 1));
    assert_eq!(
        first.validated_recoverable,
        size(1, scope::lock_magic(valid, 42).len() as u64)
    );
    assert_eq!(
        first.held_content_unvalidated,
        size(1, scope::lock_magic(live.id(), 0).len() as u64)
    );
    assert_eq!(
        first.observed_total,
        first
            .validated_recoverable
            .combine(first.held_content_unvalidated)
            .unwrap()
    );
    let independent = DataRoot::open(root.root()).unwrap();
    assert_eq!(sample(&independent), first);
    fs::write(
        root.root().join(scope::lock_path(missing)),
        scope::lock_magic(missing, 0),
    )
    .unwrap();
    assert_eq!(sample(&independent).validated_recoverable.records, 2);
    assert_eq!(sample(&root), sample(&independent));
    live.finish().unwrap();
}
#[test]
fn accounting_task_space_guard_and_admin_precede_sampling() {
    let root = setup();
    let other = setup();
    let guard = other.namespace_guard().unwrap();
    let access = root.load_access_catalog().unwrap();
    let before = root.lease_io.snapshot();
    assert!(collect(&root, &access, &guard).is_err());
    let mut user = admin();
    user.uid = 99;
    assert!(matches!(
        root.accounting_with_task_leases_as(&user),
        Err(FsError::OwnershipDenied)
    ));
    assert!(matches!(
        root.accounting_with_registered_protocols_as(&user, LogPolicy::new(64, 1).unwrap()),
        Err(FsError::OwnershipDenied)
    ));
    assert_eq!(root.lease_io.snapshot(), before);
}
#[test]
fn accounting_task_space_default_does_not_probe_contents() {
    let root = setup();
    let id = register(&root, 0);
    fs::write(root.root().join(scope::lock_path(id)), b"invalid").unwrap();
    let before = root.lease_io.snapshot();
    assert_eq!(
        root.accounting_as(&admin()).unwrap().task_lease_space,
        TaskLeaseSpaceAccounting::NotSelected
    );
    assert_eq!(root.lease_io.snapshot(), before);
    assert_eq!(sample(&root).unconfirmed, 1);
}
#[test]
fn accounting_registered_space_selects_views_without_initializing_optional_stores() {
    let root = setup();
    let report = root
        .accounting_with_registered_protocols_as(&admin(), LogPolicy::new(64, 1).unwrap())
        .unwrap();
    assert_eq!(report.log_space, LogSpaceAccounting::NoManagedStore);
    assert!(matches!(
        report.application_version_space,
        ApplicationVersionSpaceAccounting::Registered(_)
    ));
    assert!(matches!(
        report.transaction_control_space,
        TransactionControlSpaceAccounting::Current(_)
    ));
    assert!(matches!(
        report.open_lease_control_space,
        OpenLeaseControlSpaceAccounting::Current(_)
    ));
    assert_eq!(selected(report.task_lease_space).registered_rows, 0);
    assert!(!root.root().join("var/.elara-objects/open.catalog").exists());
}
#[test]
fn accounting_registered_space_matches_selected_views_and_keeps_own_io() {
    let root = setup();
    let policy = LogPolicy::new(64, 1).unwrap();
    root.initialize_log(policy).unwrap();
    root.append_log(policy, b"registered\n").unwrap();
    root.create_owned_file(
        &admin(),
        "/root/shared-report",
        b"body",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    let token = root
        .open_file_as(&admin(), "/root/shared-report", FileMode::READ)
        .unwrap();
    let task = root.begin_task_as(&admin()).unwrap();
    let log = root
        .accounting_with_log_as(&admin(), policy)
        .unwrap()
        .log_space;
    let versions = root
        .accounting_with_application_versions_as(&admin())
        .unwrap()
        .application_version_space;
    let tx = root
        .accounting_with_transaction_controls_as(&admin())
        .unwrap()
        .transaction_control_space;
    let opens = root
        .accounting_with_open_lease_controls_as(&admin())
        .unwrap()
        .open_lease_control_space;
    let tasks = sample(&root);
    let before = root.lease_io.snapshot();
    let report = root
        .accounting_with_registered_protocols_as(&admin(), policy)
        .unwrap();
    assert_eq!(report.log_space, log);
    assert_eq!(report.application_version_space, versions);
    assert_eq!(report.transaction_control_space, tx);
    assert_eq!(report.open_lease_control_space, opens);
    assert_eq!(selected(report.task_lease_space), tasks);
    assert_eq!(report.lease_io, root.lease_io.snapshot());
    assert!(report.lease_io.bytes_read > before.bytes_read);
    assert_eq!(
        root.task_lease_state(task.id(), 0),
        TaskLeaseState::LeaseHeld
    );
    drop(token);
    task.finish().unwrap();
}
#[test]
fn accounting_registered_space_invalid_optional_catalog_is_not_recovered() {
    let root = setup();
    let path = root.root().join("var/.elara-objects/open.catalog");
    fs::write(&path, b"bad optional catalog").unwrap();
    assert!(root.accounting_as(&admin()).is_ok());
    assert!(root
        .accounting_with_registered_protocols_as(&admin(), LogPolicy::new(64, 1).unwrap())
        .is_err());
    assert_eq!(fs::read(path).unwrap(), b"bad optional catalog");
}

#[test]
fn accounting_registered_space_includes_nonempty_application_archive() {
    let root = setup();
    for (path, body) in [
        ("/root/old", b"old".as_slice()),
        ("/root/new", b"new-content".as_slice()),
    ] {
        root.create_directory_as(
            &admin(),
            path,
            crate::filesystem::CreationOptions::default(),
        )
        .unwrap();
        root.create_owned_file(
            &admin(),
            &std::format!("{path}/value"),
            body,
            VirtualMode::new(0o600).unwrap(),
        )
        .unwrap();
    }
    root.install_application_as(
        &admin(),
        "/root/old",
        "/opt/registered",
        crate::filesystem::ResourceLimits {
            bytes: 8192,
            objects: 32,
        },
    )
    .unwrap();
    root.upgrade_catalog_as(&admin()).unwrap();
    root.update_application_as(&admin(), "/root/new", "/opt/registered")
        .unwrap();
    let expected = root
        .accounting_with_application_versions_as(&admin())
        .unwrap()
        .application_version_space;
    let ApplicationVersionSpaceAccounting::Registered(ref space) = expected else {
        panic!("versions not selected")
    };
    assert_eq!(space.applications.len(), 1);
    assert_eq!(space.applications[0].archives, 2);
    assert_eq!(space.applications[0].archive_payloads, size(2, 14));
    let report = root
        .accounting_with_registered_protocols_as(&admin(), LogPolicy::new(64, 1).unwrap())
        .unwrap();
    assert_eq!(report.application_version_space, expected);
    assert!(report.application_version_io.bytes_read > 0);
}
