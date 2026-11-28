//! Direct lease transfers preserve the original lock, type and bounded-read gates.
use super::*;
use crate::filesystem::{
    scope, CounterAccuracy, LeaseIoScope, PayloadIo, TaskLeaseState, TaskScopeId,
};
use crate::users::Account;
use std::{assert, assert_eq, fs, vec};

fn admin() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn setup() -> DataRoot {
    let root = DataRoot::open(&crate::test_support::marked_root("accounting-lease")).unwrap();
    {
        let guard = root.namespace_guard().unwrap();
        root.ensure_owner_store(&guard).unwrap();
    }
    root
}
fn empty() -> Catalog {
    Catalog {
        next: 1,
        rows: BTreeMap::new(),
    }
}
fn row(domain: ObjectDomain, phase: Phase) -> Row {
    Row {
        domain,
        retention: Retention::Legacy,
        object: 1,
        generation: 1,
        exclusive: false,
        lock: Lock::None,
        phase,
    }
}
fn encode(catalog: &Catalog) -> Vec<u8> {
    let mut bytes = if catalog
        .rows
        .values()
        .any(|r| r.domain == ObjectDomain::Application)
    {
        APP_MAGIC
    } else {
        MAGIC
    }
    .to_vec();
    serde_json::to_writer(&mut bytes, catalog).unwrap();
    bytes
}
fn read_delta(root: &DataRoot, before: PayloadIo, expected: u64) {
    let after = root.lease_io.snapshot();
    assert_eq!(after.bytes_read - before.bytes_read, expected);
    assert!(after.read_calls > before.read_calls);
    assert_eq!(after.bytes_written, before.bytes_written);
    assert_eq!(after.read_errors, before.read_errors);
    assert_eq!(after.write_errors, before.write_errors);
    assert_eq!(after.accuracy, CounterAccuracy::Exact);
}
fn orphan_task(root: &DataRoot, bytes: &[u8]) -> TaskScopeId {
    let guard = root.namespace_guard().unwrap();
    let old = root.load_access_catalog().unwrap();
    let mut new = old.clone();
    let id = TaskScopeId(new.next_task);
    new.next_task += 1;
    new.tasks.insert(id, 0);
    new.bump().unwrap();
    root.commit_policy_locked(old, new, None, &guard).unwrap();
    fs::write(root.root().join(scope::lock_path(id)), bytes).unwrap();
    id
}

#[test]
fn accounting_lease_catalog_formats_and_legacy_empty_are_exact() {
    let root = setup();
    for magic in [LEGACY_MAGIC, LEGACY_V2_MAGIC, V3_MAGIC, MAGIC] {
        let mut bytes = magic.to_vec();
        serde_json::to_writer(&mut bytes, &empty()).unwrap();
        fs::write(root.root().join(catalog_path()), &bytes).unwrap();
        let before = root.lease_io.snapshot();
        let transaction = root.transaction_io.snapshot();
        let host = root.host_io.snapshot();
        assert!(root.load_open_catalog().unwrap().rows.is_empty());
        read_delta(&root, before, bytes.len() as u64);
        assert_eq!(root.transaction_io.snapshot(), transaction);
        assert_eq!(root.host_io.snapshot(), host);
    }
    let mut catalog = empty();
    catalog.next = 2;
    catalog
        .rows
        .insert(1, row(ObjectDomain::Application, Phase::Held));
    let bytes = encode(&catalog);
    fs::write(root.root().join(catalog_path()), &bytes).unwrap();
    let before = root.lease_io.snapshot();
    assert_eq!(root.load_open_catalog().unwrap().rows.len(), 1);
    read_delta(&root, before, bytes.len() as u64);
}

#[test]
fn accounting_lease_catalog_missing_type_and_size_gates_do_not_invent_reads() {
    let root = setup();
    let before = root.lease_io.snapshot();
    assert!(root.load_open_catalog().unwrap().rows.is_empty());
    let path = root.root().join(catalog_path());
    fs::create_dir(&path).unwrap();
    assert!(root.load_open_catalog().is_err());
    fs::remove_dir(&path).unwrap();
    fs::write(&path, vec![b'x'; MAX_BYTES as usize + 1]).unwrap();
    assert!(root.load_open_catalog().is_err());
    assert_eq!(root.lease_io.snapshot(), before);
    assert_eq!(fs::metadata(path).unwrap().len(), MAX_BYTES + 1);
}

#[test]
fn accounting_lease_catalog_semantic_rejection_retains_transfers() {
    let root = setup();
    for bytes in [
        b"invalid".to_vec(),
        [MAGIC, br#"{"next":0,"rows":{}}"#].concat(),
    ] {
        fs::write(root.root().join(catalog_path()), &bytes).unwrap();
        let before = root.lease_io.snapshot();
        assert!(root.load_open_catalog().is_err());
        read_delta(&root, before, bytes.len() as u64);
        assert_eq!(fs::read(root.root().join(catalog_path())).unwrap(), bytes);
    }
}

#[test]
fn accounting_lease_catalog_and_container_publication_stay_in_shared_transaction() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    let before = root.lease_io.snapshot();
    let transaction = root.transaction_io.snapshot();
    let host = root.host_io.snapshot();
    root.save_open_catalog(&empty(), &guard).unwrap();
    root.publish_host_lease_container(1, b"lease", &row(ObjectDomain::File, Phase::Pending), None, &guard)
        .unwrap();
    assert_eq!(root.lease_io.snapshot(), before);
    assert_eq!(root.host_io.snapshot(), host);
    let expected = encode(&empty()).len() + CONTAINER_MAGIC.len() + 5;
    assert_eq!(
        root.transaction_io.snapshot().bytes_written - transaction.bytes_written,
        expected as u64
    );
    assert_eq!(
        fs::read(root.root().join(lease_path(1)).join("witness")).unwrap(),
        b"lease"
    );
}

#[test]
fn accounting_lease_live_pair_reads_catalog_but_never_locked_payloads() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    let (_, token) = root
        .register_lease_row(empty(), row(ObjectDomain::File, Phase::Pending), &guard)
        .unwrap();
    let size = fs::metadata(root.root().join(catalog_path()))
        .unwrap()
        .len();
    let before = root.lease_io.snapshot();
    root.recover_host_opens_locked(&guard).unwrap();
    read_delta(&root, before, size);
    assert!(root.root().join(lease_path(1)).exists());
    drop(token);
}

#[test]
fn accounting_lease_dead_file_cwd_application_pairs_count_each_validation() {
    for domain in [
        ObjectDomain::File,
        ObjectDomain::Directory,
        ObjectDomain::Application,
    ] {
        let root = setup();
        let guard = root.namespace_guard().unwrap();
        let expected = marker(1, &row(domain, Phase::Held)).len() as u64;
        let (_, token) = root
            .register_lease_row(empty(), row(domain, Phase::Pending), &guard)
            .unwrap();
        drop(token);
        let size = fs::metadata(root.root().join(catalog_path()))
            .unwrap()
            .len();
        let before = root.lease_io.snapshot();
        root.recover_host_opens_locked(&guard).unwrap();
        read_delta(
            &root,
            before,
            size + CONTAINER_MAGIC.len() as u64 + 2 * expected,
        );
        assert!(!root.root().join(lease_path(1)).exists());
    }
}

#[test]
fn accounting_lease_detached_witness_rejects_before_direct_content_read() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    let (_, token) = root
        .register_lease_row(empty(), row(ObjectDomain::File, Phase::Pending), &guard)
        .unwrap();
    drop(token);
    let witness = root.root().join(lease_path(1)).join("witness");
    let bytes = fs::read(&witness).unwrap();
    fs::remove_file(&witness).unwrap();
    fs::write(&witness, &bytes).unwrap();
    let size = fs::metadata(root.root().join(catalog_path()))
        .unwrap()
        .len();
    let before = root.lease_io.snapshot();
    assert!(root.recover_host_opens_locked(&guard).is_err());
    read_delta(&root, before, size);
    assert_eq!(fs::read(witness).unwrap(), bytes);
}

#[test]
fn accounting_lease_pending_bad_payload_counts_read_before_rejection() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    let mut catalog = empty();
    catalog.next = 2;
    catalog
        .rows
        .insert(1, row(ObjectDomain::File, Phase::Pending));
    root.save_open_catalog(&catalog, &guard).unwrap();
    let path = root.root().join(lease_path(1));
    fs::create_dir(&path).unwrap();
    let expected = marker(1, &catalog.rows[&1]);
    let bytes = vec![b'x'; expected.len()];
    // A payload without its owner is rejected before content IO by the original Pending gate.
    fs::write(path.join(transaction::TX_OWNER), CONTAINER_MAGIC).unwrap();
    fs::write(path.join("payload"), &bytes).unwrap();
    let size = encode(&catalog).len() as u64;
    let before = root.lease_io.snapshot();
    assert!(root.recover_host_opens_locked(&guard).is_err());
    // Directory iteration order is not a protocol guarantee: either entry may be checked first.
    let transferred = root.lease_io.snapshot().bytes_read - before.bytes_read;
    assert!(
        transferred == size + bytes.len() as u64
            || transferred == size + bytes.len() as u64 + CONTAINER_MAGIC.len() as u64
    );
    assert_eq!(fs::read(path.join("payload")).unwrap(), bytes);
}

#[test]
fn accounting_lease_retiring_partial_owner_read_is_direct_and_not_a_copy() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    let mut catalog = empty();
    catalog.next = 2;
    catalog
        .rows
        .insert(1, row(ObjectDomain::File, Phase::Retiring));
    root.save_open_catalog(&catalog, &guard).unwrap();
    let path = root.root().join(lease_path(1));
    fs::create_dir(&path).unwrap();
    fs::write(path.join(transaction::TX_OWNER), CONTAINER_MAGIC).unwrap();
    let before = root.lease_io.snapshot();
    root.recover_host_opens_locked(&guard).unwrap();
    read_delta(
        &root,
        before,
        encode(&catalog).len() as u64 + CONTAINER_MAGIC.len() as u64,
    );
    assert!(!path.exists());
}

#[test]
fn accounting_lease_family_clone_shares_but_independent_open_resets() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    root.save_open_catalog(&empty(), &guard).unwrap();
    drop(guard);
    let clone = root.clone_file_domain().unwrap();
    let before = root.lease_io.snapshot();
    clone.load_open_catalog().unwrap();
    read_delta(&root, before, encode(&empty()).len() as u64);
    assert_eq!(clone.lease_io.snapshot(), root.lease_io.snapshot());
    let independent = DataRoot::open(root.root()).unwrap();
    assert_eq!(independent.lease_io.snapshot(), PayloadIo::default());
}

#[test]
fn accounting_lease_snapshot_samples_real_counter_and_scope() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    root.save_open_catalog(&empty(), &guard).unwrap();
    drop(guard);
    root.load_open_catalog().unwrap();
    let expected = root.lease_io.snapshot();
    assert!(expected.bytes_read > 0);
    let report = root.accounting_as(&admin()).unwrap();
    assert_eq!(
        report.lease_io_scope,
        LeaseIoScope::ProcessFamilyLeaseProtocolSinceOpen
    );
    assert_eq!(report.lease_io, expected);
}

#[test]
fn accounting_lease_task_creation_counts_direct_write_and_live_probes_read_nothing() {
    let root = setup();
    let before = root.lease_io.snapshot();
    let task = root.begin_task_as(&admin()).unwrap();
    let after = root.lease_io.snapshot();
    assert_eq!(
        after.bytes_written - before.bytes_written,
        scope::lock_magic(task.id(), 0).len() as u64
    );
    assert!(after.write_calls > before.write_calls);
    assert_eq!(after.bytes_read, before.bytes_read);
    assert_eq!(
        root.task_lease_state(task.id(), 0),
        TaskLeaseState::LeaseHeld
    );
    assert_eq!(root.recover_tasks().unwrap().live, 1);
    assert_eq!(root.lease_io.snapshot(), after);
    task.finish().unwrap();
}

#[test]
fn accounting_lease_task_status_missing_type_and_contended_gates_invent_no_reads() {
    let root = setup();
    let id = TaskScopeId(1);
    let before = root.lease_io.snapshot();
    assert_eq!(root.task_lease_state(id, 0), TaskLeaseState::MissingLease);
    fs::create_dir(root.root().join(scope::lock_path(id))).unwrap();
    assert_eq!(root.task_lease_state(id, 0), TaskLeaseState::Unconfirmed);
    assert_eq!(root.lease_io.snapshot(), before);
}

#[test]
fn accounting_lease_task_status_valid_wrong_uid_and_oversize_keep_bounded_reads() {
    let root = setup();
    let id = TaskScopeId(1);
    let path = root.root().join(scope::lock_path(id));
    for (bytes, uid, state) in [
        (scope::lock_magic(id, 0), 0, TaskLeaseState::Recoverable),
        (scope::lock_magic(id, 0), 99, TaskLeaseState::Unconfirmed),
        (vec![b'x'; 200], 0, TaskLeaseState::Unconfirmed),
        (Vec::new(), 0, TaskLeaseState::Unconfirmed),
    ] {
        fs::write(&path, &bytes).unwrap();
        let before = root.lease_io.snapshot();
        assert_eq!(root.task_lease_state(id, uid), state);
        read_delta(&root, before, bytes.len().min(129) as u64);
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
}

#[test]
fn accounting_lease_task_recovery_invalid_is_deferred_and_preserved() {
    let root = setup();
    let bytes = vec![b'x'; 200];
    let id = orphan_task(&root, &bytes);
    let before = root.lease_io.snapshot();
    assert_eq!(root.recover_tasks().unwrap().deferred, 1);
    read_delta(&root, before, 129);
    assert_eq!(
        fs::read(root.root().join(scope::lock_path(id))).unwrap(),
        bytes
    );
}

#[test]
fn accounting_lease_task_recovery_valid_retires_only_after_metered_read() {
    let root = setup();
    let id = orphan_task(&root, b"replace-before-recovery");
    let bytes = scope::lock_magic(id, 0);
    fs::write(root.root().join(scope::lock_path(id)), &bytes).unwrap();
    let before = root.lease_io.snapshot();
    let report = root.recover_tasks().unwrap();
    assert_eq!(report.deferred, 0);
    assert_eq!(report.live, 0);
    read_delta(&root, before, bytes.len() as u64);
    assert!(!root.root().join(scope::lock_path(id)).exists());
    assert!(!root.load_access_catalog().unwrap().tasks.contains_key(&id));
}
