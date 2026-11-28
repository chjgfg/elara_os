//! The accounting scope shares recovery's read-only structural gate.
use super::*;
use crate::filesystem::{CounterAccuracy, PayloadIo};
use crate::users::Account;
use std::{assert, assert_eq, assert_ne, fs, matches, panic, vec};

fn admin() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn setup() -> DataRoot {
    let root = DataRoot::open(&crate::test_support::marked_root("accounting-lease-space")).unwrap();
    {
        let guard = root.namespace_guard().unwrap();
        root.ensure_owner_store(&guard).unwrap();
    }
    root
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
fn catalog(phases: &[Phase]) -> Catalog {
    Catalog {
        next: phases.len() as u64 + 1,
        rows: phases
            .iter()
            .enumerate()
            .map(|(i, p)| (i as u64 + 1, row(ObjectDomain::File, *p)))
            .collect(),
    }
}
fn selected(value: OpenLeaseControlSpaceAccounting) -> OpenLeaseControlSpace {
    match value {
        OpenLeaseControlSpaceAccounting::Current(space) => space,
        OpenLeaseControlSpaceAccounting::NotSelected => panic!("expected selected lease controls"),
    }
}
fn sample(root: &DataRoot, guard: &NamespaceGuard<'_>) -> OpenLeaseControlSpace {
    selected(collect(root, guard).unwrap())
}
fn catalog_bytes(root: &DataRoot) -> Vec<u8> {
    fs::read(root.root().join(catalog_path())).unwrap()
}
fn read_only_delta(root: &DataRoot, before: PayloadIo, bytes: u64) {
    let after = root.lease_io.snapshot();
    assert_eq!(after.bytes_read - before.bytes_read, bytes);
    assert_eq!(after.bytes_written, before.bytes_written);
    assert_eq!(after.write_calls, before.write_calls);
    assert_eq!(after.read_errors, before.read_errors);
    assert_eq!(after.accuracy, CounterAccuracy::Exact);
}

#[test]
fn accounting_lease_space_absent_catalog_is_typed_zero_without_publication() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    let before = root.lease_io.snapshot();
    let space = sample(&root, &guard);
    assert_eq!(
        space.scope,
        OpenLeaseControlSpaceScope::RegisteredOpenLeaseControlRecords
    );
    assert_eq!(space.catalog, OpenLeaseCatalogSpace::NotPublished);
    assert_eq!(space.total, ProtocolSpace::default());
    assert_eq!(space.container_owners, ProtocolSpace::default());
    assert_eq!(space.rows, OpenLeaseRowCounts::default());
    assert_eq!(
        space.payload_space,
        OpenLeasePayloadSpace::Unvalidated { registered_rows: 0 }
    );
    assert_eq!(space.missing_containers, 0);
    assert_eq!(space.ownerless_containers, 0);
    assert_eq!(root.lease_io.snapshot(), before);
    assert!(!root.root().join(catalog_path()).exists());
}

#[test]
fn accounting_lease_space_empty_catalog_formats_count_actual_encoded_bytes() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    for magic in [LEGACY_MAGIC, LEGACY_V2_MAGIC, V3_MAGIC, MAGIC] {
        let mut bytes = magic.to_vec();
        serde_json::to_writer(&mut bytes, &catalog(&[])).unwrap();
        fs::write(root.root().join(catalog_path()), &bytes).unwrap();
        let before = root.lease_io.snapshot();
        let space = sample(&root, &guard);
        let expected = ProtocolSpace {
            records: 1,
            logical_bytes: bytes.len() as u64,
        };
        assert_eq!(space.catalog, OpenLeaseCatalogSpace::Published(expected));
        assert_eq!(space.total, expected);
        read_only_delta(&root, before, bytes.len() as u64);
        assert_eq!(catalog_bytes(&root), bytes);
    }
}

#[test]
fn accounting_lease_space_live_three_domains_count_owners_without_payload_reads_or_retirement() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    let mut tokens = Vec::new();
    for domain in [
        ObjectDomain::File,
        ObjectDomain::Directory,
        ObjectDomain::Application,
    ] {
        let (_, token) = root
            .register_lease_row(
                root.load_open_catalog().unwrap(),
                row(domain, Phase::Pending),
                &guard,
            )
            .unwrap();
        tokens.push(token);
    }
    let bytes = catalog_bytes(&root);
    assert!(bytes.starts_with(APP_MAGIC));
    let before = root.lease_io.snapshot();
    let tx = root.transaction_io.snapshot();
    let space = sample(&root, &guard);
    assert_eq!(
        space.rows,
        OpenLeaseRowCounts {
            pending: 0,
            held: 3,
            retiring: 0
        }
    );
    assert_eq!(
        space.container_owners,
        ProtocolSpace {
            records: 3,
            logical_bytes: 3 * CONTAINER_MAGIC.len() as u64
        }
    );
    assert_eq!(
        space.total,
        ProtocolSpace {
            records: 4,
            logical_bytes: bytes.len() as u64 + 3 * CONTAINER_MAGIC.len() as u64
        }
    );
    assert_eq!(
        space.payload_space,
        OpenLeasePayloadSpace::Unvalidated { registered_rows: 3 }
    );
    assert_eq!(space.missing_containers, 0);
    assert_eq!(space.ownerless_containers, 0);
    read_only_delta(&root, before, bytes.len() as u64);
    let after = root.transaction_io.snapshot();
    assert_eq!(
        after.bytes_read - tx.bytes_read,
        3 * CONTAINER_MAGIC.len() as u64
    );
    assert_eq!(after.bytes_written, tx.bytes_written);
    assert_eq!(catalog_bytes(&root), bytes);
    for id in 1..=3 {
        assert!(root.root().join(lease_path(id)).is_dir());
    }
    // The original recovery lock branch must still see all three as live.
    root.recover_host_opens_locked(&guard).unwrap();
    assert_eq!(catalog_bytes(&root), bytes);
    drop(tokens);
}

#[test]
fn accounting_lease_space_partial_birth_and_retirement_expose_holes_without_cleanup() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    let c = catalog(&[
        Phase::Pending,
        Phase::Pending,
        Phase::Retiring,
        Phase::Retiring,
    ]);
    root.save_open_catalog(&c, &guard).unwrap();
    fs::create_dir(root.root().join(lease_path(2))).unwrap();
    let partial = root.root().join(lease_path(4));
    fs::create_dir(&partial).unwrap();
    let bytes = marker(4, &c.rows[&4]);
    fs::write(partial.join("payload"), &bytes).unwrap();
    let before = catalog_bytes(&root);
    let space = sample(&root, &guard);
    assert_eq!(
        space.rows,
        OpenLeaseRowCounts {
            pending: 2,
            held: 0,
            retiring: 2
        }
    );
    assert_eq!(space.missing_containers, 2);
    assert_eq!(space.ownerless_containers, 2);
    assert_eq!(space.container_owners, ProtocolSpace::default());
    assert_eq!(
        space.total,
        ProtocolSpace {
            records: 1,
            logical_bytes: before.len() as u64
        }
    );
    assert_eq!(
        space.payload_space,
        OpenLeasePayloadSpace::Unvalidated { registered_rows: 4 }
    );
    assert_eq!(catalog_bytes(&root), before);
    assert_eq!(fs::read(partial.join("payload")).unwrap(), bytes);
}

#[test]
fn accounting_lease_space_owner_only_pending_and_retiring_are_valid_controls() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    let c = catalog(&[Phase::Pending, Phase::Retiring]);
    root.save_open_catalog(&c, &guard).unwrap();
    for id in 1..=2 {
        let path = root.root().join(lease_path(id));
        fs::create_dir(&path).unwrap();
        fs::write(path.join(transaction::TX_OWNER), CONTAINER_MAGIC).unwrap();
    }
    let space = sample(&root, &guard);
    assert_eq!(
        space.container_owners,
        ProtocolSpace {
            records: 2,
            logical_bytes: 2 * CONTAINER_MAGIC.len() as u64
        }
    );
    assert_eq!(space.total.records, 3);
    assert_eq!(space.missing_containers, 0);
    assert_eq!(space.ownerless_containers, 0);
    assert_eq!(
        space.rows,
        OpenLeaseRowCounts {
            pending: 1,
            held: 0,
            retiring: 1
        }
    );
}

#[test]
fn accounting_lease_space_held_missing_or_incomplete_container_rejects_and_preserves() {
    for present in [false, true] {
        let root = setup();
        let guard = root.namespace_guard().unwrap();
        let c = catalog(&[Phase::Held]);
        root.save_open_catalog(&c, &guard).unwrap();
        let path = root.root().join(lease_path(1));
        if present {
            fs::create_dir(&path).unwrap();
            fs::write(path.join(transaction::TX_OWNER), CONTAINER_MAGIC).unwrap();
        }
        let before = catalog_bytes(&root);
        assert!(collect(&root, &guard).is_err());
        assert_eq!(catalog_bytes(&root), before);
        assert_eq!(path.exists(), present);
    }
}

#[test]
fn accounting_lease_space_pending_order_gate_rejects_ownerless_or_skipped_payload() {
    for witness in [false, true] {
        let root = setup();
        let guard = root.namespace_guard().unwrap();
        let c = catalog(&[Phase::Pending]);
        root.save_open_catalog(&c, &guard).unwrap();
        let path = root.root().join(lease_path(1));
        fs::create_dir(&path).unwrap();
        let bytes = marker(1, &c.rows[&1]);
        let name = if witness {
            fs::write(path.join(transaction::TX_OWNER), CONTAINER_MAGIC).unwrap();
            "witness"
        } else {
            "payload"
        };
        fs::write(path.join(name), &bytes).unwrap();
        assert!(collect(&root, &guard).is_err());
        assert_eq!(fs::read(path.join(name)).unwrap(), bytes);
    }
}

#[test]
fn accounting_lease_space_unknown_members_and_wrong_types_reject_without_deletion() {
    for case in 0..3 {
        let root = setup();
        let guard = root.namespace_guard().unwrap();
        root.save_open_catalog(&catalog(&[Phase::Retiring]), &guard)
            .unwrap();
        let path = root.root().join(lease_path(1));
        if case == 0 {
            fs::write(&path, b"not a directory").unwrap();
        } else {
            fs::create_dir(&path).unwrap();
            if case == 1 {
                fs::write(path.join("foreign"), b"keep").unwrap();
            } else {
                fs::create_dir(path.join(transaction::TX_OWNER)).unwrap();
            }
        }
        let bytes = catalog_bytes(&root);
        assert!(collect(&root, &guard).is_err());
        assert_eq!(catalog_bytes(&root), bytes);
        assert!(path.exists());
        if case == 1 {
            assert_eq!(fs::read(path.join("foreign")).unwrap(), b"keep");
        }
    }
}

#[test]
fn accounting_lease_space_owner_content_gate_is_bounded_and_preserves_bytes() {
    for bytes in [
        b"bad".to_vec(),
        [CONTAINER_MAGIC, b"trailing junk"].concat(),
    ] {
        let root = setup();
        let guard = root.namespace_guard().unwrap();
        root.save_open_catalog(&catalog(&[Phase::Retiring]), &guard)
            .unwrap();
        let path = root.root().join(lease_path(1));
        fs::create_dir(&path).unwrap();
        fs::write(path.join(transaction::TX_OWNER), &bytes).unwrap();
        let before = root.transaction_io.snapshot();
        assert!(collect(&root, &guard).is_err());
        assert_eq!(
            root.transaction_io.snapshot().bytes_read - before.bytes_read,
            bytes.len().min(CONTAINER_MAGIC.len() + 1) as u64
        );
        assert_eq!(fs::read(path.join(transaction::TX_OWNER)).unwrap(), bytes);
    }
}

#[test]
fn accounting_lease_space_payload_length_gate_remains_metadata_only() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    root.save_open_catalog(&catalog(&[Phase::Retiring]), &guard)
        .unwrap();
    let path = root.root().join(lease_path(1));
    fs::create_dir(&path).unwrap();
    fs::write(path.join("payload"), b"short").unwrap();
    let before = root.lease_io.snapshot();
    let bytes = catalog_bytes(&root);
    assert!(collect(&root, &guard).is_err());
    read_only_delta(&root, before, bytes.len() as u64);
    assert_eq!(fs::read(path.join("payload")).unwrap(), b"short");
}

#[test]
fn accounting_lease_space_equal_length_unvalidated_payload_is_not_a_content_claim() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    let c = catalog(&[Phase::Pending]);
    root.save_open_catalog(&c, &guard).unwrap();
    let path = root.root().join(lease_path(1));
    fs::create_dir(&path).unwrap();
    fs::write(path.join(transaction::TX_OWNER), CONTAINER_MAGIC).unwrap();
    let bytes = vec![b'x'; marker(1, &c.rows[&1]).len()];
    fs::write(path.join("payload"), &bytes).unwrap();
    let before = root.lease_io.snapshot();
    let space = sample(&root, &guard);
    assert_eq!(
        space.payload_space,
        OpenLeasePayloadSpace::Unvalidated { registered_rows: 1 }
    );
    assert_eq!(space.total.records, 2);
    read_only_delta(&root, before, catalog_bytes(&root).len() as u64);
    assert!(root.recover_host_opens_locked(&guard).is_err());
    assert_eq!(fs::read(path.join("payload")).unwrap(), bytes);
}

#[test]
fn accounting_lease_space_detached_witness_remains_unvalidated_and_recovery_still_refuses() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    let (_, token) = root
        .register_lease_row(
            catalog(&[]),
            row(ObjectDomain::File, Phase::Pending),
            &guard,
        )
        .unwrap();
    drop(token);
    let path = root.root().join(lease_path(1)).join("witness");
    let bytes = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    fs::write(&path, &bytes).unwrap();
    let before = root.lease_io.snapshot();
    let space = sample(&root, &guard);
    assert_eq!(
        space.payload_space,
        OpenLeasePayloadSpace::Unvalidated { registered_rows: 1 }
    );
    read_only_delta(&root, before, catalog_bytes(&root).len() as u64);
    assert!(root.recover_host_opens_locked(&guard).is_err());
    assert_eq!(fs::read(path).unwrap(), bytes);
}

#[test]
fn accounting_lease_space_unregistered_containers_and_unknown_names_are_excluded() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    root.save_open_catalog(&catalog(&[]), &guard).unwrap();
    let orphan = root.root().join(lease_path(99));
    fs::create_dir(&orphan).unwrap();
    fs::write(orphan.join(transaction::TX_OWNER), b"invalid orphan owner").unwrap();
    let unknown = root.root().join(store_path()).join("unknown-space");
    fs::write(&unknown, b"keep").unwrap();
    let space = sample(&root, &guard);
    assert_eq!(space.total.records, 1);
    assert_eq!(space.rows, OpenLeaseRowCounts::default());
    assert_eq!(space.container_owners, ProtocolSpace::default());
    assert_eq!(
        fs::read(orphan.join(transaction::TX_OWNER)).unwrap(),
        b"invalid orphan owner"
    );
    assert_eq!(fs::read(unknown).unwrap(), b"keep");
}

#[test]
fn accounting_lease_space_invalid_catalog_type_size_and_semantics_are_not_absent() {
    for case in 0..3 {
        let root = setup();
        let guard = root.namespace_guard().unwrap();
        let path = root.root().join(catalog_path());
        if case == 0 {
            fs::create_dir(&path).unwrap();
        } else if case == 1 {
            fs::write(&path, vec![b'x'; MAX_BYTES as usize + 1]).unwrap();
        } else {
            fs::write(&path, b"bad catalog").unwrap();
        }
        let before = root.lease_io.snapshot();
        assert!(collect(&root, &guard).is_err());
        read_only_delta(&root, before, if case == 2 { 11 } else { 0 });
        assert!(path.exists());
    }
}

#[test]
fn accounting_lease_space_foreign_guard_and_nonadmin_reject_before_sampling() {
    let root = setup();
    let other = setup();
    let guard = other.namespace_guard().unwrap();
    let before = root.lease_io.snapshot();
    assert!(matches!(collect(&root, &guard), Err(FsError::InvalidRoot)));
    assert_eq!(root.lease_io.snapshot(), before);
    let fresh = DataRoot::open(&crate::test_support::marked_root("lease-space-admin")).unwrap();
    let mut user = admin();
    user.uid = 1000;
    user.name = "guest".into();
    let before = fresh.transaction_io.snapshot();
    assert!(matches!(
        fresh.accounting_with_open_lease_controls_as(&user),
        Err(FsError::OwnershipDenied)
    ));
    assert_eq!(fresh.transaction_io.snapshot(), before);
    assert!(!fresh.root().join(transaction::store_path()).exists());
}

#[test]
fn accounting_lease_space_default_never_selects_or_reads_bad_catalog() {
    let root = setup();
    let path = root.root().join(catalog_path());
    fs::write(&path, b"bad optional catalog").unwrap();
    let before = root.lease_io.snapshot();
    assert_eq!(
        root.accounting_as(&admin())
            .unwrap()
            .open_lease_control_space,
        OpenLeaseControlSpaceAccounting::NotSelected
    );
    assert_eq!(root.lease_io.snapshot(), before);
    assert!(root
        .accounting_with_open_lease_controls_as(&admin())
        .is_err());
    assert_eq!(fs::read(path).unwrap(), b"bad optional catalog");
}

#[test]
fn accounting_lease_space_report_contains_own_reads_and_resamples_across_families() {
    let root = setup();
    {
        let guard = root.namespace_guard().unwrap();
        root.save_open_catalog(&catalog(&[]), &guard).unwrap();
    }
    let first = root
        .accounting_with_open_lease_controls_as(&admin())
        .unwrap();
    assert_eq!(selected(first.open_lease_control_space).total.records, 1);
    assert_eq!(first.lease_io, root.lease_io.snapshot());
    assert_eq!(first.transaction_io, root.transaction_io.snapshot());
    assert_eq!(
        first.transaction_control_space,
        crate::filesystem::TransactionControlSpaceAccounting::NotSelected
    );
    assert_eq!(
        first.application_version_space,
        crate::filesystem::ApplicationVersionSpaceAccounting::NotSelected
    );
    let clone = root.clone_file_domain().unwrap();
    let other = DataRoot::open(root.root()).unwrap();
    assert_eq!(other.lease_io.snapshot(), PayloadIo::default());
    let mut bytes = catalog_bytes(&root);
    bytes.extend_from_slice(b" \n");
    fs::write(root.root().join(catalog_path()), &bytes).unwrap();
    let a = clone
        .accounting_with_open_lease_controls_as(&admin())
        .unwrap();
    let b = other
        .accounting_with_open_lease_controls_as(&admin())
        .unwrap();
    let expected = OpenLeaseCatalogSpace::Published(ProtocolSpace {
        records: 1,
        logical_bytes: bytes.len() as u64,
    });
    assert_eq!(selected(a.open_lease_control_space).catalog, expected);
    assert_eq!(a.open_lease_control_space, b.open_lease_control_space);
    assert_eq!(clone.lease_io.snapshot(), root.lease_io.snapshot());
    assert_eq!(a.lease_io, root.lease_io.snapshot());
    assert_eq!(b.lease_io.bytes_read, bytes.len() as u64);
    assert_ne!(first.open_lease_control_space, a.open_lease_control_space);
}
