use super::*;
use std::{assert, assert_eq, fs, matches};
fn admin() -> crate::users::Account {
    crate::users::Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn setup() -> DataRoot {
    DataRoot::open(&crate::test_support::marked_root("full-inventory")).unwrap()
}
#[test]
fn accounting_inventory_unknown_private_and_ordinary_are_included_without_adoption() {
    let root = setup();
    let store = super::super::transaction::ensure_store(&root).unwrap();
    drop(store);
    let tx = root
        .root()
        .join(super::super::transaction::store_path())
        .join("txn-unknown");
    fs::create_dir(&tx).unwrap();
    fs::write(tx.join("intent"), b"bad-but-occupied").unwrap();
    fs::write(root.root().join("tmp/unknown"), b"ordinary").unwrap();
    let report = root.full_accounting_as(&admin()).unwrap();
    let pending = report
        .inventory
        .entries
        .iter()
        .find(|e| e.path.ends_with("intent"))
        .unwrap();
    assert_eq!(pending.area, InventoryArea::TransactionStore);
    assert_eq!(pending.logical_bytes, b"bad-but-occupied".len() as u64);
    assert!(report
        .inventory
        .entries
        .iter()
        .any(|e| e.path == Path::new("tmp/unknown") && e.area == InventoryArea::OrdinaryHost));
    assert_eq!(fs::read(tx.join("intent")).unwrap(), b"bad-but-occupied");
}
#[test]
fn accounting_inventory_native_aliases_count_one_allocation_and_keep_both_names() {
    let root = setup();
    let path = root.root().join("tmp/a");
    fs::write(&path, b"payload").unwrap();
    fs::hard_link(&path, root.root().join("tmp/b")).unwrap();
    let report = root.full_accounting_as(&admin()).unwrap();
    let a = report
        .inventory
        .entries
        .iter()
        .find(|e| e.path == Path::new("tmp/a"))
        .unwrap();
    let b = report
        .inventory
        .entries
        .iter()
        .find(|e| e.path == Path::new("tmp/b"))
        .unwrap();
    assert_eq!(a.native_identity, b.native_identity);
    assert!(!a.alias);
    assert!(b.alias);
    assert_eq!(
        a.allocated_bytes,
        fs2::FileExt::allocated_size(&File::open(path).unwrap()).unwrap()
    );
    assert!(report.inventory.total.aliases >= 1);
    let total = report
        .inventory
        .entries
        .iter()
        .filter(|e| !e.alias)
        .map(|e| e.allocated_bytes)
        .sum::<u64>();
    assert_eq!(report.inventory.total.allocated_bytes, total);
}
#[test]
fn accounting_inventory_sparse_length_is_not_invented_allocation() {
    let root = setup();
    let path = root.root().join("tmp/large");
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    file.set_len(16 * 1024 * 1024).unwrap();
    drop(file);
    let expected = fs2::FileExt::allocated_size(&File::open(&path).unwrap()).unwrap();
    let report = root.full_accounting_as(&admin()).unwrap();
    let e = report
        .inventory
        .entries
        .iter()
        .find(|e| e.path == Path::new("tmp/large"))
        .unwrap();
    assert_eq!(e.logical_bytes, 16 * 1024 * 1024);
    assert_eq!(e.allocated_bytes, expected);
}
#[test]
fn accounting_inventory_live_other_family_lease_retains_unlinked_old_generation() {
    use super::super::{FileMode, VirtualMode};
    let root = setup();
    let actor = admin();
    root.create_owned_file(
        &actor,
        "/tmp/held",
        b"old-payload",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    let other = DataRoot::open(root.root()).unwrap();
    let handle = other
        .open_file_as(&actor, "/tmp/held", FileMode::READ)
        .unwrap();
    root.remove_owned_file(&actor, "/tmp/held").unwrap();
    let report = root.full_accounting_as(&actor).unwrap();
    assert!(report
        .inventory
        .entries
        .iter()
        .any(|e| e.path.to_string_lossy().contains("open-")
            && e.path.ends_with("data")
            && e.logical_bytes == 11));
    drop(handle);
}
#[test]
fn accounting_inventory_does_not_parse_or_repair_bad_optional_protocols() {
    let root = setup();
    let dir = root.root().join("var/log/.elara-logs");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("manifest"), b"bad").unwrap();
    let report = root.full_accounting_as(&admin()).unwrap();
    assert!(report
        .inventory
        .entries
        .iter()
        .any(|e| e.area == InventoryArea::LogStore && e.logical_bytes == 3));
    assert_eq!(fs::read(dir.join("manifest")).unwrap(), b"bad");
}
#[test]
fn accounting_inventory_depth_bound_has_no_partial_success() {
    let root = setup();
    let mut p = root.root().join("tmp");
    for _ in 0..65 {
        p = p.join("d");
        fs::create_dir(&p).unwrap();
    }
    assert!(matches!(
        root.full_accounting_as(&admin()),
        Err(FsError::WalkLimitExceeded)
    ));
}
#[test]
fn accounting_inventory_requires_admin_before_any_io() {
    let root = setup();
    let mut actor = admin();
    actor.uid = 1000;
    actor.name = "guest".into();
    let before = root.durable_io.snapshot();
    assert!(matches!(
        root.full_accounting_as(&actor),
        Err(FsError::OwnershipDenied)
    ));
    assert_eq!(root.durable_io.snapshot(), before);
}
#[test]
fn accounting_inventory_groups_partition_exactly_without_double_counting() {
    let root = setup();
    let report = root.full_accounting_as(&admin()).unwrap();
    let mut total = InventoryTotals::default();
    for e in &report.inventory.entries {
        charge(&mut total, e).unwrap();
    }
    assert_eq!(total, report.inventory.total);
    assert_eq!(
        report
            .inventory
            .areas
            .values()
            .map(|s| s.allocated_bytes)
            .sum::<u64>(),
        total.allocated_bytes
    );
    assert!(report
        .inventory
        .entries
        .iter()
        .any(|e| e.area == InventoryArea::IoLedger));
}
#[test]
fn accounting_inventory_reserved_ledger_is_hidden_and_write_protected() {
    let root = setup();
    assert!(root
        .list("/")
        .unwrap()
        .iter()
        .all(|e| e.name != crate::config::PRIVATE_IO_LEDGER));
    assert!(root.write_file("/.elara-io-ledger", b"x").is_err());
    assert!(root.write_file("/tmp/.ELARA-IO-LEDGER", b"x").is_err());
}
#[cfg(unix)]
#[test]
fn accounting_inventory_refuses_symlink_without_following_outside() {
    let root = setup();
    std::os::unix::fs::symlink(root.root().parent().unwrap(), root.root().join("tmp/link"))
        .unwrap();
    assert!(matches!(
        root.full_accounting_as(&admin()),
        Err(FsError::Link(_))
    ));
}

#[test]
fn accounting_inventory_ordinary_handle_pin_survives_unlink_and_clones() {
    use super::super::FileMode;
    let root = setup();
    root.create_file("/tmp/raw").unwrap();
    root.write_file("/tmp/raw", b"ordinary-held").unwrap();
    let other = DataRoot::open(root.root()).unwrap();
    let file = other.open_file("/tmp/raw", FileMode::READ).unwrap();
    let copy = file.clone();
    root.remove_file("/tmp/raw").unwrap();
    drop(file);
    let report = root.full_accounting_as(&admin()).unwrap();
    assert!(report
        .inventory
        .entries
        .iter()
        .any(|e| e.path.ends_with("data") && e.logical_bytes == 13));
    assert_eq!(copy.read_at(0, 32).unwrap(), b"ordinary-held");
    drop(copy);
    let report = root.full_accounting_as(&admin()).unwrap();
    assert!(!report
        .inventory
        .entries
        .iter()
        .any(|e| e.path.ends_with("data")));
}
#[test]
fn accounting_inventory_default_api_reports_real_allocation_and_unknown_private_bytes() {
    let root = setup();
    root.create_owned_file(
        &admin(),
        "/tmp/owned",
        b"owned",
        super::super::VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    fs::write(
        root.root().join("var/.elara-objects/orphan"),
        b"unknown-retained",
    )
    .unwrap();
    let report = root.accounting_as(&admin()).unwrap();
    assert!(report
        .host_inventory
        .entries
        .iter()
        .any(|e| e.path.ends_with("orphan") && e.logical_bytes == 16));
    assert_eq!(
        report.host_physical_usage,
        super::super::PhysicalUsage::NativeAllocated {
            bytes: report.host_inventory.total.allocated_bytes
        }
    );
}
