//! Pin publication/recovery uses the same catalog gate as open capabilities.
use super::*;
use crate::filesystem::{FileMode, VirtualMode};
use std::{assert, assert_eq, fs};
fn admin() -> crate::users::Account {
    crate::users::Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn setup() -> DataRoot {
    let root = DataRoot::open(&crate::test_support::marked_root("retained-data")).unwrap();
    root.create_owned_file(
        &admin(),
        "/tmp/held",
        b"retained-data",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    root
}
#[test]
fn accounting_retention_pin_shares_real_data_identity_and_releases_after_close() {
    let root = setup();
    let handle = root
        .open_file_as(&admin(), "/tmp/held", FileMode::READ)
        .unwrap();
    let catalog = root.load_open_catalog().unwrap();
    let (&id, row) = catalog.rows.iter().next().unwrap();
    let Retention::Pinned { identity } = row.retention else {
        std::panic!("missing data pin")
    };
    let pin = root.root().join(lease_path(id)).join("data");
    assert_eq!(
        super::super::accounting_inventory::identity(&File::open(&pin).unwrap()).unwrap(),
        identity
    );
    assert_eq!(fs::read(&pin).unwrap(), b"retained-data");
    root.remove_owned_file(&admin(), "/tmp/held").unwrap();
    assert_eq!(fs::read(&pin).unwrap(), b"retained-data");
    drop(handle);
    assert!(!pin.exists());
    assert!(root.load_open_catalog().unwrap().rows.is_empty());
}
#[test]
fn accounting_retention_same_length_substitute_is_refused_and_preserved() {
    let root = setup();
    let handle = root
        .open_file_as(&admin(), "/tmp/held", FileMode::READ)
        .unwrap();
    let id = *root
        .load_open_catalog()
        .unwrap()
        .rows
        .keys()
        .next()
        .unwrap();
    let pin = root.root().join(lease_path(id)).join("data");
    // Original still has its managed payload name: a new file cannot reuse its ID.
    fs::remove_file(&pin).unwrap();
    fs::write(&pin, b"retained-data").unwrap();
    let guard = root.namespace_guard().unwrap();
    assert!(root.recover_host_opens_locked(&guard).is_err());
    drop(guard);
    drop(handle);
    assert_eq!(fs::read(pin).unwrap(), b"retained-data");
}
#[test]
fn accounting_retention_publication_interruption_after_data_recovers_registered_pin() {
    let mut root = setup();
    root.host_open_fault = HostOpenFault::AfterData;
    assert!(root
        .open_file_as(&admin(), "/tmp/held", FileMode::READ)
        .is_err());
    let id = *root
        .load_open_catalog()
        .unwrap()
        .rows
        .keys()
        .next()
        .unwrap();
    assert!(root.root().join(lease_path(id)).join("data").is_file());
    root.host_open_fault = HostOpenFault::None;
    let guard = root.namespace_guard().unwrap();
    root.recover_host_opens_locked(&guard).unwrap();
    drop(guard);
    assert!(!root.root().join(lease_path(id)).exists());
    assert_eq!(
        root.read_file_as(&admin(), "/tmp/held", 64).unwrap(),
        b"retained-data"
    );
}
#[test]
fn accounting_retention_retiring_resume_only_unlinks_identity_proven_data() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    let crate::filesystem::OwnershipState::Managed(info) =
        root.owned_file_info_locked("/tmp/held", &guard).unwrap()
    else {
        std::panic!("missing managed file")
    };
    let (id, token) = root
        .register_host_open_locked(&info, ShareMode::Shared, false, &guard)
        .unwrap();
    drop(token);
    let mut catalog = root.load_open_catalog().unwrap();
    catalog.rows.get_mut(&id).unwrap().phase = Phase::Retiring;
    root.save_open_catalog(&catalog, &guard).unwrap();
    root.dir
        .remove_file(lease_path(id).join("witness"))
        .unwrap();
    root.recover_host_opens_locked(&guard).unwrap();
    drop(guard);
    assert!(!root.root().join(lease_path(id)).exists());
}
