use super::*;
use crate::filesystem::{
    FileAccess, FileBehavior, FileCreation, FileMode, FilePosition, VirtualMode,
};
use crate::users::Account;
use std::io::SeekFrom;
use std::{assert, assert_eq, matches};

fn fixture() -> DataRoot {
    DataRoot::open(&crate::test_support::marked_root("accounting-space")).unwrap()
}
fn admin() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn rw() -> FileMode {
    FileMode::new(
        FileAccess::ReadWrite,
        FileCreation::Existing,
        FileBehavior::Preserve,
    )
    .unwrap()
}
fn put(root: &DataRoot, path: &str, bytes: &[u8]) {
    root.create_owned_file(&admin(), path, bytes, VirtualMode::new(0o600).unwrap())
        .unwrap();
}
fn report(root: &DataRoot) -> HostPayloadSpace {
    root.accounting_as(&admin())
        .unwrap()
        .host_managed_payload_space
}
fn space(generations: u64, logical_bytes: u64) -> PayloadSpace {
    PayloadSpace {
        generations,
        logical_bytes,
    }
}

#[test]
fn accounting_space_catalog_counts_payload_generations_not_hardlinks_or_legacy() {
    let root = fixture();
    assert_eq!(report(&root).total, space(0, 0));
    put(&root, "/root/a", b"abc");
    root.hardlink_as(&admin(), "/root/a", "/root/z").unwrap();
    put(&root, "/root/empty", b"");
    std::fs::write(root.root().join("root/legacy"), b"excluded").unwrap();
    let first = root
        .open_file_as(&admin(), "/root/a", FileMode::READ)
        .unwrap();
    let second = root
        .open_file_as(&admin(), "/root/z", FileMode::READ)
        .unwrap();
    let duplicate = first.clone();
    let observed = report(&root);
    assert_eq!(
        observed.scope,
        HostPayloadSpaceScope::CurrentCatalogAndFamilyRetainedGenerations
    );
    assert_eq!(observed.catalog, space(2, 3));
    assert_eq!(observed.family_retained, space(0, 0));
    assert_eq!(observed.total, space(2, 3));
    assert_eq!(first.read(1).unwrap(), b"a");
    assert_eq!(duplicate.read(1).unwrap(), b"b");
    assert_eq!(second.read(1).unwrap(), b"a");
}

#[test]
fn accounting_space_replaced_generation_is_counted_once_until_last_description_closes() {
    let root = fixture();
    put(&root, "/root/a", b"old");
    root.hardlink_as(&admin(), "/root/a", "/root/z").unwrap();
    let old = root.open_file_as(&admin(), "/root/a", rw()).unwrap();
    let reopened = root.open_file_as(&admin(), "/root/z", rw()).unwrap();
    let duplicate = old.clone();
    root.replace_owned_file(&admin(), "/root/a", b"newer")
        .unwrap();
    let observed = report(&root);
    assert_eq!(observed.catalog, space(1, 5));
    assert_eq!(observed.family_retained, space(1, 3));
    assert_eq!(observed.total, space(2, 8));
    old.write_at(3, b"!").unwrap();
    assert_eq!(report(&root).family_retained, space(1, 4));
    drop(old);
    drop(duplicate);
    assert_eq!(report(&root).family_retained, space(1, 4));
    drop(reopened);
    let observed = report(&root);
    assert_eq!(observed.family_retained, space(0, 0));
    assert_eq!(observed.total, space(1, 5));
    assert!(root.host_payloads.0.lock().unwrap().is_empty());
}

#[test]
fn accounting_space_unlinked_sparse_payload_uses_live_handle_without_io_or_cursor_changes() {
    let root = fixture();
    put(&root, "/root/a", b"abc");
    let file = root.open_file_as(&admin(), "/root/a", rw()).unwrap();
    file.truncate(1024 * 1024 + 7).unwrap();
    file.seek(SeekFrom::Start(2)).unwrap();
    root.remove_owned_file(&admin(), "/root/a").unwrap();
    let before = root.accounting_as(&admin()).unwrap();
    assert_eq!(before.host_managed_payload_space.catalog, space(0, 0));
    assert_eq!(
        before.host_managed_payload_space.family_retained,
        space(1, 1024 * 1024 + 7)
    );
    assert_eq!(file.info().unwrap().position, FilePosition::Known(2));
    assert_eq!(
        root.accounting_as(&admin()).unwrap().host_payload_io,
        before.host_payload_io
    );
    assert_eq!(file.read(1).unwrap(), b"c");
    drop(file);
    assert_eq!(report(&root).total, space(0, 0));
}

#[test]
fn accounting_space_family_clone_shares_retained_set_but_independent_open_does_not() {
    let root = fixture();
    put(&root, "/root/a", b"old");
    let file = root
        .open_file_as(&admin(), "/root/a", FileMode::READ)
        .unwrap();
    let family = root.clone_file_domain().unwrap();
    let independent = DataRoot::open(root.root()).unwrap();
    root.replace_owned_file(&admin(), "/root/a", b"newer")
        .unwrap();
    assert_eq!(report(&root), report(&family));
    let other = report(&independent);
    assert_eq!(other.catalog, space(1, 5));
    assert_eq!(other.family_retained, space(0, 0));
    assert_eq!(report(&family).family_retained, space(1, 3));
    drop(root);
    assert_eq!(report(&family).total, space(2, 8));
    drop(file);
    assert_eq!(report(&family).total, space(1, 5));
}

#[test]
fn accounting_space_checks_every_alias_before_publishing_a_complete_report() {
    let root = fixture();
    put(&root, "/root/a", b"same");
    root.hardlink_as(&admin(), "/root/a", "/root/z").unwrap();
    std::fs::remove_file(root.root().join("root/z")).unwrap();
    std::fs::write(root.root().join("root/z"), b"same").unwrap();
    assert!(matches!(
        root.accounting_as(&admin()),
        Err(FsError::OwnershipBindingUnconfirmed)
    ));
    assert_eq!(std::fs::read(root.root().join("root/z")).unwrap(), b"same");
    assert_eq!(std::fs::read(root.root().join("root/a")).unwrap(), b"same");
}

#[test]
fn accounting_space_observations_prune_on_open_and_never_pin_a_closed_generation() {
    let root = fixture();
    put(&root, "/root/a", b"old");
    for _ in 0..12 {
        let file = root
            .open_file_as(&admin(), "/root/a", FileMode::READ)
            .unwrap();
        assert_eq!(root.host_payloads.0.lock().unwrap().len(), 1);
        drop(file);
    }
    root.remove_owned_file(&admin(), "/root/a").unwrap();
    assert_eq!(report(&root).total, space(0, 0));
    assert!(root.host_payloads.0.lock().unwrap().is_empty());
}

#[test]
fn accounting_space_checked_sums_refuse_overflow() {
    assert!(matches!(
        space(0, u64::MAX).combine(space(1, 1)),
        Err(FsError::UsageOverflow)
    ));
    assert!(matches!(
        space(u64::MAX, 0).combine(space(1, 0)),
        Err(FsError::UsageOverflow)
    ));
    assert!(matches!(
        space(0, u64::MAX).add(1),
        Err(FsError::UsageOverflow)
    ));
}
