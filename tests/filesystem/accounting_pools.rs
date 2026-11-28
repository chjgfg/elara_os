use super::*;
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
    let root = DataRoot::open(&crate::test_support::marked_root("global-pools")).unwrap();
    root.mount_memory_as(
        &admin(),
        "/mnt/live",
        vfs::Limits {
            bytes: 65536,
            inodes: 32,
        },
    )
    .unwrap();
    root.create_owned_file(
        &admin(),
        "/mnt/live/value",
        b"value",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    root
}
#[test]
fn accounting_pools_discovers_all_images_without_names_and_survives_reopen() {
    let root = setup();
    root.create_block_image_as(&admin(), "/mnt/live", "/root/a", 64, 2)
        .unwrap();
    root.create_block_image_as(&admin(), "/mnt/live", "/root/b", 64, 2)
        .unwrap();
    root.create_owned_file(
        &admin(),
        "/root/ordinary",
        b"ordinary",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    let selected = root
        .accounting_with_block_images_as(&admin(), &["/root/a", "/root/b"])
        .unwrap();
    let BlockStoreAccounting::SelectedImages(selected) = selected.block_stores else {
        std::panic!("missing images")
    };
    let report = root.block_pool_accounting_as(&admin()).unwrap();
    assert_eq!(report.total, selected.total);
    assert_eq!(report.total.images, 2);
    assert_eq!(report.non_image_generations, 1);
    assert_eq!(report.probed_generations, 3);
    let other = DataRoot::open(root.root()).unwrap();
    assert_eq!(other.block_pool_accounting_as(&admin()).unwrap(), report);
}
#[test]
fn accounting_pools_bad_image_has_no_partial_success_and_never_repairs() {
    let root = setup();
    root.create_owned_file(
        &admin(),
        "/root/bad",
        b"ELARABK1broken",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    assert!(root.block_pool_accounting_as(&admin()).is_err());
    assert_eq!(
        fs::read(root.root().join("root/bad")).unwrap(),
        b"ELARABK1broken"
    );
    assert!(root.full_accounting_as(&admin()).is_ok());
}
#[test]
fn accounting_pools_unowned_signature_is_not_adopted_or_read_and_guest_denied() {
    let root = setup();
    fs::write(root.root().join("root/unknown"), b"ELARABK1unknown").unwrap();
    let report = root.block_pool_accounting_as(&admin()).unwrap();
    assert_eq!(report.probed_generations, 0);
    let mut guest = admin();
    guest.uid = 1000;
    let before = root.block_io.snapshot();
    assert!(root.block_pool_accounting_as(&guest).is_err());
    assert_eq!(root.block_io.snapshot(), before);
}

#[test]
fn accounting_pools_second_header_discovers_recoverable_image_after_first_magic_corruption() {
    use std::io::{Seek, SeekFrom, Write};
    let root = setup();
    root.create_block_image_as(&admin(), "/mnt/live", "/root/a", 64, 2)
        .unwrap();
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(root.root().join("root/a"))
        .unwrap();
    file.seek(SeekFrom::Start(0)).unwrap();
    file.write_all(b"BROKEN!!").unwrap();
    drop(file);
    let report = root.block_pool_accounting_as(&admin()).unwrap();
    assert_eq!(report.total.images, 1);
    assert_eq!(report.total.writable_free_bytes, 0);
    assert!(report.total.read_only_unclassified_bytes > 0);
    assert!(std::matches!(
        report.images[0].recovery,
        block_store::Recovery::RecoveredReadOnly { .. }
    ));
}
