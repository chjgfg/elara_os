use super::*;
use crate::filesystem::{BlockStoreAccounting, FileMode, VirtualMode};
use std::{assert, assert_eq, matches, vec};

fn admin() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn fixture() -> DataRoot {
    DataRoot::open(&crate::test_support::marked_root("accounting-blocks")).unwrap()
}
fn image(root: &DataRoot, slots: u32) -> Vec<u8> {
    let path = root.root().join(std::format!("home/seed-{slots}"));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    let mut disk = block_store::Store::format(file, slots, 1).unwrap();
    disk.commit(&block_store::Records::from([((2, 1, 0), b"abc".to_vec())]))
        .unwrap();
    drop(disk);
    std::fs::read(path).unwrap()
}
fn put(root: &DataRoot, path: &str, bytes: &[u8]) {
    root.create_owned_file(&admin(), path, bytes, VirtualMode::new(0o600).unwrap())
        .unwrap();
}
fn selected(root: &DataRoot, paths: &[&str]) -> SelectedBlockImages {
    match root
        .accounting_with_block_images_as(&admin(), paths)
        .unwrap()
        .block_stores
    {
        BlockStoreAccounting::SelectedImages(images) => images,
        other => std::panic!("missing explicit images: {other:?}"),
    }
}

#[test]
fn accounting_blocks_aliases_count_once_but_equal_independent_images_count_twice() {
    let root = fixture();
    let bytes = image(&root, 24);
    put(&root, "/root/a", &bytes);
    put(&root, "/root/b", &bytes);
    root.hardlink_as(&admin(), "/root/a", "/root/alias")
        .unwrap();
    let report = selected(&root, &["/root/a", "/root/alias", "/root/a", "/root/b"]);
    assert_eq!(
        report.scope,
        BlockImageSpaceScope::ExplicitManagedImageGenerations
    );
    assert_eq!(
        report.cache_scope,
        BlockImageCacheScope::TransientInspectionsClosed
    );
    assert_eq!(report.images.len(), 2);
    assert_eq!(report.images[0].path, "/root/a");
    assert_eq!(report.images[0].block_generation, 2);
    // Two reserved headers, one manifest and one data slot per image.
    assert_eq!(
        report.total,
        BlockImageSpace {
            images: 2,
            capacity_bytes: 48 * 4096,
            verified_used_bytes: 8 * 4096,
            writable_free_bytes: 40 * 4096,
            read_only_unclassified_bytes: 0,
        }
    );
    assert_eq!(std::fs::read(root.root().join("root/a")).unwrap(), bytes);
}

#[test]
fn accounting_blocks_query_meters_one_inspection_per_generation_and_closes_it() {
    let root = fixture();
    let bytes = image(&root, 24);
    put(&root, "/root/a", &bytes);
    root.hardlink_as(&admin(), "/root/a", "/root/z").unwrap();
    let before = root.accounting_as(&admin()).unwrap();
    let inspected = root
        .accounting_with_block_images_as(&admin(), &["/root/a", "/root/z"])
        .unwrap();
    assert_eq!(
        inspected.block_image_io.bytes_read - before.block_image_io.bytes_read,
        4 * 4096
    );
    assert_eq!(
        inspected.block_image_io.bytes_written,
        before.block_image_io.bytes_written
    );
    assert_eq!(inspected.host_payload_io, before.host_payload_io);
    assert_eq!(
        inspected.host_managed_payload_space,
        before.host_managed_payload_space
    );
    let after = root.accounting_as(&admin()).unwrap();
    assert_eq!(after.block_stores, BlockStoreAccounting::NotAggregated);
    assert_eq!(after.block_image_io, inspected.block_image_io);
    // A subsequent write open is not held by a retained inspection capability.
    root.replace_owned_file(&admin(), "/root/a", &bytes)
        .unwrap();
    let reopened = DataRoot::open(root.root()).unwrap();
    let report = reopened
        .accounting_with_block_images_as(&admin(), &["/root/z"])
        .unwrap();
    assert_eq!(report.block_image_io.bytes_read, 4 * 4096);
    assert_eq!(report.block_image_io.bytes_written, 0);
}

#[test]
fn accounting_blocks_recovered_readonly_never_promises_unverified_slots_as_free() {
    let root = fixture();
    let clean = image(&root, 24);
    let mut damaged = clean.clone();
    // Generation 2 lives in header slot 1; preserve the valid empty generation 1.
    damaged[4096] = b'!';
    put(&root, "/root/clean", &clean);
    put(&root, "/root/damaged", &damaged);
    let report = selected(&root, &["/root/clean", "/root/damaged"]);
    assert_eq!(
        report.images[1].recovery,
        block_store::Recovery::RecoveredReadOnly {
            selected_generation: 1
        }
    );
    assert_eq!(report.images[1].space.writable_free_bytes, 0);
    assert_eq!(
        report.images[1].space.read_only_unclassified_bytes,
        22 * 4096
    );
    assert_eq!(report.total.capacity_bytes, 48 * 4096);
    assert_eq!(report.total.verified_used_bytes, 6 * 4096);
    assert_eq!(report.total.writable_free_bytes, 20 * 4096);
    assert_eq!(report.total.read_only_unclassified_bytes, 22 * 4096);
    assert_eq!(
        std::fs::read(root.root().join("root/damaged")).unwrap(),
        damaged
    );
}

#[test]
fn accounting_blocks_replacement_is_resampled_and_old_fd_is_outside_selected_set() {
    let root = fixture();
    let first = image(&root, 24);
    let second = image(&root, 32);
    put(&root, "/root/a", &first);
    let old = root
        .open_file_as(&admin(), "/root/a", FileMode::READ)
        .unwrap();
    let before = selected(&root, &["/root/a"]);
    root.replace_owned_file(&admin(), "/root/a", &second)
        .unwrap();
    let after = selected(&root, &["/root/a"]);
    assert_eq!(after.total.images, 1);
    assert_eq!(after.total.capacity_bytes, 32 * 4096);
    assert!(
        before.images[0].object != after.images[0].object
            || before.images[0].storage_generation != after.images[0].storage_generation
    );
    assert_eq!(old.info().unwrap().length, 24 * 4096);
    let snapshot = root.accounting_as(&admin()).unwrap();
    assert_eq!(
        snapshot
            .host_managed_payload_space
            .family_retained
            .logical_bytes,
        24 * 4096
    );
    root.replace_owned_file(&admin(), "/root/a", &[0; 32768])
        .unwrap();
    assert!(root
        .accounting_with_block_images_as(&admin(), &["/root/a"])
        .is_err());
}

#[test]
fn accounting_blocks_admin_and_count_bounds_precede_io_and_unknown_images_are_not_adopted() {
    let root = fixture();
    let bytes = image(&root, 24);
    let guest = Account {
        uid: 123,
        name: "guest".into(),
        home: "/home/guest".into(),
        ..admin()
    };
    let before = root.accounting_as(&admin()).unwrap().block_image_io;
    assert!(matches!(
        root.accounting_with_block_images_as(&guest, &["/root/missing"]),
        Err(FsError::OwnershipDenied)
    ));
    let excessive = vec!["/root/missing"; MAX_ACCOUNTING_BLOCK_IMAGES + 1];
    assert!(matches!(
        root.accounting_with_block_images_as(&admin(), &excessive),
        Err(FsError::Vfs(super::super::vfs::Error::Quota))
    ));
    assert!(matches!(
        root.accounting_with_block_images_as(&admin(), &["/home/seed-24"]),
        Err(FsError::LegacyOwnershipUnknown)
    ));
    assert_eq!(root.accounting_as(&admin()).unwrap().block_image_io, before);
    assert_eq!(
        std::fs::read(root.root().join("home/seed-24")).unwrap(),
        bytes
    );
}

#[test]
fn accounting_blocks_invalid_selected_image_refuses_report_but_keeps_actual_reads() {
    let root = fixture();
    let bytes = image(&root, 24);
    put(&root, "/root/good", &bytes);
    put(&root, "/root/bad", &[0; 32768]);
    let before = root.accounting_as(&admin()).unwrap().block_image_io;
    assert!(root
        .accounting_with_block_images_as(&admin(), &["/root/good", "/root/bad"])
        .is_err());
    let after = root.accounting_as(&admin()).unwrap().block_image_io;
    assert_eq!(after.bytes_read - before.bytes_read, 6 * 4096);
    assert_eq!(after.bytes_written, before.bytes_written);
    assert_eq!(std::fs::read(root.root().join("root/good")).unwrap(), bytes);
}

#[test]
fn accounting_blocks_detached_later_alias_is_rejected_without_touching_foreign_bytes() {
    let root = fixture();
    let bytes = image(&root, 24);
    put(&root, "/root/a", &bytes);
    root.hardlink_as(&admin(), "/root/a", "/root/z").unwrap();
    std::fs::remove_file(root.root().join("root/z")).unwrap();
    std::fs::write(root.root().join("root/z"), &bytes).unwrap();
    assert!(matches!(
        root.accounting_with_block_images_as(&admin(), &["/root/a", "/root/z"]),
        Err(FsError::OwnershipBindingUnconfirmed)
    ));
    assert_eq!(std::fs::read(root.root().join("root/z")).unwrap(), bytes);
}

#[test]
fn accounting_blocks_total_overflow_refuses_without_partial_sum() {
    let mut total = BlockImageSpace {
        writable_free_bytes: u64::MAX,
        ..Default::default()
    };
    let original = total;
    assert!(matches!(
        total.add(BlockImageSpace {
            images: 1,
            writable_free_bytes: 1,
            ..Default::default()
        }),
        Err(FsError::UsageOverflow)
    ));
    assert_eq!(total, original);
}
