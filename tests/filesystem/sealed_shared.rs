use crate::{
    filesystem::{vfs, *},
    users::Account,
};
use std::io::{Seek, SeekFrom, Write};
use std::{assert, assert_eq, assert_ne, matches, vec};

const BEFORE: &[u8] = b"sealed-shared-original-content";
const AFTER: &[u8] = b"sealed-shared-durable-new-content";
fn actor() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn image() -> SharedImage<'static> {
    SharedImage::Sealed {
        image: "/root/pool",
        key_file: "/root/key",
    }
}
fn mode() -> VirtualMode {
    VirtualMode::new(0o600).unwrap()
}
fn setup(slots: u32) -> (std::path::PathBuf, DataRoot, Account) {
    let base = crate::test_support::marked_root("sealed-shared");
    let root = DataRoot::open(&base).unwrap();
    let a = actor();
    root.create_image_key_as(&a, "/root/key").unwrap();
    root.mount_memory_as(
        &a,
        "/mnt/seed",
        vfs::Limits {
            bytes: 1048576,
            inodes: 128,
        },
    )
    .unwrap();
    root.create_owned_file(&a, "/mnt/seed/file", BEFORE, mode())
        .unwrap();
    root.create_shared_image_as(&a, "/mnt/seed", image(), "main", slots, 1)
        .unwrap();
    root.unmount_as(&a, "/mnt/seed").unwrap();
    root.mount_shared_view_as(&a, image(), "main", "/mnt/live", 1)
        .unwrap();
    (base, root, a)
}
fn reopen(root: &DataRoot, a: &Account) {
    root.unmount_as(a, "/mnt/live").unwrap();
    root.mount_shared_view_as(a, image(), "main", "/mnt/live", 1)
        .unwrap();
}
fn corrupt_header(base: &std::path::Path, slot: u64) {
    let p = base.join("root/pool");
    let raw = std::fs::read(&p).unwrap();
    let offset = slot * 8192;
    let mut f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    f.write_all(&[raw[offset as usize] ^ 1]).unwrap();
    f.sync_all().unwrap();
}
#[test]
fn sealed_shared_all_write_channels_reopen_without_plaintext() {
    let (base, root, a) = setup(256);
    let raw = std::fs::read(base.join("root/pool")).unwrap();
    assert_eq!(raw.len(), 256 * 8192);
    assert!(!raw.windows(BEFORE.len()).any(|w| w == BEFORE));
    assert_ne!(&raw[..8], b"ELARABK1");
    assert_ne!(&raw[8192..8200], b"ELARABK1");
    root.create_owned_file(&a, "/mnt/live/new", AFTER, mode())
        .unwrap();
    reopen(&root, &a);
    assert_eq!(root.read_file_as(&a, "/mnt/live/new", 64).unwrap(), AFTER);
    root.replace_owned_file(&a, "/mnt/live/file", AFTER)
        .unwrap();
    reopen(&root, &a);
    assert_eq!(root.read_file_as(&a, "/mnt/live/file", 64).unwrap(), AFTER);
    let rw = FileMode::new(
        FileAccess::ReadWrite,
        FileCreation::Existing,
        FileBehavior::Preserve,
    )
    .unwrap();
    let fd = root.open_file_as(&a, "/mnt/live/file", rw).unwrap();
    fd.write_at(0, b"XY").unwrap();
    fd.truncate(4).unwrap();
    drop(fd);
    reopen(&root, &a);
    assert_eq!(
        root.read_file_as(&a, "/mnt/live/file", 64).unwrap(),
        b"XYal"
    );
    let append = FileMode::new(
        FileAccess::WriteOnly,
        FileCreation::Existing,
        FileBehavior::Append,
    )
    .unwrap();
    let fd = root.open_file_as(&a, "/mnt/live/file", append).unwrap();
    fd.write(b"!").unwrap();
    drop(fd);
    reopen(&root, &a);
    assert_eq!(
        root.read_file_as(&a, "/mnt/live/file", 64).unwrap(),
        b"XYal!"
    );
    let truncate = FileMode::new(
        FileAccess::ReadWrite,
        FileCreation::Existing,
        FileBehavior::Truncate,
    )
    .unwrap();
    drop(root.open_file_as(&a, "/mnt/live/file", truncate).unwrap());
    reopen(&root, &a);
    assert!(root
        .read_file_as(&a, "/mnt/live/file", 64)
        .unwrap()
        .is_empty());
    let create = FileMode::new(
        FileAccess::ReadWrite,
        FileCreation::Exclusive,
        FileBehavior::Preserve,
    )
    .unwrap();
    drop(
        root.open_file_as(&a, "/mnt/live/fd-created", create)
            .unwrap(),
    );
    root.hardlink_as(&a, "/mnt/live/new", "/mnt/live/alias")
        .unwrap();
    root.rename_replace_as(&a, "/mnt/live/new", "/mnt/live/renamed")
        .unwrap();
    root.unmount_as(&a, "/mnt/live").unwrap();
    drop(root);
    let root = DataRoot::open(&base).unwrap();
    root.mount_shared_view_as(&a, image(), "main", "/mnt/restored", 1)
        .unwrap();
    assert_eq!(
        root.read_file_as(&a, "/mnt/restored/renamed", 64).unwrap(),
        AFTER
    );
    assert_eq!(
        root.read_file_as(&a, "/mnt/restored/alias", 64).unwrap(),
        AFTER
    );
    assert!(root
        .read_file_as(&a, "/mnt/restored/fd-created", 64)
        .unwrap()
        .is_empty());
    let raw = std::fs::read(base.join("root/pool")).unwrap();
    assert!(!raw.windows(AFTER.len()).any(|w| w == AFTER));
}
#[test]
fn sealed_shared_cached_domain_rechecks_key_mode_and_image_binding() {
    let (base, root, a) = setup(128);
    root.create_image_key_as(&a, "/root/wrong").unwrap();
    let before = std::fs::read(base.join("root/pool")).unwrap();
    let wrong = SharedImage::Sealed {
        image: "/root/pool",
        key_file: "/root/wrong",
    };
    assert!(matches!(
        root.shared_snapshot_as(&a, wrong, "main", "leaked", 1),
        Err(FsError::Vfs(vfs::Error::Crypto))
    ));
    assert!(root.shared_views_as(&a, "/root/pool", 1).is_err());
    assert_eq!(std::fs::read(base.join("root/pool")).unwrap(), before);
    assert_eq!(root.shared_views_as(&a, image(), 1).unwrap().2.len(), 1);
    root.create_owned_file(&a, "/root/copied", &before, mode())
        .unwrap();
    let copied = SharedImage::Sealed {
        image: "/root/copied",
        key_file: "/root/key",
    };
    assert!(matches!(
        root.mount_shared_view_as(&a, copied, "main", "/mnt/copied", 1),
        Err(FsError::Vfs(vfs::Error::Crypto))
    ));
    assert!(!root
        .mounts_as(&a)
        .unwrap()
        .contains(&"/mnt/copied".to_owned()));
    root.rename_replace_as(&a, "/root/pool", "/root/renamed")
        .unwrap();
    root.replace_owned_file(&a, "/mnt/live/file", AFTER)
        .unwrap();
    root.unmount_as(&a, "/mnt/live").unwrap();
    drop(root);
    let root = DataRoot::open(&base).unwrap();
    let renamed = SharedImage::Sealed {
        image: "/root/renamed",
        key_file: "/root/key",
    };
    root.mount_shared_view_as(&a, renamed, "main", "/mnt/live", 1)
        .unwrap();
    assert_eq!(root.read_file_as(&a, "/mnt/live/file", 64).unwrap(), AFTER);
}
#[test]
fn sealed_shared_snapshots_share_blobs_and_overlay_merges_stay_durable() {
    let (_, root, a) = setup(128);
    let before = root.shared_views_as(&a, image(), 1).unwrap().1;
    root.shared_snapshot_as(&a, image(), "main", "base", 1)
        .unwrap();
    root.shared_overlay_as(&a, image(), "base", "work", 1)
        .unwrap();
    let after = root.shared_views_as(&a, image(), 1).unwrap().1;
    assert_eq!(before.unique_blobs, after.unique_blobs);
    assert_eq!(after.referenced_bytes, 3 * before.referenced_bytes);
    root.mount_shared_view_as(&a, image(), "base", "/mnt/base", 1)
        .unwrap();
    root.mount_shared_view_as(&a, image(), "work", "/mnt/work", 1)
        .unwrap();
    assert!(matches!(
        root.replace_owned_file(&a, "/mnt/base/file", AFTER),
        Err(FsError::Vfs(vfs::Error::ReadOnly))
    ));
    root.replace_owned_file(&a, "/mnt/work/file", AFTER)
        .unwrap();
    assert_eq!(root.read_file_as(&a, "/mnt/live/file", 64).unwrap(), BEFORE);
    assert!(matches!(
        root.shared_merge_as(&a, image(), "work", "main", 1),
        Err(FsError::Vfs(vfs::Error::Busy))
    ));
    root.unmount_as(&a, "/mnt/live").unwrap();
    root.shared_merge_as(&a, image(), "work", "main", 1)
        .unwrap();
    root.mount_shared_view_as(&a, image(), "main", "/mnt/live", 1)
        .unwrap();
    assert_eq!(root.read_file_as(&a, "/mnt/live/file", 64).unwrap(), AFTER);
    assert!(root.shared_remove_as(&a, image(), "base", 1).is_err());
    root.unmount_as(&a, "/mnt/work").unwrap();
    root.unmount_as(&a, "/mnt/base").unwrap();
    root.shared_remove_as(&a, image(), "work", 1).unwrap();
    root.shared_remove_as(&a, image(), "base", 1).unwrap();
    assert_eq!(root.shared_views_as(&a, image(), 1).unwrap().2.len(), 1);
}
#[test]
fn sealed_shared_damaged_root_is_read_only_until_explicit_repair() {
    let (base, root, a) = setup(128);
    root.replace_owned_file(&a, "/mnt/live/file", AFTER)
        .unwrap();
    let generation = root
        .shared_views_as(&a, image(), 1)
        .unwrap()
        .1
        .storage
        .generation;
    root.unmount_as(&a, "/mnt/live").unwrap();
    corrupt_header(&base, (generation - 1) % 2);
    let damaged = std::fs::read(base.join("root/pool")).unwrap();
    let recovery = root
        .mount_shared_view_as(&a, image(), "main", "/mnt/live", 1)
        .unwrap();
    assert_eq!(
        recovery,
        vfs::block_store::Recovery::RecoveredReadOnly {
            selected_generation: generation - 1
        }
    );
    assert_eq!(root.read_file_as(&a, "/mnt/live/file", 64).unwrap(), BEFORE);
    assert!(matches!(
        root.replace_owned_file(&a, "/mnt/live/file", AFTER),
        Err(FsError::Vfs(vfs::Error::ReadOnly))
    ));
    assert!(matches!(
        root.shared_repair_as(&a, image(), 1),
        Err(FsError::Vfs(vfs::Error::Busy))
    ));
    assert_eq!(std::fs::read(base.join("root/pool")).unwrap(), damaged);
    root.unmount_as(&a, "/mnt/live").unwrap();
    root.shared_repair_as(&a, image(), 1).unwrap();
    assert_eq!(
        root.mount_shared_view_as(&a, image(), "main", "/mnt/live", 1)
            .unwrap(),
        vfs::block_store::Recovery::Clean
    );
    assert_eq!(root.read_file_as(&a, "/mnt/live/file", 64).unwrap(), BEFORE);
    root.unmount_as(&a, "/mnt/live").unwrap();
    corrupt_header(&base, 0);
    corrupt_header(&base, 1);
    let damaged = std::fs::read(base.join("root/pool")).unwrap();
    assert!(matches!(
        root.mount_shared_view_as(&a, image(), "main", "/mnt/live", 1),
        Err(FsError::Vfs(vfs::Error::Crypto))
    ));
    assert_eq!(std::fs::read(base.join("root/pool")).unwrap(), damaged);
}
#[test]
fn sealed_shared_capacity_refusal_preserves_live_tree_and_disk_generation() {
    let (_, root, a) = setup(24);
    let before = root.shared_views_as(&a, image(), 1).unwrap();
    let large: Vec<_> = (0..16).flat_map(|n| vec![n + 1; 4096]).collect();
    assert!(matches!(
        root.replace_owned_file(&a, "/mnt/live/file", &large),
        Err(FsError::Vfs(vfs::Error::NoSpace))
    ));
    assert_eq!(root.read_file_as(&a, "/mnt/live/file", 64).unwrap(), BEFORE);
    assert_eq!(root.shared_views_as(&a, image(), 1).unwrap().2, before.2);
    reopen(&root, &a);
    assert_eq!(root.read_file_as(&a, "/mnt/live/file", 64).unwrap(), BEFORE);
}
#[test]
#[ignore = "subprocess helper controlled by sealed shared tests"]
fn sealed_shared_process_helper() {
    let base = std::env::var_os("ELARA_SEALED_SHARED_ROOT").unwrap();
    let root = DataRoot::open(std::path::Path::new(&base)).unwrap();
    let a = actor();
    match std::env::var("ELARA_SEALED_SHARED_MODE").unwrap().as_str() {
        "deny" => assert!(matches!(
            root.mount_shared_view_as(&a, image(), "main", "/mnt/child", 1),
            Err(FsError::Vfs(vfs::Error::LockConflict))
        )),
        "crash" => {
            root.mount_shared_view_as(&a, image(), "main", "/mnt/child", 1)
                .unwrap();
            root.replace_owned_file(&a, "/mnt/child/file", AFTER)
                .unwrap();
            std::process::exit(23);
        }
        _ => std::panic!("unknown helper mode"),
    }
}
#[test]
fn sealed_shared_real_process_exclusion_and_abrupt_exit_reopen() {
    let (base, root, a) = setup(128);
    let child = |mode| {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "filesystem::tests::sealed_shared::sealed_shared_process_helper",
                "--nocapture",
            ])
            .env("ELARA_SEALED_SHARED_ROOT", &base)
            .env("ELARA_SEALED_SHARED_MODE", mode)
            .output()
            .unwrap()
    };
    let denied = child("deny");
    assert!(denied.status.success(), "{denied:?}");
    root.unmount_as(&a, "/mnt/live").unwrap();
    let crashed = child("crash");
    assert_eq!(crashed.status.code(), Some(23), "{crashed:?}");
    drop(root);
    let root = DataRoot::open(&base).unwrap();
    root.mount_shared_view_as(&a, image(), "main", "/mnt/live", 1)
        .unwrap();
    assert_eq!(root.read_file_as(&a, "/mnt/live/file", 64).unwrap(), AFTER);
}
