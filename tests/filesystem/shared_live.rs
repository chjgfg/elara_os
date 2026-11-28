use crate::{
    filesystem::{vfs, *},
    users::Account,
};
use std::{assert, assert_eq, matches, vec};
fn admin() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn mode() -> VirtualMode {
    VirtualMode::new(0o600).unwrap()
}
fn rw() -> FileMode {
    FileMode::new(
        FileAccess::ReadWrite,
        FileCreation::Existing,
        FileBehavior::Preserve,
    )
    .unwrap()
}
fn setup(slots: u32) -> (std::path::PathBuf, DataRoot, Account) {
    let base = crate::test_support::marked_root("shared-live");
    let r = DataRoot::open(&base).unwrap();
    let a = admin();
    r.mount_memory_as(
        &a,
        "/mnt/seed",
        vfs::Limits {
            bytes: 1048576,
            inodes: 128,
        },
    )
    .unwrap();
    r.create_owned_file(&a, "/mnt/seed/file", b"before", mode())
        .unwrap();
    r.create_shared_image_as(&a, "/mnt/seed", "/root/shared", "main", slots, 1)
        .unwrap();
    r.unmount_as(&a, "/mnt/seed").unwrap();
    r.mount_shared_view_as(&a, "/root/shared", "main", "/mnt/live", 1)
        .unwrap();
    (base, r, a)
}
fn reopen(r: &DataRoot, a: &Account) {
    r.unmount_as(a, "/mnt/live").unwrap();
    r.mount_shared_view_as(a, "/root/shared", "main", "/mnt/live", 1)
        .unwrap();
}
#[test]
fn shared_live_every_mutation_channel_is_durable() {
    let (base, r, a) = setup(256);
    r.create_owned_file(&a, "/mnt/live/new", b"created", mode())
        .unwrap();
    reopen(&r, &a);
    assert_eq!(r.read_file_as(&a, "/mnt/live/new", 64).unwrap(), b"created");
    r.replace_owned_file(&a, "/mnt/live/file", b"replaced")
        .unwrap();
    reopen(&r, &a);
    assert_eq!(
        r.read_file_as(&a, "/mnt/live/file", 64).unwrap(),
        b"replaced"
    );
    let f = r.open_file_as(&a, "/mnt/live/file", rw()).unwrap();
    f.write_at(1, b"XY").unwrap();
    drop(f);
    reopen(&r, &a);
    assert_eq!(
        r.read_file_as(&a, "/mnt/live/file", 64).unwrap(),
        b"rXYlaced"
    );
    let append = FileMode::new(
        FileAccess::WriteOnly,
        FileCreation::Existing,
        FileBehavior::Append,
    )
    .unwrap();
    let f = r.open_file_as(&a, "/mnt/live/file", append).unwrap();
    f.write(b"!").unwrap();
    drop(f);
    reopen(&r, &a);
    assert_eq!(
        r.read_file_as(&a, "/mnt/live/file", 64).unwrap(),
        b"rXYlaced!"
    );
    let f = r.open_file_as(&a, "/mnt/live/file", rw()).unwrap();
    f.truncate(3).unwrap();
    drop(f);
    reopen(&r, &a);
    assert_eq!(r.read_file_as(&a, "/mnt/live/file", 64).unwrap(), b"rXY");
    let trunc = FileMode::new(
        FileAccess::ReadWrite,
        FileCreation::Existing,
        FileBehavior::Truncate,
    )
    .unwrap();
    drop(r.open_file_as(&a, "/mnt/live/file", trunc).unwrap());
    reopen(&r, &a);
    assert!(r.read_file_as(&a, "/mnt/live/file", 64).unwrap().is_empty());
    let create = FileMode::new(
        FileAccess::ReadWrite,
        FileCreation::Exclusive,
        FileBehavior::Preserve,
    )
    .unwrap();
    drop(
        r.open_file_as(&a, "/mnt/live/open-created", create)
            .unwrap(),
    );
    reopen(&r, &a);
    assert!(r
        .read_file_as(&a, "/mnt/live/open-created", 64)
        .unwrap()
        .is_empty());
    r.hardlink_as(&a, "/mnt/live/new", "/mnt/live/alias")
        .unwrap();
    r.rename_replace_as(&a, "/mnt/live/new", "/mnt/live/renamed")
        .unwrap();
    reopen(&r, &a);
    assert_eq!(
        r.read_file_as(&a, "/mnt/live/alias", 64).unwrap(),
        b"created"
    );
    assert_eq!(
        r.read_file_as(&a, "/mnt/live/renamed", 64).unwrap(),
        b"created"
    );
    r.unmount_as(&a, "/mnt/live").unwrap();
    drop(r);
    let r = DataRoot::open(&base).unwrap();
    r.mount_shared_view_as(&a, "/root/shared", "main", "/mnt/reopened", 1)
        .unwrap();
    assert_eq!(
        r.read_file_as(&a, "/mnt/reopened/renamed", 64).unwrap(),
        b"created"
    );
}
#[test]
fn shared_live_snapshot_overlay_merge_and_busy_target() {
    let (_, r, a) = setup(256);
    let before = r.shared_views_as(&a, "/root/shared", 1).unwrap().1;
    r.shared_snapshot_as(&a, "/root/shared", "main", "base", 1)
        .unwrap();
    r.shared_overlay_as(&a, "/root/shared", "base", "work", 1)
        .unwrap();
    let after = r.shared_views_as(&a, "/root/shared", 1).unwrap().1;
    assert_eq!(before.unique_blobs, after.unique_blobs);
    assert_eq!(after.referenced_bytes, 3 * before.referenced_bytes);
    r.mount_shared_view_as(&a, "/root/shared", "base", "/mnt/frozen", 1)
        .unwrap();
    r.mount_shared_view_as(&a, "/root/shared", "work", "/mnt/work", 1)
        .unwrap();
    assert!(matches!(
        r.replace_owned_file(&a, "/mnt/frozen/file", b"bad"),
        Err(FsError::Vfs(vfs::Error::ReadOnly))
    ));
    r.replace_owned_file(&a, "/mnt/work/file", b"overlay")
        .unwrap();
    assert_eq!(r.read_file_as(&a, "/mnt/live/file", 64).unwrap(), b"before");
    assert_eq!(
        r.read_file_as(&a, "/mnt/frozen/file", 64).unwrap(),
        b"before"
    );
    assert!(matches!(
        r.shared_merge_as(&a, "/root/shared", "work", "main", 1),
        Err(FsError::Vfs(vfs::Error::Busy))
    ));
    r.unmount_as(&a, "/mnt/live").unwrap();
    r.shared_merge_as(&a, "/root/shared", "work", "main", 1)
        .unwrap();
    r.mount_shared_view_as(&a, "/root/shared", "main", "/mnt/live", 1)
        .unwrap();
    assert_eq!(
        r.read_file_as(&a, "/mnt/live/file", 64).unwrap(),
        b"overlay"
    );
    assert!(r.shared_remove_as(&a, "/root/shared", "base", 1).is_err());
    r.unmount_as(&a, "/mnt/frozen").unwrap();
    r.unmount_as(&a, "/mnt/work").unwrap();
    r.shared_remove_as(&a, "/root/shared", "work", 1).unwrap();
    r.shared_remove_as(&a, "/root/shared", "base", 1).unwrap();
}
#[test]
fn shared_live_capacity_refusal_keeps_live_and_reopened_old_tree() {
    let (_, r, a) = setup(24);
    let old = r.shared_views_as(&a, "/root/shared", 1).unwrap();
    let bytes: Vec<_> = (0..16).flat_map(|n| vec![n + 1; 4096]).collect();
    assert!(matches!(
        r.replace_owned_file(&a, "/mnt/live/file", &bytes),
        Err(FsError::Vfs(vfs::Error::NoSpace))
    ));
    assert_eq!(r.read_file_as(&a, "/mnt/live/file", 64).unwrap(), b"before");
    assert_eq!(r.shared_views_as(&a, "/root/shared", 1).unwrap().2, old.2);
    reopen(&r, &a);
    assert_eq!(r.read_file_as(&a, "/mnt/live/file", 64).unwrap(), b"before");
}
#[test]
fn shared_live_image_rename_preserves_granted_backing_and_domain_lifetime() {
    let (base, r, a) = setup(128);
    r.rename_replace_as(&a, "/root/shared", "/root/renamed")
        .unwrap();
    r.replace_owned_file(&a, "/mnt/live/file", b"after-rename")
        .unwrap();
    assert!(r
        .save_block_image_as(&a, "/mnt/live", "/root/renamed", 1)
        .is_err());
    r.unmount_as(&a, "/mnt/live").unwrap();
    drop(r);
    let r = DataRoot::open(&base).unwrap();
    r.mount_shared_view_as(&a, "/root/renamed", "main", "/mnt/new", 1)
        .unwrap();
    assert_eq!(
        r.read_file_as(&a, "/mnt/new/file", 64).unwrap(),
        b"after-rename"
    );
}

#[test]
fn shared_cli_creates_live_pool_snapshots_merges_and_reopens() {
    let base = crate::test_support::marked_root("shared-cli");
    let r = DataRoot::open(&base).unwrap();
    crate::users::ensure_passwd(&r).unwrap();
    let accounts = crate::users::load(&r).unwrap();
    let a = crate::users::lookup(&accounts, "root").unwrap().clone();
    let mut tasks = crate::tasks::TaskTable::new(16);
    let logger = crate::logging::Logger::open(&r).unwrap();
    let mut files = crate::script::fd::FdSession::new(a.uid).unwrap();
    let mut modules = crate::script::modules::SystemModules {
        root: &r,
        user: &a,
        tasks: &mut tasks,
        logger: &logger,
        files: &mut files,
    };
    let source="vfs mount /mnt/seed 65536 64; printf before > /mnt/seed/file; vfs shared-create /mnt/seed /root/pool main 128 1; vfs unmount /mnt/seed; vfs shared-mount /root/pool main /mnt/live 1; printf after > /mnt/live/file; vfs shared-snapshot /root/pool main base 1; vfs shared-overlay /root/pool base work 1; vfs shared-mount /root/pool work /mnt/work 1; printf overlay > /mnt/work/file; vfs unmount /mnt/live; vfs shared-merge /root/pool work main 1; vfs shared-mount /root/pool main /mnt/live 1; cat /mnt/live/file; vfs shared-stat /root/pool 1; vfs unmount /mnt/live; vfs unmount /mnt/work; vfs shared-remove /root/pool work 1; vfs shared-remove /root/pool base 1; vfs shared-repair /root/pool 1";
    let report = crate::script::run_with_modules(
        &r,
        &a,
        &mut crate::script::Context::new(crate::virtual_path::VirtualPath::root()),
        &["-c".into(), source.into()],
        &mut modules,
    )
    .unwrap();
    assert_eq!(report.status, 0, "{report:?}");
    assert!(report.stderr.is_empty(), "{report:?}");
    assert!(String::from_utf8_lossy(&report.stdout).contains("overlay"));
    drop(files);
    drop(r);
    let r = DataRoot::open(&base).unwrap();
    r.mount_shared_view_as(&a, "/root/pool", "main", "/mnt/restored", 1)
        .unwrap();
    assert_eq!(
        r.read_file_as(&a, "/mnt/restored/file", 64).unwrap(),
        b"overlay"
    );
    assert_eq!(r.shared_views_as(&a, "/root/pool", 1).unwrap().2.len(), 1);
}

#[test]
#[ignore = "subprocess helper controlled by shared image tests"]
fn shared_live_process_helper() {
    let base = std::env::var_os("ELARA_SHARED_TEST_ROOT").unwrap();
    let r = DataRoot::open(std::path::Path::new(&base)).unwrap();
    let a = admin();
    match std::env::var("ELARA_SHARED_TEST_MODE").unwrap().as_str() {
        "deny" => assert!(matches!(
            r.mount_shared_view_as(&a, "/root/shared", "main", "/mnt/child", 1),
            Err(FsError::Vfs(vfs::Error::LockConflict))
        )),
        "crash" => {
            r.mount_shared_view_as(&a, "/root/shared", "main", "/mnt/child", 1)
                .unwrap();
            r.replace_owned_file(&a, "/mnt/child/file", b"committed-before-exit")
                .unwrap();
            std::process::exit(23);
        }
        _ => std::panic!("unknown test mode"),
    }
}
fn child(base: &std::path::Path, mode: &str) -> std::process::Output {
    std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "filesystem::tests::shared_live::shared_live_process_helper",
            "--nocapture",
        ])
        .env("ELARA_SHARED_TEST_ROOT", base)
        .env("ELARA_SHARED_TEST_MODE", mode)
        .output()
        .unwrap()
}
#[test]
fn shared_live_real_process_exclusion_and_abrupt_exit_recovery() {
    let (base, r, a) = setup(128);
    let denied = child(&base, "deny");
    assert!(denied.status.success(), "{denied:?}");
    r.unmount_as(&a, "/mnt/live").unwrap();
    let exited = child(&base, "crash");
    assert_eq!(exited.status.code(), Some(23), "{exited:?}");
    drop(r);
    let r = DataRoot::open(&base).unwrap();
    r.mount_shared_view_as(&a, "/root/shared", "main", "/mnt/recovered", 1)
        .unwrap();
    assert_eq!(
        r.read_file_as(&a, "/mnt/recovered/file", 64).unwrap(),
        b"committed-before-exit"
    );
    let pools = r.block_pool_accounting_as(&a).unwrap();
    assert_eq!(pools.images.len(), 1);
    assert_eq!(pools.images[0].space.images, 1);
    assert_eq!(
        pools.cache_scope,
        BlockPoolCacheScope::AllDataRootBlockApiStoresClosedAtNamespaceGate
    );
}
#[test]
fn shared_live_unlinked_image_keeps_granted_generation_until_last_mount() {
    let (base, r, a) = setup(128);
    r.remove_file_as(&a, "/root/shared").unwrap();
    r.replace_owned_file(&a, "/mnt/live/file", b"unlinked-backing")
        .unwrap();
    assert_eq!(
        r.read_file_as(&a, "/mnt/live/file", 64).unwrap(),
        b"unlinked-backing"
    );
    assert!(!base.join("root/shared").exists());
    r.unmount_as(&a, "/mnt/live").unwrap();
    drop(r);
    let r = DataRoot::open(&base).unwrap();
    assert!(r.shared_views_as(&a, "/root/shared", 1).is_err());
}
