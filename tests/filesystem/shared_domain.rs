use super::*;
use crate::filesystem::vfs::Limits;
use std::{assert, assert_eq, format, matches};

fn setup() -> (DataRoot, Account) {
    let base = crate::test_support::marked_root("shared-domains");
    let root = DataRoot::open(&base).unwrap();
    let actor = Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    };
    root.mount_memory_as(
        &actor,
        "/mnt/seed",
        Limits {
            bytes: 65536,
            inodes: 64,
        },
    )
    .unwrap();
    root.create_owned_file(
        &actor,
        "/mnt/seed/file",
        b"seed",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    (root, actor)
}

#[test]
fn shared_domain_registry_does_not_accumulate_retired_generations() {
    let (root, actor) = setup();
    for index in 0..3 {
        let image = format!("/root/pool-{index}");
        root.create_shared_image_as(&actor, "/mnt/seed", &image, "main", 64, 1)
            .unwrap();
        root.mount_shared_view_as(&actor, &image, "main", "/mnt/live", 1)
            .unwrap();
        assert_eq!(root.shared_pools.0.lock().unwrap().len(), 1);
        root.unmount_as(&actor, "/mnt/live").unwrap();
    }
}

#[test]
fn shared_domain_cache_policy_change_is_refused_while_views_are_live() {
    let (root, actor) = setup();
    root.create_shared_image_as(&actor, "/mnt/seed", "/root/pool", "main", 64, 1)
        .unwrap();
    root.mount_shared_view_as(&actor, "/root/pool", "main", "/mnt/live", 1)
        .unwrap();
    assert!(matches!(
        root.shared_views_as(&actor, "/root/pool", 2),
        Err(FsError::Vfs(vfs::Error::Busy))
    ));
    root.replace_owned_file(&actor, "/mnt/live/file", b"kept")
        .unwrap();
    assert_eq!(
        root.shared_views_as(&actor, "/root/pool", 1)
            .unwrap()
            .2
            .len(),
        1
    );
    root.unmount_as(&actor, "/mnt/live").unwrap();
    root.mount_shared_view_as(&actor, "/root/pool", "main", "/mnt/live", 2)
        .unwrap();
    assert_eq!(
        root.read_file_as(&actor, "/mnt/live/file", 64).unwrap(),
        b"kept"
    );
}
