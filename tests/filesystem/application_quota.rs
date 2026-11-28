use super::fixture;
use crate::{filesystem::*, users::Account};
use std::{assert, assert_eq, format, matches};

const APP: &str = "/opt/budget";
const DATA: &str = "/root/budget-data";
const CACHE: &str = "/var/cache/budget";
const LOCAL: ResourceLimits = ResourceLimits {
    bytes: 8192,
    objects: 32,
};

fn admin() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn usage(bytes: u64, objects: u64) -> ResourceUsage {
    ResourceUsage { bytes, objects }
}
fn budget(root: &DataRoot, user: &Account, bytes: u64, objects: u64) {
    root.application_quota_as(
        user,
        APP,
        ApplicationQuota::Aggregate(ResourceLimits { bytes, objects }),
    )
    .unwrap();
}
fn put(root: &DataRoot, user: &Account, path: &str, bytes: &[u8]) {
    root.create_owned_file(user, path, bytes, VirtualMode::new(0o4755).unwrap())
        .unwrap();
}
fn setup() -> (DataRoot, Account) {
    let root = DataRoot::open(&fixture()).unwrap();
    let user = admin();
    root.register_resource_as(&user, APP, ResourceKind::Application, LOCAL)
        .unwrap();
    put(&root, &user, "/opt/budget/f", b"old");
    for (path, kind, bytes) in [
        (DATA, ResourceKind::ApplicationData, b"abc".as_slice()),
        (CACHE, ResourceKind::Cache, b"z".as_slice()),
    ] {
        root.register_application_location_as(&user, APP, path, kind, LOCAL)
            .unwrap();
        put(&root, &user, &format!("{path}/f"), bytes);
    }
    assert_eq!(
        root.application_usage_as(&user, APP).unwrap().1.total,
        usage(7, 6)
    );
    (root, user)
}
fn rw() -> FileMode {
    FileMode::new(
        FileAccess::ReadWrite,
        FileCreation::Existing,
        FileBehavior::Preserve,
    )
    .unwrap()
}
fn catalogs(root: &DataRoot) -> (Vec<u8>, Vec<u8>) {
    let _guard = root.namespace_guard().unwrap();
    (
        root.load_access_catalog().unwrap().encode().unwrap(),
        root.load_owner_catalog(&root.existing_owner_store().unwrap().unwrap())
            .unwrap()
            .encode()
            .unwrap(),
    )
}

#[test]
fn application_quota_combines_resources_and_all_growth_paths_before_mutation() {
    let (root, user) = setup();
    budget(&root, &user, 8, 7);
    // Raising a local limit cannot weaken the parent application's budget.
    root.resource_quota_as(
        &user,
        DATA,
        ResourceLimits {
            bytes: 16384,
            objects: 64,
        },
    )
    .unwrap();
    let fd = root
        .open_file_as(&user, "/root/budget-data/f", rw())
        .unwrap();
    let before = catalogs(&root);
    assert!(matches!(fd.write_at(3, b"XX"), Err(FsError::ResourceQuota)));
    fd.seek(std::io::SeekFrom::End(0)).unwrap();
    assert!(matches!(fd.write(b"XX"), Err(FsError::ResourceQuota)));
    assert!(matches!(fd.truncate(5), Err(FsError::ResourceQuota)));
    assert!(matches!(
        root.append_owned_file(&user, "/root/budget-data/f", b"XX"),
        Err(FsError::ResourceQuota)
    ));
    // Even a smaller replacement needs space for its private copy before publish.
    assert!(matches!(
        root.replace_owned_file(&user, "/root/budget-data/f", b"XY"),
        Err(FsError::ResourceQuota)
    ));
    assert!(matches!(
        root.create_owned_file(
            &user,
            "/var/cache/budget/extra",
            b"XX",
            VirtualMode::new(0o600).unwrap()
        ),
        Err(FsError::ResourceQuota)
    ));
    assert_eq!(catalogs(&root), before);
    assert_eq!(
        root.read_file_as(&user, "/root/budget-data/f", 16).unwrap(),
        b"abc"
    );
    match root.owned_file_info("/root/budget-data/f").unwrap() {
        OwnershipState::Managed(info) => assert_eq!(info.mode.bits(), 0o4755),
        other => panic!("{other:?}"),
    }
    root.append_owned_file(&user, "/root/budget-data/f", b"X")
        .unwrap();
    assert!(matches!(
        root.append_owned_file(&user, "/var/cache/budget/f", b"X"),
        Err(FsError::ResourceQuota)
    ));
    fd.truncate(2).unwrap();
    root.append_owned_file(&user, "/var/cache/budget/f", b"XY")
        .unwrap();
    assert_eq!(
        root.application_usage_as(&user, APP).unwrap().1.total,
        usage(8, 6)
    );
}

#[test]
fn application_quota_object_budget_covers_associated_roots_and_directories() {
    let (root, user) = setup();
    budget(&root, &user, 64, 6);
    let before = catalogs(&root);
    assert!(matches!(
        root.create_directory_as(&user, "/opt/budget/sub", CreationOptions::default()),
        Err(FsError::ResourceQuota)
    ));
    assert!(matches!(
        root.create_file_as(&user, "/var/cache/budget/empty"),
        Err(FsError::ResourceQuota)
    ));
    assert!(matches!(
        root.register_application_location_as(
            &user,
            APP,
            "/root/budget-extra",
            ResourceKind::ApplicationData,
            LOCAL
        ),
        Err(FsError::ResourceQuota)
    ));
    assert_eq!(catalogs(&root), before);
    for path in [
        "opt/budget/sub",
        "var/cache/budget/empty",
        "root/budget-extra",
    ] {
        assert!(!root.root().join(path).exists());
    }
    root.hardlink_as(&user, "/opt/budget/f", "/opt/budget/alias")
        .unwrap();
    assert_eq!(
        root.application_usage_as(&user, APP).unwrap().1.total,
        usage(7, 6)
    );
    root.remove_file_as(&user, "/opt/budget/f").unwrap();
    assert_eq!(
        root.application_usage_as(&user, APP).unwrap().1.total,
        usage(7, 6)
    );
    root.remove_file_as(&user, "/opt/budget/alias").unwrap();
    root.create_directory_as(&user, "/opt/budget/sub", CreationOptions::default())
        .unwrap();
    assert_eq!(
        root.application_usage_as(&user, APP).unwrap().1.total,
        usage(4, 6)
    );
}

#[test]
fn application_quota_policy_is_admin_only_persistent_and_canonical_v9() {
    use super::super::access_model::AccessCatalog;
    let (root, user) = setup();
    let old = root.load_access_catalog().unwrap().encode().unwrap();
    assert!(!old
        .windows(b"application_quota".len())
        .any(|w| w == b"application_quota"));
    assert_eq!(AccessCatalog::decode(&old).unwrap().encode().unwrap(), old);
    budget(&root, &user, 8, 7);
    let encoded = root.load_access_catalog().unwrap().encode().unwrap();
    assert!(encoded.starts_with(b"ELARA_ACCESS_CATALOG_V9\n"));
    assert_eq!(
        AccessCatalog::decode(&encoded).unwrap().encode().unwrap(),
        encoded
    );
    let mut downgraded = encoded.clone();
    downgraded[b"ELARA_ACCESS_CATALOG_V".len()] = b'8';
    assert!(AccessCatalog::decode(&downgraded).is_err());
    let guest = Account {
        uid: 1001,
        name: "guest".into(),
        home: "/home/guest".into(),
        identity: Default::default(),
    };
    assert!(matches!(
        root.application_usage_as(&guest, APP),
        Err(FsError::OwnershipDenied)
    ));
    assert!(matches!(
        root.application_quota_as(&guest, APP, ApplicationQuota::PerResource),
        Err(FsError::OwnershipDenied)
    ));
    assert!(matches!(
        root.application_quota_as(
            &user,
            APP,
            ApplicationQuota::Aggregate(ResourceLimits {
                bytes: 6,
                objects: 7
            })
        ),
        Err(FsError::ResourceQuota)
    ));
    assert!(matches!(
        root.application_quota_as(
            &user,
            APP,
            ApplicationQuota::Aggregate(ResourceLimits {
                bytes: 8,
                objects: 5
            })
        ),
        Err(FsError::ResourceQuota)
    ));
    assert_eq!(
        root.load_access_catalog().unwrap().encode().unwrap(),
        encoded
    );
    let path = root.root().to_path_buf();
    drop(root);
    let root = DataRoot::open(&path).unwrap();
    assert_eq!(
        root.application_usage_as(&user, APP).unwrap(),
        (
            ApplicationQuota::Aggregate(ResourceLimits {
                bytes: 8,
                objects: 7
            }),
            ApplicationUsage {
                registered: usage(7, 6),
                versions: usage(0, 0),
                total: usage(7, 6)
            }
        )
    );
    assert!(matches!(
        root.append_owned_file(&user, "/root/budget-data/f", b"XX"),
        Err(FsError::ResourceQuota)
    ));
}

#[test]
fn application_quota_cross_resource_concurrency_cannot_oversell() {
    use std::sync::{Arc, Barrier};
    let (root, user) = setup();
    budget(&root, &user, 8, 7);
    let barrier = Arc::new(Barrier::new(3));
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for path in ["/root/budget-data/f", "/var/cache/budget/f"] {
            let root = DataRoot::open(root.root()).unwrap();
            let user = user.clone();
            let barrier = barrier.clone();
            handles.push(scope.spawn(move || {
                barrier.wait();
                root.append_owned_file(&user, path, b"X")
            }));
        }
        barrier.wait();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(
            results.iter().filter(|r| r.is_ok()).count(),
            1,
            "{results:?}"
        );
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Err(FsError::ResourceQuota)))
                .count(),
            1,
            "{results:?}"
        );
    });
    assert_eq!(
        root.application_usage_as(&user, APP).unwrap().1.total,
        usage(8, 6)
    );
}

fn update_setup() -> (DataRoot, Account) {
    let root = DataRoot::open(&fixture()).unwrap();
    let user = admin();
    for (source, bytes) in [
        ("/root/old", b"old".as_slice()),
        ("/root/new", b"next".as_slice()),
    ] {
        root.create_directory_as(&user, source, CreationOptions::default())
            .unwrap();
        root.create_owned_file(
            &user,
            &format!("{source}/f"),
            bytes,
            VirtualMode::new(0o700).unwrap(),
        )
        .unwrap();
    }
    root.install_application_as(&user, "/root/old", APP, LOCAL)
        .unwrap();
    root.register_application_location_as(&user, APP, DATA, ResourceKind::ApplicationData, LOCAL)
        .unwrap();
    put(&root, &user, "/root/budget-data/f", b"data");
    root.upgrade_catalog_as(&user).unwrap();
    assert_eq!(
        root.application_usage_as(&user, APP).unwrap().1.total,
        usage(7, 4)
    );
    (root, user)
}

#[test]
fn application_quota_update_reserves_peak_and_reuses_rollback_archives() {
    let (root, user) = update_setup();
    budget(&root, &user, 17, 10);
    let before = catalogs(&root);
    assert!(matches!(
        root.update_application_as(&user, "/root/new", APP),
        Err(FsError::ResourceQuota)
    ));
    assert_eq!(catalogs(&root), before);
    assert!(!root
        .root()
        .join("var/.elara-objects/app-update.pending")
        .exists());
    assert_eq!(
        root.application_usage_as(&user, APP).unwrap().1.total,
        usage(7, 4)
    );
    budget(&root, &user, 18, 9);
    assert!(matches!(
        root.update_application_as(&user, "/root/new", APP),
        Err(FsError::ResourceQuota)
    ));
    budget(&root, &user, 18, 10);
    root.update_application_as(&user, "/root/new", APP).unwrap();
    assert_eq!(
        root.application_usage_as(&user, APP).unwrap().1,
        ApplicationUsage {
            registered: usage(8, 4),
            versions: usage(7, 4),
            total: usage(15, 8)
        }
    );
    root.rollback_application_as(&user, APP).unwrap();
    assert_eq!(
        root.application_usage_as(&user, APP).unwrap().1.total,
        usage(14, 8)
    );
    assert_eq!(
        root.read_file_as(&user, "/opt/budget/f", 16).unwrap(),
        b"old"
    );
}

#[test]
fn application_quota_live_old_fd_remains_charged_until_explicit_retirement() {
    let (root, user) = update_setup();
    budget(&root, &user, 18, 10);
    let old = root
        .open_file_as(&user, "/opt/budget/f", FileMode::READ)
        .unwrap();
    let result = root.update_application_as(&user, "/root/new", APP).unwrap();
    assert!(
        matches!(result.retirement, VersionRetirement::Deferred(_)),
        "{result:?}"
    );
    assert_eq!(old.read_at(0, 16).unwrap(), b"old");
    assert_eq!(
        root.application_usage_as(&user, APP).unwrap().1.total,
        usage(18, 10)
    );
    assert!(matches!(
        root.append_owned_file(&user, "/root/budget-data/f", b"X"),
        Err(FsError::ResourceQuota)
    ));
    drop(old);
    // Queries do not retire anything and cannot silently release reservations.
    assert_eq!(
        root.application_usage_as(&user, APP).unwrap().1.total,
        usage(18, 10)
    );
    root.recover_transactions().unwrap();
    assert_eq!(
        root.application_usage_as(&user, APP).unwrap().1.total,
        usage(15, 8)
    );
    root.append_owned_file(&user, "/root/budget-data/f", b"XYZ")
        .unwrap();
    assert_eq!(
        root.application_usage_as(&user, APP).unwrap().1.total,
        usage(18, 8)
    );
}

#[test]
fn application_quota_interrupted_update_recovers_reservations_without_source_replay() {
    use super::super::application_update::UpdateFault;
    for (fault, committed, retained, total) in [
        (UpdateFault::AfterIntent, false, usage(0, 0), usage(7, 4)),
        (UpdateFault::AfterReady, false, usage(3, 2), usage(10, 6)),
        (UpdateFault::AfterApply, false, usage(3, 2), usage(10, 6)),
        (UpdateFault::AfterCatalog, true, usage(7, 4), usage(15, 8)),
    ] {
        let (root, user) = update_setup();
        budget(&root, &user, 18, 10);
        assert!(root
            .update_application_with_fault(&user, "/root/new", APP, fault)
            .is_err());
        let path = root.root().to_path_buf();
        assert!(path.join("var/.elara-objects/app-update.pending").exists());
        std::fs::write(path.join("root/new/f"), b"changed-source").unwrap();
        drop(root);
        let reopened = DataRoot::open(&path).unwrap();
        reopened.recover_transactions().unwrap();
        reopened.recover_transactions().unwrap();
        // recover_archive_registration deliberately retains a published old
        // archive even on KeepOld. Only the unpublished/withdrawn allocations
        // disappear; that registered archive must still be charged.
        assert_eq!(
            reopened.application_usage_as(&user, APP).unwrap().1,
            ApplicationUsage {
                registered: if committed { usage(8, 4) } else { usage(7, 4) },
                versions: retained,
                total
            },
            "{fault:?}"
        );
        assert_eq!(
            reopened.read_file_as(&user, "/opt/budget/f", 16).unwrap(),
            if committed {
                b"next".as_slice()
            } else {
                b"old".as_slice()
            }
        );
        assert!(!path.join("var/.elara-objects/app-update.pending").exists());
    }
}

#[test]
fn application_quota_corrupt_archive_cannot_release_space_or_mutate_data() {
    let (root, user) = update_setup();
    budget(&root, &user, 32, 16);
    root.update_application_as(&user, "/root/new", APP).unwrap();
    let id = root.resource_info_as(&user, APP).unwrap().0.id.value();
    let payload = root
        .root()
        .join(format!("var/.elara-objects/app-{id}-v1/payload-1"));
    std::fs::write(&payload, b"bad").unwrap();
    assert!(root.application_usage_as(&user, APP).is_err());
    let before = catalogs(&root);
    assert!(root
        .append_owned_file(&user, "/root/budget-data/f", b"X")
        .is_err());
    assert_eq!(catalogs(&root), before);
    assert_eq!(
        root.read_file_as(&user, "/root/budget-data/f", 16).unwrap(),
        b"data"
    );
    assert_eq!(std::fs::read(&payload).unwrap(), b"bad");
}

#[test]
fn application_quota_legacy_policy_and_independent_cache_keep_local_limits() {
    let (root, user) = setup();
    assert_eq!(
        root.application_usage_as(&user, APP).unwrap().0,
        ApplicationQuota::PerResource
    );
    root.append_owned_file(&user, "/root/budget-data/f", b"legacy")
        .unwrap();
    assert_eq!(
        root.application_usage_as(&user, APP).unwrap().1.total,
        usage(13, 6)
    );
    budget(&root, &user, 13, 6);
    root.register_resource_as(
        &user,
        "/var/cache/independent",
        ResourceKind::Cache,
        ResourceLimits {
            bytes: 2,
            objects: 2,
        },
    )
    .unwrap();
    put(&root, &user, "/var/cache/independent/f", b"OK");
    assert!(matches!(
        root.append_owned_file(&user, "/var/cache/independent/f", b"X"),
        Err(FsError::ResourceQuota)
    ));
    assert_eq!(
        root.application_usage_as(&user, APP).unwrap().1.total,
        usage(13, 6)
    );
    root.application_quota_as(&user, APP, ApplicationQuota::PerResource)
        .unwrap();
    root.append_owned_file(&user, "/root/budget-data/f", b"X")
        .unwrap();
    assert_eq!(
        root.application_usage_as(&user, APP).unwrap().1.total,
        usage(14, 6)
    );
}

#[test]
fn application_quota_replacement_pending_recovers_before_another_allocation() {
    use super::super::ownership::OwnershipFault;
    for fault in [
        OwnershipFault::AfterStorage,
        OwnershipFault::AfterCatalog,
        OwnershipFault::AfterOldPayloadRemoval,
    ] {
        let (root, user) = setup();
        budget(&root, &user, 9, 7);
        assert!(matches!(
            root.replace_owned_file_with_fault(&user, "/root/budget-data/f", b"XY", fault),
            Err(FsError::OwnershipCommitPending { .. })
        ));
        let path = root.root().to_path_buf();
        assert!(path.join("var/.elara-objects/pending").exists());
        drop(root);
        let root = DataRoot::open(&path).unwrap();
        // The same mutation lock finishes the pending replacement first.
        root.append_owned_file(&user, "/var/cache/budget/f", b"123")
            .unwrap();
        assert_eq!(
            root.application_usage_as(&user, APP).unwrap().1.total,
            usage(9, 6)
        );
        assert_eq!(
            root.read_file_as(&user, "/root/budget-data/f", 16).unwrap(),
            b"XY"
        );
        assert!(!path.join("var/.elara-objects/pending").exists());
        assert!(matches!(
            root.append_owned_file(&user, "/var/cache/budget/f", b"X"),
            Err(FsError::ResourceQuota)
        ));
    }
}

#[test]
fn application_quota_same_byte_replaced_archive_is_not_adopted() {
    let (root, user) = update_setup();
    budget(&root, &user, 32, 16);
    root.update_application_as(&user, "/root/new", APP).unwrap();
    let id = root.resource_info_as(&user, APP).unwrap().0.id.value();
    let payload = root
        .root()
        .join(format!("var/.elara-objects/app-{id}-v1/payload-1"));
    let bytes = std::fs::read(&payload).unwrap();
    let preserved = root.root().join("home/preserved-archive");
    std::fs::rename(&payload, &preserved).unwrap();
    std::fs::write(&payload, &bytes).unwrap();
    assert!(root.application_usage_as(&user, APP).is_err());
    assert!(root
        .append_owned_file(&user, "/root/budget-data/f", b"X")
        .is_err());
    assert_eq!(std::fs::read(&payload).unwrap(), bytes);
    assert_eq!(std::fs::read(&preserved).unwrap(), bytes);
}

#[test]
fn application_quota_retired_private_payload_requires_its_surviving_binding() {
    let (root, user) = update_setup();
    budget(&root, &user, 32, 16);
    let OwnershipState::Managed(info) = root.owned_file_info("/opt/budget/f").unwrap() else {
        panic!("managed file required");
    };
    let old = root
        .open_file_as(&user, "/opt/budget/f", FileMode::READ)
        .unwrap();
    root.update_application_as(&user, "/root/new", APP).unwrap();
    let payload = root.root().join(super::super::ownership::payload(&info));
    let bytes = std::fs::read(&payload).unwrap();
    let preserved = root.root().join("home/preserved-retired-payload");
    std::fs::rename(&payload, &preserved).unwrap();
    std::fs::write(&payload, &bytes).unwrap();
    assert!(root.application_usage_as(&user, APP).is_err());
    assert!(root
        .append_owned_file(&user, "/root/budget-data/f", b"X")
        .is_err());
    assert_eq!(old.read_at(0, 16).unwrap(), b"old");
    assert_eq!(std::fs::read(&payload).unwrap(), bytes);
    assert_eq!(std::fs::read(&preserved).unwrap(), bytes);
}
