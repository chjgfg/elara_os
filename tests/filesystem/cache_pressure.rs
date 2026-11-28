use super::fixture;
use crate::{filesystem::*, users::Account};
use std::{assert, assert_eq, matches, vec};

const CACHE: &str = "/var/cache/pressure";

#[test]
fn cache_storage_pressure_policy_roundtrips_and_rejects_legacy_header() {
    let root = setup(65536, 16);
    root.cache_policy_as(&admin(), CACHE, CachePolicy::StoragePressure { reserve_bytes: 4096 }).unwrap();
    let root = DataRoot::open(root.root()).unwrap();
    assert_eq!(root.resource_info_as(&admin(), CACHE).unwrap().0.cache_policy, CachePolicy::StoragePressure { reserve_bytes: 4096 });
    let _guard = root.namespace_guard().unwrap();
    let bytes = root.load_access_catalog().unwrap().encode().unwrap();
    assert!(bytes.starts_with(b"ELARA_ACCESS_CATALOG_V11\n"));
    assert_eq!(super::super::access_model::AccessCatalog::decode(&bytes).unwrap().encode().unwrap(), bytes);
    let bad = String::from_utf8(bytes).unwrap().replacen("V11", "V10", 1);
    assert!(super::super::access_model::AccessCatalog::decode(bad.as_bytes()).is_err());
}

#[test]
fn cache_storage_pressure_evicts_below_watermark_with_quota_available() {
    let root = setup(65536, 16);
    put(&root, "/var/cache/pressure/victim", &vec![b'v'; 16384]);
    root.cache_policy_as(&admin(), CACHE, CachePolicy::StoragePressure { reserve_bytes: 4096 }).unwrap();
    super::super::host_space::with_samples(&[4096, 1048576], || {
        put(&root, "/var/cache/pressure/new", b"new");
    });
    assert!(!root.root().join("var/cache/pressure/victim").exists());
    assert_eq!(root.read_file_as(&admin(), "/var/cache/pressure/new", 8).unwrap(), b"new");
}

#[test]
fn cache_storage_pressure_requires_actual_space_and_reports_deleted_progress() {
    let root = setup(65536, 16);
    put(&root, "/var/cache/pressure/victim", &vec![b'v'; 16384]);
    root.cache_policy_as(&admin(), CACHE, CachePolicy::StoragePressure { reserve_bytes: 4096 }).unwrap();
    let error = super::super::host_space::with_samples(&[4096], || {
        root.create_owned_file(&admin(), "/var/cache/pressure/new", b"new", VirtualMode::new(0o600).unwrap()).unwrap_err()
    });
    assert!(matches!(error, FsError::CachePressureBlocked { progress: CachePressureProgress { names_removed: 1, reclaimed: ResourceUsage { bytes: 16384, objects: 1 }, .. }, error } if matches!(*error, FsError::HostSpacePressure { .. })));
    assert!(!root.root().join("var/cache/pressure/new").exists());
}

#[test]
fn cache_storage_pressure_insufficient_pool_preserves_every_victim() {
    let root = setup(65536, 16);
    put(&root, "/var/cache/pressure/victim", &vec![b'v'; 16384]);
    root.cache_policy_as(&admin(), CACHE, CachePolicy::StoragePressure { reserve_bytes: 1048576 }).unwrap();
    let result = super::super::host_space::with_samples(&[0], || root.create_owned_file(&admin(), "/var/cache/pressure/new", b"new", VirtualMode::new(0o600).unwrap()));
    assert!(matches!(result, Err(FsError::HostSpacePressure { .. })));
    assert!(root.root().join("var/cache/pressure/victim").exists());
}

#[test]
fn cache_storage_pressure_is_opt_in_and_rejects_zero_reserve() {
    let root = setup(65536, 16);
    put(&root, "/var/cache/pressure/victim", b"keep");
    enable(&root);
    super::super::host_space::with_samples(&[0], || put(&root, "/var/cache/pressure/new", b"new"));
    assert!(root.root().join("var/cache/pressure/victim").exists());
    assert!(root.cache_policy_as(&admin(), CACHE, CachePolicy::StoragePressure { reserve_bytes: 0 }).is_err());
    assert_eq!(root.resource_info_as(&admin(), CACHE).unwrap().0.cache_policy, CachePolicy::Pressure);
    let sample = root.host_space_as(&admin()).unwrap();
    assert!(sample.available_bytes > 0 && sample.allocation_granularity > 0);
    std::eprintln!("HOST_SPACE_SAMPLE {sample:?}");
}

#[test]
fn cache_storage_pressure_application_uses_its_cache_without_aggregate_quota() {
    let root = setup(65536, 16);
    let limits = ResourceLimits { bytes: 65536, objects: 16 };
    root.register_resource_as(&admin(), "/opt/space-app", ResourceKind::Application, limits).unwrap();
    root.register_application_location_as(&admin(), "/opt/space-app", "/var/cache/space-app", ResourceKind::Cache, limits).unwrap();
    put(&root, "/var/cache/space-app/victim", &vec![b'v'; 16384]);
    root.cache_policy_as(&admin(), "/var/cache/space-app", CachePolicy::StoragePressure { reserve_bytes: 4096 }).unwrap();
    put(&root, "/var/cache/pressure/unrelated", b"keep");
    super::super::host_space::with_samples(&[4096, 1048576], || put(&root, "/opt/space-app/new", b"new"));
    assert!(!root.root().join("var/cache/space-app/victim").exists());
    assert_eq!(root.read_file_as(&admin(), "/var/cache/pressure/unrelated", 8).unwrap(), b"keep");
}

#[test]
fn cache_storage_pressure_never_reclaims_open_fd_and_preserves_its_bytes() {
    let root = setup(65536, 16);
    put(&root, "/var/cache/pressure/victim", &vec![b'v'; 16384]);
    let fd = root.open_file_as(&admin(), "/var/cache/pressure/victim", FileMode::READ).unwrap();
    root.cache_policy_as(&admin(), CACHE, CachePolicy::StoragePressure { reserve_bytes: 4096 }).unwrap();
    let result = super::super::host_space::with_samples(&[4096], || root.create_owned_file(&admin(), "/var/cache/pressure/new", b"new", VirtualMode::new(0o600).unwrap()));
    assert!(matches!(result, Err(FsError::HostSpacePressure { .. })));
    assert_eq!(fd.read(4).unwrap(), b"vvvv");
    assert!(root.root().join("var/cache/pressure/victim").exists());
}

#[test]
fn cache_storage_pressure_enospc_retries_one_primitive_only_after_actual_reclaim() {
    let root = setup(65536, 16);
    put(&root, "/var/cache/pressure/victim", &vec![b'v'; 16384]);
    put(&root, "/var/cache/pressure/target", b"");
    root.cache_policy_as(&admin(), CACHE, CachePolicy::StoragePressure { reserve_bytes: 4096 }).unwrap();
    let OwnershipState::Managed(info) = root.owned_file_info("/var/cache/pressure/target").unwrap() else { panic!("managed target") };
    let guard = root.namespace_guard().unwrap();
    let mut calls = 0;
    let result = super::super::host_space::with_samples(&[4096, 4096, 1048576], || root.retry_storage_io_locked(&info, 4, &guard, || {
        calls += 1;
        if calls == 1 { Err(std::io::ErrorKind::StorageFull.into()) } else { Ok(4) }
    }));
    assert_eq!(result.unwrap(), 4);
    assert_eq!(calls, 2);
    assert!(!root.root().join("var/cache/pressure/victim").exists());
}

#[test]
fn cache_storage_pressure_enospc_second_failure_retains_reclaim_cost() {
    let root = setup(65536, 16);
    put(&root, "/var/cache/pressure/victim", &vec![b'v'; 16384]);
    put(&root, "/var/cache/pressure/target", b"");
    root.cache_policy_as(&admin(), CACHE, CachePolicy::StoragePressure { reserve_bytes: 4096 }).unwrap();
    let OwnershipState::Managed(info) = root.owned_file_info("/var/cache/pressure/target").unwrap() else { panic!("managed target") };
    let guard = root.namespace_guard().unwrap();
    let mut calls = 0;
    let result: Result<usize, _> = super::super::host_space::with_samples(&[4096, 4096, 1048576], || root.retry_storage_io_locked(&info, 4, &guard, || {calls += 1; Err(std::io::ErrorKind::StorageFull.into())}));
    assert_eq!(calls, 2);
    assert!(matches!(result, Err(FsError::CachePressureBlocked { progress: CachePressureProgress { names_removed: 1, .. }, error }) if matches!(&*error, FsError::Io(e) if e.kind() == std::io::ErrorKind::StorageFull)));
}

#[test]
fn cache_storage_pressure_manual_and_other_io_errors_never_delete_or_retry() {
    let root = setup(65536, 16);
    put(&root, "/var/cache/pressure/victim", &vec![b'v'; 16384]);
    put(&root, "/var/cache/pressure/target", b"");
    let OwnershipState::Managed(info) = root.owned_file_info("/var/cache/pressure/target").unwrap() else { panic!("managed target") };
    let guard = root.namespace_guard().unwrap();
    for kind in [std::io::ErrorKind::StorageFull, std::io::ErrorKind::PermissionDenied] {
        let mut calls = 0;
        let result: Result<usize, _> = root.retry_storage_io_locked(&info, 4, &guard, || { calls += 1; Err(kind.into()) });
        assert!(matches!(result, Err(FsError::Io(e)) if e.kind() == kind));
        assert_eq!(calls, 1);
        assert!(root.root().join("var/cache/pressure/victim").exists());
    }
}
fn admin() -> Account {
    Account {
        identity: Default::default(),
        uid: 0,
        name: "root".into(),
        home: "/root".into(),
    }
}
fn put(root: &DataRoot, path: &str, bytes: &[u8]) {
    root.create_owned_file(&admin(), path, bytes, VirtualMode::new(0o600).unwrap())
        .unwrap();
}
fn setup(bytes: u64, objects: u64) -> DataRoot {
    let root = DataRoot::open(&fixture()).unwrap();
    root.register_resource_as(
        &admin(),
        CACHE,
        ResourceKind::Cache,
        ResourceLimits { bytes, objects },
    )
    .unwrap();
    root
}
#[test]
fn cache_pressure_opt_in_preserves_legacy_bytes_and_is_canonical() {
    let root = setup(8, 8);
    let read = || {
        let _g = root.namespace_guard().unwrap();
        root.load_access_catalog().unwrap().encode().unwrap()
    };
    let legacy = read();
    assert!(!String::from_utf8_lossy(&legacy).contains("cache_policy"));
    root.cache_policy_as(&admin(), CACHE, CachePolicy::Pressure)
        .unwrap();
    let bytes = read();
    assert!(bytes.starts_with(b"ELARA_ACCESS_CATALOG_V10\n"));
    let catalog = super::super::access_model::AccessCatalog::decode(&bytes).unwrap();
    assert_eq!(catalog.encode().unwrap(), bytes);
    let bad = String::from_utf8(bytes.clone())
        .unwrap()
        .replacen("V10", "V9", 1);
    assert!(super::super::access_model::AccessCatalog::decode(bad.as_bytes()).is_err());
    let root = DataRoot::open(root.root()).unwrap();
    assert_eq!(
        root.resource_info_as(&admin(), CACHE)
            .unwrap()
            .0
            .cache_policy,
        CachePolicy::Pressure
    );
    root.cache_policy_as(&admin(), CACHE, CachePolicy::Manual)
        .unwrap();
    let _g = root.namespace_guard().unwrap();
    assert!(
        !String::from_utf8_lossy(&root.load_access_catalog().unwrap().encode().unwrap())
            .contains("cache_policy")
    );
}
#[test]
fn cache_pressure_write_evicts_only_enough_and_creation_does_not_resurrect_catalog() {
    let root = setup(5, 5);
    put(&root, "/var/cache/pressure/old", b"abc");
    put(&root, "/var/cache/pressure/keep", b"de");
    assert!(matches!(
        root.create_owned_file(
            &admin(),
            "/var/cache/pressure/new",
            b"XY",
            VirtualMode::new(0o600).unwrap()
        ),
        Err(FsError::ResourceQuota)
    ));
    root.cache_policy_as(&admin(), CACHE, CachePolicy::Pressure)
        .unwrap();
    put(&root, "/var/cache/pressure/new", b"XY");
    assert!(!root.root().join("var/cache/pressure/old").exists());
    assert_eq!(
        root.read_file_as(&admin(), "/var/cache/pressure/keep", 16)
            .unwrap(),
        b"de"
    );
    let root = DataRoot::open(root.root()).unwrap();
    assert_eq!(
        root.resource_info_as(&admin(), CACHE).unwrap().1,
        ResourceUsage {
            bytes: 4,
            objects: 3
        }
    );
    assert_eq!(
        root.owned_file_info("/var/cache/pressure/old").unwrap(),
        OwnershipState::LegacyUnknown
    );
    assert_eq!(
        root.read_file_as(&admin(), "/var/cache/pressure/new", 16)
            .unwrap(),
        b"XY"
    );
}

fn rw() -> FileMode {
    FileMode::new(
        FileAccess::ReadWrite,
        FileCreation::Existing,
        FileBehavior::Preserve,
    )
    .unwrap()
}
fn enable(root: &DataRoot) {
    root.cache_policy_as(&admin(), CACHE, CachePolicy::Pressure)
        .unwrap();
}
#[test]
fn cache_pressure_fd_protects_renamed_target_and_aliases_and_skips_live_victims() {
    let root = setup(6, 8);
    put(&root, "/var/cache/pressure/target", b"ab");
    root.hardlink_as(
        &admin(),
        "/var/cache/pressure/target",
        "/var/cache/pressure/alias",
    )
    .unwrap();
    put(&root, "/var/cache/pressure/pinned", b"cd");
    put(&root, "/var/cache/pressure/disposable", b"ef");
    let target = root
        .open_file_as(&admin(), "/var/cache/pressure/target", rw())
        .unwrap();
    let pinned = root
        .open_file_as(&admin(), "/var/cache/pressure/pinned", rw())
        .unwrap();
    root.rename_owned_file(
        &admin(),
        "/var/cache/pressure/target",
        "/var/cache/pressure/moved",
    )
    .unwrap();
    enable(&root);
    assert_eq!(target.write_at(2, b"XY").unwrap(), 2);
    assert_eq!(target.read_at(0, 8).unwrap(), b"abXY");
    assert_eq!(pinned.read_at(0, 8).unwrap(), b"cd");
    assert_eq!(
        root.read_file_as(&admin(), "/var/cache/pressure/alias", 8)
            .unwrap(),
        b"abXY"
    );
    assert!(!root.root().join("var/cache/pressure/disposable").exists());
    assert_eq!(
        root.resource_info_as(&admin(), CACHE).unwrap().1,
        ResourceUsage {
            bytes: 6,
            objects: 3
        }
    );
    target.seek(std::io::SeekFrom::End(0)).unwrap();
    assert!(matches!(target.write(b"Z"), Err(FsError::ResourceQuota)));
    drop(pinned);
    assert_eq!(target.write(b"Z").unwrap(), 1);
    assert!(!root.root().join("var/cache/pressure/pinned").exists());
}
#[test]
fn cache_pressure_directory_creation_and_empty_directory_victims_reload_access_catalog() {
    let root = setup(8, 3);
    put(&root, "/var/cache/pressure/old", b"a");
    put(&root, "/var/cache/pressure/keep", b"b");
    enable(&root);
    root.create_directory_as(
        &admin(),
        "/var/cache/pressure/new",
        CreationOptions::default(),
    )
    .unwrap();
    assert!(!root.root().join("var/cache/pressure/old").exists());
    let root = DataRoot::open(root.root()).unwrap();
    assert_eq!(
        root.resource_info_as(&admin(), CACHE).unwrap().1,
        ResourceUsage {
            bytes: 1,
            objects: 3
        }
    );
    assert!(root.root().join("var/cache/pressure/new").is_dir());
    let root = setup(8, 2);
    root.create_directory_as(
        &admin(),
        "/var/cache/pressure/empty",
        CreationOptions::default(),
    )
    .unwrap();
    enable(&root);
    put(&root, "/var/cache/pressure/file", b"x");
    assert!(!root.root().join("var/cache/pressure/empty").exists());
    assert_eq!(
        root.resource_info_as(&admin(), CACHE).unwrap().1,
        ResourceUsage {
            bytes: 1,
            objects: 2
        }
    );
}
#[test]
fn cache_pressure_impossible_write_and_manual_policy_leave_every_catalog_unchanged() {
    let root = setup(5, 5);
    put(&root, "/var/cache/pressure/old", b"abc");
    put(&root, "/var/cache/pressure/target", b"de");
    enable(&root);
    let before = {
        let _g = root.namespace_guard().unwrap();
        (
            root.load_access_catalog().unwrap().encode().unwrap(),
            root.load_owner_catalog(&root.existing_owner_store().unwrap().unwrap())
                .unwrap()
                .encode()
                .unwrap(),
        )
    };
    assert!(matches!(
        root.append_owned_file(&admin(), "/var/cache/pressure/target", b"1234"),
        Err(FsError::ResourceQuota)
    ));
    let after = {
        let _g = root.namespace_guard().unwrap();
        (
            root.load_access_catalog().unwrap().encode().unwrap(),
            root.load_owner_catalog(&root.existing_owner_store().unwrap().unwrap())
                .unwrap()
                .encode()
                .unwrap(),
        )
    };
    assert_eq!(after, before);
    assert_eq!(
        root.read_file_as(&admin(), "/var/cache/pressure/old", 8)
            .unwrap(),
        b"abc"
    );
    root.cache_policy_as(&admin(), CACHE, CachePolicy::Manual)
        .unwrap();
    assert!(matches!(
        root.append_owned_file(&admin(), "/var/cache/pressure/target", b"1"),
        Err(FsError::ResourceQuota)
    ));
    assert_eq!(root.resource_info_as(&admin(), CACHE).unwrap().1.bytes, 5);
}
#[test]
fn cache_pressure_partial_failure_is_typed_and_restart_never_replays_the_requested_write() {
    let root = setup(5, 8);
    put(&root, "/var/cache/pressure/a", b"aa");
    put(&root, "/var/cache/pressure/b", b"bb");
    put(&root, "/var/cache/pressure/target", b"t");
    enable(&root);
    let result = super::super::cache_pressure::with_interrupt_after(1, || {
        root.append_owned_file(&admin(), "/var/cache/pressure/target", b"123")
    });
    match result {
        Err(FsError::CachePressureBlocked { progress, .. }) => {
            assert_eq!(progress.names_removed, 1);
            assert_eq!(
                progress.reclaimed,
                ResourceUsage {
                    bytes: 2,
                    objects: 1
                }
            );
            assert!(matches!(
                progress.maintenance,
                MaintenanceStatus::Observed { .. }
            ));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        root.read_file_as(&admin(), "/var/cache/pressure/target", 8)
            .unwrap(),
        b"t"
    );
    let root = DataRoot::open(root.root()).unwrap();
    assert!(!root.root().join("var/cache/pressure/a").exists());
    assert_eq!(
        root.read_file_as(&admin(), "/var/cache/pressure/b", 8)
            .unwrap(),
        b"bb"
    );
    root.append_owned_file(&admin(), "/var/cache/pressure/target", b"123")
        .unwrap();
    assert_eq!(
        root.read_file_as(&admin(), "/var/cache/pressure/target", 8)
            .unwrap(),
        b"t123"
    );
    assert_eq!(root.resource_info_as(&admin(), CACHE).unwrap().1.bytes, 4);
}
#[test]
fn cache_pressure_aggregate_evicts_only_granted_caches_of_the_same_application() {
    let root = setup(32, 16);
    root.register_resource_as(
        &admin(),
        "/opt/app",
        ResourceKind::Application,
        ResourceLimits {
            bytes: 32,
            objects: 16,
        },
    )
    .unwrap();
    root.register_application_location_as(
        &admin(),
        "/opt/app",
        "/root/data",
        ResourceKind::ApplicationData,
        ResourceLimits {
            bytes: 32,
            objects: 16,
        },
    )
    .unwrap();
    root.register_application_location_as(
        &admin(),
        "/opt/app",
        "/var/cache/app",
        ResourceKind::Cache,
        ResourceLimits {
            bytes: 32,
            objects: 16,
        },
    )
    .unwrap();
    put(&root, "/opt/app/f", b"old");
    put(&root, "/root/data/f", b"xx");
    put(&root, "/var/cache/app/a", b"abc");
    put(&root, "/var/cache/app/b", b"de");
    put(&root, "/var/cache/pressure/unrelated", b"keep");
    enable(&root);
    root.application_quota_as(
        &admin(),
        "/opt/app",
        ApplicationQuota::Aggregate(ResourceLimits {
            bytes: 10,
            objects: 32,
        }),
    )
    .unwrap();
    assert!(matches!(
        root.append_owned_file(&admin(), "/root/data/f", b"YY"),
        Err(FsError::ResourceQuota)
    ));
    root.cache_policy_as(&admin(), "/var/cache/app", CachePolicy::Pressure)
        .unwrap();
    let fd = root.open_file_as(&admin(), "/root/data/f", rw()).unwrap();
    assert_eq!(fd.write_at(2, b"YY").unwrap(), 2);
    assert!(!root.root().join("var/cache/app/a").exists());
    assert_eq!(
        root.read_file_as(&admin(), "/var/cache/app/b", 8).unwrap(),
        b"de"
    );
    assert_eq!(
        root.read_file_as(&admin(), "/var/cache/pressure/unrelated", 8)
            .unwrap(),
        b"keep"
    );
    assert_eq!(
        root.read_file_as(&admin(), "/opt/app/f", 8).unwrap(),
        b"old"
    );
    assert_eq!(
        root.application_usage_as(&admin(), "/opt/app")
            .unwrap()
            .1
            .total
            .bytes,
        9
    );
}
#[test]
fn cache_pressure_replaced_host_name_is_refused_without_touching_unknown_bytes() {
    let root = setup(3, 8);
    put(&root, "/var/cache/pressure/old", b"abc");
    enable(&root);
    let victim = root.root().join("var/cache/pressure/old");
    std::fs::rename(&victim, root.root().join("var/cache/pressure/saved")).unwrap();
    std::fs::write(&victim, b"abc").unwrap();
    assert!(root
        .create_owned_file(
            &admin(),
            "/var/cache/pressure/new",
            b"x",
            VirtualMode::new(0o600).unwrap()
        )
        .is_err());
    assert_eq!(std::fs::read(victim).unwrap(), b"abc");
    assert_eq!(
        std::fs::read(root.root().join("var/cache/pressure/saved")).unwrap(),
        b"abc"
    );
    assert!(!root.root().join("var/cache/pressure/new").exists());
}

#[test]
fn cache_pressure_replacement_reserves_peak_once_before_any_eviction() {
    let root = setup(32, 16);
    root.register_resource_as(
        &admin(),
        "/opt/peak",
        ResourceKind::Application,
        ResourceLimits {
            bytes: 32,
            objects: 16,
        },
    )
    .unwrap();
    root.register_application_location_as(
        &admin(),
        "/opt/peak",
        "/var/cache/peak",
        ResourceKind::Cache,
        ResourceLimits {
            bytes: 32,
            objects: 16,
        },
    )
    .unwrap();
    put(&root, "/opt/peak/f", b"old");
    put(&root, "/var/cache/peak/f", b"keep");
    root.cache_policy_as(&admin(), "/var/cache/peak", CachePolicy::Pressure)
        .unwrap();
    root.application_quota_as(
        &admin(),
        "/opt/peak",
        ApplicationQuota::Aggregate(ResourceLimits {
            bytes: 8,
            objects: 16,
        }),
    )
    .unwrap();
    assert!(matches!(
        root.replace_owned_file(&admin(), "/opt/peak/f", b"123456"),
        Err(FsError::ResourceQuota)
    ));
    assert_eq!(
        root.read_file_as(&admin(), "/var/cache/peak/f", 8).unwrap(),
        b"keep"
    );
    assert_eq!(
        root.read_file_as(&admin(), "/opt/peak/f", 8).unwrap(),
        b"old"
    );
    root.application_quota_as(
        &admin(),
        "/opt/peak",
        ApplicationQuota::Aggregate(ResourceLimits {
            bytes: 9,
            objects: 16,
        }),
    )
    .unwrap();
    root.replace_owned_file(&admin(), "/opt/peak/f", b"123456")
        .unwrap();
    assert!(!root.root().join("var/cache/peak/f").exists());
    let root = DataRoot::open(root.root()).unwrap();
    assert_eq!(
        root.read_file_as(&admin(), "/opt/peak/f", 8).unwrap(),
        b"123456"
    );
    assert_eq!(
        root.application_usage_as(&admin(), "/opt/peak")
            .unwrap()
            .1
            .total
            .bytes,
        6
    );
}
#[test]
fn cache_pressure_update_and_rollback_rebuild_whole_catalog_snapshots() {
    let root = setup(32, 16);
    let local = ResourceLimits {
        bytes: 128,
        objects: 32,
    };
    for (path, file, bytes) in [
        ("/root/pkg-old", "/root/pkg-old/f", b"old".as_slice()),
        ("/root/pkg-new", "/root/pkg-new/f", b"next".as_slice()),
    ] {
        root.create_directory_as(&admin(), path, CreationOptions::default())
            .unwrap();
        root.create_owned_file(&admin(), file, bytes, VirtualMode::new(0o700).unwrap())
            .unwrap();
    }
    root.install_application_as(&admin(), "/root/pkg-old", "/opt/update", local)
        .unwrap();
    root.register_application_location_as(
        &admin(),
        "/opt/update",
        "/var/cache/update",
        ResourceKind::Cache,
        local,
    )
    .unwrap();
    put(&root, "/var/cache/update/f", b"123456");
    root.cache_policy_as(&admin(), "/var/cache/update", CachePolicy::Pressure)
        .unwrap();
    root.application_quota_as(
        &admin(),
        "/opt/update",
        ApplicationQuota::Aggregate(ResourceLimits {
            bytes: 18,
            objects: 12,
        }),
    )
    .unwrap();
    root.upgrade_catalog_as(&admin()).unwrap();
    root.update_application_as(&admin(), "/root/pkg-new", "/opt/update")
        .unwrap();
    assert!(!root.root().join("var/cache/update/f").exists());
    let root = DataRoot::open(root.root()).unwrap();
    assert_eq!(
        root.read_file_as(&admin(), "/opt/update/f", 8).unwrap(),
        b"next"
    );
    assert_eq!(
        root.resource_info_as(&admin(), "/var/cache/update")
            .unwrap()
            .1,
        ResourceUsage {
            bytes: 0,
            objects: 1
        }
    );
    root.rollback_application_as(&admin(), "/opt/update")
        .unwrap();
    let root = DataRoot::open(root.root()).unwrap();
    assert_eq!(
        root.read_file_as(&admin(), "/opt/update/f", 8).unwrap(),
        b"old"
    );
    assert!(!root.root().join("var/cache/update/f").exists());
    assert!(matches!(
        root.owned_file_info("/var/cache/update/f").unwrap(),
        OwnershipState::LegacyUnknown
    ));
}
#[test]
fn cache_pressure_hardlinked_victim_is_one_charge_and_all_its_names_are_removed() {
    let root = setup(3, 5);
    put(&root, "/var/cache/pressure/a", b"aa");
    root.hardlink_as(
        &admin(),
        "/var/cache/pressure/a",
        "/var/cache/pressure/alias",
    )
    .unwrap();
    put(&root, "/var/cache/pressure/keep", b"k");
    enable(&root);
    put(&root, "/var/cache/pressure/new", b"nn");
    assert!(!root.root().join("var/cache/pressure/a").exists());
    assert!(!root.root().join("var/cache/pressure/alias").exists());
    assert_eq!(
        root.resource_info_as(&admin(), CACHE).unwrap().1,
        ResourceUsage {
            bytes: 3,
            objects: 3
        }
    );
}
#[test]
fn cache_pressure_policy_rejects_non_admin_and_non_cache_resources() {
    let root = setup(8, 8);
    let guest = Account {
        uid: 1000,
        name: "guest".into(),
        home: "/home/guest".into(),
        ..admin()
    };
    assert!(matches!(
        root.cache_policy_as(&guest, CACHE, CachePolicy::Pressure),
        Err(FsError::OwnershipDenied)
    ));
    root.register_resource_as(
        &admin(),
        "/opt/not-cache",
        ResourceKind::Application,
        ResourceLimits {
            bytes: 8,
            objects: 8,
        },
    )
    .unwrap();
    assert!(matches!(
        root.cache_policy_as(&admin(), "/opt/not-cache", CachePolicy::Pressure),
        Err(FsError::OwnershipClassMismatch)
    ));
    assert_eq!(
        root.resource_info_as(&admin(), CACHE)
            .unwrap()
            .0
            .cache_policy,
        CachePolicy::Manual
    );
}

#[test]
fn cache_pressure_associated_resource_registration_does_not_resurrect_deleted_file_acl() {
    let root = setup(32, 16);
    let local = ResourceLimits {
        bytes: 32,
        objects: 16,
    };
    root.register_resource_as(
        &admin(),
        "/opt/registration",
        ResourceKind::Application,
        local,
    )
    .unwrap();
    root.register_application_location_as(
        &admin(),
        "/opt/registration",
        "/var/cache/registration",
        ResourceKind::Cache,
        local,
    )
    .unwrap();
    put(&root, "/var/cache/registration/victim", b"x");
    root.cache_policy_as(&admin(), "/var/cache/registration", CachePolicy::Pressure)
        .unwrap();
    root.application_quota_as(
        &admin(),
        "/opt/registration",
        ApplicationQuota::Aggregate(ResourceLimits {
            bytes: 32,
            objects: 3,
        }),
    )
    .unwrap();
    root.register_application_location_as(
        &admin(),
        "/opt/registration",
        "/root/registration-data",
        ResourceKind::ApplicationData,
        local,
    )
    .unwrap();
    let root = DataRoot::open(root.root()).unwrap();
    assert!(!root.root().join("var/cache/registration/victim").exists());
    assert_eq!(
        root.application_usage_as(&admin(), "/opt/registration")
            .unwrap()
            .1
            .total,
        ResourceUsage {
            bytes: 0,
            objects: 3
        }
    );
    assert!(root.root().join("root/registration-data").is_dir());
}
#[test]
fn cache_pressure_protected_source_tree_includes_empty_descendant_directories() {
    let root = setup(32, 5);
    root.create_directory_as(
        &admin(),
        "/var/cache/pressure/source",
        CreationOptions::default(),
    )
    .unwrap();
    root.create_directory_as(
        &admin(),
        "/var/cache/pressure/source/empty",
        CreationOptions::default(),
    )
    .unwrap();
    put(&root, "/var/cache/pressure/source/f", b"package");
    put(&root, "/var/cache/pressure/disposable", b"x");
    enable(&root);
    let id = root.resource_info_as(&admin(), CACHE).unwrap().0.id;
    let guard = root.namespace_guard().unwrap();
    let result = root.ensure_resource_capacity_locked(
        super::super::cache_pressure::CapacityRequest {
            resource: id,
            before: ResourceUsage::default(),
            application_before: ResourceUsage::default(),
            after: ResourceUsage {
                bytes: 0,
                objects: 2,
            },
            local: true,
            protected_path: "/var/cache/pressure/source",
            protected_file: None,
        },
        &guard,
    );
    assert!(matches!(result, Err(FsError::ResourceQuota)));
    assert!(root.root().join("var/cache/pressure/source/empty").is_dir());
    assert_eq!(
        std::fs::read(root.root().join("var/cache/pressure/source/f")).unwrap(),
        b"package"
    );
    assert_eq!(
        std::fs::read(root.root().join("var/cache/pressure/disposable")).unwrap(),
        b"x"
    );
}

#[test]
fn cache_pressure_oversized_create_never_discards_cache_before_size_rejection() {
    let limit = crate::config::ROOTFS_DEFAULTS.max_transaction_bytes;
    let root = setup((limit + 4) as u64, 8);
    put(&root, "/var/cache/pressure/victim", b"keep");
    enable(&root);
    let bytes = vec![b'x'; limit + 1];
    assert!(
        matches!(root.create_owned_file(&admin(), "/var/cache/pressure/new", &bytes, VirtualMode::new(0o600).unwrap()), Err(FsError::IoRequestTooLarge(n)) if n == limit)
    );
    assert_eq!(
        root.read_file_as(&admin(), "/var/cache/pressure/victim", 8)
            .unwrap(),
        b"keep"
    );
    assert!(!root.root().join("var/cache/pressure/new").exists());
}
#[test]
fn cache_pressure_oversized_replace_never_discards_cache_before_size_rejection() {
    let limit = crate::config::ROOTFS_DEFAULTS.max_transaction_bytes;
    let root = setup((limit + 4) as u64, 8);
    put(&root, "/var/cache/pressure/victim", b"keep");
    put(&root, "/var/cache/pressure/target", b"t");
    enable(&root);
    let bytes = vec![b'x'; limit + 1];
    assert!(
        matches!(root.replace_owned_file(&admin(), "/var/cache/pressure/target", &bytes), Err(FsError::IoRequestTooLarge(n)) if n == limit)
    );
    assert_eq!(
        root.read_file_as(&admin(), "/var/cache/pressure/victim", 8)
            .unwrap(),
        b"keep"
    );
    assert_eq!(
        root.read_file_as(&admin(), "/var/cache/pressure/target", 8)
            .unwrap(),
        b"t"
    );
}
