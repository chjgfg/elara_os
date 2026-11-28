use super::*;
use crate::users::Account;
use std::fmt::Write as _;
use std::{assert, assert_eq, format, matches};
const LIMITS: ResourceLimits = ResourceLimits {
    bytes: 8192,
    objects: 32,
};
const APP: &str = "/opt/dependency-demo";
fn admin() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn source(root: &DataRoot, user: &Account, name: &str, main: &[u8], data: &[u8]) {
    let base = format!("/root/{name}");
    for path in [
        &base,
        &format!("{base}/deps"),
        &format!("{base}/deps/x"),
        &format!("{base}/deps/x/1.0.0"),
    ] {
        root.create_directory_as(user, path, CreationOptions::default())
            .unwrap();
    }
    root.create_owned_file(
        user,
        &format!("{base}/main"),
        main,
        VirtualMode::new(0o750).unwrap(),
    )
    .unwrap();
    root.create_owned_file(
        user,
        &format!("{base}/deps/x/1.0.0/data"),
        data,
        VirtualMode::new(0o640).unwrap(),
    )
    .unwrap();
    let digest = {
        let guard = root.namespace_guard().unwrap();
        let access = root.load_access_catalog().unwrap();
        let p = root
            .capture_install_tree_locked(
                user,
                &format!("{base}/deps/x/1.0.0"),
                LIMITS,
                &access,
                &guard,
            )
            .unwrap();
        install::package_digest::package_digest(&p).unwrap()
    };
    let graph = serde_json::json!({"requires":[{"id":"x","min":[1,0,0],"before":[2,0,0]}],"releases":[{"id":"x","version":[1,0,0],"sha256":digest,"requires":[]}]});
    let mut wire = b"ELARA_DEPENDENCY_MANIFEST_V1\n".to_vec();
    serde_json::to_writer(&mut wire, &graph).unwrap();
    root.create_owned_file(
        user,
        &format!("{base}/.elara-dependencies.json"),
        &wire,
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
}
fn setup() -> (std::path::PathBuf, DataRoot, Account) {
    let path = crate::test_support::marked_root("dependency-update");
    let root = DataRoot::open(&path).unwrap();
    let user = admin();
    (path, root, user)
}

fn recovery_tree_bytes(
    path: &std::path::Path,
) -> std::collections::BTreeMap<std::path::PathBuf, (bool, Vec<u8>)> {
    fn visit(
        root: &std::path::Path,
        path: &std::path::Path,
        out: &mut std::collections::BTreeMap<std::path::PathBuf, (bool, Vec<u8>)>,
    ) {
        let meta = std::fs::symlink_metadata(path).unwrap();
        assert!(!meta.file_type().is_symlink());
        let bytes = if meta.is_dir() {
            Vec::new()
        } else {
            std::fs::read(path).unwrap()
        };
        out.insert(
            path.strip_prefix(root).unwrap().to_owned(),
            (meta.is_dir(), bytes),
        );
        if meta.is_dir() {
            for child in std::fs::read_dir(path).unwrap() {
                visit(root, &child.unwrap().path(), out);
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    for part in ["opt", "var/.elara-objects"] {
        visit(path, &path.join(part), &mut out);
    }
    out
}
fn recovery_sha(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut out = String::new();
    for byte in digest.as_ref() {
        std::write!(&mut out, "{byte:02x}").unwrap();
    }
    out
}
fn poison_recovery_archive(
    path: &std::path::Path,
    id: u64,
    version: u64,
) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let archive = path.join(format!("var/.elara-objects/app-{id}-v{version}"));
    let manifest_path = archive.join("manifest");
    let raw = std::fs::read(&manifest_path).unwrap();
    let offset = raw.iter().position(|byte| *byte == 10).unwrap() + 1;
    let value: serde_json::Value = serde_json::from_slice(&raw[offset..]).unwrap();
    let entry = value["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["suffix"] == "/deps/x/1.0.0/data")
        .unwrap();
    let payload = archive.join(entry["payload"].as_str().unwrap());
    let payload_before = std::fs::read(&payload).unwrap();
    let digest_before = entry["digest"].as_str().unwrap();
    let text = String::from_utf8(raw.clone()).unwrap();
    assert_eq!(text.matches(digest_before).count(), 1);
    let changed = text
        .replace(digest_before, &recovery_sha(b"bad"))
        .into_bytes();
    let pending_path = path.join("var/.elara-objects/app-update.pending");
    let pending_before = std::fs::read(&pending_path).unwrap();
    let pending_text = String::from_utf8(pending_before.clone()).unwrap();
    let outer_before = recovery_sha(&raw);
    assert_eq!(pending_text.matches(&outer_before).count(), 1);
    let pending_changed = pending_text.replace(&outer_before, &recovery_sha(&changed));
    std::fs::write(&payload, b"bad").unwrap();
    std::fs::write(&manifest_path, changed).unwrap();
    std::fs::write(&pending_path, pending_changed).unwrap();
    std::vec![
        (payload, payload_before),
        (manifest_path, raw),
        (pending_path, pending_before)
    ]
}
#[test]
fn recovery_rejects_bad_retained_dependency_before_moving_any_tree() {
    let (path, root, user) = setup();
    source(&root, &user, "dep-old", b"echo OLD", b"old");
    root.install_application_as(&user, "/root/dep-old", APP, LIMITS)
        .unwrap();
    root.upgrade_catalog_as(&user).unwrap();
    let id = root.resource_info_as(&user, APP).unwrap().0.id.value();
    source(&root, &user, "dep-new", b"echo NEW", b"new");
    assert!(root
        .update_application_with_fault(
            &user,
            "/root/dep-new",
            APP,
            application_update::UpdateFault::AfterDetach
        )
        .is_err());
    drop(root);
    let originals = poison_recovery_archive(&path, id, 1);
    let before = recovery_tree_bytes(&path);
    let root = DataRoot::open(&path).unwrap();
    for _ in 0..2 {
        let error = root.recover_transactions().unwrap_err();
        assert!(
            matches!(error, FsError::ApplicationDependency(_)),
            "{error:?}"
        );
        assert!(
            recovery_tree_bytes(&path) == before,
            "dependency rejection moved or removed a recovery tree"
        );
    }
    for (file, bytes) in originals {
        std::fs::write(file, bytes).unwrap();
    }
    std::fs::write(path.join("root/dep-new/deps/x/1.0.0/data"), b"bad").unwrap();
    root.recover_transactions().unwrap();
    root.recover_transactions().unwrap();
    assert_eq!(root.application_version_as(&user, APP).unwrap().active, 1);
    assert_eq!(
        root.read_file_as(&user, "/opt/dependency-demo/deps/x/1.0.0/data", 16)
            .unwrap(),
        b"old"
    );
    assert!(!path.join("var/.elara-objects/app-update.pending").exists());
}

#[test]
fn recovery_withdraws_bad_uncommitted_dependency_without_reselecting() {
    let (path, root, user) = setup();
    source(&root, &user, "dep-old", b"echo OLD", b"old");
    root.install_application_as(&user, "/root/dep-old", APP, LIMITS)
        .unwrap();
    root.upgrade_catalog_as(&user).unwrap();
    let id = root.resource_info_as(&user, APP).unwrap().0.id.value();
    source(&root, &user, "dep-new", b"echo NEW", b"new");
    assert!(root
        .update_application_with_fault(
            &user,
            "/root/dep-new",
            APP,
            application_update::UpdateFault::AfterDetach
        )
        .is_err());
    drop(root);
    poison_recovery_archive(&path, id, 2);
    let root = DataRoot::open(&path).unwrap();
    root.recover_transactions().unwrap();
    root.recover_transactions().unwrap();
    assert_eq!(root.application_version_as(&user, APP).unwrap().active, 1);
    assert_eq!(
        root.read_file_as(&user, "/opt/dependency-demo/deps/x/1.0.0/data", 16)
            .unwrap(),
        b"old"
    );
    assert!(!path
        .join(format!("var/.elara-objects/app-{id}-v2"))
        .exists());
    assert!(!path.join("var/.elara-objects/app-update.pending").exists());
    assert_eq!(root.remove_resource_as(&user, APP).unwrap().deferred, 0);
}
#[test]
fn dependency_recovery_selects_the_joint_catalog_at_each_boundary() {
    use application_update::UpdateFault;
    for (fault, committed) in [
        (UpdateFault::AfterNewStage, false),
        (UpdateFault::AfterFirstActivateChild, false),
        (UpdateFault::AfterCatalog, true),
    ] {
        let (path, root, user) = setup();
        source(&root, &user, "dep-old", b"echo OLD", b"old");
        root.install_application_as(&user, "/root/dep-old", APP, LIMITS)
            .unwrap();
        root.upgrade_catalog_as(&user).unwrap();
        let id = root.resource_info_as(&user, APP).unwrap().0.id.value();
        source(&root, &user, "dep-new", b"echo NEW", b"new");
        assert!(root
            .update_application_with_fault(&user, "/root/dep-new", APP, fault)
            .is_err());
        drop(root);
        let originals = poison_recovery_archive(&path, id, if committed { 2 } else { 1 });
        let before = recovery_tree_bytes(&path);
        let root = DataRoot::open(&path).unwrap();
        for pass in 0..2 {
            let error = root.recover_transactions().unwrap_err();
            assert!(
                matches!(error, FsError::ApplicationDependency(_)),
                "{fault:?}/{pass}: {error:?}"
            );
            assert!(
                recovery_tree_bytes(&path) == before,
                "{fault:?}: rejection changed recovery trees"
            );
        }
        for (file, bytes) in originals {
            std::fs::write(file, bytes).unwrap();
        }
        root.recover_transactions().unwrap();
        root.recover_transactions().unwrap();
        assert_eq!(
            root.application_version_as(&user, APP).unwrap().active,
            if committed { 2 } else { 1 },
            "{fault:?}"
        );
        assert_eq!(
            root.read_file_as(&user, "/opt/dependency-demo/deps/x/1.0.0/data", 16)
                .unwrap(),
            if committed { b"new" } else { b"old" },
            "{fault:?}"
        );
        assert!(!path.join("var/.elara-objects/app-update.pending").exists());
        assert_eq!(
            root.remove_resource_as(&user, APP).unwrap().deferred,
            0,
            "{fault:?}"
        );
    }
}

#[test]
fn update_and_rollback_reuse_archive_lock_not_current_source() {
    let (_path, root, user) = setup();
    source(&root, &user, "dep-old", b"echo OLD", b"old");
    root.install_application_as(&user, "/root/dep-old", APP, LIMITS)
        .unwrap();
    root.upgrade_catalog_as(&user).unwrap();
    let old_lock = root
        .read_file_as(&user, "/opt/dependency-demo/.elara-dependencies.lock", 8192)
        .unwrap();
    source(&root, &user, "dep-new", b"echo NEW", b"new");
    let updated = root
        .update_application_as(&user, "/root/dep-new", APP)
        .unwrap();
    assert_eq!((updated.active, updated.previous), (2, Some(1)));
    assert_eq!(
        root.read_file_as(&user, "/opt/dependency-demo/deps/x/1.0.0/data", 64)
            .unwrap(),
        b"new"
    );
    root.write_file_as(&user, "/root/dep-new/deps/x/1.0.0/data", b"bad")
        .unwrap();
    let rolled = root.rollback_application_as(&user, APP).unwrap();
    assert_eq!((rolled.active, rolled.previous), (1, Some(2)));
    assert_eq!(
        root.read_file_as(&user, "/opt/dependency-demo/main", 64)
            .unwrap(),
        b"echo OLD"
    );
    assert_eq!(
        root.read_file_as(&user, "/opt/dependency-demo/deps/x/1.0.0/data", 64)
            .unwrap(),
        b"old"
    );
    assert_eq!(
        root.read_file_as(&user, "/opt/dependency-demo/.elara-dependencies.lock", 8192)
            .unwrap(),
        old_lock
    );
}
#[test]
fn modified_active_dependency_is_rejected_before_update_intent() {
    let (path, root, user) = setup();
    source(&root, &user, "dep-old", b"echo OLD", b"old");
    root.install_application_as(&user, "/root/dep-old", APP, LIMITS)
        .unwrap();
    root.upgrade_catalog_as(&user).unwrap();
    source(&root, &user, "dep-new", b"echo NEW", b"new");
    root.write_file_as(&user, "/opt/dependency-demo/deps/x/1.0.0/data", b"bad")
        .unwrap();
    assert!(matches!(
        root.update_application_as(&user, "/root/dep-new", APP),
        Err(FsError::ApplicationDependency(_))
    ));
    assert_eq!(root.application_version_as(&user, APP).unwrap().active, 1);
    assert!(!path.join("var/.elara-objects/app-update.pending").exists());
    assert_eq!(
        root.read_file_as(&user, "/opt/dependency-demo/main", 64)
            .unwrap(),
        b"echo OLD"
    );
}
#[test]
fn interrupted_dependency_update_recovers_a_valid_locked_version() {
    let (path, root, user) = setup();
    source(&root, &user, "dep-old", b"echo OLD", b"old");
    root.install_application_as(&user, "/root/dep-old", APP, LIMITS)
        .unwrap();
    root.upgrade_catalog_as(&user).unwrap();
    source(&root, &user, "dep-new", b"echo NEW", b"new");
    assert!(root
        .update_application_with_fault(
            &user,
            "/root/dep-new",
            APP,
            application_update::UpdateFault::AfterDetach
        )
        .is_err());
    drop(root);
    let root = DataRoot::open(&path).unwrap();
    root.recover_transactions().unwrap();
    let active = root.application_version_as(&user, APP).unwrap().active;
    assert_eq!(active, 1);
    let (main, data) = if active == 1 {
        (b"echo OLD".as_slice(), b"old".as_slice())
    } else {
        (b"echo NEW".as_slice(), b"new".as_slice())
    };
    assert_eq!(
        root.read_file_as(&user, "/opt/dependency-demo/main", 64)
            .unwrap(),
        main
    );
    assert_eq!(
        root.read_file_as(&user, "/opt/dependency-demo/deps/x/1.0.0/data", 64)
            .unwrap(),
        data
    );
    assert!(root
        .read_file_as(&user, "/opt/dependency-demo/.elara-dependencies.lock", 8192)
        .unwrap()
        .starts_with(b"ELARA_DEPENDENCY_LOCK_V1\n"));
}
#[test]
fn tampered_archive_payload_with_matching_outer_digest_fails_original_lock() {
    let (path, root, user) = setup();
    source(&root, &user, "dep-old", b"echo OLD", b"old");
    root.install_application_as(&user, "/root/dep-old", APP, LIMITS)
        .unwrap();
    root.upgrade_catalog_as(&user).unwrap();
    source(&root, &user, "dep-new", b"echo NEW", b"new");
    root.update_application_as(&user, "/root/dep-new", APP)
        .unwrap();
    let id = root.resource_info_as(&user, APP).unwrap().0.id.value();
    let archive = path.join(format!("var/.elara-objects/app-{id}-v1"));
    let manifest_path = archive.join("manifest");
    let raw = std::fs::read(&manifest_path).unwrap();
    let magic = b"ELARA_APPLICATION_VERSION_V3\n";
    let value: serde_json::Value = serde_json::from_slice(&raw[magic.len()..]).unwrap();
    let entry = value["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["suffix"] == "/deps/x/1.0.0/data")
        .unwrap();
    let payload = entry["payload"].as_str().unwrap().to_owned();
    let old = entry["digest"].as_str().unwrap().to_owned();
    std::fs::write(archive.join(&payload), b"bad").unwrap();
    let digest = ring::digest::digest(&ring::digest::SHA256, b"bad");
    let mut new = String::new();
    for byte in digest.as_ref() {
        std::write!(&mut new, "{byte:02x}").unwrap();
    }
    let text = String::from_utf8(raw).unwrap();
    assert_eq!(text.matches(&old).count(), 1);
    std::fs::write(&manifest_path, text.replace(&old, &new)).unwrap();
    let lock = root
        .read_file_as(&user, "/opt/dependency-demo/.elara-dependencies.lock", 8192)
        .unwrap();
    assert!(matches!(
        root.rollback_application_as(&user, APP),
        Err(FsError::ApplicationDependency(_))
    ));
    assert_eq!(root.application_version_as(&user, APP).unwrap().active, 2);
    assert_eq!(
        root.read_file_as(&user, "/opt/dependency-demo/main", 64)
            .unwrap(),
        b"echo NEW"
    );
    assert_eq!(
        root.read_file_as(&user, "/opt/dependency-demo/.elara-dependencies.lock", 8192)
            .unwrap(),
        lock
    );
    assert_eq!(std::fs::read(archive.join(&payload)).unwrap(), b"bad");
}
