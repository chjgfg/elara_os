use crate::filesystem::{
    install::{package_digest::package_digest, InstallFault},
    *,
};
use crate::users::Account;
use serde_json::json;
use std::{assert, assert_eq, matches};
fn quota() -> ResourceLimits {
    ResourceLimits {
        bytes: 65536,
        objects: 64,
    }
}
fn setup() -> (std::path::PathBuf, DataRoot, Account) {
    let path = crate::test_support::marked_root("dependency-install");
    let root = DataRoot::open(&path).unwrap();
    let actor = Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    };
    for dir in [
        "/root/package",
        "/root/package/deps",
        "/root/package/deps/x",
        "/root/package/deps/x/1.0.0",
        "/root/package/deps/x/2.0.0",
    ] {
        root.create_directory_as(&actor, dir, CreationOptions::default())
            .unwrap();
    }
    for (name, data) in [
        ("/root/package/main", b"echo DEP_OK".as_slice()),
        ("/root/package/deps/x/1.0.0/data", b"old"),
        ("/root/package/deps/x/2.0.0/data", b"new"),
    ] {
        root.create_owned_file(&actor, name, data, VirtualMode::new(0o700).unwrap())
            .unwrap();
    }
    let digest = {
        let guard = root.namespace_guard().unwrap();
        let access = root.load_access_catalog().unwrap();
        let package = root
            .capture_install_tree_locked(
                &actor,
                "/root/package/deps/x/1.0.0",
                quota(),
                &access,
                &guard,
            )
            .unwrap();
        package_digest(&package).unwrap()
    };
    let graph = json!({"requires":[{"id":"x","min":[1,0,0],"before":[2,0,0]}],"releases":[{"id":"x","version":[1,0,0],"sha256":digest,"requires":[]}]});
    let mut manifest = b"ELARA_DEPENDENCY_MANIFEST_V1\n".to_vec();
    serde_json::to_writer(&mut manifest, &graph).unwrap();
    root.create_owned_file(
        &actor,
        "/root/package/.elara-dependencies.json",
        &manifest,
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    (path, root, actor)
}
#[test]
fn dependency_install_uses_captured_tree_survives_reopen_and_uninstalls() {
    let (path, root, user) = setup();
    let report = root
        .install_application_as(&user, "/root/package", "/opt/demo", quota())
        .unwrap();
    assert_eq!(
        root.read_file_as(&user, "/opt/demo/deps/x/1.0.0/data", 64)
            .unwrap(),
        b"old"
    );
    assert!(!path.join("opt/demo/deps/x/2.0.0").exists());
    let lock = root
        .read_file_as(&user, "/opt/demo/.elara-dependencies.lock", 8192)
        .unwrap();
    assert!(lock.starts_with(b"ELARA_DEPENDENCY_LOCK_V1\n"));
    let actor = root.application_account_as(&user, "/opt/demo").unwrap();
    assert!(root
        .load_executable_as(&actor, "/opt/demo/main", 1024)
        .is_ok());
    assert_eq!(
        root.resource_info_as(&user, "/opt/demo").unwrap().0.id,
        report.resource
    );
    root.write_file_as(&user, "/root/package/deps/x/1.0.0/data", b"changed")
        .unwrap();
    drop(root);
    let root = DataRoot::open(&path).unwrap();
    root.recover_transactions().unwrap();
    assert_eq!(
        root.read_file_as(&user, "/opt/demo/deps/x/1.0.0/data", 64)
            .unwrap(),
        b"old"
    );
    assert_eq!(
        root.read_file_as(&user, "/opt/demo/.elara-dependencies.lock", 8192)
            .unwrap(),
        lock
    );
    assert_eq!(
        root.remove_resource_as(&user, "/opt/demo")
            .unwrap()
            .deferred,
        0
    );
    assert!(!path.join("opt/demo").exists());
    assert!(path.join("root/package/deps/x/2.0.0/data").is_file());
}
#[test]
fn dependency_install_rejection_precedes_intent_and_registration() {
    let (path, root, user) = setup();
    root.write_file_as(&user, "/root/package/deps/x/1.0.0/data", b"bad")
        .unwrap();
    let before = root.load_access_catalog().unwrap().next_dir;
    let error = root
        .install_application_as(&user, "/root/package", "/opt/demo", quota())
        .unwrap_err();
    assert!(
        matches!(&error, FsError::ApplicationDependency(_)),
        "{error:?}"
    );
    assert!(std::error::Error::source(&error).is_some());
    assert!(!path.join("opt/demo").exists());
    assert!(!path.join("var/.elara-objects/install.pending").exists());
    assert!(root.resources_as(&user).unwrap().is_empty());
    assert_eq!(root.load_access_catalog().unwrap().next_dir, before);
}
#[test]
fn dependency_install_interruption_recovers_without_source_replay() {
    for fault in [
        InstallFault::AfterIntent,
        InstallFault::AfterRegistration,
        InstallFault::AfterFirstFile,
        InstallFault::BeforeCommit,
    ] {
        let (path, root, user) = setup();
        assert!(root
            .install_application_with_fault(&user, "/root/package", "/opt/demo", quota(), fault)
            .is_err());
        assert!(path.join("var/.elara-objects/install.pending").is_file());
        std::fs::write(path.join("root/package/deps/x/1.0.0/data"), b"bad").unwrap();
        assert!(path.join("var/.elara-objects/install.pending").is_file());
        drop(root);
        let root = DataRoot::open(&path).unwrap();
        root.recover_transactions().unwrap();
        root.recover_transactions().unwrap();
        assert!(!path.join("opt/demo").exists());
        assert!(!path.join("var/.elara-objects/install.pending").exists());
        assert!(root.resources_as(&user).unwrap().is_empty());
        assert_eq!(
            root.read_file_as(&user, "/root/package/deps/x/1.0.0/data", 64)
                .unwrap(),
            b"bad"
        );
        assert!(matches!(
            root.install_application_as(&user, "/root/package", "/opt/demo", quota()),
            Err(FsError::ApplicationDependency(_))
        ));
    }
}
