use super::fixture;
use crate::filesystem::{install::InstallFault, *};
use crate::users::Account;
use std::{assert, assert_eq, format, fs, matches};

fn admin() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn quota() -> ResourceLimits {
    ResourceLimits {
        bytes: 8192,
        objects: 32,
    }
}
fn setup() -> (std::path::PathBuf, DataRoot, Account) {
    let path = fixture();
    let root = DataRoot::open(&path).unwrap();
    let user = admin();
    root.create_directory_as(&user, "/root/package", CreationOptions::default())
        .unwrap();
    root.create_directory_as(&user, "/root/package/assets", CreationOptions::default())
        .unwrap();
    root.create_owned_file(
        &user,
        "/root/package/main",
        b"echo INSTALL_OK",
        VirtualMode::new(0o750).unwrap(),
    )
    .unwrap();
    root.create_owned_file(
        &user,
        "/root/package/assets/data",
        b"original",
        VirtualMode::new(0o640).unwrap(),
    )
    .unwrap();
    root.create_owned_file(
        &user,
        "/root/package/MainCase",
        b"case",
        VirtualMode::new(0o640).unwrap(),
    )
    .unwrap();
    // Force an actual mixed-case directory entry on case-folding hosts;
    // managed creation normally stores the canonical lowercase spelling.
    #[cfg(windows)]
    fs::rename(path.join("root/package/maincase"), path.join("root/package/MainCase")).unwrap();
    (path, root, user)
}
#[test]
fn install_success_preserves_modes_and_bytes_and_survives_reopen() {
    let (path, root, user) = setup();
    root.set_access_as(&user, "/root/package/assets", Some(VirtualMode::new(0o500).unwrap()), None, None)
        .unwrap();
    let source_mode = root.directory_info_as(&user, "/root/package").unwrap().unwrap().mode;
    let report = root
        .install_application_as(&user, "/root/package", "/opt/demo", quota())
        .unwrap();
    for (directory, mode) in [("/opt/demo", source_mode), ("/opt/demo/assets", VirtualMode::new(0o500).unwrap())] {
        let info = root.directory_info_as(&user, directory).unwrap().unwrap();
        assert_eq!(info.mode, mode);
        assert_eq!(info.acl, Acl::default());
        assert_eq!(root.default_acl_as(&user, directory).unwrap(), None);
    }
    assert_eq!(report.objects, 5);
    assert_eq!(report.bytes, 27);
    assert!(!path.join("var/.elara-objects/install.pending").exists());
    assert_eq!(
        root.resource_info_as(&user, "/opt/demo").unwrap().0.id,
        report.resource
    );
    let OwnershipState::Managed(file) = root.owned_file_info("/opt/demo/main").unwrap() else {
        panic!("not managed")
    };
    assert_eq!(file.mode.bits(), 0o750);
    assert_eq!(
        file.delete_condition,
        DeleteCondition::ResourceDelete(report.resource)
    );
    root.write_file_as(&user, "/root/package/assets/data", b"source changed")
        .unwrap();
    drop(root);
    let root = DataRoot::open(&path).unwrap();
    root.recover_transactions().unwrap();
    assert_eq!(
        root.read_file_as(&user, "/opt/demo/assets/data", 64)
            .unwrap(),
        b"original"
    );
    assert_eq!(
        root.read_file_as(&user, "/opt/demo/MainCase", 64).unwrap(),
        b"case"
    );
    let actor = root.application_account_as(&user, "/opt/demo").unwrap();
    assert!(root
        .load_executable_as(&actor, "/opt/demo/main", 1024)
        .is_ok());
    assert_eq!(
        root.remove_resource_as(&user, "/opt/demo")
            .unwrap()
            .deferred,
        0
    );
    assert!(!path.join("opt/demo").exists());
    assert!(path.join("root/package/main").is_file());
}
#[test]
fn install_interruption_recovers_all_four_outer_boundaries() {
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
        drop(root);
        let root = DataRoot::open(&path).unwrap();
        root.recover_transactions().unwrap();
        root.recover_transactions().unwrap();
        assert!(root.resources_as(&user).unwrap().is_empty());
        assert!(!path.join("opt/demo").exists());
        assert!(!path.join("var/.elara-objects/install.pending").exists());
        assert_eq!(
            root.read_file_as(&user, "/root/package/assets/data", 64)
                .unwrap(),
            b"original"
        );
    }
}
#[test]
fn install_copy_error_rolls_back_synchronously() {
    let (path, root, user) = setup();
    assert!(matches!(
        root.install_application_with_fault(
            &user,
            "/root/package",
            "/opt/demo",
            quota(),
            InstallFault::CopyError
        ),
        Err(FsError::InstallRolledBack(_))
    ));
    assert!(!path.join("opt/demo").exists());
    assert!(!path.join("var/.elara-objects/install.pending").exists());
    assert!(root.resources_as(&user).unwrap().is_empty());
}
#[test]
fn install_preflight_refuses_quota_unknown_objects_links_and_existing_target() {
    let (path, root, user) = setup();
    for limits in [
        ResourceLimits {
            bytes: 1,
            objects: 32,
        },
        ResourceLimits {
            bytes: 8192,
            objects: 3,
        },
    ] {
        assert!(matches!(
            root.install_application_as(&user, "/root/package", "/opt/demo", limits),
            Err(FsError::ResourceQuota)
        ));
        assert!(!path.join("opt/demo").exists());
        assert!(!path.join("var/.elara-objects/install.pending").exists());
    }
    fs::write(path.join("root/package/unknown"), b"keep").unwrap();
    assert!(matches!(
        root.install_application_as(&user, "/root/package", "/opt/demo", quota()),
        Err(FsError::LegacyOwnershipUnknown)
    ));
    assert_eq!(
        fs::read(path.join("root/package/unknown")).unwrap(),
        b"keep"
    );
    assert!(!path.join("opt/demo").exists());
    root.create_directory_as(&user, "/root/link-package", CreationOptions::default())
        .unwrap();
    root.create_host_symlink(&user, "/root/package/main", "/root/link-package/link")
        .unwrap();
    assert!(root
        .install_application_as(&user, "/root/link-package", "/opt/links", quota())
        .is_err());
    fs::create_dir(path.join("opt/existing")).unwrap();
    fs::write(path.join("opt/existing/sentinel"), b"keep").unwrap();
    assert!(root
        .install_application_as(&user, "/root/link-package", "/opt/existing", quota())
        .is_err());
    assert_eq!(
        fs::read(path.join("opt/existing/sentinel")).unwrap(),
        b"keep"
    );
}
#[test]
fn install_recovery_preserves_unknown_and_rejects_replaced_marker() {
    for replace in [false, true] {
        let (path, root, user) = setup();
        assert!(root
            .install_application_with_fault(
                &user,
                "/root/package",
                "/opt/demo",
                quota(),
                InstallFault::AfterFirstFile
            )
            .is_err());
        if replace {
            let marker = path.join("opt/demo/.elara-dir-owner");
            let bytes = fs::read(&marker).unwrap();
            fs::rename(&marker, path.join("root/original-marker")).unwrap();
            fs::write(&marker, bytes).unwrap();
        } else {
            fs::write(path.join("opt/demo/unknown"), b"keep").unwrap();
        }
        drop(root);
        let root = DataRoot::open(&path).unwrap();
        assert!(root.recover_transactions().is_err());
        assert!(path.join("var/.elara-objects/install.pending").is_file());
        assert!(path.join("opt/demo").is_dir());
        if !replace {
            assert_eq!(fs::read(path.join("opt/demo/unknown")).unwrap(), b"keep");
        }
    }
}
#[test]
fn install_intent_id_mismatch_never_removes_registered_application() {
    let (path, root, user) = setup();
    let installed = root
        .install_application_as(&user, "/root/package", "/opt/demo", quota())
        .unwrap();
    let marker = serde_json::json!({
        "magic": "ELARA_APPLICATION_INSTALL_V1", "resource": installed.resource.value() + 99,
        "target": "/opt/demo", "limits": {"bytes": 8192, "objects": 32}
    });
    // Canonical field order is part of the protocol, so construct exactly that.
    let text = format!("{{\"magic\":\"ELARA_APPLICATION_INSTALL_V1\",\"resource\":{},\"target\":\"/opt/demo\",\"limits\":{{\"bytes\":8192,\"objects\":32}}}}", installed.resource.value() + 99);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&text).unwrap(),
        marker
    );
    fs::write(path.join("var/.elara-objects/install.pending"), text).unwrap();
    assert!(root.recover_transactions().is_err());
    assert_eq!(
        fs::read(path.join("opt/demo/main")).unwrap(),
        b"echo INSTALL_OK"
    );
}
#[test]
fn install_admin_and_special_mode_gates_precede_target_creation() {
    let (path, root, user) = setup();
    let guest = Account {
        identity: Default::default(),
        name: "guest".into(),
        uid: 1000,
        home: "/home/guest".into(),
    };
    assert!(matches!(
        root.install_application_as(&guest, "/root/package", "/opt/demo", quota()),
        Err(FsError::OwnershipDenied)
    ));
    root.chmod_as(
        &user,
        "/root/package/main",
        VirtualMode::new(0o4750).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        root.install_application_as(&user, "/root/package", "/opt/demo", quota()),
        Err(FsError::OwnershipDenied)
    ));
    assert!(!path.join("opt/demo").exists());
}

#[test]
fn install_crash_child() {
    let Some(path) = std::env::var_os("ELARA_TEST_INSTALL_CRASH_ROOT") else {
        return;
    };
    let phase: usize = std::env::var("ELARA_TEST_INSTALL_CRASH_PHASE")
        .unwrap()
        .parse()
        .unwrap();
    let root = DataRoot::open(std::path::Path::new(&path)).unwrap();
    let faults = [
        InstallFault::AfterIntent,
        InstallFault::AfterRegistration,
        InstallFault::AfterFirstFile,
        InstallFault::BeforeCommit,
    ];
    // The injection exits inside the locked installer, not after returning.
    let _ = root.install_application_with_fault(
        &admin(),
        "/root/package",
        "/opt/demo",
        quota(),
        faults[phase],
    );
    panic!("crash injection must terminate the process");
}
#[test]
fn install_abrupt_exit_recovers_all_phases_in_independent_root() {
    for phase in 0..4 {
        let (path, root, user) = setup();
        let before = root.owned_file_info("/root/package/main").unwrap();
        drop(root);
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "filesystem::tests::install::install_crash_child",
                "--nocapture",
            ])
            .env("ELARA_TEST_INSTALL_CRASH_ROOT", &path)
            .env("ELARA_TEST_INSTALL_CRASH_PHASE", phase.to_string())
            .output()
            .unwrap();
        assert_eq!(child.status.code(), Some(86), "{child:?}");
        let reopened = DataRoot::open(&path).unwrap();
        reopened.recover_transactions().unwrap();
        assert_eq!(
            reopened.owned_file_info("/root/package/main").unwrap(),
            before
        );
        assert!(reopened.resources_as(&user).unwrap().is_empty());
        assert!(!path.join("opt/demo").exists());
        assert!(!path.join("var/.elara-objects/install.pending").exists());
    }
}
#[test]
fn install_refuses_source_mounts() {
    let (path, root, user) = setup();
    root.mount_memory_as(
        &user,
        "/mnt/package",
        vfs::Limits {
            bytes: 8192,
            inodes: 32,
        },
    )
    .unwrap();
    assert!(root
        .install_application_as(&user, "/mnt/package", "/opt/demo", quota())
        .is_err());
    assert!(!path.join("opt/demo").exists());
    root.unmount_as(&user, "/mnt/package").unwrap();
    assert!(!path.join("var/.elara-objects/install.pending").exists());
}
#[test]
fn install_rejects_resource_overlap_without_changing_parent_acl() {
    let (path, root, user) = setup();
    assert!(matches!(
        root.create_directory_as(&user, "/srv/container", CreationOptions::default()),
        Err(FsError::OwnershipContextRequired)
    ));
    assert!(matches!(
        root.set_default_acl_as(&user, "/srv", Some(DefaultAcl::from_mode(VirtualMode::new(0o600).unwrap()))),
        Err(FsError::LegacyOwnershipUnknown)
    ));
    root.register_resource_as(&user, "/srv/container", ResourceKind::Application, quota())
        .unwrap();
    let acl = DefaultAcl::from_mode(VirtualMode::new(0o600).unwrap());
    root.set_default_acl_as(&user, "/srv/container", Some(acl.clone()))
        .unwrap();
    let before = root.resource_info_as(&user, "/srv/container").unwrap();
    assert!(matches!(
        root.install_application_as(&user, "/root/package", "/srv/container/demo", quota()),
        Err(FsError::OwnershipClassMismatch)
    ));
    assert_eq!(root.default_acl_as(&user, "/srv/container").unwrap(), Some(acl));
    assert_eq!(root.resource_info_as(&user, "/srv/container").unwrap(), before);
    assert!(!path.join("srv/container/demo").exists());
    assert!(!path.join("var/.elara-objects/install.pending").exists());
}
#[test]
fn install_rejects_source_default_acl_before_publishing_intent() {
    let (path, root, user) = setup();
    let acl = DefaultAcl::from_mode(VirtualMode::new(0o600).unwrap());
    root.set_default_acl_as(&user, "/root/package", Some(acl.clone())).unwrap();
    let before = root.directory_info_as(&user, "/root/package").unwrap();
    assert!(matches!(
        root.install_application_as(&user, "/root/package", "/opt/demo", quota()),
        Err(FsError::Vfs(vfs::Error::Unsupported))
    ));
    assert_eq!(root.default_acl_as(&user, "/root/package").unwrap(), Some(acl));
    assert_eq!(root.directory_info_as(&user, "/root/package").unwrap(), before);
    assert!(root.resources_as(&user).unwrap().is_empty());
    assert!(!path.join("opt/demo").exists());
    assert!(!path.join("var/.elara-objects/install.pending").exists());
}
