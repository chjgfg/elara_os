use super::fixture;
use crate::{filesystem::*, users::Account};
use std::{assert, assert_eq, format, matches};

fn admin() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
const LIMITS: ResourceLimits = ResourceLimits {
    bytes: 8192,
    objects: 32,
};
const APP: &str = "/opt/update-demo";
const DATA: &str = "/root/update-data";
const CACHE: &str = "/var/cache/update-cache";

fn setup() -> (std::path::PathBuf, DataRoot, Account) {
    let path = fixture();
    let root = DataRoot::open(&path).unwrap();
    let user = admin();
    for (name, bytes) in [
        ("old", b"echo ONE".as_slice()),
        ("new", b"echo TWO".as_slice()),
    ] {
        let source = format!("/root/{name}");
        root.create_directory_as(&user, &source, CreationOptions::default())
            .unwrap();
        root.create_owned_file(
            &user,
            &format!("{source}/main"),
            bytes,
            VirtualMode::new(0o750).unwrap(),
        )
        .unwrap();
    }
    root.install_application_as(&user, "/root/old", APP, LIMITS)
        .unwrap();
    for (location, kind) in [
        (DATA, ResourceKind::ApplicationData),
        (CACHE, ResourceKind::Cache),
    ] {
        root.register_application_location_as(&user, APP, location, kind, LIMITS)
            .unwrap();
        root.create_owned_file(
            &user,
            &format!("{location}/keep"),
            b"kept",
            VirtualMode::new(0o600).unwrap(),
        )
        .unwrap();
    }
    root.upgrade_catalog_as(&user).unwrap();
    (path, root, user)
}

fn assert_version_store_reaped(path: &std::path::Path, id: u64) {
    let prefixes = [
        format!("app-{id}-v"),
        format!("archive-app-{id}-v"),
        format!("retired-app-{id}-v"),
        format!("stage-app-{id}-v"),
        format!("tree-app-{id}-"),
    ];
    for entry in std::fs::read_dir(path.join("var/.elara-objects")).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        assert!(
            name != format!("app-{id}.ledger")
                && !prefixes.iter().any(|prefix| name.starts_with(prefix)),
            "registered version object survived completed uninstall: {name}"
        );
    }
}

#[test]
fn switch_and_rollback_revoke_old_domain_without_rolling_back_data() {
    let (path, root, user) = setup();
    let before = root.resource_info_as(&user, APP).unwrap().0;
    let locations = root.application_locations_as(&user, APP).unwrap();
    let domain_one = root.application_account_as(&user, APP).unwrap();
    let data_one = root
        .open_file_as(&domain_one, "/root/update-data/keep", FileMode::READ)
        .unwrap();
    let app_one = root
        .open_file_as(&domain_one, "/opt/update-demo/main", FileMode::READ)
        .unwrap();
    let mut cursor_one = root.open_directory_as(&domain_one, APP).unwrap();
    let admin_data = root
        .open_file_as(&user, "/root/update-data/keep", FileMode::READ)
        .unwrap();
    assert_eq!(data_one.read_at(0, 4).unwrap(), b"kept");
    let (_run_account, run_lease) = root.begin_application_run_as(&user, APP).unwrap();
    assert!(matches!(
        root.update_application_as(&user, "/root/new", APP),
        Err(FsError::Vfs(vfs::Error::Busy))
    ));
    assert_eq!(
        root.read_file_as(&user, "/opt/update-demo/main", 16)
            .unwrap(),
        b"echo ONE"
    );
    drop(run_lease);
    let updated = root.update_application_as(&user, "/root/new", APP).unwrap();
    assert_eq!((updated.active, updated.previous), (2, Some(1)));
    assert_eq!(
        root.read_file_as(&user, "/opt/update-demo/main", 16)
            .unwrap(),
        b"echo TWO"
    );
    let (_run_account, run_lease) = root.begin_application_run_as(&user, APP).unwrap();
    assert!(matches!(
        root.update_application_as(&user, "/root/new", APP),
        Err(FsError::Vfs(vfs::Error::Busy))
    ));
    assert!(matches!(
        root.rollback_application_as(&user, APP),
        Err(FsError::Vfs(vfs::Error::Busy))
    ));
    assert_eq!(
        root.read_file_as(&user, "/opt/update-demo/main", 16)
            .unwrap(),
        b"echo TWO"
    );
    drop(run_lease);
    assert!(app_one.read_at(0, 8).is_err());
    assert!(cursor_one.read(32).is_err());
    assert!(
        data_one.read_at(0, 4).is_err(),
        "an associated-data FD granted by version 1 survived activation"
    );
    assert!(root
        .read_file_as(&domain_one, "/root/update-data/keep", 16)
        .is_err());
    let domain_two = root.application_account_as(&user, APP).unwrap();
    let data_two = root
        .open_file_as(&domain_two, "/root/update-data/keep", FileMode::READ)
        .unwrap();
    let rolled_back = root.rollback_application_as(&user, APP).unwrap();
    assert_eq!((rolled_back.active, rolled_back.previous), (1, Some(2)));
    assert_eq!(
        root.read_file_as(&user, "/opt/update-demo/main", 16)
            .unwrap(),
        b"echo ONE"
    );
    assert!(
        data_one.read_at(0, 4).is_err(),
        "rollback revived a stale grant"
    );
    assert!(data_two.read_at(0, 4).is_err());
    assert_eq!(admin_data.read_at(0, 4).unwrap(), b"kept");
    let reopened = DataRoot::open(&path).unwrap();
    assert_eq!(
        reopened.application_version_as(&user, APP).unwrap().active,
        1
    );
    let after = reopened.resource_info_as(&user, APP).unwrap().0;
    assert_eq!(after.id, before.id);
    assert_eq!(after.generation, before.generation + 2);
    assert_eq!(
        reopened.application_locations_as(&user, APP).unwrap(),
        locations
    );
    assert_eq!(
        reopened
            .read_file_as(&user, "/var/cache/update-cache/keep", 16)
            .unwrap(),
        b"kept"
    );
}

#[test]
fn rollback_refuses_tampered_retained_archive_before_touching_active_package() {
    let (path, root, user) = setup();
    root.update_application_as(&user, "/root/new", APP).unwrap();
    let id = root.resource_info_as(&user, APP).unwrap().0.id.value();
    let archive_payload = path.join(format!("var/.elara-objects/app-{id}-v1/payload-1"));
    std::fs::write(&archive_payload, b"echo BAD").unwrap();
    assert!(root.rollback_application_as(&user, APP).is_err());
    assert_eq!(root.application_version_as(&user, APP).unwrap().active, 2);
    assert_eq!(
        root.read_file_as(&user, "/opt/update-demo/main", 16)
            .unwrap(),
        b"echo TWO"
    );
    assert_eq!(std::fs::read(&archive_payload).unwrap(), b"echo BAD");
}

#[test]
fn update_interruption_selects_tree_at_joint_catalog_commit() {
    use super::super::application_update::UpdateFault;
    for fault in [
        UpdateFault::AfterIntent,
        UpdateFault::AfterOldStage,
        UpdateFault::AfterNewStage,
        UpdateFault::AfterOldArchiveMember,
        UpdateFault::AfterNewArchiveMember,
        UpdateFault::AfterOldArchiveRename,
        UpdateFault::AfterNewArchiveRename,
        UpdateFault::AfterFirstTreePayload,
        UpdateFault::AfterReady,
        UpdateFault::AfterDetach,
        UpdateFault::AfterApply,
        UpdateFault::AfterCatalog,
        UpdateFault::AfterLedger,
    ] {
        let (path, root, user) = setup();
        let before = root.resource_info_as(&user, APP).unwrap().0;
        let before_file = root
            .load_owner_catalog(&root.existing_owner_store().unwrap().unwrap())
            .unwrap()
            .entries
            .get("/opt/update-demo/main")
            .unwrap();
        let committed = matches!(fault, UpdateFault::AfterCatalog | UpdateFault::AfterLedger);
        let error = root
            .update_application_with_fault(&user, "/root/new", APP, fault)
            .unwrap_err();
        assert!(
            matches!(error, FsError::InvalidOwnershipRecord),
            "{fault:?}: {error:?}"
        );
        assert!(path.join("var/.elara-objects/app-update.pending").is_file());
        drop(root);
        let reopened = DataRoot::open(&path).unwrap();
        for pass in 1..=2 {
            reopened
                .recover_transactions()
                .unwrap_or_else(|error| panic!("{fault:?}, recovery pass {pass}: {error:?}"));
        }
        assert_eq!(
            reopened.application_version_as(&user, APP).unwrap().active,
            if committed { 2 } else { 1 }
        );
        let after = reopened.resource_info_as(&user, APP).unwrap().0;
        assert_eq!(after.id, before.id);
        assert_eq!(after.generation, before.generation + u64::from(committed));
        if !committed {
            let file = reopened
                .load_owner_catalog(&reopened.existing_owner_store().unwrap().unwrap())
                .unwrap()
                .entries
                .get("/opt/update-demo/main")
                .unwrap();
            assert_eq!(
                file, before_file,
                "an aborted version rebuilt the old inode"
            );
        }
        assert_eq!(
            reopened
                .read_file_as(&user, "/opt/update-demo/main", 16)
                .unwrap(),
            if committed { b"echo TWO" } else { b"echo ONE" }
        );
        assert_eq!(
            reopened
                .read_file_as(&user, "/root/update-data/keep", 16)
                .unwrap(),
            b"kept"
        );
        assert!(!path.join("var/.elara-objects/app-update.pending").exists());
        // A successful reopen must retain authorization for every archive it
        // created, not merely restore the currently visible application bytes.
        let updated = reopened
            .update_application_as(&user, "/root/new", APP)
            .unwrap();
        assert_eq!(updated.active, if committed { 3 } else { 2 });
        let report = reopened.remove_resource_as(&user, APP).unwrap();
        assert_eq!(report.deferred, 0, "{fault:?}: retirement did not converge");
        assert_version_store_reaped(&path, before.id.value());
    }
}

#[test]
fn update_recovers_after_each_partial_child_exchange() {
    use super::super::application_update::UpdateFault;
    for fault in [
        UpdateFault::AfterFirstDetachChild,
        UpdateFault::AfterFirstActivateChild,
    ] {
        let path = fixture();
        let root = DataRoot::open(&path).unwrap();
        let user = admin();
        let mode = VirtualMode::new(0o750).unwrap();
        for (name, main, aux) in [
            ("old", b"echo ONE".as_slice(), b"echo OLD AUX".as_slice()),
            ("new", b"echo TWO".as_slice(), b"echo NEW AUX".as_slice()),
        ] {
            let source = format!("/root/{name}");
            root.create_directory_as(&user, &source, CreationOptions::default())
                .unwrap();
            for (file, bytes) in [("main", main), ("sidecar", aux)] {
                root.create_owned_file(&user, &format!("{source}/{file}"), bytes, mode)
                    .unwrap();
            }
        }
        root.install_application_as(&user, "/root/old", APP, LIMITS)
            .unwrap();
        root.upgrade_catalog_as(&user).unwrap();
        let before = root.resource_info_as(&user, APP).unwrap().0;
        let error = root
            .update_application_with_fault(&user, "/root/new", APP, fault)
            .unwrap_err();
        assert!(
            matches!(error, FsError::InvalidOwnershipRecord),
            "{fault:?}: {error:?}"
        );
        assert!(path.join("var/.elara-objects/app-update.pending").is_file());
        drop(root);
        let reopened = DataRoot::open(&path).unwrap();
        for pass in 1..=2 {
            reopened
                .recover_transactions()
                .unwrap_or_else(|error| panic!("{fault:?}, recovery pass {pass}: {error:?}"));
        }
        assert_eq!(reopened.resource_info_as(&user, APP).unwrap().0, before);
        assert_eq!(
            reopened.application_version_as(&user, APP).unwrap().active,
            1
        );
        assert_eq!(
            reopened
                .read_file_as(&user, "/opt/update-demo/main", 16)
                .unwrap(),
            b"echo ONE"
        );
        assert_eq!(
            reopened
                .read_file_as(&user, "/opt/update-demo/sidecar", 16)
                .unwrap(),
            b"echo OLD AUX"
        );
        assert!(!path.join("var/.elara-objects/app-update.pending").exists());
        assert!(!path
            .join(format!(
                "var/.elara-objects/tree-app-{}-{}-new",
                before.id.value(),
                before.generation + 1
            ))
            .exists());
        assert!(!path
            .join(format!(
                "var/.elara-objects/tree-app-{}-{}-old",
                before.id.value(),
                before.generation + 1
            ))
            .exists());
    }
}

#[test]
fn retired_tree_waits_for_old_descriptor_then_retries_on_rollback() {
    let (path, root, user) = setup();
    let before = root.resource_info_as(&user, APP).unwrap().0;
    let old = root
        .open_file_as(&user, "/opt/update-demo/main", FileMode::READ)
        .unwrap();
    let backup = path.join(format!(
        "var/.elara-objects/tree-app-{}-{}-old",
        before.id.value(),
        before.generation + 1
    ));
    let version = root.update_application_as(&user, "/root/new", APP).unwrap();
    assert_eq!(
        version.retirement,
        VersionRetirement::Deferred(std::io::ErrorKind::WouldBlock)
    );
    assert_eq!(old.read_at(0, 8).unwrap(), b"echo ONE");
    assert_eq!(std::fs::read(backup.join("main")).unwrap(), b"echo ONE");
    assert!(backup.join(".elara-dir-owner").is_file());
    let ledger_path = path.join(format!(
        "var/.elara-objects/app-{}.ledger",
        before.id.value()
    ));
    let ledger_bytes = std::fs::read(&ledger_path).unwrap();
    let ledger: serde_json::Value =
        serde_json::from_slice(ledger_bytes.splitn(2, |b| *b == b'\n').nth(1).unwrap()).unwrap();
    assert_eq!(ledger["retired_trees"].as_array().unwrap().len(), 1);
    drop(old);
    let version = root.rollback_application_as(&user, APP).unwrap();
    assert_eq!(version.retirement, VersionRetirement::Complete);
    assert!(!backup.exists());
    let ledger_bytes = std::fs::read(ledger_path).unwrap();
    let ledger: serde_json::Value =
        serde_json::from_slice(ledger_bytes.splitn(2, |b| *b == b'\n').nth(1).unwrap()).unwrap();
    assert!(ledger.get("retired_trees").is_none());
    assert_eq!(
        root.read_file_as(&user, "/opt/update-demo/main", 16)
            .unwrap(),
        b"echo ONE"
    );
}

#[test]
fn retirement_keeps_its_ledger_when_backup_is_gone_but_private_objects_remain() {
    use super::super::ownership::{marker, payload};
    for replace_private_payload in [false, true] {
        let (path, root, user) = setup();
        let before = root.resource_info_as(&user, APP).unwrap().0;
        let info = root
            .load_owner_catalog(&root.existing_owner_store().unwrap().unwrap())
            .unwrap()
            .entries
            .get("/opt/update-demo/main")
            .unwrap();
        let private_payload = path.join(payload(&info));
        let private_marker = path.join(marker(&info));
        let old = root
            .open_file_as(&user, "/opt/update-demo/main", FileMode::READ)
            .unwrap();
        assert!(matches!(
            root.update_application_as(&user, "/root/new", APP)
                .unwrap()
                .retirement,
            VersionRetirement::Deferred(_)
        ));
        let backup = path.join(format!(
            "var/.elara-objects/tree-app-{}-{}-old",
            before.id.value(),
            before.generation + 1
        ));
        assert_eq!(std::fs::read(backup.join("main")).unwrap(), b"echo ONE");
        assert_eq!(std::fs::read(&private_payload).unwrap(), b"echo ONE");
        let marker_bytes = std::fs::read(&private_marker).unwrap();
        drop(old);
        // Model the persistent cut after known public names were removed but
        // before private-object retirement. Do not manufacture catalog entries.
        assert_eq!(std::fs::read_dir(&backup).unwrap().count(), 2);
        std::fs::remove_file(backup.join("main")).unwrap();
        std::fs::remove_file(backup.join(".elara-dir-owner")).unwrap();
        std::fs::remove_dir(&backup).unwrap();
        let saved = path.join("original-private-payload");
        if replace_private_payload {
            std::fs::rename(&private_payload, &saved).unwrap();
            std::fs::write(&private_payload, b"echo ONE").unwrap();
        }
        let ledger_path = path.join(format!(
            "var/.elara-objects/app-{}.ledger",
            before.id.value()
        ));
        let ledger_bytes = std::fs::read(&ledger_path).unwrap();
        for _ in 0..2 {
            assert!(
                root.recover_transactions().is_err(),
                "retirement claimed completion with unconfirmed private objects remaining"
            );
            assert_eq!(std::fs::read(&ledger_path).unwrap(), ledger_bytes);
            assert_eq!(std::fs::read(&private_payload).unwrap(), b"echo ONE");
            assert_eq!(std::fs::read(&private_marker).unwrap(), marker_bytes);
            assert_eq!(root.application_version_as(&user, APP).unwrap().active, 2);
            assert_eq!(
                root.read_file_as(&user, "/opt/update-demo/main", 16)
                    .unwrap(),
                b"echo TWO"
            );
            if replace_private_payload {
                assert_eq!(std::fs::read(&saved).unwrap(), b"echo ONE");
            }
        }
        assert!(root.remove_resource_as(&user, APP).unwrap().deferred > 0);
        assert_eq!(root.resource_info_as(&user, APP).unwrap().0.id, before.id);
        assert_eq!(std::fs::read(&ledger_path).unwrap(), ledger_bytes);
        assert!(path.join("opt/update-demo/.elara-dir-owner").is_file());
    }
}

#[test]
fn recovery_preserves_replaced_backup_marker_before_restoring_children() {
    use super::super::application_update::UpdateFault;
    let (path, root, user) = setup();
    let before = root.resource_info_as(&user, APP).unwrap().0;
    let error = root
        .update_application_with_fault(&user, "/root/new", APP, UpdateFault::AfterDetach)
        .unwrap_err();
    assert!(matches!(error, FsError::InvalidOwnershipRecord));
    let backup = path.join(format!(
        "var/.elara-objects/tree-app-{}-{}-old",
        before.id.value(),
        before.generation + 1
    ));
    let public_marker = backup.join(".elara-dir-owner");
    let saved_marker = path.join("saved-backup-marker");
    let bytes = std::fs::read(&public_marker).unwrap();
    std::fs::rename(&public_marker, &saved_marker).unwrap();
    std::fs::write(&public_marker, &bytes).unwrap();
    let pending = path.join("var/.elara-objects/app-update.pending");
    let intent = std::fs::read(&pending).unwrap();
    for _ in 0..2 {
        assert!(root.recover_transactions().is_err());
        assert_eq!(std::fs::read(&public_marker).unwrap(), bytes);
        assert_eq!(std::fs::read(&saved_marker).unwrap(), bytes);
        assert_eq!(std::fs::read(backup.join("main")).unwrap(), b"echo ONE");
        assert!(!path.join("opt/update-demo/main").exists());
        assert_eq!(std::fs::read(&pending).unwrap(), intent);
    }
}

#[test]
fn recovery_preserves_unknown_backup_child_without_partial_restore() {
    use super::super::application_update::UpdateFault;
    let (path, root, user) = setup();
    let before = root.resource_info_as(&user, APP).unwrap().0;
    let error = root
        .update_application_with_fault(&user, "/root/new", APP, UpdateFault::AfterDetach)
        .unwrap_err();
    assert!(matches!(error, FsError::InvalidOwnershipRecord));
    let backup = path.join(format!(
        "var/.elara-objects/tree-app-{}-{}-old",
        before.id.value(),
        before.generation + 1
    ));
    let unknown = backup.join("unknown");
    std::fs::write(&unknown, b"not owned by this transaction").unwrap();
    let pending = path.join("var/.elara-objects/app-update.pending");
    let intent = std::fs::read(&pending).unwrap();
    for _ in 0..2 {
        assert!(root.recover_transactions().is_err());
        assert_eq!(
            std::fs::read(&unknown).unwrap(),
            b"not owned by this transaction"
        );
        assert_eq!(std::fs::read(backup.join("main")).unwrap(), b"echo ONE");
        assert!(backup.join(".elara-dir-owner").is_file());
        assert!(!path.join("opt/update-demo/main").exists());
        assert_eq!(std::fs::read(&pending).unwrap(), intent);
    }
}

#[test]
fn recovered_update_reports_the_actual_commit_decision() {
    use super::super::application_update::UpdateFault;
    use std::error::Error as _;
    for (fault, committed) in [
        (UpdateFault::RecoverBeforeCatalog, false),
        (UpdateFault::RecoverAfterCatalog, true),
    ] {
        let (path, root, user) = setup();
        let before = root.resource_info_as(&user, APP).unwrap().0;
        let error = root
            .update_application_with_fault(&user, "/root/new", APP, fault)
            .unwrap_err();
        assert!(
            error.source().is_some(),
            "{fault:?}: missing original cause"
        );
        assert_eq!(
            root.application_version_as(&user, APP).unwrap().active,
            if committed { 2 } else { 1 }
        );
        assert_eq!(
            root.resource_info_as(&user, APP).unwrap().0.generation,
            before.generation + u64::from(committed)
        );
        assert_eq!(
            root.read_file_as(&user, "/opt/update-demo/main", 16)
                .unwrap(),
            if committed { b"echo TWO" } else { b"echo ONE" }
        );
        assert!(!path.join("var/.elara-objects/app-update.pending").exists());
        if committed {
            assert!(
                matches!(&error, FsError::ApplicationUpdateCommitted { active: 2, error }
                    if matches!(error.as_ref(), FsError::InvalidOwnershipRecord)),
                "{fault:?}: wrong commit outcome: {error:?}"
            );
            assert!(error.to_string().contains("do not retry"));
        } else {
            assert!(matches!(&error, FsError::ApplicationUpdateRolledBack(_)));
        }
        assert_eq!(
            error.to_string().contains("rolled back"),
            !committed,
            "{fault:?}: receipt contradicts the recovered active tree: {error}"
        );
    }
}

#[test]
fn uninstall_updated_application_retires_registered_versions_and_ledger() {
    let (path, root, user) = setup();
    let id = root.resource_info_as(&user, APP).unwrap().0.id.value();
    root.update_application_as(&user, "/root/new", APP).unwrap();
    let report = root.remove_resource_as(&user, APP).unwrap();
    assert_eq!(report.deferred, 0);
    assert!(root.resource_info_as(&user, APP).is_err());
    for version in [1, 2] {
        assert!(
            !path
                .join(format!("var/.elara-objects/app-{id}-v{version}"))
                .exists(),
            "an archive outlived its resource authorization"
        );
    }
    assert!(!path
        .join(format!("var/.elara-objects/app-{id}.ledger"))
        .exists());
    assert_version_store_reaped(&path, id);
    assert_eq!(
        root.read_file_as(&user, "/root/old/main", 16).unwrap(),
        b"echo ONE"
    );
    assert_eq!(
        root.read_file_as(&user, "/root/new/main", 16).unwrap(),
        b"echo TWO"
    );
}

#[test]
fn uninstall_retains_registration_while_an_old_version_descriptor_is_open() {
    let (path, root, user) = setup();
    let before = root.resource_info_as(&user, APP).unwrap().0;
    let old = root
        .open_file_as(&user, "/opt/update-demo/main", FileMode::READ)
        .unwrap();
    assert!(matches!(
        root.update_application_as(&user, "/root/new", APP)
            .unwrap()
            .retirement,
        VersionRetirement::Deferred(_)
    ));
    let report = root.remove_resource_as(&user, APP).unwrap();
    assert!(
        report.deferred > 0,
        "old-version ownership was discarded before retirement"
    );
    assert_eq!(root.resource_info_as(&user, APP).unwrap().0.id, before.id);
    let backup = path.join(format!(
        "var/.elara-objects/tree-app-{}-{}-old",
        before.id.value(),
        before.generation + 1
    ));
    assert_eq!(std::fs::read(backup.join("main")).unwrap(), b"echo ONE");
    assert!(backup.join(".elara-dir-owner").is_file());
    drop(old);
    let report = root.recover_resources().unwrap();
    assert_eq!(report.deferred, 0);
    assert!(!backup.exists());
    assert!(root.resource_info_as(&user, APP).is_err());
    assert!(!path
        .join(format!(
            "var/.elara-objects/app-{}.ledger",
            before.id.value()
        ))
        .exists());
}

#[test]
fn recovery_never_claims_a_foreign_directory_from_its_retired_prefix() {
    let (path, root, user) = setup();
    let id = root.resource_info_as(&user, APP).unwrap().0.id.value();
    let foreign = path.join("var/.elara-objects/retired-app-900001-v7");
    let unregistered = path.join(format!("var/.elara-objects/retired-app-{id}-v99"));
    std::fs::create_dir(&foreign).unwrap();
    std::fs::create_dir(&unregistered).unwrap();
    for _ in 0..2 {
        root.recover_transactions().unwrap();
        assert!(
            foreign.is_dir(),
            "an unregistered empty directory was guessed to be ours"
        );
        assert!(
            unregistered.is_dir(),
            "a matching ResourceId was mistaken for version authorization"
        );
    }
    assert_eq!(root.remove_resource_as(&user, APP).unwrap().deferred, 0);
    assert!(foreign.is_dir());
    assert!(unregistered.is_dir());
}

#[test]
fn uninstall_preserves_a_same_byte_replaced_archive_payload() {
    let (path, root, user) = setup();
    let id = root.resource_info_as(&user, APP).unwrap().0.id.value();
    root.update_application_as(&user, "/root/new", APP).unwrap();
    let archive = path.join(format!("var/.elara-objects/app-{id}-v1"));
    let payload = archive.join("payload-1");
    let original = path.join("original-archive-payload");
    let bytes = std::fs::read(&payload).unwrap();
    std::fs::rename(&payload, &original).unwrap();
    std::fs::write(&payload, &bytes).unwrap();
    let report = root.remove_resource_as(&user, APP).unwrap();
    assert!(report.deferred > 0);
    assert_eq!(root.resource_info_as(&user, APP).unwrap().0.id.value(), id);
    assert_eq!(std::fs::read(&payload).unwrap(), bytes);
    assert_eq!(std::fs::read(&original).unwrap(), bytes);
    assert!(archive.join("archive.owner").is_file());
}

#[test]
fn version_query_does_not_retire_deferred_archives_or_rewrite_the_ledger() {
    let (path, root, user) = setup();
    let id = root.resource_info_as(&user, APP).unwrap().0.id.value();
    root.update_application_as(&user, "/root/new", APP).unwrap();
    let store = path.join("var/.elara-objects");
    let retired = store.join(format!("app-{id}-v1"));
    let held = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(retired.join("payload-1"))
        .unwrap();
    held.try_lock().unwrap();
    let updated = root.update_application_as(&user, "/root/new", APP).unwrap();
    assert!(matches!(updated.retirement, VersionRetirement::Deferred(_)));
    assert!(retired.is_dir());
    held.unlock().unwrap();
    drop(held);
    let ledger_path = store.join(format!("app-{id}.ledger"));
    let before = std::fs::read(&ledger_path).unwrap();
    let queried = root.application_version_as(&user, APP).unwrap();
    assert_eq!(queried.retirement, VersionRetirement::NotAttempted);
    assert!(
        retired.is_dir(),
        "a version query silently retired an archive"
    );
    assert_eq!(std::fs::read(&ledger_path).unwrap(), before);
    root.recover_transactions().unwrap();
    assert!(
        !retired.exists(),
        "explicit recovery did not retry registered retirement"
    );
    for version in [2, 3] {
        assert!(store.join(format!("app-{id}-v{version}")).is_dir());
    }
}

#[test]
fn repeated_updates_retire_only_unreferenced_registered_archives() {
    let (path, root, user) = setup();
    let before = root.resource_info_as(&user, APP).unwrap().0;
    let store = path.join("var/.elara-objects");
    for active in 2..=4 {
        let result = root.update_application_as(&user, "/root/new", APP).unwrap();
        assert_eq!((result.active, result.previous), (active, Some(active - 1)));
        assert_eq!(result.retirement, VersionRetirement::Complete);
        assert_eq!(root.resource_info_as(&user, APP).unwrap().0.id, before.id);
        for version in 1..=active {
            assert_eq!(
                store
                    .join(format!("app-{}-v{version}", before.id.value()))
                    .is_dir(),
                version + 1 >= active
            );
        }
        assert_eq!(
            root.read_file_as(&user, "/root/update-data/keep", 16)
                .unwrap(),
            b"kept"
        );
    }
    assert_eq!(root.rollback_application_as(&user, APP).unwrap().active, 3);
    assert_eq!(
        root.resource_info_as(&user, APP).unwrap().0.generation,
        before.generation + 4
    );
    assert_eq!(root.remove_resource_as(&user, APP).unwrap().deferred, 0);
    assert_version_store_reaped(&path, before.id.value());
}

#[test]
fn uninstall_preserves_same_byte_replaced_archive_roots_and_witnesses() {
    for member in [
        "archive.owner",
        "manifest",
        "witness-owner",
        "witness-manifest",
        "witness-payload",
    ] {
        let (path, root, user) = setup();
        let id = root.resource_info_as(&user, APP).unwrap().0.id.value();
        root.update_application_as(&user, "/root/new", APP).unwrap();
        let store = path.join("var/.elara-objects");
        let replaced = match member {
            "witness-owner" => store.join(format!("archive-app-{id}-v1-archive.owner")),
            "witness-manifest" => store.join(format!("archive-app-{id}-v1-manifest")),
            "witness-payload" => store.join(format!("archive-app-{id}-v1-payload-1")),
            _ => store.join(format!("app-{id}-v1")).join(member),
        };
        let original = path.join("original-archive-member");
        let replacement = path.join("preserved-replacement");
        let bytes = std::fs::read(&replaced).unwrap();
        std::fs::rename(&replaced, &original).unwrap();
        std::fs::write(&replaced, &bytes).unwrap();
        let report = root.remove_resource_as(&user, APP).unwrap();
        assert!(report.deferred > 0, "{member}: replacement was accepted");
        for _ in 0..2 {
            assert!(root.recover_resources().unwrap().deferred > 0);
            assert_eq!(root.resource_info_as(&user, APP).unwrap().0.id.value(), id);
            assert_eq!(std::fs::read(&replaced).unwrap(), bytes);
            assert_eq!(std::fs::read(&original).unwrap(), bytes);
            assert_eq!(
                std::fs::read(path.join("root/update-data/keep")).unwrap(),
                b"kept"
            );
            assert_eq!(
                std::fs::read(path.join("var/cache/update-cache/keep")).unwrap(),
                b"kept"
            );
            assert!(path.join("opt/update-demo/.elara-dir-owner").is_file());
        }
        // Return the actual witnessed object without deleting the unknown one.
        std::fs::rename(&replaced, &replacement).unwrap();
        std::fs::rename(&original, &replaced).unwrap();
        assert_eq!(root.recover_resources().unwrap().deferred, 0);
        assert!(root.resource_info_as(&user, APP).is_err());
        assert_version_store_reaped(&path, id);
        assert_eq!(std::fs::read(&replacement).unwrap(), bytes);
    }
}

fn assert_degraded_maintenance(status: MaintenanceStatus) {
    assert_eq!(
        status,
        MaintenanceStatus::Observed {
            directory_durability: DirectoryDurability::Unconfirmed(std::io::ErrorKind::Unsupported),
            cleanup: CleanupStatus::Deferred(std::io::ErrorKind::WouldBlock),
        }
    );
}

#[test]
fn application_update_maintenance_aggregates_each_retirement_source() {
    use super::super::application_update::{with_maintenance_degraded, MaintenanceSource};
    let (path, root, user) = setup();
    let id = root.resource_info_as(&user, APP).unwrap().0.id.value();
    root.update_application_as(&user, "/root/new", APP).unwrap();
    for source in [
        MaintenanceSource::TreeCleanup,
        MaintenanceSource::ArchiveRename,
        MaintenanceSource::ArchiveDirectory,
        MaintenanceSource::ArchiveLedger,
    ] {
        let (updated, hits) = with_maintenance_degraded(source, || {
            root.update_application_as(&user, "/root/new", APP)
        });
        let updated = updated.unwrap();
        assert!(hits > 0, "{source:?}: maintenance source was not reached");
        assert_degraded_maintenance(updated.maintenance);
        assert_eq!(updated.retirement, VersionRetirement::Complete);
        assert!(updated.commit_durability.is_some());
        assert_eq!(updated.commit_cleanup, Some(CleanupStatus::Complete));
        assert_eq!(
            root.read_file_as(&user, "/opt/update-demo/main", 16)
                .unwrap(),
            b"echo TWO"
        );
        assert!(!path
            .join(format!(
                "var/.elara-objects/app-{id}-v{}",
                updated.active - 2
            ))
            .exists());
        let queried = root.application_version_as(&user, APP).unwrap();
        assert_eq!(queried.maintenance, MaintenanceStatus::NotAttempted);
        assert_eq!(queried.retirement, VersionRetirement::NotAttempted);
    }
}

#[test]
fn application_update_maintenance_aggregates_each_uninstall_source() {
    use super::super::application_update::{with_maintenance_degraded, MaintenanceSource};
    for source in [
        MaintenanceSource::TreeCleanup,
        MaintenanceSource::ArchiveRename,
        MaintenanceSource::ArchiveDirectory,
        MaintenanceSource::ArchiveLedger,
        MaintenanceSource::UninstallLedger,
        MaintenanceSource::UninstallFile,
        MaintenanceSource::UninstallDirectory,
        MaintenanceSource::UninstallState,
        MaintenanceSource::UninstallCatalog,
    ] {
        let (path, root, user) = setup();
        let id = root.resource_info_as(&user, APP).unwrap().0.id.value();
        let held = root
            .open_file_as(&user, "/opt/update-demo/main", FileMode::READ)
            .unwrap();
        let updated = root.update_application_as(&user, "/root/new", APP).unwrap();
        assert_eq!(
            updated.retirement,
            VersionRetirement::Deferred(std::io::ErrorKind::WouldBlock)
        );
        assert!(matches!(
            updated.maintenance,
            MaintenanceStatus::Observed {
                cleanup: CleanupStatus::Deferred(std::io::ErrorKind::WouldBlock),
                ..
            }
        ));
        drop(held);
        let (report, hits) =
            with_maintenance_degraded(source, || root.remove_resource_as(&user, APP));
        let report = report.unwrap();
        assert!(hits > 0, "{source:?}: maintenance source was not reached");
        assert_degraded_maintenance(report.maintenance);
        assert_eq!(
            (
                report.resources,
                report.files,
                report.directories,
                report.deferred
            ),
            (3, 3, 3, 0)
        );
        assert!(root.resources_as(&user).unwrap().is_empty());
        assert_version_store_reaped(&path, id);
        assert_eq!(
            root.recover_resources().unwrap().maintenance,
            MaintenanceStatus::NotAttempted
        );
    }
}

#[test]
fn application_update_receipt_aggregates_each_commit_chain_step() {
    use super::super::application_update::{with_degraded, Step};
    let (_path, root, user) = setup();
    for step in [
        Step::Pending,
        Step::ArchiveMember,
        Step::ArchiveWitness,
        Step::ArchiveRename,
        Step::Ledger,
        Step::TreeReserve,
        Step::TreeBuild,
        Step::TreeDetach,
        Step::TreeActivate,
        Step::TreeCatalog,
        Step::PendingRemoval,
    ] {
        let (updated, hits) =
            with_degraded(step, || root.update_application_as(&user, "/root/new", APP));
        assert!(updated.is_ok(), "{step:?}: {updated:?}");
        let updated = updated.unwrap();
        assert!(hits > 0, "{step:?}: receipt source was not observed");
        assert_eq!(
            updated.commit_durability,
            Some(DirectoryDurability::Unconfirmed(
                std::io::ErrorKind::Unsupported
            )),
            "{step:?}: durability degradation was dropped"
        );
        assert_eq!(
            updated.commit_cleanup,
            Some(CleanupStatus::Deferred(std::io::ErrorKind::WouldBlock)),
            "{step:?}: cleanup degradation was dropped"
        );
    }
}

#[test]
fn archive_unlink_interruption_requires_physical_proof_before_retirement() {
    use super::super::application_update::{with_unlink_fault, UnlinkPoint};

    for point in [
        UnlinkPoint::Member("payload-1"),
        UnlinkPoint::Witness("payload-1"),
        UnlinkPoint::Member("manifest"),
        UnlinkPoint::Witness("manifest"),
        UnlinkPoint::Member("archive.owner"),
        UnlinkPoint::Witness("archive.owner"),
        UnlinkPoint::Directory,
    ] {
        let (path, root, user) = setup();
        let id = root.resource_info_as(&user, APP).unwrap().0.id.value();
        root.update_application_as(&user, "/root/new", APP).unwrap();
        let store = path.join("var/.elara-objects");
        let retired = store.join(format!("retired-app-{id}-v1"));
        let witness = store.join(format!("archive-app-{id}-v1-payload-1"));
        let payload = store.join(format!("app-{id}-v1/payload-1"));
        let payload_bytes = std::fs::read(&payload).unwrap();

        let (report, hits) = with_unlink_fault(point, || root.remove_resource_as(&user, APP));
        assert!(hits > 0, "{point:?}: unlink cut was not reached");
        let report = report.expect("unlink cut should enter deferred resource recovery");
        assert!(
            matches!(
                report.maintenance,
                MaintenanceStatus::Observed {
                    directory_durability: DirectoryDurability::Unconfirmed(_),
                    cleanup: CleanupStatus::Deferred(_),
                }
            ),
            "{point:?}: partial deletions lost their maintenance evidence: {report:?}"
        );
        assert!(
            report.deferred > 0,
            "{point:?}: torn cleanup was reported complete"
        );
        assert!(root.resource_info_as(&user, APP).is_ok());

        match point {
            UnlinkPoint::Member(name) => {
                assert!(!retired.join(name).exists());
                let witness_path = store.join(format!("archive-app-{id}-v1-{name}"));
                assert!(witness_path.is_file());
                if name != "archive.owner" {
                    std::fs::hard_link(&witness_path, retired.join(name)).unwrap();
                }
            }
            UnlinkPoint::Witness(name) => {
                assert!(!retired.join(name).exists());
                assert!(!store.join(format!("archive-app-{id}-v1-{name}")).exists());
            }
            UnlinkPoint::Directory => {
                assert!(!retired.exists());
                // A same-byte replacement at a valid witness path is still not
                // physical proof after the retired directory is gone.
                std::fs::write(&witness, &payload_bytes).unwrap();
                assert!(root.recover_resources().unwrap().deferred > 0);
                assert!(root.resource_info_as(&user, APP).is_ok());
                std::fs::remove_file(&witness).unwrap();
            }
        }

        if matches!(
            point,
            UnlinkPoint::Member("archive.owner")
                | UnlinkPoint::Witness("manifest" | "archive.owner")
        ) {
            assert!(
                root.recover_resources().unwrap().deferred > 0,
                "{point:?}: recovery guessed after deleting a required root witness"
            );
            assert!(root.resource_info_as(&user, APP).is_ok());
            assert!(retired.is_dir());
            continue;
        }
        assert_eq!(root.recover_resources().unwrap().deferred, 0, "{point:?}");
        assert!(root.resource_info_as(&user, APP).is_err(), "{point:?}");
        assert_version_store_reaped(&path, id);
    }
}

#[test]
fn application_update_crash_child() {
    let Some(path) = std::env::var_os("ELARA_TEST_APPLICATION_UPDATE_ROOT") else {
        return;
    };
    let root = DataRoot::open(std::path::Path::new(&path)).unwrap();
    let committed = std::env::var("ELARA_TEST_APPLICATION_UPDATE_COMMITTED").unwrap() == "1";
    let fault = if committed {
        super::super::application_update::UpdateFault::AfterCatalog
    } else {
        super::super::application_update::UpdateFault::AfterApply
    };
    let error = root
        .update_application_with_fault(&admin(), "/root/new", APP, fault)
        .unwrap_err();
    assert!(matches!(error, FsError::InvalidOwnershipRecord));
    let path = std::path::Path::new(&path);
    let intent = std::fs::read(path.join("var/.elara-objects/app-update.pending")).unwrap();
    assert!(String::from_utf8(intent)
        .unwrap()
        .contains("\"phase\":\"Ready\""));
    assert_eq!(
        std::fs::read(path.join("opt/update-demo/main")).unwrap(),
        b"echo TWO"
    );
    std::process::exit(86);
}

#[test]
fn update_process_exit_recovers_after_reopen() {
    use std::process::{Command, Stdio};
    for committed in [false, true] {
        let (path, root, user) = setup();
        let before = root.resource_info_as(&user, APP).unwrap().0;
        drop(root);
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "filesystem::tests::application_update::application_update_crash_child",
                "--nocapture",
            ])
            .env("ELARA_TEST_APPLICATION_UPDATE_ROOT", &path)
            .env(
                "ELARA_TEST_APPLICATION_UPDATE_COMMITTED",
                if committed { "1" } else { "0" },
            )
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(86));
        let reopened = DataRoot::open(&path).unwrap();
        for _ in 0..2 {
            reopened.recover_transactions().unwrap();
            assert_eq!(
                reopened.application_version_as(&user, APP).unwrap().active,
                if committed { 2 } else { 1 }
            );
            assert_eq!(
                reopened
                    .read_file_as(&user, "/opt/update-demo/main", 16)
                    .unwrap(),
                if committed { b"echo TWO" } else { b"echo ONE" }
            );
            assert_eq!(
                reopened.resource_info_as(&user, APP).unwrap().0.generation,
                before.generation + u64::from(committed)
            );
        }
        assert_eq!(
            reopened
                .read_file_as(&user, "/root/update-data/keep", 16)
                .unwrap(),
            b"kept"
        );
        assert_eq!(reopened.remove_resource_as(&user, APP).unwrap().deferred, 0);
        assert_version_store_reaped(&path, before.id.value());
    }
}
