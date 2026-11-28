//! Pure format/budget checks, not fixtures that bypass namespace authorization.
use super::*;
use std::{assert, assert_eq, matches, vec};

fn empty_package() -> Package {
    Package {
        entries: vec![Entry {
            suffix: String::new(),
            mode: VirtualMode::new(0o750).unwrap(),
            content: Content::Directory,
        }],
        bytes: 0,
    }
}

#[test]
fn legacy_ready_update_without_tree_restores_its_v1_archive() {
    use crate::filesystem::{CreationOptions, DataRoot, ResourceLimits};
    use crate::users::Account;
    use serde::{Deserialize, Serialize};
    use std::fs;

    #[derive(Deserialize, Serialize)]
    struct LegacyManifestEntry {
        suffix: String,
        mode: VirtualMode,
        bytes: u64,
        payload: Option<String>,
    }
    #[derive(Deserialize, Serialize)]
    struct LegacyManifest {
        resource: u64,
        version: u64,
        bytes: u64,
        objects: u64,
        entries: Vec<LegacyManifestEntry>,
    }
    #[derive(Serialize)]
    struct LegacyLedger {
        active: u64,
        previous: Option<u64>,
        next: u64,
    }
    #[derive(Serialize)]
    struct LegacyIntent {
        phase: Phase,
        resource: u64,
        target: String,
        old: LegacyLedger,
        new: LegacyLedger,
        old_stage: String,
        new_stage: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        old_archive_digest: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        new_archive_digest: Option<String>,
    }

    let path = crate::test_support::marked_root("legacy-app-update");
    let root = DataRoot::open(&path).unwrap();
    let admin = Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    };
    let limits = ResourceLimits {
        bytes: 8192,
        objects: 32,
    };
    for (name, bytes) in [
        ("old", b"echo LEGACY OLD".as_slice()),
        ("new", b"echo CURRENT".as_slice()),
    ] {
        let source = format!("/root/{name}");
        root.create_directory_as(&admin, &source, CreationOptions::default())
            .unwrap();
        root.create_owned_file(
            &admin,
            &format!("{source}/main"),
            bytes,
            VirtualMode::new(0o750).unwrap(),
        )
        .unwrap();
    }
    root.install_application_as(&admin, "/root/old", "/opt/legacy-demo", limits)
        .unwrap();
    root.upgrade_catalog_as(&admin).unwrap();
    root.update_application_as(&admin, "/root/new", "/opt/legacy-demo")
        .unwrap();
    let id = root
        .resource_info_as(&admin, "/opt/legacy-demo")
        .unwrap()
        .0
        .id;
    assert_eq!(
        root.application_version_as(&admin, "/opt/legacy-demo")
            .unwrap()
            .active,
        2
    );

    let store = path.join("var/.elara-objects");
    let old_archive = store.join(archive_name(id, 1));
    let old_manifest_path = old_archive.join(MANIFEST);
    let current_manifest = fs::read(&old_manifest_path).unwrap();
    let legacy_manifest: LegacyManifest =
        serde_json::from_slice(current_manifest.strip_prefix(VERSION_MAGIC).unwrap()).unwrap();
    let mut legacy_manifest_bytes = VERSION_MAGIC_V1.to_vec();
    serde_json::to_writer(&mut legacy_manifest_bytes, &legacy_manifest).unwrap();
    fs::write(&old_manifest_path, &legacy_manifest_bytes).unwrap();
    for entry in fs::read_dir(&store).unwrap() {
        let entry = entry.unwrap();
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(&format!("archive-app-{}-v1-", id.value()))
        {
            fs::remove_file(entry.path()).unwrap();
        }
    }

    let pending = LegacyIntent {
        phase: Phase::Ready,
        resource: id.value(),
        target: "/opt/legacy-demo".into(),
        old: LegacyLedger {
            active: 1,
            previous: None,
            next: 2,
        },
        new: LegacyLedger {
            active: 2,
            previous: Some(1),
            next: 3,
        },
        old_stage: stage_name(id, 1, "old"),
        new_stage: stage_name(id, 2, "new"),
        old_archive_digest: Some(content_digest(&legacy_manifest_bytes)),
        new_archive_digest: Some(content_digest(
            &fs::read(store.join(archive_name(id, 2)).join(MANIFEST)).unwrap(),
        )),
    };
    fs::write(
        store.join(PENDING),
        encode(UPDATE_MAGIC_V1, &pending).unwrap(),
    )
    .unwrap();
    root.recover_transactions().unwrap();
    root.recover_transactions().unwrap();

    assert_eq!(
        root.application_version_as(&admin, "/opt/legacy-demo")
            .unwrap()
            .active,
        1
    );
    assert_eq!(
        root.read_file_as(&admin, "/opt/legacy-demo/main", 64)
            .unwrap(),
        b"echo LEGACY OLD"
    );
    assert!(!store.join(PENDING).exists());
}

#[test]
fn legacy_preparing_update_without_tree_is_idempotent_and_keeps_updates_usable() {
    use crate::filesystem::{CreationOptions, DataRoot, ResourceLimits};
    use crate::users::Account;
    use serde::Serialize;
    use std::fs;

    #[derive(Serialize)]
    struct LegacyLedger {
        active: u64,
        previous: Option<u64>,
        next: u64,
    }
    #[derive(Serialize)]
    struct LegacyIntent {
        phase: Phase,
        resource: u64,
        target: String,
        old: LegacyLedger,
        new: LegacyLedger,
        old_stage: String,
        new_stage: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        old_archive_digest: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        new_archive_digest: Option<String>,
    }

    let path = crate::test_support::marked_root("legacy-app-preparing");
    let root = DataRoot::open(&path).unwrap();
    let admin = Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    };
    let limits = ResourceLimits {
        bytes: 8192,
        objects: 32,
    };
    for (name, bytes) in [
        ("old", b"echo PREPARING OLD".as_slice()),
        ("new", b"echo PREPARING NEW".as_slice()),
    ] {
        let source = format!("/root/{name}");
        root.create_directory_as(&admin, &source, CreationOptions::default())
            .unwrap();
        root.create_owned_file(
            &admin,
            &format!("{source}/main"),
            bytes,
            VirtualMode::new(0o750).unwrap(),
        )
        .unwrap();
    }
    root.install_application_as(&admin, "/root/old", "/opt/legacy-preparing", limits)
        .unwrap();
    root.upgrade_catalog_as(&admin).unwrap();
    let id = root
        .resource_info_as(&admin, "/opt/legacy-preparing")
        .unwrap()
        .0
        .id;
    let store = path.join("var/.elara-objects");
    let interrupted = root.update_application_with_fault(
        &admin,
        "/root/new",
        "/opt/legacy-preparing",
        UpdateFault::AfterNewArchiveMember,
    );
    assert!(matches!(interrupted, Err(FsError::InvalidOwnershipRecord)));
    assert!(store.join(stage_name(id, 2, "new")).is_dir());
    let old_archive_digest =
        content_digest(&fs::read(store.join(archive_name(id, 1)).join(MANIFEST)).unwrap());
    let pending = LegacyIntent {
        phase: Phase::Preparing,
        resource: id.value(),
        target: "/opt/legacy-preparing".into(),
        old: LegacyLedger {
            active: 1,
            previous: None,
            next: 2,
        },
        new: LegacyLedger {
            active: 2,
            previous: Some(1),
            next: 3,
        },
        old_stage: stage_name(id, 1, "old"),
        new_stage: stage_name(id, 2, "new"),
        old_archive_digest: Some(old_archive_digest),
        new_archive_digest: None,
    };
    fs::write(
        store.join(PENDING),
        encode(UPDATE_MAGIC_V1, &pending).unwrap(),
    )
    .unwrap();

    root.recover_transactions().unwrap();
    root.recover_transactions().unwrap();
    assert_eq!(
        root.application_version_as(&admin, "/opt/legacy-preparing")
            .unwrap()
            .active,
        1
    );
    assert_eq!(
        root.read_file_as(&admin, "/opt/legacy-preparing/main", 64)
            .unwrap(),
        b"echo PREPARING OLD"
    );
    assert!(!store.join(PENDING).exists());
    assert!(!store.join(stage_name(id, 2, "new")).exists());
    assert!(!store.join(archive_name(id, 2)).exists());
    assert!(
        !store.join(archive_name(id, 1)).exists(),
        "legacy Preparing recovery left an unregistered old archive"
    );

    assert_eq!(
        root.update_application_as(&admin, "/root/new", "/opt/legacy-preparing")
            .unwrap()
            .active,
        2
    );
    assert_eq!(
        root.rollback_application_as(&admin, "/opt/legacy-preparing")
            .unwrap()
            .active,
        1
    );
    assert_eq!(
        root.read_file_as(&admin, "/opt/legacy-preparing/main", 64)
            .unwrap(),
        b"echo PREPARING OLD"
    );
}

#[test]
fn legacy_version_ledger_round_trips_without_adding_default_fields() {
    let bytes = b"ELARA_APPLICATION_LEDGER_V1\n{\"active\":1,\"previous\":null,\"next\":2}";
    let ledger = decode_ledger(bytes).unwrap();
    assert!(ledger.retired_trees.is_empty());
    assert!(ledger.archive_versions.is_empty());
    assert_eq!(ledger.archive_format, None);
    assert_eq!(encode_ledger(&ledger).unwrap(), bytes);
}

#[test]
fn witnessed_ledger_round_trips_even_after_its_last_archive_is_retired() {
    let mut ledger = default_ledger();
    ledger.active = 2;
    ledger.previous = Some(1);
    ledger.next = 3;
    ledger.archive_format = Some(ArchiveFormat::WitnessedV3);
    for versions in [vec![1, 2], Vec::new()] {
        ledger.archive_versions = versions;
        let bytes = encode_ledger(&ledger).unwrap();
        assert!(bytes.starts_with(LEDGER_MAGIC_V2));
        let decoded = decode_ledger(&bytes).unwrap();
        assert_eq!(decoded, ledger);
        assert_eq!(encode_ledger(&decoded).unwrap(), bytes);
    }
}

#[test]
fn ledger_rejects_invalid_archive_registration_and_magic_mismatch() {
    let mut ledger = default_ledger();
    ledger.active = 2;
    ledger.previous = Some(1);
    ledger.next = 3;
    ledger.archive_format = Some(ArchiveFormat::WitnessedV3);
    for versions in [vec![0], vec![3], vec![1, 1], vec![2, 1], vec![1; 65]] {
        ledger.archive_versions = versions;
        assert!(matches!(
            encode_ledger(&ledger),
            Err(FsError::InvalidOwnershipRecord)
        ));
        let bytes = encode(LEDGER_MAGIC_V2, &ledger).unwrap();
        assert!(matches!(
            decode_ledger(&bytes),
            Err(FsError::InvalidOwnershipRecord)
        ));
    }
    ledger.archive_versions = vec![1, 2];
    let legacy_magic = encode(LEDGER_MAGIC, &ledger).unwrap();
    assert!(matches!(
        decode_ledger(&legacy_magic),
        Err(FsError::InvalidOwnershipRecord)
    ));
    ledger.archive_format = None;
    assert!(validate_ledger(&ledger).is_err());
    ledger.archive_versions.clear();
    let false_v2 = encode(LEDGER_MAGIC_V2, &ledger).unwrap();
    assert!(matches!(
        decode_ledger(&false_v2),
        Err(FsError::InvalidOwnershipRecord)
    ));
}

#[test]
fn rejects_ready_record_overflow_even_when_preparing_record_fits() {
    let old = default_ledger();
    let mut new = old.clone();
    new.active = 2;
    new.previous = Some(1);
    new.next = 3;
    let mut intent = UpdateIntent {
        phase: Phase::Preparing,
        resource: ResourceId(1),
        target: String::new(),
        old,
        new,
        old_stage: stage_name(ResourceId(1), 1, "old"),
        new_stage: stage_name(ResourceId(1), 2, "new"),
        old_archive_digest: None,
        new_archive_digest: None,
        tree: None,
    };
    let overhead = encode(UPDATE_MAGIC, &intent).unwrap().len();
    // Only exercise serialization sizes here; this is not a valid install path.
    intent.target = "x".repeat(MAX_RECORD - overhead);
    assert_eq!(encode(UPDATE_MAGIC, &intent).unwrap().len(), MAX_RECORD);
    assert!(matches!(
        preflight_update_records(&intent, &empty_package(), &empty_package()),
        Err(FsError::OwnershipCapacity)
    ));
}

#[test]
fn decoder_counts_record_magic_in_the_capacity_limit() {
    // A canonical JSON string with a payload below the limit but total bytes
    // above it used to be accepted by decode and rejected by encode.
    let value = "x".repeat(MAX_RECORD - UPDATE_MAGIC.len());
    let mut bytes = UPDATE_MAGIC.to_vec();
    serde_json::to_writer(&mut bytes, &value).unwrap();
    assert!(bytes.len() > MAX_RECORD);
    assert!(matches!(
        decode::<String>(&bytes, UPDATE_MAGIC),
        Err(FsError::OwnershipCapacity)
    ));
}
