//! Version-protocol transfers stay separate from intents, namespace and payload IO.
use super::*;
use crate::filesystem::{ApplicationVersionIoScope, CounterAccuracy, PayloadIo};
use std::{assert, assert_eq, format, fs, matches, vec};

const ID: ResourceId = ResourceId(1);
fn admin() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn setup() -> DataRoot {
    let root = DataRoot::open(&crate::test_support::marked_root("accounting-version")).unwrap();
    {
        let guard = root.namespace_guard().unwrap();
        root.ensure_owner_store(&guard).unwrap();
    }
    root
}
fn package() -> Package {
    Package {
        entries: vec![
            Entry {
                suffix: String::new(),
                mode: VirtualMode::new(0o700).unwrap(),
                content: Content::Directory,
            },
            Entry {
                suffix: "/value".into(),
                mode: VirtualMode::new(0o600).unwrap(),
                content: Content::File(b"archive".to_vec()),
            },
            Entry {
                suffix: "/empty".into(),
                mode: VirtualMode::new(0o600).unwrap(),
                content: Content::File(Vec::new()),
            },
        ],
        bytes: 7,
    }
}
fn archive() -> (DataRoot, Package) {
    let root = setup();
    let package = package();
    {
        let guard = root.namespace_guard().unwrap();
        stage_archive(&root, ID, 1, &package, "old", UpdateFault::None, &guard).unwrap();
    }
    (root, package)
}
fn sizes(root: &DataRoot) -> (u64, u64, u64) {
    let base = root.root().join(archive_path(ID, 1));
    (
        fs::metadata(base.join(OWNER)).unwrap().len(),
        fs::metadata(base.join(MANIFEST)).unwrap().len(),
        fs::metadata(base.join("payload-1")).unwrap().len(),
    )
}
fn read_delta(root: &DataRoot, before: PayloadIo, bytes: u64) {
    let after = root.application_version_io.snapshot();
    assert_eq!(after.bytes_read - before.bytes_read, bytes);
    assert!(after.read_calls > before.read_calls);
    assert_eq!(after.bytes_written, before.bytes_written);
    assert_eq!(after.read_errors, before.read_errors);
    assert_eq!(after.write_errors, before.write_errors);
    assert_eq!(after.accuracy, CounterAccuracy::Exact);
}

#[test]
fn accounting_version_ledger_v1_v2_reads_are_exact_and_not_intents() {
    let root = setup();
    for witnessed in [false, true] {
        let mut ledger = default_ledger();
        if witnessed {
            ledger.archive_format = Some(ArchiveFormat::WitnessedV3);
        }
        let bytes = encode_ledger(&ledger).unwrap();
        fs::write(root.root().join(ledger_path(ID)), &bytes).unwrap();
        let before = root.application_version_io.snapshot();
        let transaction = root.transaction_io.snapshot();
        let catalog = root.catalog_io.snapshot();
        let payload = root.host_io.snapshot();
        assert_eq!(read_ledger_readonly(&root, ID).unwrap(), ledger);
        read_delta(&root, before, bytes.len() as u64);
        assert_eq!(root.transaction_io.snapshot(), transaction);
        assert_eq!(root.catalog_io.snapshot(), catalog);
        assert_eq!(root.host_io.snapshot(), payload);
        assert_eq!(fs::read(root.root().join(ledger_path(ID))).unwrap(), bytes);
    }
}

#[test]
fn accounting_version_absent_ledger_and_preopen_rejection_do_not_invent_io() {
    let root = setup();
    let before = root.application_version_io.snapshot();
    assert_eq!(read_ledger_readonly(&root, ID).unwrap(), default_ledger());
    assert!(read_bytes(&root, &ledger_path(ID), MAX_RECORD).is_err());
    fs::create_dir(root.root().join(ledger_path(ID))).unwrap();
    assert!(matches!(
        read_ledger_readonly(&root, ID),
        Err(FsError::InvalidOwnershipRecord)
    ));
    assert!(read_bytes(&root, Path::new("../outside"), MAX_RECORD).is_err());
    assert_eq!(root.application_version_io.snapshot(), before);
}

#[test]
fn accounting_version_invalid_and_oversize_ledger_keep_bounded_transfers() {
    let root = setup();
    let mut noncanonical = encode_ledger(&default_ledger()).unwrap();
    noncanonical.push(b' ');
    for bytes in [
        b"invalid".to_vec(),
        noncanonical,
        vec![b'x'; MAX_RECORD + 7],
    ] {
        fs::write(root.root().join(ledger_path(ID)), &bytes).unwrap();
        let before = root.application_version_io.snapshot();
        assert!(read_ledger_readonly(&root, ID).is_err());
        read_delta(&root, before, bytes.len().min(MAX_RECORD + 1) as u64);
        assert_eq!(fs::read(root.root().join(ledger_path(ID))).unwrap(), bytes);
    }
}

#[test]
fn accounting_version_archive_stage_writes_only_shared_transaction_channel() {
    let root = setup();
    let package = package();
    let guard = root.namespace_guard().unwrap();
    let before = root.transaction_io.snapshot();
    let version = root.application_version_io.snapshot();
    let payload = root.host_io.snapshot();
    stage_archive(&root, ID, 1, &package, "old", UpdateFault::None, &guard).unwrap();
    let (owner, manifest, payload_bytes) = sizes(&root);
    assert_eq!(
        root.transaction_io.snapshot().bytes_written - before.bytes_written,
        owner + manifest + payload_bytes
    );
    assert_eq!(root.application_version_io.snapshot(), version);
    assert_eq!(root.host_io.snapshot(), payload);
    // Publishing names and hard-link witnesses does not copy content again.
    assert_eq!(payload_bytes, 7);
}

#[test]
fn accounting_version_manifest_validation_and_archive_materialization_count_each_read() {
    let (root, expected) = archive();
    let (owner, manifest, payload) = sizes(&root);
    let transaction = root.transaction_io.snapshot();
    let catalog = root.catalog_io.snapshot();
    let host = root.host_io.snapshot();
    let before = root.application_version_io.snapshot();
    parse_manifest(&root, ID, 1).unwrap();
    read_delta(&root, before, owner + 2 * manifest + payload);
    let before = root.application_version_io.snapshot();
    assert!(same_package(
        &read_archive(&root, ID, 1).unwrap(),
        &expected
    ));
    read_delta(&root, before, owner + 2 * manifest + 2 * payload);
    let before = root.application_version_io.snapshot();
    assert!(read_bytes(&root, &archive_path(ID, 1).join("payload-2"), 0)
        .unwrap()
        .is_empty());
    read_delta(&root, before, 0); // Empty-file EOF is still a real read attempt.
    assert_eq!(root.transaction_io.snapshot(), transaction);
    assert_eq!(root.catalog_io.snapshot(), catalog);
    assert_eq!(root.host_io.snapshot(), host);
}

#[test]
fn accounting_version_existing_archive_comparison_and_digest_reads_are_not_free() {
    let (root, package) = archive();
    let (owner, manifest, payload) = sizes(&root);
    let guard = root.namespace_guard().unwrap();
    let before = root.application_version_io.snapshot();
    let transaction = root.transaction_io.snapshot();
    stage_archive(&root, ID, 1, &package, "old", UpdateFault::None, &guard).unwrap();
    read_delta(&root, before, owner + 4 * manifest + 2 * payload);
    assert_eq!(root.transaction_io.snapshot(), transaction);
}

#[test]
fn accounting_version_owner_and_manifest_failures_keep_transferred_bytes() {
    for owner_failure in [true, false] {
        let (root, _) = archive();
        let (owner, _, _) = sizes(&root);
        let name = if owner_failure { OWNER } else { MANIFEST };
        let bytes = if owner_failure {
            vec![b'x'; 137]
        } else {
            b"broken".to_vec()
        };
        fs::write(root.root().join(archive_path(ID, 1)).join(name), &bytes).unwrap();
        let before = root.application_version_io.snapshot();
        assert!(parse_manifest(&root, ID, 1).is_err());
        read_delta(&root, before, if owner_failure { 129 } else { owner + 6 });
        assert_eq!(
            fs::read(root.root().join(archive_path(ID, 1)).join(name)).unwrap(),
            bytes
        );
    }
}

#[test]
fn accounting_version_payload_digest_failure_retains_reads_without_refund() {
    let (root, _) = archive();
    let (owner, manifest, payload) = sizes(&root);
    let path = root.root().join(archive_path(ID, 1)).join("payload-1");
    fs::write(&path, b"changed").unwrap(); // Same inode and length, wrong digest.
    let before = root.application_version_io.snapshot();
    assert!(matches!(
        parse_manifest(&root, ID, 1),
        Err(FsError::InvalidOwnershipRecord)
    ));
    read_delta(&root, before, owner + 2 * manifest + payload);
    assert_eq!(fs::read(path).unwrap(), b"changed");
}

#[test]
fn accounting_version_legacy_v1_v2_archive_reads_keep_their_original_format_gates() {
    for magic in [VERSION_MAGIC_V1, VERSION_MAGIC_V2] {
        let root = setup();
        let package = package();
        let path = root.root().join(archive_path(ID, 1));
        fs::create_dir(&path).unwrap();
        let owner = format!("{}1 1\n", String::from_utf8_lossy(ARCHIVE_MAGIC));
        let bytes = encode(magic, &manifest(ID, 1, &package)).unwrap();
        fs::write(path.join(OWNER), &owner).unwrap();
        fs::write(path.join(MANIFEST), &bytes).unwrap();
        fs::write(path.join("payload-1"), b"archive").unwrap();
        fs::write(path.join("payload-2"), b"").unwrap();
        let before = root.application_version_io.snapshot();
        assert!(same_package(&read_archive(&root, ID, 1).unwrap(), &package));
        read_delta(&root, before, (owner.len() + bytes.len() + 14) as u64);
        let before = root.application_version_io.snapshot();
        assert!(matches!(
            archives::require_witnessed(&root, &archive_path(ID, 1), ID, 1),
            Err(FsError::OwnershipBindingUnconfirmed)
        ));
        read_delta(&root, before, bytes.len() as u64);
    }
}

#[test]
fn accounting_version_detached_owner_witness_stops_before_payload_but_keeps_reads() {
    let (root, _) = archive();
    let (owner, manifest, _) = sizes(&root);
    let witness = root.root().join(archives::witness(ID, 1, OWNER));
    let bytes = fs::read(&witness).unwrap();
    fs::remove_file(&witness).unwrap();
    fs::write(&witness, &bytes).unwrap(); // Equal bytes are not identity evidence.
    let before = root.application_version_io.snapshot();
    assert!(parse_manifest(&root, ID, 1).is_err());
    read_delta(&root, before, owner + 2 * manifest);
    assert_eq!(fs::read(witness).unwrap(), bytes);
    assert_eq!(
        fs::read(root.root().join(archive_path(ID, 1)).join("payload-1")).unwrap(),
        b"archive"
    );
}

#[test]
fn accounting_version_oversize_payload_reads_at_most_declared_length_plus_one() {
    let (root, _) = archive();
    let (owner, manifest, _) = sizes(&root);
    let path = root.root().join(archive_path(ID, 1)).join("payload-1");
    fs::write(&path, b"archive-too-long").unwrap();
    let before = root.application_version_io.snapshot();
    assert!(parse_manifest(&root, ID, 1).is_err());
    read_delta(&root, before, owner + 2 * manifest + 8);
    assert_eq!(fs::read(path).unwrap(), b"archive-too-long");
}

#[test]
fn accounting_version_complete_stage_cleanup_counts_owner_recheck_and_manifest() {
    let (root, _) = archive();
    let (owner, manifest, payload) = sizes(&root);
    root.dir
        .rename(
            archive_path(ID, 1),
            &root.dir,
            version_root().join(stage_name(ID, 1, "old")),
        )
        .unwrap();
    let before = root.application_version_io.snapshot();
    cleanup_stage(&root, ID, 1, "old").unwrap();
    read_delta(&root, before, 2 * owner + 2 * manifest + payload);
    assert!(!root
        .root()
        .join(version_root())
        .join(stage_name(ID, 1, "old"))
        .exists());
}

#[test]
fn accounting_version_partial_stage_cleanup_reads_archive_owner_in_version_channel() {
    let root = setup();
    let package = package();
    let guard = root.namespace_guard().unwrap();
    assert!(stage_archive(
        &root,
        ID,
        1,
        &package,
        "old",
        UpdateFault::AfterOldArchiveMember,
        &guard
    )
    .is_err());
    let path = version_root().join(stage_name(ID, 1, "old"));
    let owner = fs::metadata(root.root().join(&path).join(OWNER))
        .unwrap()
        .len();
    let before = root.application_version_io.snapshot();
    let transaction = root.transaction_io.snapshot();
    cleanup_stage(&root, ID, 1, "old").unwrap();
    read_delta(&root, before, owner);
    assert_eq!(root.transaction_io.snapshot(), transaction);
    assert!(!root.root().join(path).exists());
}

#[test]
fn accounting_version_retired_archive_cleanup_counts_validation_but_not_unlinks() {
    let (root, _) = archive();
    let (owner, manifest, payload) = sizes(&root);
    root.dir
        .rename(archive_path(ID, 1), &root.dir, retired_path(ID, 1))
        .unwrap();
    let before = root.application_version_io.snapshot();
    let transaction = root.transaction_io.snapshot();
    cleanup_retired_archive(&root, ID, 1).unwrap();
    read_delta(&root, before, owner + 3 * manifest + payload);
    assert_eq!(root.transaction_io.snapshot(), transaction);
    assert!(!root.root().join(retired_path(ID, 1)).exists());
    for name in [OWNER, MANIFEST, "payload-1", "payload-2"] {
        assert!(!root.root().join(archives::witness(ID, 1, name)).exists());
    }
}

#[test]
fn accounting_version_family_clone_shares_but_independent_open_resets() {
    let root = setup();
    let bytes = encode_ledger(&default_ledger()).unwrap();
    fs::write(root.root().join(ledger_path(ID)), &bytes).unwrap();
    let clone = root.clone_file_domain().unwrap();
    let other = DataRoot::open(root.root()).unwrap();
    assert_eq!(
        other.application_version_io.snapshot(),
        PayloadIo::default()
    );
    read_ledger_readonly(&clone, ID).unwrap();
    assert_eq!(
        root.application_version_io.snapshot().bytes_read,
        bytes.len() as u64
    );
    assert_eq!(
        root.application_version_io.snapshot(),
        clone.application_version_io.snapshot()
    );
    assert_eq!(
        other.application_version_io.snapshot(),
        PayloadIo::default()
    );
    read_ledger_readonly(&other, ID).unwrap();
    assert_eq!(
        other.application_version_io.snapshot().bytes_read,
        bytes.len() as u64
    );
    assert_eq!(
        root.application_version_io.snapshot(),
        clone.application_version_io.snapshot()
    );
}

#[test]
fn accounting_version_report_includes_own_reads_and_denied_report_does_no_io() {
    let root = setup();
    root.register_resource_as(
        &admin(),
        "/opt/version-meter",
        ResourceKind::Application,
        super::super::ResourceLimits {
            bytes: 4096,
            objects: 16,
        },
    )
    .unwrap();
    let id = root
        .resource_info_as(&admin(), "/opt/version-meter")
        .unwrap()
        .0
        .id;
    let bytes = encode_ledger(&default_ledger()).unwrap();
    fs::write(root.root().join(ledger_path(id)), &bytes).unwrap();
    let before = root.application_version_io.snapshot();
    let report = root.accounting_as(&admin()).unwrap();
    assert_eq!(
        report.application_version_io_scope,
        ApplicationVersionIoScope::ProcessFamilyApplicationVersionSinceOpen
    );
    assert_eq!(
        report.application_version_io,
        root.application_version_io.snapshot()
    );
    assert_eq!(
        report.application_version_io.bytes_read - before.bytes_read,
        bytes.len() as u64
    );
    let next = root.accounting_as(&admin()).unwrap();
    assert_eq!(
        next.application_version_io.bytes_read - report.application_version_io.bytes_read,
        bytes.len() as u64
    );
    let mut denied = admin();
    denied.uid = 1000;
    let before = root.application_version_io.snapshot();
    assert!(matches!(
        root.accounting_as(&denied),
        Err(FsError::OwnershipDenied)
    ));
    assert_eq!(root.application_version_io.snapshot(), before);
}
