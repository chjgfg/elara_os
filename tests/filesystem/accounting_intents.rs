//! Published operation records count actual reads without weakening recovery gates.
use crate::config::ROOTFS_DEFAULTS;
use crate::filesystem::access::AccessFault;
use crate::filesystem::install::InstallFault;
use crate::filesystem::ownership::{store_path, OwnershipFault};
use crate::filesystem::transaction::{self, NamespaceGuard};
use crate::filesystem::{
    CounterAccuracy, CreationOptions, DataRoot, FsError, PayloadIo, ResourceLimits, VirtualMode,
};
use crate::users::Account;
use cap_std::fs::Dir;
use std::{assert, assert_eq, fs, matches, vec};

#[derive(Clone, Copy, Debug)]
enum Kind {
    Owner,
    Access,
    Install,
    Update,
}
const KINDS: [Kind; 4] = [Kind::Owner, Kind::Access, Kind::Install, Kind::Update];
impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Owner => "pending",
            Self::Access => "access.pending",
            Self::Install => "install.pending",
            Self::Update => "app-update.pending",
        }
    }
    fn limit(self) -> usize {
        match self {
            Self::Install => 8192,
            _ => ROOTFS_DEFAULTS.max_transaction_bytes,
        }
    }
    fn recover(
        self,
        root: &DataRoot,
        store: &Dir,
        guard: &NamespaceGuard<'_>,
    ) -> Result<(), FsError> {
        match self {
            Self::Owner => root.recover_owner_intent_locked(store, guard),
            Self::Access => root.recover_access_intent_locked(store, guard),
            Self::Install => root.recover_install_locked(guard),
            Self::Update => root.recover_application_update_locked(guard),
        }
    }
}
fn admin() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn setup() -> DataRoot {
    DataRoot::open(&crate::test_support::marked_root("accounting-intents")).unwrap()
}
fn raw_guard(root: &DataRoot) -> NamespaceGuard<'_> {
    let store = transaction::ensure_store(root).unwrap();
    NamespaceGuard::from_locked(root, transaction::lock_store(&store).unwrap()).unwrap()
}
fn assert_read_delta(root: &DataRoot, before: PayloadIo, bytes: usize) {
    let after = root.transaction_io.snapshot();
    assert_eq!(after.bytes_read - before.bytes_read, bytes as u64);
    assert!(after.read_calls > before.read_calls);
    assert_eq!(after.bytes_written, before.bytes_written);
    assert_eq!(after.write_calls, before.write_calls);
    assert_eq!(after.read_errors, before.read_errors);
    assert_eq!(after.write_errors, before.write_errors);
    assert_eq!(after.accuracy, CounterAccuracy::Exact);
}
fn invalid_record(kind: Kind) {
    let root = setup();
    let guard = raw_guard(&root);
    let store = root.ensure_owner_store(&guard).unwrap();
    let path = root.root().join(store_path()).join(kind.name());
    let bytes = b"invalid-operation-record";
    fs::write(&path, bytes).unwrap();
    let before = root.transaction_io.snapshot();
    assert!(matches!(
        kind.recover(&root, &store, &guard),
        Err(FsError::InvalidOwnershipRecord)
    ));
    assert_read_delta(&root, before, bytes.len());
    assert_eq!(fs::read(path).unwrap(), bytes);
    for value in [
        root.host_io.snapshot(),
        root.block_io.snapshot(),
        root.log_body_io.snapshot(),
        root.log_journal_io.snapshot(),
        root.log_metadata_io.snapshot(),
    ] {
        assert_eq!(value, PayloadIo::default());
    }
}
#[test]
fn accounting_intent_owner_recovery_counts_rejected_record() {
    invalid_record(Kind::Owner);
}
#[test]
fn accounting_intent_access_recovery_counts_rejected_record() {
    invalid_record(Kind::Access);
}
#[test]
fn accounting_intent_install_recovery_counts_rejected_record() {
    invalid_record(Kind::Install);
}
#[test]
fn accounting_intent_update_recovery_counts_rejected_record() {
    invalid_record(Kind::Update);
}

#[test]
fn accounting_intent_actor_probe_counts_rejected_record() {
    let root = setup();
    let guard = raw_guard(&root);
    root.ensure_owner_store(&guard).unwrap();
    let bytes = b"invalid-actor-probe";
    fs::write(root.root().join(store_path()).join("pending"), bytes).unwrap();
    let before = root.transaction_io.snapshot();
    assert!(matches!(
        root.ownership_requires_actor("/tmp/unregistered"),
        Err(FsError::InvalidOwnershipRecord)
    ));
    assert_read_delta(&root, before, bytes.len());
}

#[test]
fn accounting_intent_oversize_keeps_exact_limit_plus_one_without_read_error() {
    for kind in KINDS {
        let root = setup();
        let guard = raw_guard(&root);
        let store = root.ensure_owner_store(&guard).unwrap();
        let path = root.root().join(store_path()).join(kind.name());
        let bytes = vec![b'x'; kind.limit() + 17];
        fs::write(&path, &bytes).unwrap();
        let before = root.transaction_io.snapshot();
        assert!(
            matches!(
                kind.recover(&root, &store, &guard),
                Err(FsError::OwnershipCapacity)
            ),
            "{kind:?}"
        );
        assert_read_delta(&root, before, kind.limit() + 1);
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
}

#[test]
fn accounting_intent_missing_and_wrong_type_have_no_content_io() {
    for kind in KINDS {
        let root = setup();
        let guard = raw_guard(&root);
        let store = root.ensure_owner_store(&guard).unwrap();
        let before = root.transaction_io.snapshot();
        kind.recover(&root, &store, &guard).unwrap();
        assert_eq!(root.transaction_io.snapshot(), before);
        fs::create_dir(root.root().join(store_path()).join(kind.name())).unwrap();
        assert!(kind.recover(&root, &store, &guard).is_err());
        assert_eq!(root.transaction_io.snapshot(), before);
    }
}

#[test]
fn accounting_intent_owner_probe_is_exact_then_recovery_is_idempotent() {
    let root = setup();
    assert!(root
        .create_owned_file_with_fault(
            &admin(),
            "/tmp/metered",
            b"kept",
            VirtualMode::new(0o600).unwrap(),
            OwnershipFault::AfterStorage
        )
        .is_err());
    let path = root.root().join(store_path()).join("pending");
    let bytes = fs::read(&path).unwrap();
    let before = root.transaction_io.snapshot();
    assert!(root.ownership_requires_actor("/tmp/metered").unwrap());
    assert_read_delta(&root, before, bytes.len());
    root.recover_transactions().unwrap();
    assert!(!path.exists());
    assert_eq!(fs::read(root.root().join("tmp/metered")).unwrap(), b"kept");
    root.recover_transactions().unwrap();
    assert_eq!(fs::read(root.root().join("tmp/metered")).unwrap(), b"kept");
}

#[test]
fn accounting_intent_access_noncanonical_read_is_retained_then_restored_recovery_succeeds() {
    let mut root = setup();
    root.access_fault = AccessFault::AfterNamespace;
    assert!(root
        .create_directory_as(&admin(), "/tmp/metered-dir", CreationOptions::default())
        .is_err());
    root.access_fault = AccessFault::None;
    let path = root.root().join(store_path()).join("access.pending");
    let canonical = fs::read(&path).unwrap();
    let mut bytes = canonical.clone();
    bytes.push(b' ');
    fs::write(&path, &bytes).unwrap();
    {
        let guard = raw_guard(&root);
        let store = root.existing_owner_store().unwrap().unwrap();
        let before = root.transaction_io.snapshot();
        assert!(matches!(
            root.recover_access_intent_locked(&store, &guard),
            Err(FsError::InvalidOwnershipRecord)
        ));
        assert_read_delta(&root, before, bytes.len());
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
    fs::write(&path, canonical).unwrap();
    root.recover_transactions().unwrap();
    assert!(!path.exists());
    assert!(root
        .directory_info_as(&admin(), "/tmp/metered-dir")
        .unwrap()
        .is_some());
}

#[test]
fn accounting_intent_install_after_intent_counts_exact_recovery_read() {
    let root = setup();
    root.create_directory_as(&admin(), "/root/package", CreationOptions::default())
        .unwrap();
    assert!(root
        .install_application_with_fault(
            &admin(),
            "/root/package",
            "/opt/metered",
            ResourceLimits {
                bytes: 1024,
                objects: 8
            },
            InstallFault::AfterIntent
        )
        .is_err());
    let path = root.root().join(store_path()).join("install.pending");
    let bytes = fs::read(&path).unwrap();
    let guard = raw_guard(&root);
    let before = root.transaction_io.snapshot();
    root.recover_install_locked(&guard).unwrap();
    assert_read_delta(&root, before, bytes.len());
    assert!(!path.exists());
    assert!(!root.root().join("opt/metered").exists());
    let before = root.transaction_io.snapshot();
    root.recover_install_locked(&guard).unwrap();
    assert_eq!(root.transaction_io.snapshot(), before);
}

#[test]
fn accounting_intent_family_shares_but_new_open_has_independent_recovery_reads() {
    let root = setup();
    let clone = root.clone_file_domain().unwrap();
    let other = DataRoot::open(root.root()).unwrap();
    assert_eq!(other.transaction_io.snapshot(), PayloadIo::default());
    let guard = raw_guard(&root);
    let store = root.ensure_owner_store(&guard).unwrap();
    let bytes = b"bad-family-intent";
    fs::write(root.root().join(store_path()).join("pending"), bytes).unwrap();
    let before = root.transaction_io.snapshot();
    assert!(clone.ownership_requires_actor("/tmp/unregistered").is_err());
    assert_read_delta(&root, before, bytes.len());
    assert_eq!(
        clone.transaction_io.snapshot(),
        root.transaction_io.snapshot()
    );
    assert_eq!(other.transaction_io.snapshot(), PayloadIo::default());
    assert!(other.ownership_requires_actor("/tmp/unregistered").is_err());
    assert_eq!(
        other.transaction_io.snapshot().bytes_read,
        bytes.len() as u64
    );
    assert_eq!(other.transaction_io.snapshot().bytes_written, 0);
    assert_eq!(store.read("pending").unwrap(), bytes);
}

#[test]
fn accounting_intent_permission_rejection_has_no_transaction_io() {
    let root = setup();
    let guard = raw_guard(&root);
    root.ensure_owner_store(&guard).unwrap();
    fs::write(
        root.root().join(store_path()).join("install.pending"),
        b"invalid",
    )
    .unwrap();
    let mut guest = admin();
    guest.uid = 1000;
    let before = root.transaction_io.snapshot();
    assert!(matches!(
        root.accounting_as(&guest),
        Err(FsError::OwnershipDenied)
    ));
    assert!(matches!(
        root.install_application_as(
            &guest,
            "/root/p",
            "/opt/p",
            ResourceLimits {
                bytes: 1024,
                objects: 8
            }
        ),
        Err(FsError::OwnershipDenied)
    ));
    assert_eq!(root.transaction_io.snapshot(), before);
}
