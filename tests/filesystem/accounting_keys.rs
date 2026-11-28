//! Secret bytes remain zeroizing; accounting exposes transfer counts only.
use super::*;
use crate::filesystem::{
    vfs::LockMode, CounterAccuracy, FileAccess, FileBehavior, FileCreation, FileMode, PayloadIo,
};
use std::{assert, assert_eq, matches, vec};
fn admin() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn setup(bytes: &[u8], mode: u16) -> DataRoot {
    let root = DataRoot::open(&crate::test_support::marked_root("accounting-key")).unwrap();
    root.create_owned_file(
        &admin(),
        "/root/key",
        bytes,
        VirtualMode::new(mode).unwrap(),
    )
    .unwrap();
    root
}
#[test]
fn accounting_key_success_counts_32_bytes_each_without_protocol_double_charge() {
    let root = setup(&[7; 32], 0o600);
    let before = root.host_io.snapshot();
    let version = root.application_version_io.snapshot();
    let lease = root.lease_io.snapshot();
    for _ in 0..2 {
        assert_eq!(root.image_key_as(&admin(), "/root/key").unwrap().len(), 32);
    }
    let after = root.host_io.snapshot();
    assert_eq!(after.bytes_read - before.bytes_read, 64);
    assert!(after.read_calls > before.read_calls);
    assert_eq!(after.bytes_written, before.bytes_written);
    assert_eq!(after.accuracy, CounterAccuracy::Exact);
    assert_eq!(root.application_version_io.snapshot(), version);
    assert_eq!(root.lease_io.snapshot(), lease);
}
#[test]
fn accounting_key_invalid_length_keeps_actual_bounded_transfers() {
    for length in [0, 31, 33, 200] {
        let root = setup(&vec![7; length], 0o600);
        let before = root.host_io.snapshot();
        assert!(matches!(
            root.image_key_as(&admin(), "/root/key"),
            Err(FsError::Vfs(vfs::Error::Crypto))
        ));
        let after = root.host_io.snapshot();
        assert_eq!(after.bytes_read - before.bytes_read, length.min(33) as u64);
        assert!(after.read_calls > before.read_calls);
        assert_eq!(after.read_errors, before.read_errors);
    }
}
#[test]
fn accounting_key_authorization_class_mode_and_lock_gates_precede_payload_reads() {
    let root = setup(&[7; 32], 0o644);
    let before = root.host_io.snapshot();
    assert!(matches!(
        root.image_key_as(&admin(), "/root/key"),
        Err(FsError::OwnershipDenied)
    ));
    assert!(matches!(
        root.image_key_as(&admin(), "/tmp/key"),
        Err(FsError::OwnershipClassMismatch)
    ));
    let mut user = admin();
    user.uid = 99;
    assert!(matches!(
        root.image_key_as(&user, "/root/key"),
        Err(FsError::OwnershipDenied)
    ));
    assert_eq!(root.host_io.snapshot(), before);
    let root = setup(&[7; 32], 0o600);
    let file = root
        .open_file_as(
            &admin(),
            "/root/key",
            FileMode::new(
                FileAccess::ReadWrite,
                FileCreation::Existing,
                FileBehavior::Preserve,
            )
            .unwrap(),
        )
        .unwrap();
    file.lock(LockMode::Exclusive).unwrap();
    let before = root.host_io.snapshot();
    assert!(matches!(
        root.image_key_as(&admin(), "/root/key"),
        Err(FsError::Vfs(vfs::Error::LockConflict))
    ));
    assert_eq!(root.host_io.snapshot(), before);
    file.unlock().unwrap();
    assert_eq!(root.image_key_as(&admin(), "/root/key").unwrap().len(), 32);
    assert_eq!(root.host_io.snapshot().bytes_read - before.bytes_read, 32);
}
#[test]
fn accounting_key_family_clone_charges_shared_payload_and_other_open_starts_empty() {
    let root = setup(&[7; 32], 0o600);
    let clone = root.clone_file_domain().unwrap();
    let before = root.host_io.snapshot();
    assert_eq!(clone.image_key_as(&admin(), "/root/key").unwrap().len(), 32);
    assert_eq!(root.host_io.snapshot().bytes_read - before.bytes_read, 32);
    assert_eq!(clone.host_io.snapshot(), root.host_io.snapshot());
    let other = DataRoot::open(root.root()).unwrap();
    assert_eq!(other.host_io.snapshot(), PayloadIo::default());
}
