//! Exercise the canonical reader shared by recovery and commit-time recheck.
use super::*;
use crate::filesystem::{CounterAccuracy, PayloadIo};
use std::{assert, assert_eq, fs, matches};

#[test]
fn accounting_intent_install_canonical_reader_counts_each_recheck_once() {
    let root = DataRoot::open(&crate::test_support::marked_root(
        "accounting-install-intent",
    ))
    .unwrap();
    let guard = root.namespace_guard().unwrap();
    let store = root.ensure_owner_store(&guard).unwrap();
    let intent = Intent::new(
        ResourceId(1),
        "/opt/metered".into(),
        ResourceLimits {
            bytes: 1024,
            objects: 8,
        },
    );
    let bytes = intent.encode().unwrap();
    let path = root.root().join(store_path()).join(PENDING);
    fs::write(&path, &bytes).unwrap();
    for _ in 0..2 {
        let before = root.transaction_io.snapshot();
        assert!(Intent::read(&root, &store).unwrap().as_ref() == Some(&intent));
        let after = root.transaction_io.snapshot();
        assert_eq!(after.bytes_read - before.bytes_read, bytes.len() as u64);
        assert!(after.read_calls > before.read_calls);
        assert_eq!(after.bytes_written, before.bytes_written);
        assert_eq!(after.read_errors, before.read_errors);
        assert_eq!(after.accuracy, CounterAccuracy::Exact);
    }
    let mut noncanonical = bytes;
    noncanonical.push(b' ');
    fs::write(&path, &noncanonical).unwrap();
    let before = root.transaction_io.snapshot();
    assert!(matches!(
        Intent::read(&root, &store),
        Err(FsError::InvalidOwnershipRecord)
    ));
    assert_eq!(
        root.transaction_io.snapshot().bytes_read - before.bytes_read,
        noncanonical.len() as u64
    );
    assert_eq!(fs::read(path).unwrap(), noncanonical);
    assert_eq!(root.host_io.snapshot(), PayloadIo::default());
}
