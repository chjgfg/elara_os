use crate::filesystem::vfs::{
    block_store::{self, Device, Records, BLOCK},
    shared_store::{Error, Store, ViewKind},
};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::{assert, assert_eq, format, matches, vec};
fn fixture() -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::current_dir()
        .unwrap()
        .join("target/test-data")
        .join(format!(
            "shared-store-{}-{}-{nonce}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
    std::fs::create_dir_all(&p).unwrap();
    p.join("image")
}
fn fresh(p: &PathBuf) -> File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(p)
        .unwrap()
}
fn file(p: &PathBuf) -> File {
    OpenOptions::new().read(true).write(true).open(p).unwrap()
}
fn data(n: u8) -> Records {
    Records::from([((2, 1, 0), vec![n; BLOCK]), ((2, 2, 0), vec![7; BLOCK])])
}
#[test]
fn pool_working_set_shared_reservation_competes_releases_and_rejects_growth() {
    use crate::filesystem::vfs::PoolMemoryBudget;
    let p = fixture();
    let mut initial = Store::format(fresh(&p), 128, 1).unwrap();
    let main = initial.create("main", &data(1)).unwrap();
    drop(initial);
    let denied = PoolMemoryBudget::new(1);
    assert!(matches!(Store::open_with_budget(file(&p),1,denied.clone()), Err(Error::WorkingSet { .. })));
    assert_eq!(denied.usage().reserved_bytes,0);
    let probe = PoolMemoryBudget::new(usize::MAX);
    let s = Store::open_with_budget(file(&p),1,probe.clone()).unwrap();
    let required = probe.usage().reserved_bytes;
    assert!(required > 0);
    assert_eq!(required,s.stats().reserved_working_bytes);
    drop(s);
    assert_eq!(probe.usage().reserved_bytes,0);
    let budget = PoolMemoryBudget::new(required);
    let mut s = Store::open_with_budget(file(&p),1,budget.clone()).unwrap();
    assert!(matches!(Store::open_with_budget(file(&p),1,budget.clone()),Err(Error::WorkingSet { .. })));
    assert_eq!(budget.usage().reserved_bytes,required);
    let before = std::fs::read(&p).unwrap();
    let large:Records = (1..=40).map(|i|((2,i,0),vec![i as u8;BLOCK])).collect();
    assert!(matches!(s.commit(main.id,main.revision,&large),Err(Error::WorkingSet { .. })));
    assert_eq!(s.info(main.id).unwrap().revision,main.revision);
    assert_eq!(s.records(main.id).unwrap(),data(1));
    assert_eq!(std::fs::read(&p).unwrap(),before);
    drop(s);
    assert_eq!(budget.usage().reserved_bytes,0);
    assert!(Store::open_with_budget(file(&p),1,budget.clone()).is_ok());
    assert_eq!(budget.usage().reserved_bytes,0);
}
#[test]
fn pool_working_set_domain_growth_denial_preserves_revision_and_disk() {
    use crate::filesystem::vfs::{domain_store,PoolMemoryBudget};
    let p = fixture();
    let mut s = domain_store::Store::format(fresh(&p),128,1).unwrap();
    let main = s.create("main",&data(1),false).unwrap();
    drop(s);
    let denied=PoolMemoryBudget::new(1);
    assert!(matches!(domain_store::Store::open_with_budget(file(&p),1,denied.clone()),Err(Error::WorkingSet { .. })));
    assert_eq!(denied.usage().reserved_bytes,0);
    let probe=PoolMemoryBudget::new(usize::MAX);
    let s=domain_store::Store::open_with_budget(file(&p),1,probe.clone()).unwrap();
    let required=s.stats().reserved_working_bytes;
    drop(s);
    assert_eq!(probe.usage().reserved_bytes,0);
    let budget=PoolMemoryBudget::new(required);
    let mut s=domain_store::Store::open_with_budget(file(&p),1,budget.clone()).unwrap();
    let before=std::fs::read(&p).unwrap();
    let large:Records=(1..=40).map(|i|((2,i,0),vec![i as u8;BLOCK])).collect();
    assert!(matches!(s.commit(main.id,main.revision,[17;16],&large),Err(Error::WorkingSet { .. })));
    assert_eq!(s.info(main.id).unwrap(),main);
    assert_eq!(s.records(main.id).unwrap(),data(1));
    assert_eq!(std::fs::read(&p).unwrap(),before);
    drop(s);
    assert_eq!(budget.usage().reserved_bytes,0);
}
#[test]
fn shared_snapshot_reopens_with_one_physical_payload_set() {
    let p = fixture();
    let mut s = Store::format(fresh(&p), 128, 1).unwrap();
    let records: Records = (1..=20)
        .map(|i| ((2, i, 0), vec![i as u8; BLOCK]))
        .collect();
    let main = s.create("main", &records).unwrap();
    let before = s.stats();
    let snap = s.snapshot(main.id, main.revision, "frozen").unwrap();
    let after = s.stats();
    assert_eq!(after.unique_blobs, before.unique_blobs);
    assert_eq!(after.unique_bytes, before.unique_bytes);
    assert_eq!(after.referenced_bytes, before.referenced_bytes * 2);
    assert!(
        after.storage.bytes_written - before.storage.bytes_written < 5 * BLOCK as u64,
        "snapshot copied payload: {before:?} {after:?}"
    );
    drop(s);
    let s = Store::open(file(&p), 1).unwrap();
    assert_eq!(s.records(main.id).unwrap(), records);
    assert_eq!(s.records(snap.id).unwrap(), records);
    assert_eq!(s.stats().unique_blobs, 20);
    assert_eq!(s.lookup("frozen").unwrap().kind, ViewKind::Snapshot);
}
#[test]
fn shared_overlay_copy_on_write_merge_and_deletion_survive_reopen() {
    let p = fixture();
    let mut s = Store::format(fresh(&p), 64, 1).unwrap();
    let main = s.create("main", &data(1)).unwrap();
    let snap = s.snapshot(main.id, main.revision, "base").unwrap();
    let overlay = s.overlay(snap.id, "work").unwrap();
    let mut edited = data(9);
    edited.remove(&(2, 2, 0));
    let overlay = s.commit(overlay.id, overlay.revision, &edited).unwrap();
    assert_eq!(s.records(snap.id).unwrap(), data(1));
    assert_eq!(s.stats().unique_blobs, 3);
    let mut target = data(1);
    target.insert((2, 3, 0), vec![6; BLOCK]);
    let main = s.commit(main.id, main.revision, &target).unwrap();
    let main = s
        .merge(overlay.id, overlay.revision, main.id, main.revision)
        .unwrap();
    edited.insert((2, 3, 0), vec![6; BLOCK]);
    assert_eq!(s.records(main.id).unwrap(), edited);
    drop(s);
    let s = Store::open(file(&p), 1).unwrap();
    assert_eq!(s.records(main.id).unwrap(), edited);
    assert_eq!(s.records(snap.id).unwrap(), data(1));
}
#[test]
fn shared_conflicts_and_stale_revisions_publish_nothing() {
    let p = fixture();
    let mut s = Store::format(fresh(&p), 64, 1).unwrap();
    let main = s.create("main", &data(1)).unwrap();
    let snap = s.snapshot(main.id, main.revision, "base").unwrap();
    let overlay = s.overlay(snap.id, "work").unwrap();
    let overlay = s.commit(overlay.id, overlay.revision, &data(8)).unwrap();
    let main = s.commit(main.id, main.revision, &data(9)).unwrap();
    let before = std::fs::read(&p).unwrap();
    assert!(
        matches!(s.merge(overlay.id, overlay.revision, main.id, main.revision), Err(Error::Conflict(keys)) if keys == vec![(2,1,0)])
    );
    assert!(matches!(
        s.commit(main.id, 1, &data(3)),
        Err(Error::Stale { .. })
    ));
    assert_eq!(std::fs::read(&p).unwrap(), before);
    assert_eq!(s.records(main.id).unwrap(), data(9));
}
#[test]
fn shared_frozen_guard_and_overlay_base_pin_are_required() {
    let p = fixture();
    let mut s = Store::format(fresh(&p), 64, 1).unwrap();
    let main = s.create("main", &data(1)).unwrap();
    let snap = s.snapshot(main.id, main.revision, "base").unwrap();
    let overlay = s.overlay(snap.id, "work").unwrap();
    let before = std::fs::read(&p).unwrap();
    assert!(matches!(
        s.commit(snap.id, snap.revision, &data(9)),
        Err(Error::ReadOnly)
    ));
    assert!(matches!(s.remove(snap.id, snap.revision), Err(Error::Busy)));
    assert_eq!(std::fs::read(&p).unwrap(), before);
    s.remove(overlay.id, overlay.revision).unwrap();
    s.remove(snap.id, snap.revision).unwrap();
    s.remove(main.id, main.revision).unwrap();
    assert_eq!(s.stats().unique_blobs, 0);
    let newer = s.create("main", &data(8)).unwrap();
    assert!(newer.id > overlay.id);
    drop(s);
    let s = Store::open(file(&p), 1).unwrap();
    assert_eq!(s.views().len(), 1);
    assert_eq!(s.records(newer.id).unwrap(), data(8));
}
#[test]
fn shared_bounds_and_exhaustion_preserve_all_published_views() {
    let p = fixture();
    let mut s = Store::format(fresh(&p), 12, 1).unwrap();
    let main = s.create("main", &Records::new()).unwrap();
    let before = std::fs::read(&p).unwrap();
    assert!(matches!(
        s.create("../escape", &data(1)),
        Err(Error::Bounds)
    ));
    assert!(matches!(s.create("main", &data(1)), Err(Error::Exists)));
    let too_big: Records = (1..=20)
        .map(|i| ((2, i, 0), vec![i as u8; BLOCK]))
        .collect();
    assert!(matches!(
        s.commit(main.id, 1, &too_big),
        Err(Error::Storage(block_store::Error::NoSpace))
    ));
    assert_eq!(std::fs::read(&p).unwrap(), before);
    drop(s);
    assert!(Store::open(file(&p), 1)
        .unwrap()
        .records(main.id)
        .unwrap()
        .is_empty());
}
struct Fault {
    inner: File,
    call: usize,
    fail: usize,
}
impl Read for Fault {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.inner.read(b)
    }
}
impl Seek for Fault {
    fn seek(&mut self, p: SeekFrom) -> io::Result<u64> {
        self.inner.seek(p)
    }
}
impl Write for Fault {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let fail = self.call == self.fail;
        self.call += 1;
        if fail {
            self.inner.write_all(&b[..b.len() / 2])?;
            return Err(io::Error::other("torn write"));
        }
        self.inner.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
impl Device for Fault {
    fn sync(&mut self) -> io::Result<()> {
        let fail = self.call == self.fail;
        self.call += 1;
        if fail {
            Err(io::Error::other("uncertain sync"))
        } else {
            self.inner.sync_all()
        }
    }
    fn resize(&mut self, n: u64) -> io::Result<()> {
        self.inner.set_len(n)
    }
}
#[test]
fn shared_torn_commit_recovers_whole_catalog_and_all_snapshot_references() {
    let base = fixture();
    let mut s = Store::format(fresh(&base), 64, 1).unwrap();
    let main = s.create("main", &data(1)).unwrap();
    let snap = s.snapshot(main.id, main.revision, "base").unwrap();
    drop(s);
    let image = std::fs::read(&base).unwrap();
    for fail in 0..8 {
        let p = fixture();
        std::fs::write(&p, &image).unwrap();
        let mut s = Store::open(
            Fault {
                inner: file(&p),
                call: 0,
                fail,
            },
            1,
        )
        .unwrap();
        if s.commit(main.id, main.revision, &data(9)).is_err() {
            assert!(matches!(
                s.commit(main.id, main.revision, &data(8)),
                Err(Error::ReadOnly)
            ));
        }
        drop(s);
        let s = Store::open(file(&p), 1).unwrap();
        let actual = s.records(main.id).unwrap();
        assert!(
            actual == data(1) || actual == data(9),
            "failure point {fail}"
        );
        assert_eq!(s.records(snap.id).unwrap(), data(1), "failure point {fail}");
    }
}

#[test]
fn shared_named_format_has_two_complete_initial_roots() {
    let p = fixture();
    let records = data(1);
    let s = Store::format_named(fresh(&p), 64, 1, "main", &records).unwrap();
    assert_eq!(s.views().len(), 1);
    drop(s);
    let original = std::fs::read(&p).unwrap();
    for root in 0..2 {
        let mut bytes = original.clone();
        bytes[root * BLOCK] = b'!';
        std::fs::write(&p, &bytes).unwrap();
        let mut s = Store::open(file(&p), 1).unwrap();
        assert!(matches!(
            s.recovery(),
            block_store::Recovery::RecoveredReadOnly { .. }
        ));
        assert_eq!(s.records(s.lookup("main").unwrap().id).unwrap(), records);
        s.repair().unwrap();
        drop(s);
        assert_eq!(
            Store::open(file(&p), 1).unwrap().recovery(),
            block_store::Recovery::Clean
        );
    }
}
#[test]
fn shared_catalog_rejects_ambiguous_fields_dangling_blobs_and_unknown_records() {
    let p = fixture();
    let s = Store::format_named(fresh(&p), 64, 1, "main", &data(1)).unwrap();
    drop(s);
    let mut disk = block_store::Store::open(file(&p), 1).unwrap();
    let valid = disk.records().unwrap();
    drop(disk);
    for case in 0..4 {
        let mut bad = valid.clone();
        match case {
            0 => {
                let old = bad.get(&(1, 0, 0)).unwrap();
                let mut bytes = b"{\"next_view\":2,".to_vec();
                bytes.extend_from_slice(&old[1..]);
                bad.insert((1, 0, 0), bytes);
            }
            1 => {
                bad.remove(&(2, 1, 0));
            }
            2 => {
                bad.insert((9, 0, 0), vec![1]);
            }
            _ => {
                bad.insert((2, 999, 0), vec![1]);
            }
        }
        let mut disk = block_store::Store::open(file(&p), 1).unwrap();
        disk.commit(&bad).unwrap();
        drop(disk);
        assert!(matches!(Store::open(file(&p), 1), Err(Error::Invalid)));
        let mut disk = block_store::Store::open(file(&p), 1).unwrap();
        disk.commit(&valid).unwrap();
        drop(disk);
    }
}
