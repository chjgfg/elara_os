use super::*;
use crate::task_runtime::policy::{Scheduler, StopReason, TaskKey};
use std::{assert, assert_eq, cell::Cell, collections::BTreeMap, matches, rc::Rc, vec, vec::Vec};
struct Ram {
    data: Vec<[u8; PAGE_BYTES]>,
    maps: BTreeMap<(usize, u64), (u64, Permissions)>,
    files: BTreeMap<(u64, u64), [u8; PAGE_BYTES]>,
    active: Option<SpaceId>,
    fail: Rc<Cell<u8>>,
    invalidations: usize,
}
impl Ram {
    fn new(pages: usize) -> Self {
        Self {
            data: vec![[0xa5; PAGE_BYTES]; pages],
            maps: BTreeMap::new(),
            files: BTreeMap::new(),
            active: None,
            fail: Rc::new(Cell::new(0)),
            invalidations: 0,
        }
    }
}
impl Backend for Ram {
    fn is_active(&self, _: SpaceId) -> bool {
        self.fail.get() == 6
    }
    fn prepare_huge(&mut self, _: SpaceId, v: u64) -> Result<(), BackendError> {
        if v.is_multiple_of(0x200000) {
            Ok(())
        } else {
            Err(BackendError::Capacity)
        }
    }
    fn install_huge(&mut self, s: SpaceId, v: u64, p: u64, a: Permissions) {
        for i in 0..512 {
            self.install(s, v + i * PAGE_SIZE, p + i * PAGE_SIZE, a);
        }
    }
    fn create(&mut self, _: SpaceId) -> Result<(), BackendError> {
        if self.fail.get() == 1 {
            Err(BackendError::Capacity)
        } else {
            Ok(())
        }
    }
    fn destroy(&mut self, s: SpaceId) {
        self.maps.retain(|(slot, _), _| *slot != s.slot());
    }
    fn activate(&mut self, s: Option<SpaceId>) {
        self.active = s;
        self.invalidations += 1;
    }
    fn prepare(&mut self, _: SpaceId, _: u64) -> Result<(), BackendError> {
        if self.fail.get() == 2 {
            Err(BackendError::Capacity)
        } else {
            Ok(())
        }
    }
    fn install(&mut self, s: SpaceId, v: u64, p: u64, permissions: Permissions) {
        self.maps.insert((s.slot(), v), (p, permissions));
        self.invalidations += 1;
    }
    fn remove(&mut self, s: SpaceId, v: u64) {
        self.maps.remove(&(s.slot(), v));
        self.invalidations += 1;
    }
    fn read(&self, p: u64, data: &mut [u8; PAGE_BYTES]) {
        data.copy_from_slice(&self.data[(p / PAGE_SIZE) as usize]);
    }
    fn write(&mut self, p: u64, data: &[u8; PAGE_BYTES]) {
        self.data[(p / PAGE_SIZE) as usize].copy_from_slice(data);
    }
    fn load(&mut self, o: u64, p: u64, d: &mut [u8; PAGE_BYTES]) -> Result<(), BackendError> {
        if self.fail.get() == 3 {
            return Err(BackendError::Io);
        }
        *d = *self.files.get(&(o, p)).ok_or(BackendError::Io)?;
        Ok(())
    }
    fn store(&mut self, o: u64, p: u64, d: &[u8; PAGE_BYTES]) -> Result<(), BackendError> {
        if self.fail.get() == 4 || (self.fail.get() == 5 && p == 1) {
            return Err(BackendError::Io);
        }
        self.files.insert((o, p), *d);
        Ok(())
    }
}
type Manager<const F: usize = 16> = MemoryManager<Ram, F, 32, 64, 4>;

#[test]
#[cfg(feature = "memory-host")]
fn same_task_image_replacement_emits_invalid_owner_evidence() {
    use crate::diagnostics::{Cursor, Read, EVENTS};

    let mut scheduler = Scheduler::new();
    let mut memory = manager::<16>();
    let owner = task(&mut scheduler, 10);
    let target = memory.create(owner, limit(1)).unwrap();
    scheduler.stop(owner, StopReason::Exited).unwrap();
    let proof = scheduler.stopped(owner).unwrap();
    let before = EVENTS.status(0).unwrap();

    assert_eq!(
        memory.check_image_replacement(target, &proof),
        Err(VmError::Invalid)
    );
    assert_eq!(memory.replace_image(target, &proof), Err(VmError::Invalid));

    let after = EVENTS.status(0).unwrap();
    let mut observed_preflight = false;
    for sequence in before.latest.saturating_add(1)..=after.latest {
        let Ok(Read::Record { event, .. }) = EVENTS.read(Cursor {
            cpu: 0,
            generation: after.generation,
            sequence,
        }) else {
            continue;
        };
        if event.id == 0xffff_0002
            && event.identity.namespace == owner.namespace()
            && event.identity.slot == owner.slot() as u32
            && event.identity.generation == owner.generation()
            && event.values == [7, 1, owner.slot() as u64, u64::from(owner.generation())]
        {
            observed_preflight = true;
        }
    }
    assert!(
        observed_preflight,
        "missing same-owner preflight failure event"
    );
}

#[path = "advanced_tests.rs"]
mod advanced_tests;

#[test]
fn pressure_fault_reclaims_before_oom_and_preserves_degradation_cost() {
    let mut s = Scheduler::new();
    let mut m = manager::<3>();
    let (_, id) = anon(&mut m, &mut s, 3);
    m.write(id, PAGE_SIZE, b"one").unwrap();
    m.write(id, 2 * PAGE_SIZE, b"two").unwrap();
    let result = m.resolve(id, 3 * PAGE_SIZE, Access::Read).unwrap();
    assert_eq!(result.cost.reclaimed_pages, 1);
    assert!(result.cost.compressed_bytes > 0);
    assert_eq!(result.fault, Fault::Mapped);
    assert_eq!(m.usage(id).unwrap().compressed, 1);
    let mut bytes = [0; 3];
    m.read(id, 2 * PAGE_SIZE, &mut bytes).unwrap();
    assert_eq!(&bytes, b"two");
    m.pin(id, 2 * PAGE_SIZE).unwrap();
    m.pin(id, 3 * PAGE_SIZE).unwrap();
    let error = m.resolve(id, PAGE_SIZE, Access::Read).unwrap_err();
    assert_eq!(error.cost.reclaimed_pages, 0);
    assert!(matches!(error.reclaim, Reclaim::Blocked { pinned: 2, .. }));
    assert_eq!(error.error, VmError::Physical(PageError::Reserved));
}
#[test]
fn compressed_and_pinned_fork_refusals_leave_parent_intact() {
    let mut s = Scheduler::new();
    let mut m = manager::<16>();
    let (_, id) = anon(&mut m, &mut s, 1);
    m.write(id, PAGE_SIZE, b"parent").unwrap();
    m.pin(id, PAGE_SIZE).unwrap();
    let t = task(&mut s, 10);
    let before = m.stats();
    assert_eq!(m.fork(id, t, limit(1)), Err(VmError::Busy));
    assert_eq!(m.stats(), before);
    m.unpin(id, PAGE_SIZE).unwrap();
    m.reclaim_one();
    let before = m.stats();
    assert_eq!(m.fork(id, t, limit(1)), Err(VmError::Busy));
    assert_eq!(m.stats(), before);
}
#[test]
fn recycled_and_foreign_address_space_ids_cannot_change_new_owner() {
    let mut s = Scheduler::new();
    let mut m = manager::<16>();
    let (t, old) = anon(&mut m, &mut s, 1);
    s.stop(t, StopReason::Exited).unwrap();
    m.destroy(s.stopped(t).unwrap()).unwrap();
    s.reap(t).unwrap();
    let (_, new) = anon(&mut m, &mut s, 1);
    assert_eq!(old.slot(), new.slot());
    assert_ne!(old, new);
    assert_eq!(m.activate(Some(old)), Err(VmError::Stale));
    let mut another = manager::<16>();
    let (_, foreign) = anon(&mut another, &mut s, 1);
    assert_eq!(
        m.fault(foreign, PAGE_SIZE, Access::Read),
        Err(VmError::Stale)
    );
    assert_eq!(m.usage(new).unwrap().committed, 1);
}
#[test]
fn read_only_file_cannot_be_upgraded_to_shared_write() {
    let mut s = Scheduler::new();
    let mut m = manager::<16>();
    let t = task(&mut s, 10);
    let id = m.create(t, limit(2)).unwrap();
    let f = m.file_object(10, 1, false).unwrap();
    let source = Source::Object {
        id: f,
        first: 0,
        mode: MapMode::Shared,
    };
    assert_eq!(
        m.map(id, PAGE_SIZE, 1, Permissions::WRITE, source),
        Err(VmError::Permission)
    );
    m.map(id, PAGE_SIZE, 1, Permissions::READ, source).unwrap();
    assert_eq!(
        m.protect(id, PAGE_SIZE, Permissions::WRITE),
        Err(VmError::Permission)
    );
}
#[test]
fn partial_multi_page_sync_reports_completed_pages_and_retries_only_dirty_remainder() {
    let mut s = Scheduler::new();
    let mut ram = Ram::new(16);
    ram.files.insert((8, 0), [0; PAGE_BYTES]);
    ram.files.insert((8, 1), [0; PAGE_BYTES]);
    let mut m: Manager = MemoryManager::new(super::tests::pool::<16>(1), ram);
    let t = task(&mut s, 10);
    let id = m.create(t, limit(2)).unwrap();
    let f = m.file_object(8, 2, true).unwrap();
    m.map(
        id,
        PAGE_SIZE,
        2,
        Permissions::WRITE,
        Source::Object {
            id: f,
            first: 0,
            mode: MapMode::Shared,
        },
    )
    .unwrap();
    m.write(id, PAGE_SIZE, b"a").unwrap();
    m.write(id, 2 * PAGE_SIZE, b"b").unwrap();
    m.backend().fail.set(5);
    assert_eq!(
        m.sync(f),
        Err(SyncError {
            completed_pages: 1,
            error: VmError::Backend(BackendError::Io)
        })
    );
    assert_eq!(m.backend().files[&(8, 0)][0], b'a');
    assert_eq!(m.backend().files[&(8, 1)][0], 0);
    m.backend().fail.set(0);
    assert_eq!(m.sync(f), Ok(1));
    assert_eq!(m.backend().files[&(8, 1)][0], b'b');
}
fn manager<const F: usize>() -> Manager<F> {
    let pool = PhysicalMemory::new(
        0,
        &[MemoryRegion {
            start: 0,
            bytes: F as u64 * PAGE_SIZE,
            kind: MemoryKind::Usable,
        }],
        &[],
        1,
    )
    .unwrap();
    MemoryManager::new(pool, Ram::new(F))
}
fn task(s: &mut Scheduler, priority: u8) -> TaskKey {
    s.spawn(priority, None, None).unwrap()
}
fn limit(pages: usize) -> Limit {
    Limit {
        pages,
        priority: 10,
        killable: true,
        protected: false,
    }
}
fn anon<const F: usize>(m: &mut Manager<F>, s: &mut Scheduler, pages: usize) -> (TaskKey, SpaceId) {
    let t = task(s, 10);
    let id = m.create(t, limit(pages)).unwrap();
    m.map(id, PAGE_SIZE, pages, Permissions::WRITE, Source::Anonymous)
        .unwrap();
    (t, id)
}
#[test]
fn zero_length_reservations_do_not_hide_ram() {
    let p = PhysicalMemory::<2>::new(
        0,
        &[
            MemoryRegion {
                start: 0,
                bytes: 8192,
                kind: MemoryKind::Usable,
            },
            MemoryRegion {
                start: 100,
                bytes: 0,
                kind: MemoryKind::Bad,
            },
        ],
        &[Span {
            start: 100,
            bytes: 0,
        }],
        0,
    )
    .unwrap();
    assert_eq!(p.stats().free, 2);
    assert_eq!(p.stats().bad, 0);
}
#[test]
fn demand_zero_quota_guard_and_permissions_are_effective() {
    let mut s = Scheduler::new();
    let mut m = manager::<16>();
    let (_, id) = anon(&mut m, &mut s, 2);
    assert_eq!(m.usage(id).unwrap().resident, 0);
    assert_eq!(
        m.map(id, 3 * PAGE_SIZE, 1, Permissions::WRITE, Source::Anonymous),
        Err(VmError::Quota)
    );
    let mut data = [1; 32];
    m.read(id, PAGE_SIZE + 31, &mut data).unwrap();
    assert_eq!(data, [0; 32]);
    assert_eq!(m.fault(id, 0, Access::Read), Err(VmError::Missing));
    assert_eq!(
        m.fault(id, PAGE_SIZE, Access::Execute),
        Err(VmError::Permission)
    );
    assert_eq!(
        m.protect(
            id,
            PAGE_SIZE,
            Permissions {
                read: true,
                write: true,
                execute: true
            }
        ),
        Err(VmError::Permission)
    );
    m.protect(id, PAGE_SIZE, Permissions::READ).unwrap();
    assert_eq!(
        m.fault(id, PAGE_SIZE, Access::Write),
        Err(VmError::Permission)
    );
    assert!(!m.backend().maps[&(id.slot(), PAGE_SIZE)].1.write);
}
#[test]
fn map_overlap_overflow_canonical_and_object_bounds_fail_before_charge() {
    let mut s = Scheduler::new();
    let mut m = manager::<16>();
    let (_, id) = anon(&mut m, &mut s, 4);
    for address in [0, 1, u64::MAX, 0x8000_0000_0000] {
        assert_eq!(
            m.map(id, address, 1, Permissions::READ, Source::Anonymous),
            Err(VmError::Invalid)
        );
    }
    assert_eq!(
        m.map(id, PAGE_SIZE, 1, Permissions::READ, Source::Anonymous),
        Err(VmError::Overlap)
    );
    assert_eq!(m.usage(id).unwrap().committed, 4);
    let object = m.shared_object(1).unwrap();
    assert_eq!(
        m.map(
            id,
            8 * PAGE_SIZE,
            2,
            Permissions::READ,
            Source::Object {
                id: object,
                first: 0,
                mode: MapMode::Shared
            }
        ),
        Err(VmError::Invalid)
    );
}
#[test]
fn fork_cow_changes_hardware_permissions_and_copies_actual_bytes() {
    let mut s = Scheduler::new();
    let mut m = manager::<16>();
    let (_, parent) = anon(&mut m, &mut s, 2);
    m.write(parent, PAGE_SIZE, b"parent").unwrap();
    let t = task(&mut s, 10);
    let child = m.fork(parent, t, limit(2)).unwrap();
    let pp = m.backend().maps[&(parent.slot(), PAGE_SIZE)];
    let cp = m.backend().maps[&(child.slot(), PAGE_SIZE)];
    assert_eq!(pp.0, cp.0);
    assert!(!pp.1.write && !cp.1.write);
    assert_eq!(m.pin(child, PAGE_SIZE), Err(VmError::Busy));
    m.write(child, PAGE_SIZE, b"child!").unwrap();
    assert_ne!(
        m.backend().maps[&(parent.slot(), PAGE_SIZE)].0,
        m.backend().maps[&(child.slot(), PAGE_SIZE)].0
    );
    let mut data = [0; 6];
    m.read(parent, PAGE_SIZE, &mut data).unwrap();
    assert_eq!(&data, b"parent");
    m.read(child, PAGE_SIZE, &mut data).unwrap();
    assert_eq!(&data, b"child!");
    assert_eq!(m.stats().physical.resident, 2);
}
#[test]
fn read_only_fork_cannot_escape_cow_by_mprotect() {
    let mut s = Scheduler::new();
    let mut m = manager::<16>();
    let (_, parent) = anon(&mut m, &mut s, 1);
    m.write(parent, PAGE_SIZE, b"original").unwrap();
    m.protect(parent, PAGE_SIZE, Permissions::READ).unwrap();
    let t = task(&mut s, 10);
    let child = m.fork(parent, t, limit(1)).unwrap();
    m.protect(child, PAGE_SIZE, Permissions::WRITE).unwrap();
    m.write(child, PAGE_SIZE, b"modified").unwrap();
    let mut data = [0; 8];
    m.read(parent, PAGE_SIZE, &mut data).unwrap();
    assert_eq!(&data, b"original");
}
#[test]
fn fork_backend_failure_does_not_change_parent_or_leak_child() {
    let mut s = Scheduler::new();
    let mut m = manager::<16>();
    let (_, parent) = anon(&mut m, &mut s, 1);
    m.write(parent, PAGE_SIZE, b"x").unwrap();
    let before = m.stats();
    let pte = m.backend().maps[&(parent.slot(), PAGE_SIZE)];
    m.backend().fail.set(2);
    let t = task(&mut s, 10);
    assert_eq!(
        m.fork(parent, t, limit(1)),
        Err(VmError::Backend(BackendError::Capacity))
    );
    assert_eq!(m.stats(), before);
    assert_eq!(m.backend().maps[&(parent.slot(), PAGE_SIZE)], pte);
}
#[test]
fn shared_aliases_really_share_and_last_object_owner_preserves_bytes() {
    let mut s = Scheduler::new();
    let mut m = manager::<16>();
    let t = task(&mut s, 10);
    let id = m.create(t, limit(3)).unwrap();
    let object = m.shared_object(1).unwrap();
    for address in [PAGE_SIZE, 2 * PAGE_SIZE] {
        m.map(
            id,
            address,
            1,
            Permissions::WRITE,
            Source::Object {
                id: object,
                first: 0,
                mode: MapMode::Shared,
            },
        )
        .unwrap();
    }
    m.write(id, PAGE_SIZE, b"shared").unwrap();
    let mut data = [0; 6];
    m.read(id, 2 * PAGE_SIZE, &mut data).unwrap();
    assert_eq!(&data, b"shared");
    assert_eq!(m.stats().physical.resident, 1);
    assert_eq!(m.close_object(object), Err(VmError::Busy));
    m.unmap(id, PAGE_SIZE).unwrap();
    m.unmap(id, 2 * PAGE_SIZE).unwrap();
    assert_eq!(m.stats().physical.resident, 1);
    assert!(matches!(m.reclaim_one(), Reclaim::Blocked { .. }));
    m.map(
        id,
        3 * PAGE_SIZE,
        1,
        Permissions::WRITE,
        Source::Object {
            id: object,
            first: 0,
            mode: MapMode::Shared,
        },
    )
    .unwrap();
    m.read(id, 3 * PAGE_SIZE, &mut data).unwrap();
    assert_eq!(&data, b"shared");
    m.unmap(id, 3 * PAGE_SIZE).unwrap();
    m.close_object(object).unwrap();
    assert_eq!(m.stats().physical.resident, 0);
    assert_eq!(
        m.map(
            id,
            PAGE_SIZE,
            1,
            Permissions::READ,
            Source::Object {
                id: object,
                first: 0,
                mode: MapMode::Shared
            }
        ),
        Err(VmError::Stale)
    );
}
#[test]
fn compression_releases_frame_invalidates_mapping_and_restores_bytes() {
    let mut s = Scheduler::new();
    let mut m = manager::<16>();
    let (_, id) = anon(&mut m, &mut s, 1);
    m.write(id, PAGE_SIZE, &[7; PAGE_BYTES]).unwrap();
    assert!(matches!(m.reclaim_one(), Reclaim::Compressed { bytes: 34 }));
    assert_eq!(m.stats().physical.resident, 0);
    assert!(!m.backend().maps.contains_key(&(id.slot(), PAGE_SIZE)));
    assert_eq!(m.usage(id).unwrap().compressed, 1);
    assert_eq!(m.fault(id, PAGE_SIZE, Access::Read), Ok(Fault::Restored));
    let mut data = [0; PAGE_BYTES];
    m.read(id, PAGE_SIZE, &mut data).unwrap();
    assert_eq!(data, [7; PAGE_BYTES]);
    assert_eq!(m.stats().compressed_bytes, 0);
}
#[test]
fn pinned_and_incompressible_pages_are_explicitly_unreclaimable() {
    let mut s = Scheduler::new();
    let mut m = manager::<16>();
    let (_, id) = anon(&mut m, &mut s, 1);
    let mut data = [0; PAGE_BYTES];
    for (i, v) in data.iter_mut().enumerate() {
        *v = i as u8;
    }
    m.write(id, PAGE_SIZE, &data).unwrap();
    m.pin(id, PAGE_SIZE).unwrap();
    assert_eq!(m.unmap(id, PAGE_SIZE), Err(VmError::Pinned));
    assert!(matches!(
        m.reclaim_one(),
        Reclaim::Blocked { pinned: 1, .. }
    ));
    m.unpin(id, PAGE_SIZE).unwrap();
    assert!(matches!(
        m.reclaim_one(),
        Reclaim::Blocked {
            incompressible: 1,
            ..
        }
    ));
    assert_eq!(m.stats().physical.resident, 1);
}
#[test]
fn compression_capacity_is_not_reported_as_success() {
    let mut s = Scheduler::new();
    let mut m = manager::<16>();
    let (_, id) = anon(&mut m, &mut s, 5);
    for i in 1..=5 {
        m.fault(id, i * PAGE_SIZE, Access::Read).unwrap();
    }
    for _ in 0..4 {
        assert!(matches!(m.reclaim_one(), Reclaim::Compressed { .. }));
    }
    assert!(matches!(
        m.reclaim_one(),
        Reclaim::Blocked {
            store_full: true,
            ..
        }
    ));
    assert_eq!(m.stats().compressed_pages, 4);
    assert_eq!(m.usage(id).unwrap().committed, 5);
}
#[test]
fn file_cache_dirty_aliases_writeback_and_private_snapshot_are_coherent() {
    let mut s = Scheduler::new();
    let mut ram = Ram::new(16);
    ram.files.insert((7, 0), [3; PAGE_BYTES]);
    let pool = super::tests::pool::<16>(1);
    let mut m: Manager = MemoryManager::new(pool, ram);
    let t = task(&mut s, 10);
    let id = m.create(t, limit(3)).unwrap();
    let file = m.file_object(7, 1, true).unwrap();
    assert_eq!(m.file_object(7, 1, true), Err(VmError::Busy));
    for address in [PAGE_SIZE, 2 * PAGE_SIZE] {
        m.map(
            id,
            address,
            1,
            Permissions::WRITE,
            Source::Object {
                id: file,
                first: 0,
                mode: MapMode::Shared,
            },
        )
        .unwrap();
        m.fault(id, address, Access::Read).unwrap();
    }
    assert!(!m.backend().maps[&(id.slot(), PAGE_SIZE)].1.write);
    m.write(id, PAGE_SIZE, b"dirty").unwrap();
    m.map(
        id,
        3 * PAGE_SIZE,
        1,
        Permissions::WRITE,
        Source::Object {
            id: file,
            first: 0,
            mode: MapMode::Private,
        },
    )
    .unwrap();
    let mut data = [0; 5];
    m.read(id, 3 * PAGE_SIZE, &mut data).unwrap();
    assert_eq!(&data, b"dirty");
    m.write(id, 3 * PAGE_SIZE, b"local").unwrap();
    m.backend().fail.set(4);
    assert_eq!(
        m.sync(file),
        Err(SyncError {
            completed_pages: 0,
            error: VmError::Backend(BackendError::Io)
        })
    );
    assert_eq!(&m.backend().files[&(7, 0)][..5], &[3; 5]);
    m.backend().fail.set(0);
    assert_eq!(m.sync(file), Ok(1));
    assert_eq!(&m.backend().files[&(7, 0)][..5], b"dirty");
    assert!(!m.backend().maps[&(id.slot(), 2 * PAGE_SIZE)].1.write);
    m.write(id, 2 * PAGE_SIZE, b"again").unwrap();
    m.read(id, PAGE_SIZE, &mut data).unwrap();
    assert_eq!(&data, b"again");
    m.read(id, 3 * PAGE_SIZE, &mut data).unwrap();
    assert_eq!(&data, b"local");
    assert_eq!(m.sync(file), Ok(1));
    for address in [PAGE_SIZE, 2 * PAGE_SIZE, 3 * PAGE_SIZE] {
        m.unmap(id, address).unwrap();
    }
    assert_eq!(m.reclaim_one(), Reclaim::Cache { dirty: false });
    assert_eq!(m.stats().physical.resident, 0);
}
#[test]
fn failed_file_load_rolls_back_frame_and_writeback_keeps_dirty_cache() {
    let mut s = Scheduler::new();
    let mut ram = Ram::new(16);
    ram.files.insert((1, 0), [1; PAGE_BYTES]);
    let mut m: Manager = MemoryManager::new(super::tests::pool::<16>(1), ram);
    let t = task(&mut s, 10);
    let id = m.create(t, limit(1)).unwrap();
    let f = m.file_object(1, 1, true).unwrap();
    m.map(
        id,
        PAGE_SIZE,
        1,
        Permissions::WRITE,
        Source::Object {
            id: f,
            first: 0,
            mode: MapMode::Shared,
        },
    )
    .unwrap();
    m.backend().fail.set(3);
    let before = m.stats();
    assert_eq!(
        m.fault(id, PAGE_SIZE, Access::Read),
        Err(VmError::Backend(BackendError::Io))
    );
    assert_eq!(m.stats(), before);
    m.backend().fail.set(0);
    m.write(id, PAGE_SIZE, b"a").unwrap();
    m.unmap(id, PAGE_SIZE).unwrap();
    m.backend().fail.set(4);
    assert_eq!(m.reclaim_one(), Reclaim::WritebackFailed(BackendError::Io));
    assert_eq!(m.stats().cache_pages, 1);
    m.backend().fail.set(0);
    assert_eq!(m.reclaim_one(), Reclaim::Cache { dirty: true });
    assert_eq!(m.backend().files[&(1, 0)][0], b'a');
}
#[test]
fn copyin_out_report_partial_page_boundary_progress() {
    let mut s = Scheduler::new();
    let mut m = manager::<16>();
    let (_, id) = anon(&mut m, &mut s, 1);
    assert_eq!(
        m.write(id, 2 * PAGE_SIZE - 2, b"1234"),
        Err(TransferError {
            completed: 2,
            error: VmError::Missing
        })
    );
    let mut data = [0; 2];
    m.read(id, 2 * PAGE_SIZE - 2, &mut data).unwrap();
    assert_eq!(&data, b"12");
}
#[test]
fn oom_selects_victim_but_never_frees_running_or_active_address_space() {
    let mut s = Scheduler::new();
    let mut m = manager::<3>();
    let victim = task(&mut s, 20);
    let low = m
        .create(
            victim,
            Limit {
                pages: 2,
                priority: 20,
                killable: true,
                protected: false,
            },
        )
        .unwrap();
    m.map(low, PAGE_SIZE, 2, Permissions::WRITE, Source::Anonymous)
        .unwrap();
    m.write(low, PAGE_SIZE, b"a").unwrap();
    m.write(low, 2 * PAGE_SIZE, b"b").unwrap();
    let high = task(&mut s, 1);
    let id = m
        .create(
            high,
            Limit {
                pages: 1,
                priority: 1,
                killable: false,
                protected: false,
            },
        )
        .unwrap();
    m.map(id, PAGE_SIZE, 1, Permissions::WRITE, Source::Anonymous)
        .unwrap();
    assert_eq!(
        m.fault(id, PAGE_SIZE, Access::Read),
        Err(VmError::Evict { victim })
    );
    assert_eq!(m.stats().physical.resident, 2);
    m.activate(Some(low)).unwrap();
    s.stop(victim, StopReason::OutOfMemory).unwrap();
    assert_eq!(m.destroy(s.stopped(victim).unwrap()), Err(VmError::Active));
    m.activate(None).unwrap();
    assert_eq!(m.destroy(s.stopped(victim).unwrap()), Ok(2));
    assert_eq!(m.fault(low, PAGE_SIZE, Access::Read), Err(VmError::Stale));
    m.fault(id, PAGE_SIZE, Access::Read).unwrap();
}
#[test]
fn stopped_task_from_another_scheduler_cannot_release_registered_pages() {
    let mut a = Scheduler::new();
    let mut b = Scheduler::new();
    let mut m = manager::<16>();
    let (_, id) = anon(&mut m, &mut a, 1);
    m.fault(id, PAGE_SIZE, Access::Read).unwrap();
    let t = task(&mut b, 10);
    b.stop(t, StopReason::Exited).unwrap();
    assert_eq!(m.destroy(b.stopped(t).unwrap()), Err(VmError::Stale));
    assert_eq!(m.stats().physical.resident, 1);
}
#[test]
fn kernel_heap_backing_and_task_pages_cannot_overcommit_one_pool() {
    let mut s = Scheduler::new();
    let mut m = manager::<4>();
    let run = m.kernel_allocate(2, 1).unwrap();
    let (_, id) = anon(&mut m, &mut s, 2);
    m.fault(id, PAGE_SIZE, Access::Read).unwrap();
    assert_eq!(
        m.fault(id, 2 * PAGE_SIZE, Access::Read),
        Err(VmError::Physical(PageError::Reserved))
    );
    m.kernel_release(run).unwrap();
    m.fault(id, 2 * PAGE_SIZE, Access::Read).unwrap();
    assert_eq!(m.stats().physical.resident, 2);
}
