use super::*;
use std::{assert_ne, cell::RefCell};
#[derive(Clone)]
struct Disk {
    data: Rc<RefCell<Vec<[u8; 512]>>>,
    failure: Rc<Cell<u8>>,
}
impl Disk {
    fn new() -> Self {
        Self {
            data: Rc::new(RefCell::new(vec![[0; 512]; 256])),
            failure: Rc::new(Cell::new(0)),
        }
    }
}
impl SectorDevice for Disk {
    fn sectors(&self) -> u64 {
        256
    }
    fn read_sector(&mut self, n: u64, d: &mut [u8; 512]) -> Result<(), BackendError> {
        if self.failure.get() == 2 {
            return Err(BackendError::Io);
        }
        *d = self.data.borrow()[n as usize];
        Ok(())
    }
    fn write_sector(&mut self, n: u64, d: &[u8; 512]) -> Result<(), BackendError> {
        if self.failure.get() == 1 {
            return Err(BackendError::Io);
        }
        self.data.borrow_mut()[n as usize] = *d;
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BackendError> {
        if self.failure.get() == 3 {
            Err(BackendError::Io)
        } else if self.failure.get() == 4 {
            Err(BackendError::Unsupported)
        } else {
            Ok(())
        }
    }
}
fn topology(pages: usize) -> Topology {
    let mut t = Topology::empty();
    let a = t.node(0).unwrap();
    let b = t.node(1).unwrap();
    t.add_memory(Affinity {
        start: 0,
        bytes: pages as u64 / 2 * PAGE_SIZE,
        node: a,
        hotpluggable: false,
    })
    .unwrap();
    t.add_memory(Affinity {
        start: pages as u64 / 2 * PAGE_SIZE,
        bytes: pages as u64 / 2 * PAGE_SIZE,
        node: b,
        hotpluggable: false,
    })
    .unwrap();
    t.set_distance(a, b, 31).unwrap();
    t
}
fn dual<const N: usize>() -> PhysicalMemory<N> {
    let mut p = super::super::tests::pool::<N>(0);
    p.configure_topology(topology(N)).unwrap();
    p
}
#[test]
fn numa_bind_prefer_distance_and_interleave_have_explicit_costs() {
    let mut p = dual::<4>();
    let a = p.allocate_on(false, Placement::Bind(0), 0).unwrap();
    let b = p.allocate_on(false, Placement::Bind(0), 0).unwrap();
    assert_eq!(
        p.allocate_on(false, Placement::Bind(0), 0).unwrap_err(),
        PageError::NodeExhausted { node: 0 }
    );
    let c = p.allocate_on(false, Placement::Prefer(0), 0).unwrap();
    assert_eq!(
        c.cost,
        PlacementCost::Remote {
            preferred: 0,
            actual: 1,
            distance: 31
        }
    );
    p.release(a.value).unwrap();
    p.release(b.value).unwrap();
    p.release(c.value).unwrap();
    for cursor in 0..4 {
        let a = p
            .allocate_on(false, Placement::Interleave(3), cursor)
            .unwrap();
        assert_eq!(p.node_of(&a.value), Ok((cursor % 2) as u8));
        p.release(a.value).unwrap();
    }
    assert_eq!(
        p.allocate_on(false, Placement::Interleave(0), 0)
            .unwrap_err(),
        PageError::Invalid
    );
}
#[test]
fn hotplug_sparse_identity_reserved_ranges_and_foreign_offline_proofs_are_checked() {
    let mut p = PhysicalMemory::<8>::new(
        0,
        &[MemoryRegion {
            start: 0,
            bytes: 4 * PAGE_SIZE,
            kind: MemoryKind::Usable,
        }],
        &[Span {
            start: 0,
            bytes: PAGE_SIZE,
        }],
        0,
    )
    .unwrap();
    assert_eq!(
        p.add_region(
            Span {
                start: 0,
                bytes: PAGE_SIZE
            },
            0
        ),
        Err(PageError::Invalid)
    );
    p.add_region(
        Span {
            start: 1 << 32,
            bytes: 2 * PAGE_SIZE,
        },
        0,
    )
    .unwrap();
    let r = p
        .begin_offline(Span {
            start: 1 << 32,
            bytes: 2 * PAGE_SIZE,
        })
        .unwrap();
    assert_eq!(p.stats().draining, 2);
    p.finish_offline(&r).unwrap();
    assert_eq!(p.stats().offline, 2);
    let mut foreign = super::super::tests::pool::<8>(0);
    let (error, r) = foreign.online(r).unwrap_err();
    assert_eq!(error, PageError::Stale);
    p.online(r).unwrap();
    assert_eq!(p.stats().offline, 0);
    assert_eq!(p.stats().free, 5);
}
#[test]
fn draining_pages_stop_allocation_and_pins_block_offline_without_losing_progress() {
    let mut p = dual::<8>();
    let a = p.allocate_on(false, Placement::Bind(1), 0).unwrap().value;
    let pin = p.pin(&a).unwrap();
    p.release(a).unwrap();
    let r = p
        .begin_offline(Span {
            start: 4 * PAGE_SIZE,
            bytes: 4 * PAGE_SIZE,
        })
        .unwrap();
    assert_eq!(
        p.allocate_on(false, Placement::Bind(1), 0).unwrap_err(),
        PageError::NodeExhausted { node: 1 }
    );
    assert_eq!(p.finish_offline(&r), Err(PageError::Busy));
    p.unpin(pin).unwrap();
    p.finish_offline(&r).unwrap();
    assert_eq!(p.stats().offline, 4);
    p.online(r).unwrap();
    assert_eq!(p.stats().free, 8);
}
#[test]
fn numa_migration_moves_all_shared_aliases_and_drains_the_original_node() {
    let mut m: Manager<16> = MemoryManager::new(dual::<16>(), Ram::new(16));
    let mut s = Scheduler::new();
    let (_, a) = anon(&mut m, &mut s, 1);
    let (_, b) = anon(&mut m, &mut s, 1);
    m.unmap(a, PAGE_SIZE).unwrap();
    m.unmap(b, PAGE_SIZE).unwrap();
    let o = m.shared_object(1).unwrap();
    for id in [a, b] {
        m.set_placement(id, Placement::Bind(1)).unwrap();
        m.map(
            id,
            PAGE_SIZE,
            1,
            Permissions::WRITE,
            Source::Object {
                id: o,
                first: 0,
                mode: MapMode::Shared,
            },
        )
        .unwrap();
    }
    m.write(a, PAGE_SIZE, b"shared").unwrap();
    m.fault(b, PAGE_SIZE, Access::Read).unwrap();
    let before = m.physical_address(a, PAGE_SIZE).unwrap();
    assert!(before >= 8 * PAGE_SIZE);
    let r = m
        .begin_offline(Span {
            start: 8 * PAGE_SIZE,
            bytes: 8 * PAGE_SIZE,
        })
        .unwrap();
    assert_eq!(m.drain_one(&r, 0), Ok(true));
    assert_eq!(m.drain_one(&r, 0), Ok(false));
    let after = m.physical_address(a, PAGE_SIZE).unwrap();
    assert!(after < 8 * PAGE_SIZE);
    assert_ne!(after, before);
    assert_eq!(m.physical_address(b, PAGE_SIZE), Ok(after));
    let mut data = [0; 6];
    m.read(b, PAGE_SIZE, &mut data).unwrap();
    assert_eq!(&data, b"shared");
    assert_eq!(m.stats().physical.resident, 1);
    assert_eq!(m.stats().physical.offline, 8);
    m.online(r).unwrap();
}
#[test]
fn pinned_migration_and_remote_cpu_active_destroy_are_refused() {
    let mut m: Manager<16> = MemoryManager::new(dual::<16>(), Ram::new(16));
    let mut s = Scheduler::new();
    let (t, id) = anon(&mut m, &mut s, 1);
    m.write(id, PAGE_SIZE, b"x").unwrap();
    m.pin(id, PAGE_SIZE).unwrap();
    let before = m.stats();
    assert_eq!(m.migrate(id, PAGE_SIZE, 1), Err(VmError::Pinned));
    assert_eq!(m.stats(), before);
    m.unpin(id, PAGE_SIZE).unwrap();
    s.stop(t, StopReason::Exited).unwrap();
    m.backend().fail.set(6);
    assert_eq!(m.destroy(s.stopped(t).unwrap()), Err(VmError::Active));
    assert_eq!(m.usage(id).unwrap().resident, 1);
    m.backend().fail.set(0);
    assert_eq!(m.destroy(s.stopped(t).unwrap()), Ok(1));
}
#[test]
fn huge_pages_charge_512_frames_and_survive_subregion_demotion() {
    let mut m: MemoryManager<_, 1024, 8, 1024, 2> =
        MemoryManager::new(super::super::tests::pool(0), Ram::new(1024));
    let mut s = Scheduler::new();
    let t = task(&mut s, 10);
    let id = m.create(t, limit(512)).unwrap();
    m.map(id, 0x200000, 512, Permissions::WRITE, Source::Anonymous)
        .unwrap();
    m.populate_huge(id, 0x200000).unwrap();
    assert_eq!(m.usage(id).unwrap().resident, 512);
    assert_eq!(m.stats().physical.resident, 512);
    let first = m.physical_address(id, 0x200000).unwrap();
    assert!(first.is_multiple_of(0x200000));
    assert_eq!(
        m.physical_address(id, 0x3ff000),
        Ok(first + 511 * PAGE_SIZE)
    );
    m.write(id, 0x201000, b"kept").unwrap();
    m.split_region(id, 0x201000).unwrap();
    m.split_region(id, 0x202000).unwrap();
    m.protect(id, 0x201000, Permissions::READ).unwrap();
    assert_eq!(
        m.fault(id, 0x201000, Access::Write),
        Err(VmError::Permission)
    );
    let mut d = [0; 4];
    m.read(id, 0x201000, &mut d).unwrap();
    assert_eq!(&d, b"kept");
    for address in [0x200000, 0x201000, 0x202000] {
        m.unmap(id, address).unwrap();
    }
    assert_eq!(m.stats().physical.resident, 0);
}
fn swapping<const N: usize>(disk: Disk) -> MemoryManager<Swapping<Ram, Disk, 8>, N, 16, 32, 2> {
    MemoryManager::new(
        super::super::tests::pool(0),
        Swapping::new(Ram::new(N), SwapStore::new(disk, 16).unwrap()),
    )
}
fn mapped<B: Backend, const N: usize>(
    m: &mut MemoryManager<B, N, 16, 32, 2>,
    s: &mut Scheduler,
) -> SpaceId {
    let t = task(s, 10);
    let id = m.create(t, limit(8)).unwrap();
    m.map(id, PAGE_SIZE, 8, Permissions::WRITE, Source::Anonymous)
        .unwrap();
    id
}
fn noise() -> [u8; PAGE_BYTES] {
    core::array::from_fn(|i| (i % 251) as u8)
}
#[test]
fn disk_swap_restores_real_bytes_and_keeps_physical_and_slot_ownership_balanced() {
    let disk = Disk::new();
    let mut m = swapping::<4>(disk);
    let mut s = Scheduler::new();
    let id = mapped(&mut m, &mut s);
    m.write(id, PAGE_SIZE, &noise()).unwrap();
    assert!(matches!(
        m.swap_one(),
        Reclaim::Swapped {
            written_bytes: 5120,
            flushes: 3
        }
    ));
    assert_eq!(m.usage(id).unwrap().swapped, 1);
    assert_eq!(m.stats().physical.resident, 0);
    assert_eq!(m.backend().swap_stats().live, 1);
    let mut data = [0; PAGE_BYTES];
    m.read(id, PAGE_SIZE, &mut data).unwrap();
    assert_eq!(data, noise());
    assert_eq!(m.usage(id).unwrap().swapped, 0);
    assert_eq!(m.backend().swap_stats().live, 0);
    assert_eq!(m.stats().physical.resident, 1);
}
#[test]
fn pressure_compresses_before_disk_and_swap_failure_never_releases_the_source() {
    let disk = Disk::new();
    let mut m = swapping::<2>(disk.clone());
    let mut s = Scheduler::new();
    let id = mapped(&mut m, &mut s);
    m.write(id, PAGE_SIZE, b"compressible").unwrap();
    m.write(id, 2 * PAGE_SIZE, b"two").unwrap();
    m.resolve(id, 3 * PAGE_SIZE, Access::Read).unwrap();
    assert_eq!(m.backend().swap_stats().io.written_bytes, 0);
    m.write(id, 2 * PAGE_SIZE, &noise()).unwrap();
    disk.failure.set(3);
    let before = m.stats().physical.resident;
    assert_eq!(
        m.swap_one(),
        Reclaim::SwapFailed(SwapFailure {
            error: BackendError::Io,
            io: SwapIo {
                read_bytes: 0,
                written_bytes: 512,
                flushes: 1
            }
        })
    );
    assert_eq!(m.stats().physical.resident, before);
    assert_eq!(m.backend().swap_stats().quarantined, 1);
    let mut data = [0; PAGE_BYTES];
    m.read(id, 2 * PAGE_SIZE, &mut data).unwrap();
    assert_eq!(data, noise());
}
#[test]
fn corrupted_swap_cannot_publish_data_or_consume_the_original_slot() {
    let disk = Disk::new();
    let mut m = swapping::<4>(disk.clone());
    let mut s = Scheduler::new();
    let id = mapped(&mut m, &mut s);
    m.write(id, PAGE_SIZE, &noise()).unwrap();
    m.swap_one();
    disk.data.borrow_mut()[17][1] ^= 1;
    let before = m.stats();
    assert_eq!(
        m.fault(id, PAGE_SIZE, Access::Read),
        Err(VmError::Backend(BackendError::Corrupt))
    );
    assert_eq!(m.stats(), before);
    assert_eq!(m.backend().swap_stats().live, 1);
    disk.data.borrow_mut()[17][1] ^= 1;
    assert_eq!(m.fault(id, PAGE_SIZE, Access::Read), Ok(Fault::Restored));
}
#[test]
fn swap_device_bounds_and_foreign_tokens_fail_before_io() {
    let d = Disk::new();
    assert!(matches!(
        SwapStore::<_, 32>::new(d.clone(), 0),
        Err(BackendError::Capacity)
    ));
    let mut a = SwapStore::<_, 2>::new(d.clone(), 0).unwrap();
    let mut b = SwapStore::<_, 2>::new(d, 32).unwrap();
    let p = a.store(&noise()).unwrap().page;
    let other = b.store(&noise()).unwrap().page;
    let mut data = [0; PAGE_BYTES];
    let before = b.stats();
    assert_eq!(b.load(&p, &mut data), Err(BackendError::Stale));
    assert_eq!(b.stats(), before);
    a.release(p).unwrap();
    b.release(other).unwrap();
}
#[test]
fn acpi_srat_slit_checksum_lengths_disabled_entries_and_domain_ids_are_validated() {
    let mut srat = vec![0u8; 104];
    srat[..4].copy_from_slice(b"SRAT");
    srat[4..8].copy_from_slice(&104u32.to_le_bytes());
    srat[48..50].copy_from_slice(&[0, 16]);
    srat[50] = 7;
    srat[51] = 3;
    srat[52] = 1;
    srat[64..66].copy_from_slice(&[1, 40]);
    srat[66..70].copy_from_slice(&7u32.to_le_bytes());
    srat[80..88].copy_from_slice(&(16 * PAGE_SIZE).to_le_bytes());
    srat[92] = 1;
    fn seal(t: &mut [u8]) {
        t[9] = 0;
        t[9] = 0u8.wrapping_sub(t.iter().fold(0u8, |a, &b| a.wrapping_add(b)));
    }
    seal(&mut srat);
    let t = Topology::from_srat(&srat).unwrap();
    assert_eq!(t.node_at(0), Ok(0));
    assert_eq!(t.cpu_affinities().next().unwrap().apic, 3);
    let mut bad = srat.clone();
    bad[100] ^= 1;
    assert!(Topology::from_srat(&bad).is_err());
    bad = srat.clone();
    bad[49] = 0;
    seal(&mut bad);
    assert!(Topology::from_srat(&bad).is_err());
    let mut slit = vec![0u8; 44 + 64];
    slit[..4].copy_from_slice(b"SLIT");
    slit[4..8].copy_from_slice(&108u32.to_le_bytes());
    slit[36..44].copy_from_slice(&8u64.to_le_bytes());
    slit[44 + 63] = 10;
    seal(&mut slit);
    let mut t = t;
    assert!(t.apply_slit(&slit).is_ok());
    slit[44 + 63] = 9;
    seal(&mut slit);
    assert_eq!(t.apply_slit(&slit), Err(PageError::Invalid));
}
#[test]
fn hotplug_metadata_holes_and_reservations_outside_tracking_window_are_preserved() {
    let mut p = PhysicalMemory::<8>::new(
        0,
        &[
            MemoryRegion {
                start: 0,
                bytes: 2 * PAGE_SIZE,
                kind: MemoryKind::Usable,
            },
            MemoryRegion {
                start: 1 << 32,
                bytes: PAGE_SIZE,
                kind: MemoryKind::Reserved,
            },
        ],
        &[Span {
            start: (1 << 32) + PAGE_SIZE,
            bytes: PAGE_SIZE,
        }],
        0,
    )
    .unwrap();
    for start in [1 << 32, (1 << 32) + PAGE_SIZE] {
        assert_eq!(
            p.add_region(
                Span {
                    start,
                    bytes: PAGE_SIZE
                },
                0
            ),
            Err(PageError::Invalid)
        );
    }
    p.add_region(
        Span {
            start: 4 * PAGE_SIZE,
            bytes: PAGE_SIZE,
        },
        0,
    )
    .unwrap();
    let r = p
        .begin_offline(Span {
            start: 4 * PAGE_SIZE,
            bytes: PAGE_SIZE,
        })
        .unwrap();
    p.finish_offline(&r).unwrap();
    p.online(r).unwrap();
    assert_eq!(p.stats().free, 3);
    p.quarantine(4 * PAGE_SIZE).unwrap();
    assert_eq!(p.stats().free, 2);
}
#[test]
fn numa_local_wins_equal_distance_and_invalid_policy_wins_exhaustion() {
    let mut p = dual::<2>();
    let mut t = *p.topology();
    t.set_distance(1, 0, 10).unwrap();
    p.configure_topology(t).unwrap();
    let a = p.allocate_on(false, Placement::Prefer(1), 0).unwrap();
    assert_eq!(p.node_of(&a.value), Ok(1));
    let b = p.allocate(false).unwrap();
    assert_eq!(
        p.allocate_on(false, Placement::Interleave(0), 0),
        Err(PageError::Invalid)
    );
    p.release(a.value).unwrap();
    p.release(b).unwrap();
}
#[test]
fn pressure_failure_reports_attempted_swap_io_without_releasing_ram() {
    let disk = Disk::new();
    let mut m = swapping::<2>(disk.clone());
    let mut s = Scheduler::new();
    let id = mapped(&mut m, &mut s);
    for a in [PAGE_SIZE, 2 * PAGE_SIZE] {
        m.write(id, a, &noise()).unwrap();
    }
    disk.failure.set(3);
    let e = m.resolve(id, 3 * PAGE_SIZE, Access::Read).unwrap_err();
    assert_eq!(e.cost.swap_written_bytes, 512);
    assert_eq!(e.cost.swap_flushes, 1);
    assert_eq!(e.cost.reclaimed_pages, 0);
    assert_eq!(m.stats().physical.resident, 2);
    assert_eq!(m.usage(id).unwrap().swapped, 0);
}
#[test]
fn runtime_numa_hotplug_refines_firmware_aperture_without_changing_neighbors() {
    let mut p = PhysicalMemory::<8>::new(
        0,
        &[MemoryRegion {
            start: 0,
            bytes: 2 * PAGE_SIZE,
            kind: MemoryKind::Usable,
        }],
        &[],
        0,
    )
    .unwrap();
    let mut t = Topology::empty();
    t.node(0).unwrap();
    t.node(1).unwrap();
    t.add_memory(Affinity {
        start: 0,
        bytes: 2 * PAGE_SIZE,
        node: 0,
        hotpluggable: false,
    })
    .unwrap();
    t.add_memory(Affinity {
        start: 1 << 32,
        bytes: 16 * PAGE_SIZE,
        node: 0,
        hotpluggable: true,
    })
    .unwrap();
    p.configure_topology(t).unwrap();
    p.add_region(
        Span {
            start: (1 << 32) + 4 * PAGE_SIZE,
            bytes: 2 * PAGE_SIZE,
        },
        1,
    )
    .unwrap();
    for (page, node) in [(0, 0), (3, 0), (4, 1), (5, 1), (6, 0), (15, 0)] {
        assert_eq!(p.topology().node_at((1 << 32) + page * PAGE_SIZE), Ok(node));
    }
}
#[test]
fn topology_reconfiguration_preserves_draining_and_offline_authority() {
    let mut p = dual::<8>();
    let r = p
        .begin_offline(Span {
            start: 4 * PAGE_SIZE,
            bytes: 4 * PAGE_SIZE,
        })
        .unwrap();
    let mut changed = Topology::flat();
    changed
        .add_memory(Affinity {
            start: 0,
            bytes: 8 * PAGE_SIZE,
            node: 0,
            hotpluggable: false,
        })
        .unwrap();
    assert_eq!(p.configure_topology(changed), Err(PageError::Busy));
    p.finish_offline(&r).unwrap();
    assert_eq!(p.configure_topology(changed), Err(PageError::Busy));
    p.online(r).unwrap();
    assert_eq!(p.stats().free, 8);
    p.configure_topology(changed).unwrap();
    let page = p.allocate_on(false, Placement::Bind(0), 0).unwrap();
    assert_eq!(p.node_of(&page.value), Ok(0));
    p.release(page.value).unwrap();
}
#[test]
fn unsupported_device_flush_preserves_attempted_cost_and_resident_source() {
    let disk = Disk::new();
    let mut m = swapping::<2>(disk.clone());
    let mut s = Scheduler::new();
    let id = mapped(&mut m, &mut s);
    m.write(id, PAGE_SIZE, &noise()).unwrap();
    disk.failure.set(4);
    assert_eq!(
        m.swap_one(),
        Reclaim::SwapFailed(SwapFailure {
            error: BackendError::Unsupported,
            io: SwapIo {
                read_bytes: 0,
                written_bytes: 512,
                flushes: 1
            }
        })
    );
    assert_eq!(m.stats().physical.resident, 1);
    assert_eq!(m.usage(id).unwrap().swapped, 0);
    assert_eq!(m.backend().swap_stats().quarantined, 1);
    let mut data = [0; PAGE_BYTES];
    m.read(id, PAGE_SIZE, &mut data).unwrap();
    assert_eq!(data, noise());
}
