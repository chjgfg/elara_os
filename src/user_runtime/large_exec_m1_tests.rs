//! Exact-probe native acceptance. No include_bytes, replacement loader or pool.
use super::*;
use crate::large_exec_m1_allocator as measured;
use crate::task_runtime::policy::{Bandwidth, IoAdmission, State, StopReason};
use crate::user_runtime::archive::BootArchive;
use crate::user_runtime::large_exec::{
    ExecutableInfo, ExecutableKind, SnapshotBuffer, SnapshotRead,
};
use crate::user_runtime::linker::LinkPlan;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::{assert, assert_eq, assert_ne, format, matches, panic, println, vec};

const PROBE_BYTES: usize = 1_022_328;
const PROBE_IO: u64 = 1_022_464;
const PROBE_SECTORS: usize = 1_997;
const SNAPSHOT_PAGES: usize = 250;
const LOAD_PAGES: usize = 258;
const HEAP_PAGES: usize = crate::user_runtime::large_exec::HEAP_PAGES;
const POOL_PAGES: usize = 1_024;
const PATH: &str = "/bin/ordinary-main";
const RELA: usize = 648;
const RELAS: usize = 1_472;
type LargeRuntime = Runtime<Ram, POOL_PAGES, 128, 1_024, 2>;

fn probe() -> Vec<u8> {
    // The runner SHA-checks and supplies this same external file. This read is
    // test input only: all path execution below still reads the USTAR sectors.
    let path = std::env::var_os("ELARA_LARGE_ELF_PROBE").expect("runner probe path");
    let bytes = std::fs::read(path).expect("read exact probe");
    assert_eq!(bytes.len(), PROBE_BYTES);
    bytes
}
fn word_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}
fn large_runtime() -> (LargeRuntime, PageRun) {
    let pool = PhysicalMemory::new(
        0,
        &[MemoryRegion {
            start: 0,
            bytes: (POOL_PAGES * 4_096) as u64,
            kind: MemoryKind::Usable,
        }],
        &[],
        0,
    )
    .unwrap();
    let mut r = Runtime::new(MemoryManager::new(
        pool,
        Ram {
            data: vec![[0xa5; 4_096]; POOL_PAGES],
            active: None,
            remote: Cell::new(None),
            maps: BTreeMap::new(),
            fail: false,
        },
    ));
    // Reserve the original kernel heap backing once in this SAME PhysicalMemory.
    // Native System allocations are measured separately, not claimed as a real
    // bare-metal allocator using this modeled physical RAM.
    let heap = r.memory.kernel_allocate(HEAP_PAGES, 1).unwrap();
    assert_eq!(r.stats().physical.free, POOL_PAGES - HEAP_PAGES);
    (r, heap)
}
fn parent(r: &mut LargeRuntime, pages: usize) -> Boot {
    let p = r
        .spawn(
            &elf(),
            Spawn {
                pages,
                bandwidth: Bandwidth {
                    bytes: PROBE_IO,
                    period: 1,
                    burst: PROBE_IO,
                },
                ..Spawn::default()
            },
        )
        .unwrap();
    assert_eq!(r.dispatch_on(0).unwrap().unwrap().pid, p.pid);
    p
}

#[derive(Default)]
struct Control {
    fail: Cell<Option<u64>>,
    issued: Cell<usize>,
    writes: Cell<usize>,
    expected_snapshots: Cell<Option<isize>>,
}
#[derive(Clone)]
struct Disk {
    bytes: Rc<RefCell<Vec<[u8; 512]>>>,
    control: Rc<Control>,
    writable_first: Option<u64>,
}
impl SectorDevice for Disk {
    fn sectors(&self) -> u64 {
        self.bytes.borrow().len() as u64
    }
    fn read_sector(&mut self, at: u64, out: &mut [u8; 512]) -> Result<(), BackendError> {
        let issued = self.control.issued.get();
        self.control.issued.set(issued + 1);
        if let Some(expected) = self.control.expected_snapshots.get() {
            assert_eq!(
                measured::snapshots(),
                expected,
                "snapshot owner absent during disk read"
            );
            assert_eq!(
                at,
                2 + issued as u64,
                "payload read escaped original archive extent"
            );
        }
        if self.control.fail.get() == Some(at) {
            return Err(BackendError::Io);
        }
        out.copy_from_slice(
            self.bytes
                .borrow()
                .get(at as usize)
                .ok_or(BackendError::Io)?,
        );
        Ok(())
    }
    fn write_sector(&mut self, at: u64, bytes: &[u8; 512]) -> Result<(), BackendError> {
        assert!(
            self.writable_first.is_some_and(|first| at >= first),
            "boot archive wrote disk"
        );
        *self
            .bytes
            .borrow_mut()
            .get_mut(at as usize)
            .ok_or(BackendError::Io)? = *bytes;
        self.control.writes.set(self.control.writes.get() + 1);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BackendError> {
        assert!(self.writable_first.is_some(), "read-only archive flushed");
        Ok(())
    }
}
fn disk(bytes: &[u8], mode: u64) -> Disk {
    // Exact construction algorithm: archive_tests.rs checksum + interpreter_disk.
    let mut header = [0; 512];
    let name = &PATH.as_bytes()[1..];
    header[..name.len()].copy_from_slice(name);
    header[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
    header[124..136].copy_from_slice(format!("{:011o}\0", bytes.len()).as_bytes());
    header[156] = b'0';
    header[257..265].copy_from_slice(b"ustar\x0000");
    header[148..156].fill(32);
    let sum: u64 = header.iter().map(|b| u64::from(*b)).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut data = vec![[0; 512], header];
    for chunk in bytes.chunks(512) {
        let mut sector = [0; 512];
        sector[..chunk.len()].copy_from_slice(chunk);
        data.push(sector);
    }
    data.extend([[0; 512]; 2]);
    Disk {
        bytes: Rc::new(RefCell::new(data)),
        control: Rc::new(Control::default()),
        writable_first: None,
    }
}
fn archive(bytes: &[u8], mode: u64) -> (BootArchive<Disk>, Rc<Control>) {
    let d = disk(bytes, mode);
    let control = Rc::clone(&d.control);
    let sectors = d.sectors() - 1;
    let f = BootArchive::mount(d, 1, sectors).unwrap();
    control.issued.set(0);
    (f, control)
}
fn prime(r: &mut LargeRuntime, p: Boot, f: &mut impl DeviceIo, bound: bool) {
    // Enter the real spawn_path service/managed-parent setup before baselining.
    assert_eq!(
        r.spawn_path(p.pid, "/bin/not-present", &[], &[], &[], f)
            .unwrap_err(),
        if bound {
            Errno::NotFound
        } else {
            Errno::Permission
        }
    );
}
fn observe(control: &Control) {
    control.issued.set(0);
    control
        .expected_snapshots
        .set(Some(measured::snapshots() + 1));
    measured::reset_peak();
    measured::arm_prepare_failure(None);
}

#[derive(Debug, PartialEq, Eq)]
struct Before {
    stats: VmStats,
    usage: Usage,
    current: Option<Pid>,
    tid: Option<Tid>,
    state: ProcessState,
    scheduler: State,
    threads: usize,
    processes: usize,
    contexts: usize,
    handles: [Option<(u64, u64, bool, bool, bool, bool)>; 8],
    entry: u64,
    stack: u64,
    old: [u8; 16],
    bound: usize,
    descriptions: usize,
}
fn before(r: &mut LargeRuntime, p: Boot, f: &BootArchive<Disk>) -> Before {
    let process = r.process(p.pid).unwrap();
    let mut old = [0; 16];
    r.memory
        .read(process.space, process.entry, &mut old)
        .unwrap();
    Before {
        stats: r.stats(),
        usage: r.memory.usage(process.space).unwrap(),
        current: r.current(),
        tid: r.current_tid(),
        state: process.state,
        scheduler: r.scheduler.state(process.task).unwrap(),
        threads: r.thread_count(p.pid).unwrap(),
        processes: r.processes.iter().flatten().count(),
        contexts: r.threads.iter().flatten().count(),
        handles: process
            .handles
            .map(|h| h.map(|h| (h.token, h.object, h.read, h.write, h.owned, h.cloexec))),
        entry: process.entry,
        stack: process.stack,
        old,
        bound: f.bound_processes(),
        descriptions: f.open_descriptions(),
    }
}
fn rolled_back(r: &mut LargeRuntime, p: Boot, f: &BootArchive<Disk>, state: &Before, live: isize) {
    assert_eq!(&before(r, p, f), state);
    assert_eq!(r.memory.backend().maps.len(), state.stats.mappings);
    assert_eq!(measured::live_bytes(), live, "native allocation leaked");
    assert!(r.execs.iter().all(Option::is_none));
}
fn assert_cost(r: &LargeRuntime, previous: (u64, u64), authorized: u64, completed: u64) {
    let now = r.io_totals();
    assert_eq!(
        (now.0 - previous.0, now.1 - previous.1),
        (authorized, completed)
    );
}
fn loaded(r: &mut LargeRuntime, child: Boot, bytes: &[u8]) {
    let image = Image::parse_large(bytes).unwrap();
    assert_eq!(child.entry, USER_BASE + 0x616a9);
    assert_eq!(
        r.memory.usage(child.space).unwrap().committed,
        LOAD_PAGES + STACK_PAGES
    );
    assert_eq!(r.memory.usage(child.space).unwrap().kernel_backed, 0);
    let (address, count) = image.dynamic.rela.unwrap();
    assert_eq!((address, count), (USER_BASE + RELA as u64, RELAS));
    for n in 0..count {
        let at = RELA + n * 24;
        assert_eq!(word_at(bytes, at + 8), 8);
        let target = USER_BASE + word_at(bytes, at);
        let value = (i128::from(USER_BASE) + i128::from(word_at(bytes, at + 16) as i64)) as u64;
        let mut observed = [0; 8];
        assert_eq!(r.memory.read(child.space, target, &mut observed), Ok(8));
        assert_eq!(u64::from_le_bytes(observed), value, "relocation {n}");
    }
    let mut zero = [1; 256];
    for s in image.segments() {
        assert!(r
            .memory
            .check_access(child.space, s.address, 1, Access::Read)
            .is_ok());
        assert_eq!(
            r.memory
                .check_access(child.space, s.address, 1, Access::Execute)
                .is_ok(),
            s.permissions.execute
        );
        assert!(!(s.permissions.write && s.permissions.execute));
        // Check every actual BSS byte, including the six-page filesz=0 LOAD.
        for at in (s.bytes as u64..s.memory_bytes).step_by(zero.len()) {
            let n = zero.len().min((s.memory_bytes - at) as usize);
            zero[..n].fill(1);
            r.memory
                .read(child.space, s.address + at, &mut zero[..n])
                .unwrap();
            assert!(zero[..n].iter().all(|v| *v == 0));
        }
    }
    let relro = image.relro.unwrap();
    let start = relro.address & !(PAGE_SIZE - 1);
    let end = (relro.address + relro.memory) & !(PAGE_SIZE - 1);
    for at in (start..end).step_by(PAGE_SIZE as usize) {
        assert_eq!(
            r.memory.check_access(child.space, at, 1, Access::Write),
            Err(VmError::Permission)
        );
    }
    for ((slot, _), (_, permissions)) in &r.memory.backend().maps {
        if *slot == child.space.slot() {
            assert!(!(permissions.write && permissions.execute));
        }
    }
    assert_eq!(
        r.memory
            .check_access(child.space, USER_BASE + 0xfc3f0, 1, Access::Write),
        Ok(())
    );
    assert_eq!(
        r.memory
            .check_access(child.space, USER_BASE, 1, Access::Write),
        Err(VmError::Permission)
    );
}
fn collect(r: &mut LargeRuntime, p: Boot, child: Boot, f: &mut impl DeviceIo) {
    r.exit(child.pid, Exit::Code(0)).unwrap();
    r.dispatch_on(0).unwrap();
    r.flush_io(f).unwrap();
    assert_eq!(r.wait(p.pid, child.pid), Ok(Wait::Exited(Exit::Code(0))));
}

#[test]
fn exact_probe_rust_parser_and_link_plan_enforce_precise_variants() {
    let bytes = probe();
    let image = Image::parse_large(&bytes).unwrap();
    assert_eq!(
        image.segments().map(|s| s.pages).collect::<Vec<_>>(),
        vec![69, 175, 8, 6]
    );
    assert_eq!(image.dynamic.rela, Some((USER_BASE + RELA as u64, RELAS)));
    assert_eq!(Image::parse(&bytes).err(), Some(ElfError::Bounds)); // real Small256 gate
    let set = ExecutableSet::single(&bytes);
    assert_eq!(LinkPlan::new(&set).err(), Some(ElfError::Capacity));
    assert_eq!(
        LinkPlan::large_single(&set, 249, 512).err(),
        Some(ElfError::Capacity)
    );
    assert_eq!(
        LinkPlan::large_single(&set, SNAPSHOT_PAGES, 511).err(),
        Some(ElfError::Capacity)
    );
    assert_eq!(
        LinkPlan::large_single(&set, SNAPSHOT_PAGES, 512)
            .unwrap()
            .entry(),
        image.entry
    );
    for (offset, value, expected) in [
        (RELA + 8, (1u64 << 32) | 8, ElfError::Unsupported),
        (RELA + 8, 0, ElfError::Unsupported),
        (RELA, 0x1000, ElfError::Permissions),
        (RELA, u64::MAX, ElfError::Bounds),
        (RELA + 16, i64::MIN as u64, ElfError::Bounds),
        (1_020_016, 2_049 * 24, ElfError::Bounds),
    ] {
        let mut bad = bytes.clone();
        put(&mut bad, offset, value, 8);
        let set = ExecutableSet::single(&bad);
        assert_eq!(
            LinkPlan::large_single(&set, SNAPSHOT_PAGES, 512).err(),
            Some(expected)
        );
    }
    let mut extra = ExecutableSet::single(&bytes);
    extra.libraries[0] = Some(Library {
        name: "unrequested.so",
        bytes: &bytes,
    });
    assert_eq!(
        LinkPlan::large_single(&extra, SNAPSHOT_PAGES, 512).err(),
        Some(ElfError::Capacity)
    );
    extra.libraries[0] = None;
    extra.interpreter = Some(Interpreter {
        path: "/lib/ld.so",
        bytes: &bytes,
    });
    assert_eq!(
        LinkPlan::large_single(&extra, SNAPSHOT_PAGES, 512).err(),
        Some(ElfError::Capacity)
    );
}

#[test]
fn exact_probe_large_budget_positive_control() {
    let bytes = probe();
    assert!(
        Image::parse_large(&bytes).is_ok(),
        "M1 real 1472 RELA requires LargeRelative"
    );
}

#[test]
fn real_archive_execute_mode_designated_control() {
    let bytes = probe();
    let (mut r, _heap) = large_runtime();
    let p = parent(&mut r, 512);
    let (mut f, _control) = archive(&bytes, 0o444);
    f.bind(p.pid).unwrap();
    assert_eq!(f.large_executable_info(p.pid, PATH), Err(Errno::Permission));
}

#[test]
fn real_archive_denies_unbound_nonexecute_traversal_and_changed_expected_size() {
    let bytes = probe();
    for (bound, mode, path, error) in [
        (false, 0o555, PATH, Errno::Permission),
        (true, 0o444, PATH, Errno::Permission),
        (true, 0o555, "/bin/../ordinary-main", Errno::Invalid),
    ] {
        let (mut r, _heap) = large_runtime();
        let p = parent(&mut r, 512);
        let (mut f, c) = archive(&bytes, mode);
        if bound {
            f.bind(p.pid).unwrap();
        }
        prime(&mut r, p, &mut f, bound);
        let state = before(&mut r, p, &f);
        let live = measured::live_bytes();
        let costs = r.io_totals();
        observe(&c);
        assert_eq!(
            r.spawn_path(p.pid, path, &[], &[], &[], &mut f)
                .unwrap_err(),
            error
        );
        assert_eq!(c.issued.get(), 0);
        assert_cost(&r, costs, 0, 0);
        rolled_back(&mut r, p, &f, &state, live);
    }
    let (mut r, _heap) = large_runtime();
    let p = parent(&mut r, 512);
    let (mut f, c) = archive(&bytes, 0o555);
    f.bind(p.pid).unwrap();
    let changed = ExecutableInfo::new(PROBE_BYTES - 1).unwrap();
    let read = f.large_executable(p.pid, PATH, changed);
    assert_eq!(read.outcome.err(), Some(Errno::Invalid));
    assert_eq!((read.charged_bytes, c.issued.get()), (0, 0));
    let mut too_big = bytes;
    too_big.resize(crate::user_runtime::large_exec::MAX_BYTES + 1, 0);
    let (mut oversized, c) = archive(&too_big, 0o555);
    oversized.bind(p.pid).unwrap();
    assert_eq!(
        oversized.large_executable_info(p.pid, PATH),
        Err(Errno::TooBig)
    );
    assert_eq!(c.issued.get(), 0);
}

#[test]
fn every_real_payload_sector_failure_settles_cost_and_preserves_parent() {
    let bytes = probe();
    let (mut r, _heap) = large_runtime();
    let p = parent(&mut r, 512);
    let (mut f, c) = archive(&bytes, 0o555);
    f.bind(p.pid).unwrap();
    prime(&mut r, p, &mut f, true);
    let state = before(&mut r, p, &f);
    let baseline_snapshots = measured::snapshots();
    for failed in 0..PROBE_SECTORS {
        r.tick().unwrap();
        observe(&c);
        c.fail.set(Some(2 + failed as u64));
        let live = measured::live_bytes();
        let costs = r.io_totals();
        assert_eq!(
            r.spawn_path(p.pid, PATH, &[], &[], &[], &mut f)
                .unwrap_err(),
            Errno::Io
        );
        assert_eq!(c.issued.get(), failed + 1);
        assert_cost(&r, costs, PROBE_IO, (failed as u64 + 1) * 512);
        assert_eq!(measured::snapshots(), baseline_snapshots);
        assert_eq!(measured::peak(), baseline_snapshots + 1);
        rolled_back(&mut r, p, &f, &state, live);
    }
    println!("M1_REAL_SECTOR_FAILURES_OK sectors={PROBE_SECTORS} bytes={PROBE_BYTES}");
}

#[test]
fn caller_quota_wait_and_real_snapshot_allocator_failure_do_not_read_payload() {
    let bytes = probe();
    for pages in [254, 511, 512] {
        let (mut r, _heap) = large_runtime();
        let p = parent(&mut r, pages);
        let (mut f, c) = archive(&bytes, 0o555);
        f.bind(p.pid).unwrap();
        prime(&mut r, p, &mut f, true);
        let state = before(&mut r, p, &f);
        let live = measured::live_bytes();
        observe(&c);
        if pages == 512 {
            measured::fail_next_snapshot();
        }
        let costs = r.io_totals();
        let error = r
            .spawn_path(p.pid, PATH, &[], &[], &[], &mut f)
            .unwrap_err();
        match pages {
            254 => {
                assert_eq!(error, Errno::NoMemory);
                assert_cost(&r, costs, 0, 0);
            }
            511 => {
                assert_eq!(error, Errno::Invalid);
                assert_cost(&r, costs, PROBE_IO, PROBE_IO);
            }
            _ => {
                assert_eq!(error, Errno::NoMemory);
                assert!(measured::allocator_failed());
                assert_cost(&r, costs, PROBE_IO, 0);
            }
        }
        assert_eq!(c.issued.get(), if pages == 511 { PROBE_SECTORS } else { 0 });
        rolled_back(&mut r, p, &f, &state, live);
    }
    let (mut r, _heap) = large_runtime();
    let p = parent(&mut r, 512);
    let (mut f, c) = archive(&bytes, 0o555);
    f.bind(p.pid).unwrap();
    prime(&mut r, p, &mut f, true);
    let permit = match r.io.admit(p.task, PROBE_IO, r.now()) {
        IoAdmission::Permit(p) => p,
        _ => panic!("initial admission"),
    };
    r.io.complete(permit, 0).unwrap();
    let state = before(&mut r, p, &f);
    let live = measured::live_bytes();
    let costs = r.io_totals();
    observe(&c);
    assert_eq!(
        r.spawn_path(p.pid, PATH, &[], &[], &[], &mut f)
            .unwrap_err(),
        Errno::Again
    );
    assert_eq!(c.issued.get(), 0);
    assert_cost(&r, costs, 0, 0);
    rolled_back(&mut r, p, &f, &state, live);
}

#[test]
fn real_elf_rela_needed_and_interpreter_fail_before_publication() {
    let original = probe();
    for case in 0..9 {
        let mut bad = original.clone();
        let expected = match case {
            0 => {
                bad[0] = 0;
                ElfError::Header
            }
            1 => {
                put(&mut bad, RELA + 8, (1u64 << 32) | 8, 8);
                ElfError::Unsupported
            }
            2 => {
                put(&mut bad, RELA + 8, 0, 8);
                ElfError::Unsupported
            }
            3 => {
                put(&mut bad, RELA, 0x1000, 8);
                ElfError::Permissions
            }
            4 => {
                put(&mut bad, RELA + 16, i64::MIN as u64, 8);
                ElfError::Bounds
            }
            5 => {
                put(&mut bad, 1_019_960, 1, 8);
                put(&mut bad, 1_019_968, 1, 8);
                bad[641..646].copy_from_slice(b"x.so\0");
                ElfError::Unsupported
            }
            6 => {
                let at = bad.len() - 32;
                bad[at..at + 7].copy_from_slice(b"/ld.so\0");
                for (off, value) in [(0, 3), (4, 4), (8, at as u64), (32, 7), (40, 7)] {
                    put(&mut bad, 64 + off, value, if off < 8 { 4 } else { 8 });
                }
                ElfError::Unsupported
            }
            7 => {
                put(&mut bad, RELA, u64::MAX, 8);
                ElfError::Bounds
            }
            _ => {
                put(&mut bad, 1_020_016, 2_049 * 24, 8);
                ElfError::Bounds
            }
        };
        let set = ExecutableSet::single(&bad);
        assert_eq!(
            LinkPlan::large_single(&set, SNAPSHOT_PAGES, 512).err(),
            Some(expected)
        );
        let (mut r, _heap) = large_runtime();
        let p = parent(&mut r, 512);
        let (mut f, c) = archive(&bad, 0o555);
        f.bind(p.pid).unwrap();
        prime(&mut r, p, &mut f, true);
        let state = before(&mut r, p, &f);
        let live = measured::live_bytes();
        let costs = r.io_totals();
        observe(&c);
        assert_eq!(
            r.spawn_path(p.pid, PATH, &[], &[], &[], &mut f)
                .unwrap_err(),
            Errno::Invalid
        );
        assert_eq!(c.issued.get(), PROBE_SECTORS);
        assert_cost(&r, costs, PROBE_IO, PROBE_IO);
        assert_eq!(
            measured::prepare_calls(),
            0,
            "malformed image allocated child mappings"
        );
        rolled_back(&mut r, p, &f, &state, live);
    }
}

#[test]
fn middle_load_backend_and_same_pool_physical_failures_rollback() {
    let bytes = probe();
    for physical in [false, true] {
        let (mut r, _heap) = large_runtime();
        let p = parent(&mut r, 512);
        let (mut f, c) = archive(&bytes, 0o555);
        f.bind(p.pid).unwrap();
        prime(&mut r, p, &mut f, true);
        let hold = physical.then(|| {
            r.memory
                .kernel_allocate(r.stats().physical.free - 100, 1)
                .unwrap()
        });
        let state = before(&mut r, p, &f);
        let live = measured::live_bytes();
        let costs = r.io_totals();
        observe(&c);
        if !physical {
            measured::arm_prepare_failure(Some(100));
        }
        assert_eq!(
            r.spawn_path(p.pid, PATH, &[], &[], &[], &mut f)
                .unwrap_err(),
            Errno::Fault
        );
        assert!(
            measured::prepare_calls() >= 70,
            "failure did not reach second real LOAD"
        );
        if !physical {
            assert_eq!(measured::prepare_calls(), 100);
        }
        assert_cost(&r, costs, PROBE_IO, PROBE_IO);
        rolled_back(&mut r, p, &f, &state, live);
        measured::arm_prepare_failure(None);
        if let Some(run) = hold {
            r.memory.kernel_release(run).unwrap();
        }
    }
}

#[test]
fn repeated_real_archive_loads_apply_all_relocations_and_free_every_owner() {
    let bytes = probe();
    let (mut r, heap) = large_runtime();
    let p = parent(&mut r, 512);
    let (mut f, c) = archive(&bytes, 0o555);
    f.bind(p.pid).unwrap();
    prime(&mut r, p, &mut f, true);
    let state = before(&mut r, p, &f);
    let live = measured::live_bytes();
    let owners = measured::snapshots();
    for _ in 0..8 {
        r.tick().unwrap();
        observe(&c);
        let costs = r.io_totals();
        let child = r
            .spawn_path(p.pid, PATH, &[b"ordinary-main"], &[], &[], &mut f)
            .unwrap();
        assert_eq!(c.issued.get(), PROBE_SECTORS);
        assert_cost(&r, costs, PROBE_IO, PROBE_IO);
        assert_eq!(f.bound_processes(), 2);
        assert_eq!(measured::snapshots(), owners);
        assert_eq!(r.memory.usage(p.space).unwrap(), state.usage);
        loaded(&mut r, child, &bytes);
        collect(&mut r, p, child, &mut f);
        rolled_back(&mut r, p, &f, &state, live);
    }
    c.expected_snapshots.set(None);
    r.exit(p.pid, Exit::Code(0)).unwrap();
    r.dispatch_on(0).unwrap();
    r.flush_io(&mut f).unwrap();
    assert_eq!(r.reap_root(p.pid), Ok(Exit::Code(0)));
    assert_eq!(r.stats().physical.free, POOL_PAGES - HEAP_PAGES);
    r.memory.kernel_release(heap).unwrap();
    assert_eq!(r.stats().physical.free, POOL_PAGES);
    assert_eq!(f.bound_processes(), 0);
    println!(
        "M1_REAL_REPEAT_OK repetitions=8 relocations_per_load={RELAS} pool_pages={POOL_PAGES}"
    );
}

#[test]
fn real_exec_failures_preserve_old_threads_handles_then_replace_once() {
    let bytes = probe();
    let (mut r, _heap) = large_runtime();
    let p = parent(&mut r, 512);
    let other = r
        .create_thread(
            p.pid,
            ThreadStart {
                entry: p.entry,
                stack: p.stack - 8,
                tls: 0,
                argument: 7,
            },
        )
        .unwrap();
    let second = r.dispatch_on(1).unwrap().unwrap();
    r.enter_cpu(0).unwrap();
    let (mut f, c) = archive(&bytes, 0o555);
    f.bind(p.pid).unwrap();
    prime(&mut r, p, &mut f, true);
    let object = f
        .open(
            p.pid,
            PATH,
            OpenOptions::new(OPEN_READ | OPEN_CLOEXEC).unwrap(),
        )
        .unwrap();
    let token = r
        .owned_handle(
            p.pid,
            object,
            OpenOptions::new(OPEN_READ | OPEN_CLOEXEC).unwrap(),
        )
        .unwrap();
    for case in 0..3 {
        r.tick().unwrap();
        if case == 2 {
            r.memory.pin(p.space, STACK_BASE + 3 * PAGE_SIZE).unwrap();
        }
        let state = before(&mut r, p, &f);
        let live = measured::live_bytes();
        let costs = r.io_totals();
        observe(&c);
        c.fail.set(if case == 0 { Some(502) } else { None });
        if case == 1 {
            measured::arm_prepare_failure(Some(100));
        }
        assert_eq!(
            r.exec_path(p.pid, PATH, &[], &[], &mut f),
            Err(if case == 0 {
                Errno::Io
            } else if case == 1 {
                Errno::Fault
            } else {
                Errno::Invalid
            })
        );
        rolled_back(&mut r, p, &f, &state, live);
        assert_eq!(r.scheduler.state(second.task), Ok(State::Running));
        assert_eq!(r.lookup_tid(other.raw()), Ok(other));
        assert!(r
            .process(p.pid)
            .unwrap()
            .handles
            .iter()
            .flatten()
            .any(|h| h.token == token));
        assert_cost(
            &r,
            costs,
            PROBE_IO,
            if case == 0 { 501 * 512 } else { PROBE_IO },
        );
        if case == 2 {
            r.memory.unpin(p.space, STACK_BASE + 3 * PAGE_SIZE).unwrap();
        }
    }
    r.tick().unwrap();
    observe(&c);
    assert_eq!(
        r.exec_path(p.pid, PATH, &[b"ordinary-main"], &[], &mut f),
        Ok(ExecOutcome::Pending)
    );
    assert_eq!(r.stats().spaces, 2);
    assert_eq!(
        f.open_descriptions(),
        1,
        "cloexec closed before old CPUs detached"
    );
    assert_eq!(r.process(p.pid).unwrap().space, p.space);
    assert!(r.dispatch_on(0).unwrap().is_none());
    r.enter_cpu(1).unwrap();
    r.memory.backend().remote.set(Some(p.space));
    assert!(r.dispatch_on(1).unwrap().is_none());
    assert_eq!(r.process(p.pid).unwrap().space, p.space);
    r.memory.backend().remote.set(None);
    let new = r.dispatch_on(0).unwrap().unwrap();
    assert_eq!((new.pid, new.task), (p.pid, p.task));
    assert_ne!(new.space, p.space);
    assert_eq!(r.thread_count(p.pid), Ok(1));
    assert_eq!(r.lookup_tid(other.raw()), Err(Errno::NotFound));
    r.flush_io(&mut f).unwrap();
    assert_eq!((f.open_descriptions(), f.bound_processes()), (0, 1));
    loaded(&mut r, new, &bytes);
}

#[test]
fn data_read_handle_does_not_become_boot_execute_authority() {
    let bytes = probe();
    let (mut r, _heap) = large_runtime();
    let p = parent(&mut r, 512);
    let mut d = disk(&bytes, 0o555);
    let boot_sectors = d.sectors() - 1;
    let data_first = d.sectors() + 4;
    let data_end = data_first + crate::user_runtime::journal::DATA_SECTORS;
    d.bytes
        .borrow_mut()
        .resize((data_end + 1) as usize, [0; 512]);
    d.bytes.borrow_mut()[data_first as usize - 1] = [0x5a; 512];
    d.bytes.borrow_mut()[data_end as usize] = [0xa5; 512];
    d.writable_first = Some(data_first);
    let media = Rc::clone(&d.bytes);
    let control = Rc::clone(&d.control);
    let mut f = BootArchive::mount_writable(d, 1, boot_sectors, data_first).unwrap();
    f.bind(p.pid).unwrap();
    prime(&mut r, p, &mut f, true);
    let object = f
        .open(
            p.pid,
            "/data/readable",
            OpenOptions::new(OPEN_CREATE | OPEN_WRITE).unwrap(),
        )
        .unwrap();
    assert_eq!(f.write(object, b"readable"), IoResult::Complete(8));
    f.close(object);
    let object = f
        .open(
            p.pid,
            "/data/readable",
            OpenOptions::new(OPEN_READ).unwrap(),
        )
        .unwrap();
    let mut observed = [0; 8];
    assert_eq!(f.read(object, &mut observed), IoResult::Complete(8));
    assert_eq!(&observed, b"readable");
    let _handle = r
        .owned_handle(p.pid, object, OpenOptions::new(OPEN_READ).unwrap())
        .unwrap();
    let state = before(&mut r, p, &f);
    let live = measured::live_bytes();
    let costs = r.io_totals();
    let writes = control.writes.get();
    observe(&control);
    assert_eq!(
        r.spawn_path(p.pid, "/data/readable", &[], &[], &[], &mut f)
            .unwrap_err(),
        Errno::NotFound
    );
    assert_eq!((control.issued.get(), control.writes.get()), (0, writes));
    assert_cost(&r, costs, 0, 0);
    rolled_back(&mut r, p, &f, &state, live);
    assert_eq!(media.borrow()[data_first as usize - 1], [0x5a; 512]);
    assert_eq!(media.borrow()[data_end as usize], [0xa5; 512]);
}

// Fault adapter only: the real BootArchive still owns every authorization,
// snapshot, descriptor and actor. The sole injected behavior is retain failure,
// following the original service_tests.rs fail_retain gate.
struct RetainFault {
    archive: BootArchive<Disk>,
    at: usize,
    calls: usize,
}
impl FileServices for RetainFault {
    fn key(&self) -> &ServiceKey {
        self.archive.key()
    }
    fn large_executable_info(&mut self, caller: Pid, path: &str) -> Result<ExecutableKind, Errno> {
        self.archive.large_executable_info(caller, path)
    }
    fn large_executable(&mut self, caller: Pid, path: &str, info: ExecutableInfo) -> SnapshotRead {
        self.archive.large_executable(caller, path, info)
    }
    fn inherit(&mut self, parent: Pid, child: Pid) -> Result<(), Errno> {
        self.archive.inherit(parent, child)
    }
    fn retain(&mut self, object: u64) -> Result<(), Errno> {
        self.calls += 1;
        if self.calls == self.at {
            Err(Errno::Io)
        } else {
            self.archive.retain(object)
        }
    }
    fn close(&mut self, object: u64) {
        self.archive.close(object);
    }
    fn forget(&mut self, caller: Pid) {
        self.archive.forget(caller);
    }
}
impl DeviceIo for RetainFault {
    fn files(&mut self) -> Option<&mut dyn FileServices> {
        Some(self)
    }
    fn read(&mut self, object: u64, bytes: &mut [u8]) -> IoResult {
        self.archive.read(object, bytes)
    }
    fn write(&mut self, object: u64, bytes: &[u8]) -> IoResult {
        self.archive.write(object, bytes)
    }
}
#[test]
fn real_archive_service_inheritance_and_second_retain_failure_rollback() {
    let bytes = probe();
    let (mut r, _heap) = large_runtime();
    let p = parent(&mut r, 512);
    let (mut archive, c) = archive(&bytes, 0o555);
    archive.bind(p.pid).unwrap();
    prime(&mut r, p, &mut archive, true);
    let mut inherited = [0; 2];
    for token in &mut inherited {
        let object = archive
            .open(p.pid, PATH, OpenOptions::new(OPEN_READ).unwrap())
            .unwrap();
        *token = r
            .owned_handle(p.pid, object, OpenOptions::new(OPEN_READ).unwrap())
            .unwrap();
    }
    let mut io = RetainFault {
        archive,
        at: 2,
        calls: 0,
    };
    let state = before(&mut r, p, &io.archive);
    let live = measured::live_bytes();
    observe(&c);
    assert_eq!(
        r.spawn_path(p.pid, PATH, &[], &[], &inherited, &mut io)
            .unwrap_err(),
        Errno::Io
    );
    assert_eq!(io.calls, 2);
    rolled_back(&mut r, p, &io.archive, &state, live);
    // Closing both original owned descriptors must remove both archive objects:
    // otherwise the first successful retain was leaked by the second failure.
    r.exit(p.pid, Exit::Code(0)).unwrap();
    r.dispatch_on(0).unwrap();
    r.flush_io(&mut io).unwrap();
    assert_eq!(io.archive.open_descriptions(), 0);
    assert_eq!(io.archive.bound_processes(), 0);
    assert_eq!(r.reap_root(p.pid), Ok(Exit::Code(0)));
}

#[test]
fn real_snapshot_owner_charge_shares_quota_and_blocks_fork_replace_destroy() {
    let bytes = probe();
    let (mut r, _heap) = large_runtime();
    let p = parent(&mut r, 512);
    let previous = r.memory.usage(p.space).unwrap();
    let physical = r.stats().physical;
    let baseline_live = measured::live_bytes();
    let baseline_snapshots = measured::snapshots();
    let info = ExecutableInfo::new(PROBE_BYTES).unwrap();
    let charge = r
        .memory
        .reserve_kernel_backed(p.space, info.pages())
        .unwrap();
    let mut buffer = SnapshotBuffer::new(info).unwrap();
    buffer.copy_at(0, &bytes).unwrap();
    let owner = buffer.seal().unwrap();
    assert_eq!(owner.bytes(), bytes);
    assert_eq!(measured::snapshots(), baseline_snapshots + 1);
    let usage = r.memory.usage(p.space).unwrap();
    assert_eq!(usage.committed, previous.committed + SNAPSHOT_PAGES);
    assert_eq!(usage.kernel_backed, SNAPSHOT_PAGES);
    assert_eq!(usage.resident, previous.resident);
    assert_eq!(
        r.stats().physical,
        physical,
        "snapshot charge allocated a second physical backing"
    );
    assert!(matches!(
        r.memory.reserve_kernel_backed(p.space, 1),
        Err(VmError::Busy)
    ));
    assert_eq!(
        r.memory.map(
            p.space,
            IMAGE_END,
            258,
            Permissions::WRITE,
            Source::Anonymous
        ),
        Err(VmError::Quota)
    );
    let limit = Limit {
        pages: 512,
        priority: 10,
        killable: true,
        protected: false,
    };
    assert_eq!(r.memory.fork(p.space, p.task, limit), Err(VmError::Busy));
    let (mut foreign, _foreign_heap) = large_runtime();
    let (error, charge) = foreign.memory.release_kernel_backed(charge).unwrap_err();
    assert_eq!(error, VmError::Stale);
    drop(foreign);
    // Compare just owner deallocation below: the foreign fixture is now gone.
    let staged = r.spawn(&elf(), Spawn::default()).unwrap();
    r.scheduler
        .stop(staged.task, StopReason::Cancelled)
        .unwrap();
    let proof = r.scheduler.stopped(staged.task).unwrap();
    assert_eq!(r.memory.replace_image(p.space, &proof), Err(VmError::Busy));
    r.memory.destroy(proof).unwrap();
    r.scheduler.reap(staged.task).unwrap();
    r.processes[staged.task.slot()] = None;
    r.threads[staged.task.slot()] = None;
    r.io.retire(staged.task).unwrap();
    r.scheduler.stop(p.task, StopReason::Cancelled).unwrap();
    r.scheduler.detach(0).unwrap();
    r.memory.activate(None).unwrap();
    assert_eq!(
        r.memory.destroy(r.scheduler.stopped(p.task).unwrap()),
        Err(VmError::Busy)
    );
    // The actual owner is dropped before the actual capability is released.
    drop(owner);
    assert_eq!(measured::snapshots(), baseline_snapshots);
    assert_eq!(
        r.memory.usage(p.space).unwrap().kernel_backed,
        SNAPSHOT_PAGES
    );
    r.memory.release_kernel_backed(charge).unwrap();
    assert_eq!(r.memory.usage(p.space).unwrap(), previous);
    assert_eq!(measured::live_bytes(), baseline_live);
    r.memory
        .destroy(r.scheduler.stopped(p.task).unwrap())
        .unwrap();
    assert_eq!(r.stats().physical.free, POOL_PAGES - HEAP_PAGES);
}
