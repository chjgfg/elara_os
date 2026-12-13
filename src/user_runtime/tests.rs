use super::*;
use crate::memory::*;
use std::{assert, assert_eq, collections::BTreeMap, matches, vec, vec::Vec};
struct Ram {
    data: Vec<[u8; 4096]>,
    active: Option<SpaceId>,
    remote: std::cell::Cell<Option<SpaceId>>,
    maps: BTreeMap<(usize, u64), (u64, Permissions)>,
    fail: bool,
}
impl Backend for Ram {
    fn create(&mut self, _: SpaceId) -> Result<(), BackendError> {
        Ok(())
    }
    fn destroy(&mut self, s: SpaceId) {
        self.maps.retain(|(slot, _), _| *slot != s.slot());
    }
    fn activate(&mut self, s: Option<SpaceId>) {
        self.active = s;
    }
    fn is_active(&self, s: SpaceId) -> bool {
        self.active == Some(s) || self.remote.get() == Some(s)
    }
    fn prepare(&mut self, _: SpaceId, _: u64) -> Result<(), BackendError> {
        #[cfg(large_exec_m1_acceptance)]
        if crate::large_exec_m1_allocator::backend_prepare_fails() {
            return Err(BackendError::Capacity);
        }
        if self.fail {
            Err(BackendError::Capacity)
        } else {
            Ok(())
        }
    }
    fn install(&mut self, s: SpaceId, v: u64, p: u64, a: Permissions) {
        self.maps.insert((s.slot(), v), (p, a));
    }
    fn remove(&mut self, s: SpaceId, v: u64) {
        self.maps.remove(&(s.slot(), v));
    }
    fn read(&self, p: u64, out: &mut [u8; 4096]) {
        out.copy_from_slice(&self.data[(p / 4096) as usize]);
    }
    fn write(&mut self, p: u64, data: &[u8; 4096]) {
        self.data[(p / 4096) as usize].copy_from_slice(data);
    }
}
type TestRuntime = Runtime<Ram, 128, 64, 128, 2>;
#[test]
fn linked_spawn_identity_uses_the_authorized_main_snapshot() {
    let mut plain = elf();
    plain.extend_from_slice(b"identity covers unmapped file bytes");
    let mut r = runtime();
    let static_boot = r.spawn(&plain, Spawn::default()).unwrap();
    assert_eq!(
        r.process(static_boot.pid).unwrap().image,
        super::image_identity::sha256(&plain)
    );
    let main = link_tests::dynamic_elf(&["libidentity.so"], false);
    let library = link_tests::dynamic_elf(&[], true);
    let set = ExecutableSet {
        main: &main,
        libraries: [
            Some(Library {
                name: "libidentity.so",
                bytes: &library,
            }),
            None,
            None,
            None,
        ],
        interpreter: None,
    };
    let dynamic_boot = r.spawn_set(&set, Spawn::default()).unwrap();
    let expected = super::image_identity::sha256(&main);
    assert_ne!(expected, super::image_identity::sha256(&library));
    assert_eq!(r.process(dynamic_boot.pid).unwrap().image, expected);
}
#[test]
#[cfg(feature = "large-exec")]
fn large_linked_spawn_identity_covers_the_complete_owned_snapshot() {
    let mut bytes = elf();
    bytes.resize(EXEC_BYTES + 1, 0);
    bytes[EXEC_BYTES] = 0xa5;
    let set = ExecutableSet::single(&bytes);
    let pages = bytes.len().div_ceil(PAGE_SIZE as usize);
    let plan = super::linker::LinkPlan::large_single(&set, pages, 128).unwrap();
    let mut r = runtime();
    let boot = r.spawn_plan(&plan, Spawn::default()).unwrap();
    let expected = super::image_identity::sha256(&bytes);
    assert_ne!(
        expected,
        super::image_identity::sha256(&bytes[..EXEC_BYTES])
    );
    assert_eq!(r.process(boot.pid).unwrap().image, expected);
}
#[path = "archive_tests.rs"]
mod archive_tests;
#[path = "async_io_tests.rs"]
mod async_io_tests;
#[path = "blocking_tests.rs"]
mod blocking_tests;
#[path = "diagnostics_tests.rs"]
mod diagnostics_tests;
#[path = "entropy/runtime_tests.rs"]
mod entropy_tests;
#[path = "time/tests.rs"]
mod time_tests;
#[path = "time/authenticated_tests.rs"]
mod authenticated_time_tests;
#[path = "environment_tests.rs"]
mod environment_tests;
#[path = "interpreter_tests.rs"]
mod interpreter_tests;
#[path = "ipc_tests.rs"]
mod ipc_tests;
#[path = "journal_tests.rs"]
mod journal_tests;
#[cfg(feature = "large-exec")]
#[path = "large_exec_tests.rs"]
mod large_exec_tests;
#[path = "lifecycle_tests.rs"]
mod lifecycle_tests;
#[path = "link_tests.rs"]
mod link_tests;
#[path = "../../tests/service_manager/runtime.rs"]
mod service_manager_runtime;
#[path = "service_tests.rs"]
mod service_tests;
#[path = "signal_tests.rs"]
mod signal_tests;
#[path = "thread_tests.rs"]
mod thread_tests;
#[path = "version_tests.rs"]
mod version_tests;
#[test]
fn wait_status_cannot_alias_negative_errno() {
    use crate::task_runtime::policy::StopReason;
    assert_eq!(Exit::Code(-10).status(), u32::MAX as i64 - 9);
    assert_eq!(
        Exit::Fault {
            address: 0,
            code: 14 << 32
        }
        .status(),
        0x1_0000_000e
    );
    assert_eq!(
        Exit::Stopped(StopReason::BudgetExceeded).status(),
        0x2_0000_0002
    );
    let mut r = runtime();
    let a = r.spawn(&elf(), Spawn::default()).unwrap();
    let b = r
        .spawn(
            &elf(),
            Spawn {
                parent: Some(a.pid),
                ..Spawn::default()
            },
        )
        .unwrap();
    r.exit(b.pid, Exit::Code(-10)).unwrap();
    r.dispatch().unwrap();
    let result = call(&mut r, &mut io(), 3, [b.pid.raw(), 0, 0]);
    assert_eq!(result, SysResult::Return(u32::MAX as i64 - 9));
    assert_ne!(result.abi(), -(Errno::NoChild as i64));
}
#[test]
fn shared_io_budget_charges_partial_failures_and_blocks_without_side_effects() {
    use crate::task_runtime::policy::Bandwidth;
    let mut r = runtime();
    let boot = r
        .spawn(
            &elf(),
            Spawn {
                bandwidth: Bandwidth {
                    bytes: 10,
                    period: 1,
                    burst: 10,
                },
                ..Spawn::default()
            },
        )
        .unwrap();
    let fd = r.grant(boot.pid, 1, false, true).unwrap();
    r.dispatch().unwrap();
    let mut device = io();
    device.partial = true;
    assert_eq!(call(&mut r, &mut device, 1, [fd, boot.entry, 10]).abi(), 2);
    assert_eq!(r.io_totals(), (10, 2));
    assert_eq!(
        call(&mut r, &mut device, 1, [fd, boot.entry, 1]),
        SysResult::Error(Errno::Again)
    );
    assert_eq!(device.writes, 1);
    r.tick().unwrap();
    assert_eq!(call(&mut r, &mut device, 1, [fd, boot.entry, 1]).abi(), 1);
    assert_eq!(r.io_totals(), (11, 3));
}
#[test]
fn global_io_budget_cannot_be_bypassed_by_spawning_another_process() {
    use crate::task_runtime::policy::{Bandwidth, IoShaper};
    let mut r = runtime();
    r.io = IoShaper::new(Bandwidth {
        bytes: 10,
        period: 1,
        burst: 10,
    })
    .unwrap();
    let a = r.spawn(&elf(), Spawn::default()).unwrap();
    let b = r.spawn(&elf(), Spawn::default()).unwrap();
    let fa = r.grant(a.pid, 1, false, true).unwrap();
    let fb = r.grant(b.pid, 1, false, true).unwrap();
    let mut device = io();
    r.dispatch().unwrap();
    assert_eq!(
        call(&mut r, &mut device, 1, [fa, a.entry, 10]),
        SysResult::Return(10)
    );
    r.dispatch().unwrap();
    assert_eq!(
        call(&mut r, &mut device, 1, [fb, b.entry, 1]),
        SysResult::Error(Errno::Again)
    );
    assert_eq!(device.writes, 1);
}
#[test]
fn completion_before_wait_registration_cannot_lose_wakeup() {
    let mut r = runtime();
    let a = r.spawn(&elf(), Spawn::default()).unwrap();
    let b = r
        .spawn(
            &elf(),
            Spawn {
                parent: Some(a.pid),
                ..Spawn::default()
            },
        )
        .unwrap();
    r.exit(b.pid, Exit::Code(7)).unwrap();
    assert_eq!(r.wait(a.pid, b.pid), Ok(Wait::Pending));
    let next = r.dispatch().unwrap().unwrap();
    assert_eq!(next.pid, a.pid);
    assert_eq!(next.resume, Some(7));
}
#[test]
fn realtime_budget_stop_uses_the_same_scheduler_and_reclaims_after_switch() {
    use crate::task_runtime::policy::{Realtime, StopReason};
    let mut r = runtime();
    let a = r
        .spawn(
            &elf(),
            Spawn {
                realtime: Some(Realtime {
                    budget: 1,
                    period: 10,
                    blocking: 0,
                }),
                ..Spawn::default()
            },
        )
        .unwrap();
    r.dispatch().unwrap();
    r.tick().unwrap();
    assert_eq!(r.stats().spaces, 1);
    r.dispatch().unwrap();
    assert_eq!(
        r.reap_root(a.pid),
        Ok(Exit::Stopped(StopReason::BudgetExceeded))
    );
    assert_eq!(r.stats().physical.free, 128);
}
#[test]
fn process_table_is_bounded_and_reuse_rejects_stale_pid_and_handles() {
    let mut r = runtime();
    let mut boots = Vec::new();
    for _ in 0..16 {
        boots.push(r.spawn(&elf(), Spawn::default()).unwrap());
    }
    let before = r.stats();
    assert!(r.spawn(&elf(), Spawn::default()).is_err());
    assert_eq!(r.stats(), before);
    let old = boots[0];
    let fd = r.grant(old.pid, 1, true, true).unwrap();
    r.exit(old.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    r.reap_root(old.pid).unwrap();
    let new = r.spawn(&elf(), Spawn::default()).unwrap();
    assert_eq!(new.task.slot(), old.task.slot());
    assert_ne!(new.task, old.task);
    assert!(r.lookup(old.pid.raw()).is_err());
    assert_ne!(r.grant(new.pid, 1, true, true).unwrap(), fd);
}
#[test]
fn io_buffer_crossing_page_boundary_is_pinned_copied_and_unpinned() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let fd = r.grant(p.pid, 0, true, false).unwrap();
    r.dispatch().unwrap();
    let mut device = io();
    let at = USER_END - 4098;
    assert_eq!(
        call(&mut r, &mut device, 0, [fd, at, 8]),
        SysResult::Return(8)
    );
    let mut bytes = [0; 8];
    r.read_user(p.pid, at, &mut bytes).unwrap();
    assert_eq!(bytes, [0x42; 8]);
    r.exit(p.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    assert_eq!(r.stats().physical.free, 128);
}
#[test]
fn malformed_elf_inputs_never_panic_or_escape_bounded_parser() {
    let original = elf();
    let mut random = 0x123456789abcdefu64;
    for i in 0..4096 {
        let mut b = original.clone();
        for _ in 0..4 {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let at = random as usize % 120;
            b[at] ^= (random >> 32) as u8;
        }
        let _ = Image::parse(
            &b[..if i % 2 == 0 {
                b.len()
            } else {
                random as usize % 120
            }],
        );
    }
}
fn runtime() -> TestRuntime {
    runtime_failure(false)
}
fn runtime_failure(fail: bool) -> TestRuntime {
    let pool = PhysicalMemory::new(
        0,
        &[MemoryRegion {
            start: 0,
            bytes: 128 * 4096,
            kind: MemoryKind::Usable,
        }],
        &[],
        0,
    )
    .unwrap();
    Runtime::new(MemoryManager::new(
        pool,
        Ram {
            data: vec![[0xa5; 4096]; 128],
            active: None,
            remote: std::cell::Cell::new(None),
            maps: BTreeMap::new(),
            fail,
        },
    ))
}
fn put(b: &mut [u8], at: usize, value: u64, n: usize) {
    b[at..at + n].copy_from_slice(&value.to_le_bytes()[..n]);
}
fn elf() -> Vec<u8> {
    let mut b = vec![0; 8192];
    b[..7].copy_from_slice(&[127, 69, 76, 70, 2, 1, 1]);
    for (a, v, n) in [
        (16, 2, 2),
        (18, 62, 2),
        (20, 1, 4),
        (24, USER_BASE + 4096, 8),
        (32, 64, 8),
        (52, 64, 2),
        (54, 56, 2),
        (56, 1, 2),
        (64, 1, 4),
        (68, 5, 4),
        (72, 4096, 8),
        (80, USER_BASE + 4096, 8),
        (96, 16, 8),
        (104, 4096, 8),
        (112, 4096, 8),
    ] {
        put(&mut b, a, v, n);
    }
    b[4096..4112].copy_from_slice(b"ELARA ELF BYTES!");
    b
}
#[test]
fn elf_rejects_header_truncation_and_arithmetic_overflow() {
    let mut b = elf();
    assert_eq!(Image::parse(&b[..70]).err(), Some(ElfError::Bounds));
    put(&mut b, 32, u64::MAX, 8);
    assert_eq!(Image::parse(&b).err(), Some(ElfError::Bounds));
}
#[test]
fn elf_rejects_dynamic_and_interpreter() {
    for kind in [2, 3, 7] {
        let mut b = elf();
        put(&mut b, 64, kind, 4);
        assert_eq!(Image::parse(&b).err(), Some(ElfError::Unsupported));
    }
}
#[test]
fn elf_wx_and_alignment_are_real_gates() {
    let mut b = elf();
    put(&mut b, 68, 7, 4);
    assert_eq!(Image::parse(&b).err(), Some(ElfError::Permissions));
    put(&mut b, 68, 5, 4);
    put(&mut b, 112, 3, 8);
    assert_eq!(Image::parse(&b).err(), Some(ElfError::Alignment));
}
#[test]
fn elf_entry_must_be_file_backed_executable() {
    let mut b = elf();
    put(&mut b, 24, USER_BASE + 4200, 8);
    assert_eq!(Image::parse(&b).err(), Some(ElfError::Entry));
}
#[test]
fn elf_file_memory_range_and_reserved_window_are_checked() {
    for (at, v) in [(96, 4097), (80, IMAGE_END), (80, u64::MAX), (104, u64::MAX)] {
        let mut b = elf();
        put(&mut b, at, v, 8);
        if at == 80 {
            put(&mut b, 24, v, 8);
        } // Keep entry valid so it cannot mask the window gate.
        assert!(Image::parse(&b).is_err());
    }
}
#[test]
fn elf_page_overlap_cannot_merge_permissions() {
    let mut b = elf();
    put(&mut b, 56, 2, 2);
    b.copy_within(64..120, 120);
    assert_eq!(Image::parse(&b).err(), Some(ElfError::Overlap));
}
#[test]
fn stack_argv_env_auxv_align_and_limits() {
    let s = Stack::build(&[b"prog", b"arg"], &[b"K=V"], USER_BASE + 4096).unwrap();
    assert_eq!(s.pointer % 16, 0);
    let at = (s.pointer - (USER_END - 4096)) as usize;
    assert_eq!(
        u64::from_le_bytes(s.bytes[at..at + 8].try_into().unwrap()),
        2
    );
    for w in [at + 8, at + 16, at + 32] {
        let p = u64::from_le_bytes(s.bytes[w..w + 8].try_into().unwrap());
        assert!((s.pointer..USER_END).contains(&p));
    }
    assert!(Stack::build(&[b"a\0b"], &[], 0).is_err());
    assert!(Stack::build(&[&[b'x'; 3100]], &[], 0).is_err());
}
#[test]
fn loader_copies_zeroes_bss_and_seals_rx() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let mut b = [0; 20];
    r.read_user(p.pid, p.entry, &mut b).unwrap();
    assert_eq!(&b[..16], b"ELARA ELF BYTES!");
    assert_eq!(&b[16..], &[0; 4]);
    assert_eq!(
        r.memory.write(p.space, p.entry, b"x"),
        Err(TransferError {
            completed: 0,
            error: VmError::Permission
        })
    );
    assert_eq!(
        r.fault(p.pid, STACK_BASE - 4096, Access::Write),
        Err(Error::Memory(VmError::Missing))
    );
}
#[test]
fn failed_loader_rolls_back_task_space_pages_and_quota() {
    let mut r = runtime();
    let before = r.stats();
    for _ in 0..20 {
        assert!(r
            .spawn(
                &elf(),
                Spawn {
                    pages: 1,
                    ..Spawn::default()
                }
            )
            .is_err());
        assert_eq!(r.stats(), before);
    }
    assert!(r.spawn(&elf(), Spawn::default()).is_ok());
}
#[test]
fn backend_failure_rolls_back_all_metadata() {
    let mut r = runtime_failure(true);
    let before = r.stats();
    for _ in 0..20 {
        assert!(r.spawn(&elf(), Spawn::default()).is_err());
        assert_eq!(r.stats(), before);
    }
}
struct Io {
    reads: usize,
    writes: usize,
    partial: bool,
}
impl DeviceIo for Io {
    fn read(&mut self, _: u64, b: &mut [u8]) -> IoResult {
        self.reads += 1;
        b.fill(0x42);
        IoResult::Complete(b.len())
    }
    fn write(&mut self, _: u64, b: &[u8]) -> IoResult {
        self.writes += 1;
        if self.partial {
            IoResult::Failed {
                completed: 2.min(b.len()),
                error: Errno::Io,
            }
        } else {
            IoResult::Complete(b.len())
        }
    }
}
fn io() -> Io {
    Io {
        reads: 0,
        writes: 0,
        partial: false,
    }
}
fn call(r: &mut TestRuntime, io: &mut Io, n: u64, args: [u64; 3]) -> SysResult {
    r.syscall(Call { number: n, args }, io)
}
#[test]
fn syscall_requires_running_process_and_known_number() {
    let mut r = runtime();
    assert_eq!(
        call(&mut r, &mut io(), 4, [0; 3]),
        SysResult::Error(Errno::Permission)
    );
    r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    assert_eq!(
        call(&mut r, &mut io(), 999, [0; 3]),
        SysResult::Error(Errno::NotImplemented)
    );
}
#[test]
fn capabilities_reject_foreign_closed_and_wrong_rights() {
    let mut r = runtime();
    let a = r.spawn(&elf(), Spawn::default()).unwrap();
    let b = r.spawn(&elf(), Spawn::default()).unwrap();
    let fd = r.grant(b.pid, 1, false, true).unwrap();
    assert_eq!(r.dispatch().unwrap().unwrap().pid, a.pid);
    let mut i = io();
    assert_eq!(
        call(&mut r, &mut i, 1, [fd, a.entry, 3]),
        SysResult::Error(Errno::BadHandle)
    );
    let fd = r.grant(a.pid, 1, true, false).unwrap();
    assert_eq!(
        call(&mut r, &mut i, 1, [fd, a.entry, 3]),
        SysResult::Error(Errno::Permission)
    );
    assert_eq!(call(&mut r, &mut i, 8, [fd, 0, 0]), SysResult::Return(0));
    assert_eq!(
        call(&mut r, &mut i, 0, [fd, USER_END - 8, 3]),
        SysResult::Error(Errno::BadHandle)
    );
    let new = r.grant(a.pid, 1, true, true).unwrap();
    assert_ne!(fd, new);
    assert_eq!(i.writes + i.reads, 0);
}
#[test]
fn entire_user_range_is_checked_before_consuming_device_input() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let fd = r.grant(p.pid, 0, true, false).unwrap();
    r.dispatch().unwrap();
    let mut i = io();
    for ptr in [0, 0x100000, USER_END - 2, u64::MAX] {
        assert!(matches!(
            call(&mut r, &mut i, 0, [fd, ptr, 8]),
            SysResult::Error(_)
        ));
    }
    assert_eq!(
        call(&mut r, &mut i, 0, [fd, p.entry, 8]),
        SysResult::Error(Errno::Permission)
    );
    assert_eq!(i.reads, 0);
}
#[test]
fn io_short_progress_preserves_failure_cost_and_releases_pins() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let fd = r.grant(p.pid, 1, false, true).unwrap();
    r.dispatch().unwrap();
    let mut i = io();
    i.partial = true;
    let result = call(&mut r, &mut i, 1, [fd, p.entry, 10]);
    assert_eq!(
        result,
        SysResult::Partial {
            completed: 2,
            external: 2,
            error: Errno::Io
        }
    );
    assert_eq!(result.abi(), 2);
    r.exit(p.pid, Exit::Code(0)).unwrap();
    assert!(r.dispatch().unwrap().is_none());
    assert_eq!(r.stats().physical.free, 128);
}
#[test]
fn heap_map_protect_unmap_use_shared_budget() {
    let mut r = runtime();
    let p = r
        .spawn(
            &elf(),
            Spawn {
                pages: 7,
                ..Spawn::default()
            },
        )
        .unwrap();
    r.dispatch().unwrap();
    let mut i = io();
    assert_eq!(
        call(&mut r, &mut i, 5, [IMAGE_END, 3, 0]),
        SysResult::Error(Errno::NoMemory)
    );
    assert_eq!(
        call(&mut r, &mut i, 5, [IMAGE_END, 2, 0]),
        SysResult::Return(IMAGE_END as i64)
    );
    assert_eq!(
        call(&mut r, &mut i, 7, [IMAGE_END, 0, 0]),
        SysResult::Return(0)
    );
    assert_eq!(
        r.fault(p.pid, IMAGE_END, Access::Write),
        Err(Error::Memory(VmError::Permission))
    );
    assert_eq!(
        call(&mut r, &mut i, 6, [IMAGE_END, 0, 0]),
        SysResult::Return(0)
    );
    assert_eq!(
        call(&mut r, &mut i, 7, [p.entry, 1, 0]),
        SysResult::Error(Errno::Invalid)
    );
}
#[test]
fn wait_parent_only_blocks_wakes_and_reaps_once() {
    let mut r = runtime();
    let parent = r.spawn(&elf(), Spawn::default()).unwrap();
    let child = r
        .spawn(
            &elf(),
            Spawn {
                parent: Some(parent.pid),
                ..Spawn::default()
            },
        )
        .unwrap();
    assert_eq!(r.wait(child.pid, parent.pid), Err(Error::Parent));
    r.dispatch().unwrap();
    assert_eq!(r.wait(parent.pid, child.pid), Ok(Wait::Pending));
    assert_eq!(r.dispatch().unwrap().unwrap().pid, child.pid);
    r.exit(child.pid, Exit::Code(7)).unwrap();
    let next = r.dispatch().unwrap().unwrap();
    assert_eq!(next.pid, parent.pid);
    assert_eq!(next.resume, Some(7));
    assert_eq!(r.state(child.pid), Err(Error::Stale));
    assert_eq!(r.stats().spaces, 1);
}
#[test]
fn on_cpu_exit_cannot_be_reclaimed_until_switch() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    r.exit(p.pid, Exit::Code(3)).unwrap();
    assert_eq!(r.stats().spaces, 1);
    assert_eq!(r.reap_root(p.pid), Err(Error::State));
    r.dispatch().unwrap();
    assert_eq!(r.stats().spaces, 0);
    assert_eq!(r.reap_root(p.pid), Ok(Exit::Code(3)));
    assert_eq!(r.state(p.pid), Err(Error::Stale));
    let next = r.spawn(&elf(), Spawn::default()).unwrap();
    assert_ne!(p.pid, next.pid);
    assert_ne!(p.task, next.task);
}
#[test]
fn parent_exit_orphans_without_cancelling_live_child() {
    let mut r = runtime();
    let a = r.spawn(&elf(), Spawn::default()).unwrap();
    let b = r
        .spawn(
            &elf(),
            Spawn {
                parent: Some(a.pid),
                ..Spawn::default()
            },
        )
        .unwrap();
    r.exit(a.pid, Exit::Code(0)).unwrap();
    assert_eq!(r.dispatch().unwrap().unwrap().pid, b.pid);
    r.reap_root(a.pid).unwrap();
    r.exit(b.pid, Exit::Code(4)).unwrap();
    r.dispatch().unwrap();
    assert_eq!(r.reap_root(b.pid), Ok(Exit::Code(4)));
    assert_eq!(r.stats().physical.free, 128);
}
#[test]
fn same_virtual_address_has_independent_bytes_and_task_identity() {
    let mut r = runtime();
    let a = r.spawn(&elf(), Spawn::default()).unwrap();
    let b = r.spawn(&elf(), Spawn::default()).unwrap();
    r.memory.write(a.space, USER_END - 8, b"first").unwrap();
    r.memory.write(b.space, USER_END - 8, b"other").unwrap();
    let mut data = [0; 5];
    r.read_user(a.pid, USER_END - 8, &mut data).unwrap();
    assert_eq!(&data, b"first");
    r.read_user(b.pid, USER_END - 8, &mut data).unwrap();
    assert_eq!(&data, b"other");
    let foreign = runtime().spawn(&elf(), Spawn::default()).unwrap();
    assert_eq!(r.state(foreign.pid), Err(Error::Stale));
}

#[cfg(all(feature = "large-exec", large_exec_m1_acceptance))]
#[path = "large_exec_m1_tests.rs"]
mod large_exec_m1_tests;
