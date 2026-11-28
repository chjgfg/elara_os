#![no_std]
#![no_main]
extern crate alloc;
#[path = "../../task_runtime/policy/mod.rs"]
pub mod runtime_policy;
pub mod task_runtime {
    pub use crate::runtime_policy as policy;
}
mod allocator;
mod machine;
#[path = "../mod.rs"]
pub mod memory;
mod paging;
use alloc::{boxed::Box, vec::Vec};
use core::{
    arch::asm,
    cell::UnsafeCell,
    format_args, matches,
    ptr::addr_of,
    sync::atomic::{AtomicBool, Ordering},
};
use memory::*;
use paging::{Paging, BASE};
use runtime_policy::{Scheduler, StopReason, TaskKey};
#[global_allocator]
static ALLOCATOR: allocator::KernelAllocator = allocator::KernelAllocator::new();
type Manager = MemoryManager<Paging, 8192, 32, 64, 8>;
struct Global {
    busy: AtomicBool,
    value: UnsafeCell<Option<Manager>>,
}
unsafe impl Sync for Global {}
static MEMORY: Global = Global {
    busy: AtomicBool::new(false),
    value: UnsafeCell::new(None),
};
fn with<R>(f: impl FnOnce(&mut Manager) -> R) -> R {
    assert!(
        !MEMORY.busy.swap(true, Ordering::Acquire),
        "memory manager reentry"
    );
    let result = unsafe { f((*MEMORY.value.get()).as_mut().expect("memory initialized")) };
    MEMORY.busy.store(false, Ordering::Release);
    result
}
static mut ACTIVE: Option<SpaceId> = None;
static mut EXPECTED: Option<(u64, u64)> = None;
static mut FAULTS: usize = 0;
fn active(id: Option<SpaceId>) {
    with(|m| m.activate(id).unwrap());
    unsafe {
        ACTIVE = id;
    }
}
fn limit(pages: usize) -> Limit {
    Limit {
        pages,
        priority: 10,
        killable: true,
        protected: false,
    }
}
fn create(s: &mut Scheduler, pages: usize) -> (TaskKey, SpaceId) {
    let task = s.spawn(10, None, None).unwrap();
    let id = with(|m| m.create(task, limit(pages)).unwrap());
    (task, id)
}
fn retire(s: &mut Scheduler, task: TaskKey) {
    active(None);
    s.stop(task, StopReason::Exited).unwrap();
    with(|m| m.destroy(s.stopped(task).unwrap()).unwrap());
    s.reap(task).unwrap();
}
fn pass(name: &str) {
    machine::print(format_args!("PASS {} faults={}\n", name, unsafe { FAULTS }));
}
fn expected(address: u64, error: u64, operation: impl FnOnce()) {
    unsafe {
        let prior = EXPECTED;
        assert!(prior.is_none());
        EXPECTED = Some((address, error));
    }
    operation();
    unsafe {
        let pending = EXPECTED;
        assert!(pending.is_none(), "expected hardware fault did not happen");
    }
}
fn read(address: u64) -> u64 {
    unsafe { machine::probe_read(address) }
}
fn write(address: u64, value: u64) {
    unsafe {
        machine::probe_write(address, value);
    }
}
fn user(operation: u64, address: u64, value: u64) -> u64 {
    unsafe { machine::enter_user(BASE + 0x100000, BASE + 0x103000, operation, address, value) }
}
fn install_user(id: SpaceId) {
    with(|m| {
        m.map(
            id,
            BASE + 0x100000,
            1,
            Permissions::WRITE,
            Source::Anonymous,
        )
        .unwrap();
        let length = addr_of!(machine::user_end) as usize - addr_of!(machine::user_begin) as usize;
        let code = unsafe { core::slice::from_raw_parts(addr_of!(machine::user_begin), length) };
        m.write(id, BASE + 0x100000, code).unwrap();
        m.protect(id, BASE + 0x100000, Permissions::EXECUTE)
            .unwrap();
        m.map(
            id,
            BASE + 0x102000,
            1,
            Permissions::WRITE,
            Source::Anonymous,
        )
        .unwrap();
        m.fault(id, BASE + 0x102000, Access::Write).unwrap();
    });
}
#[no_mangle]
extern "C" fn kernel_main(magic: u32, information: u32) -> ! {
    machine::serial_init();
    machine::initialize();
    machine::print(format_args!("ELARA_MEMORY_BOOT\n"));
    let pool = machine::physical::<8192>(magic, information);
    let initial = pool.stats();
    assert!(initial.free > 4096);
    let backend = Paging::new(8192 * PAGE_SIZE);
    unsafe {
        MEMORY
            .value
            .get()
            .write(Some(MemoryManager::new(pool, backend)));
    }
    let mut scheduler = Scheduler::new();
    pass("firmware_map");
    // Real allocator backing comes from the same physical ledger as task pages.
    let arena = with(|m| m.kernel_allocate(64, 1).unwrap());
    let arena_address = with(|m| m.kernel_address(&arena).unwrap());
    ALLOCATOR.initialize(arena_address as usize, 64 * PAGE_BYTES);
    let allocated = ALLOCATOR.allocated();
    {
        let mut values = Vec::with_capacity(4096);
        for i in 0..4096 {
            values.push(i as u64 * 17);
        }
        let boxed = Box::new([0x55u64; 64]);
        assert_eq!(values[4095], 4095 * 17);
        assert_eq!(boxed[63], 0x55);
        assert!(ALLOCATOR.allocated() > allocated);
        let aligned = unsafe {
            alloc::alloc::alloc(core::alloc::Layout::from_size_align(512, 4096).unwrap())
        };
        assert!(!aligned.is_null() && (aligned as usize).is_multiple_of(4096));
        unsafe {
            alloc::alloc::dealloc(
                aligned,
                core::alloc::Layout::from_size_align(512, 4096).unwrap(),
            );
        }
    }
    assert_eq!(ALLOCATOR.allocated(), allocated);
    pass("kernel_heap");
    let (t, a) = create(&mut scheduler, 8);
    with(|m| {
        m.map(a, BASE, 2, Permissions::WRITE, Source::Anonymous)
            .unwrap()
    });
    active(Some(a));
    let before = unsafe { FAULTS };
    assert_eq!(read(BASE), 0);
    assert_eq!(unsafe { FAULTS }, before + 1);
    write(BASE, 0x1122334455667788);
    assert_eq!(read(BASE), 0x1122334455667788);
    pass("demand_zero");
    let (u, b) = create(&mut scheduler, 8);
    with(|m| {
        m.map(b, BASE, 2, Permissions::WRITE, Source::Anonymous)
            .unwrap()
    });
    let cr3a = with(|m| m.backend().cr3());
    active(Some(b));
    assert_ne!(with(|m| m.backend().cr3()), cr3a);
    assert_eq!(read(BASE), 0);
    write(BASE, 0xbb);
    active(Some(a));
    assert_eq!(read(BASE), 0x1122334455667788);
    pass("cr3_isolation");
    let child_task = scheduler.spawn(10, None, None).unwrap();
    let child = with(|m| m.fork(a, child_task, limit(8)).unwrap());
    active(Some(child));
    let before = unsafe { FAULTS };
    write(BASE, 0xcc);
    assert_eq!(
        unsafe { FAULTS },
        before + 1,
        "COW write did not raise a protection fault"
    );
    assert_eq!(read(BASE), 0xcc);
    active(Some(a));
    assert_eq!(read(BASE), 0x1122334455667788);
    pass("copy_on_write");
    // TLB revocation must work even after a translation has already been used.
    with(|m| m.protect(a, BASE, Permissions::READ).unwrap());
    expected(BASE, 3, || write(BASE, 0xff));
    assert_eq!(read(BASE), 0x1122334455667788);
    with(|m| m.unmap(a, BASE).unwrap());
    expected(BASE, 0, || {
        read(BASE);
    });
    pass("tlb_revoke_wp");
    with(|m| {
        m.map(a, BASE, 1, Permissions::WRITE, Source::Anonymous)
            .unwrap()
    });
    write(BASE, 0xc3);
    expected(BASE, 17, || unsafe { machine::probe_exec(BASE) });
    with(|m| m.protect(a, BASE, Permissions::EXECUTE).unwrap());
    unsafe {
        machine::probe_exec(BASE);
    }
    pass("nx_execute");
    // Ring 3 checks test U/S and execute/write permissions in hardware, not bits.
    install_user(a);
    assert_eq!(user(0, BASE, 0), 0xc3);
    expected(BASE, 7, || {
        user(1, BASE, 0);
    });
    expected(0x100000, 5, || {
        user(0, 0x100000, 0);
    });
    with(|m| m.protect(a, BASE, Permissions::WRITE).unwrap());
    expected(BASE, 21, || {
        user(2, BASE, 0);
    });
    user(1, BASE, 0x45);
    assert_eq!(read(BASE), 0x45);
    pass("ring3_permissions");
    expected(BASE + 0x101000, 4, || {
        user(0, BASE + 0x101000, 0);
    });
    pass("guard_page");
    retire(&mut scheduler, t);
    retire(&mut scheduler, u);
    retire(&mut scheduler, child_task);
    let (t, a) = create(&mut scheduler, 4);
    with(|m| {
        m.map(a, BASE, 1, Permissions::WRITE, Source::Anonymous)
            .unwrap()
    });
    active(Some(a));
    write(BASE, 7);
    assert!(matches!(
        with(|m| m.reclaim_one()),
        Reclaim::Compressed { .. }
    ));
    let before = unsafe { FAULTS };
    assert_eq!(read(BASE), 7);
    assert_eq!(unsafe { FAULTS }, before + 1);
    pass("compression_restore");
    with(|m| m.pin(a, BASE).unwrap());
    assert!(matches!(
        with(|m| m.reclaim_one()),
        Reclaim::Blocked { pinned: 1, .. }
    ));
    with(|m| m.unpin(a, BASE).unwrap());
    pass("pin_reclaim");
    let object = with(|m| m.shared_object(1).unwrap());
    with(|m| {
        for address in [BASE + PAGE_SIZE, BASE + 2 * PAGE_SIZE] {
            m.map(
                a,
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
    });
    write(BASE + PAGE_SIZE, 0x9988);
    assert_eq!(read(BASE + 2 * PAGE_SIZE), 0x9988);
    pass("shared_alias");
    scheduler.stop(t, StopReason::OutOfMemory).unwrap();
    assert_eq!(
        with(|m| m.destroy(scheduler.stopped(t).unwrap())),
        Err(VmError::Active)
    );
    active(None);
    assert_eq!(with(|m| m.destroy(scheduler.stopped(t).unwrap())), Ok(3));
    with(|m| m.close_object(object).unwrap());
    scheduler.reap(t).unwrap();
    assert_eq!(with(|m| m.stats().physical.resident), 64);
    pass("stopped_reclaim");
    let low_task = scheduler.spawn(20, None, None).unwrap();
    let low = with(|m| {
        m.create(
            low_task,
            Limit {
                pages: 2,
                priority: 20,
                killable: true,
                protected: false,
            },
        )
        .unwrap()
    });
    with(|m| {
        m.map(low, BASE, 2, Permissions::WRITE, Source::Anonymous)
            .unwrap()
    });
    active(Some(low));
    write(BASE, 0x12);
    write(BASE + PAGE_SIZE, 0x34);
    with(|m| {
        m.pin(low, BASE).unwrap();
        m.pin(low, BASE + PAGE_SIZE).unwrap();
    });
    let free = with(|m| m.stats().physical.free);
    let pressure = with(|m| m.kernel_allocate(free - 8, 1).unwrap());
    let high_task = scheduler.spawn(1, None, None).unwrap();
    let high = with(|m| {
        m.create(
            high_task,
            Limit {
                pages: 1,
                priority: 1,
                killable: false,
                protected: false,
            },
        )
        .unwrap()
    });
    with(|m| {
        m.map(high, BASE, 1, Permissions::WRITE, Source::Anonymous)
            .unwrap()
    });
    let rejected = with(|m| m.resolve(high, BASE, Access::Read)).unwrap_err();
    assert_eq!(rejected.error, VmError::Evict { victim: low_task });
    assert!(matches!(
        rejected.reclaim,
        Reclaim::Blocked { pinned: 2, .. }
    ));
    with(|m| m.unpin(low, BASE).unwrap());
    active(Some(high));
    assert_eq!(read(BASE), 0);
    assert_eq!(with(|m| m.usage(low).unwrap().compressed), 1);
    scheduler.stop(low_task, StopReason::OutOfMemory).unwrap();
    assert_eq!(
        with(|m| m.destroy(scheduler.stopped(low_task).unwrap())),
        Ok(1)
    );
    scheduler.reap(low_task).unwrap();
    retire(&mut scheduler, high_task);
    with(|m| m.kernel_release(pressure).unwrap());
    pass("pressure_oom");
    // The heap is still live, so retain its run until shutdown. No task allocator
    // can reuse its frames. Allocating/returning another run must conserve RAM.
    let free = with(|m| m.stats().physical.free);
    let run = with(|m| m.kernel_allocate(2, 2).unwrap());
    assert_eq!(with(|m| m.stats().physical.free), free - 2);
    with(|m| m.kernel_release(run).unwrap());
    assert_eq!(with(|m| m.stats().physical.free), free);
    assert_eq!(initial.free, free + 64);
    pass("physical_conservation");
    let _keep_heap_owned = arena;
    machine::print(format_args!(
        "ELARA_MEMORY_ACCEPTANCE_OK scenarios=15 faults={}\n",
        unsafe { FAULTS }
    ));
    machine::exit(true)
}
#[no_mangle]
extern "C" fn kernel_page_fault(frame: *mut u64) {
    let address: u64;
    unsafe {
        asm!("mov {}, cr2",out(reg)address,options(nostack));
    }
    unsafe {
        FAULTS += 1;
        let error = frame.add(15).read();
        let cs = frame.add(17).read();
        let expectation = EXPECTED;
        EXPECTED = None;
        if let Some((expected, code)) = expectation {
            assert_eq!(address, expected);
            assert_eq!(error, code);
            let recovery = if cs & 3 == 3 {
                BASE + 0x100000
                    + (addr_of!(machine::user_done) as u64 - addr_of!(machine::user_begin) as u64)
            } else {
                machine::probe_recover as *const () as u64
            };
            frame.add(16).write(recovery);
            machine::print(format_args!(
                "EXPECTED_PF cr2={:#x} code={} cpl={}\n",
                address,
                error,
                cs & 3
            ));
            return;
        }
        assert_eq!(error & 8, 0, "reserved page-table bit");
        let access = if error & 16 != 0 {
            Access::Execute
        } else if error & 2 != 0 {
            Access::Write
        } else {
            Access::Read
        };
        let id = ACTIVE.expect("fault without active space");
        let result = with(|m| m.resolve(id, address, access));
        assert!(
            result.is_ok(),
            "unhandled PF address={:#x} error={} result={:?}",
            address,
            error,
            result
        );
    }
}
#[no_mangle]
extern "C" fn kernel_fatal() -> ! {
    machine::print(format_args!("FAIL unexpected processor exception\n"));
    machine::exit(false)
}
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    machine::print(format_args!("FAIL {}\n", info));
    machine::exit(false)
}
