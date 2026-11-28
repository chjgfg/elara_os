#![no_std]
#![no_main]
mod machine;
#[allow(dead_code, unused_imports)]
#[path = "../policy/mod.rs"]
mod policy;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU64, Ordering};
use core::{assert, assert_eq, format_args, matches, panic};
use policy::*;
struct Kernel {
    scheduler: Scheduler,
    wheel: TimerWheel,
    stacks: [usize; TASKS],
    keys: [Option<TaskKey>; TASKS],
    signals: u64,
    switches: u64,
    scenario: u8,
    io: IoShaper,
    memory: FramePool,
    workspaces: [Option<Frame>; TASKS],
    retired: [bool; TASKS],
    retired_pages: usize,
    oom_victims: usize,
}
impl Kernel {
    fn retire_stopped(&mut self) {
        for key in self.keys.into_iter().flatten() {
            if matches!(self.scheduler.state(key), Ok(State::Stopped(_))) {
                self.wheel.cancel_task(key);
                if self.scheduler.current() != Some(key) && !self.retired[key.slot()] {
                    let proof = self.scheduler.stopped(key).unwrap();
                    self.retired_pages += self.memory.reclaim(proof).unwrap();
                    self.io.retire(key).unwrap();
                    self.workspaces[key.slot()] = None;
                    self.retired[key.slot()] = true;
                }
            }
        }
    }
    fn allocate(&mut self, key: TaskKey) -> Result<Frame, MemoryError> {
        for _ in 0..TASKS {
            match self.memory.allocate(key) {
                Allocation::Allocated(frame) => {
                    machine::zero_page(frame.address());
                    return Ok(frame);
                }
                Allocation::Evict { victim } => {
                    // The caller is running (or this is boot); never reclaim its stack.
                    assert_ne!(self.scheduler.current(), Some(victim));
                    self.scheduler
                        .stop(victim, StopReason::OutOfMemory)
                        .unwrap();
                    self.oom_victims += 1;
                    self.retire_stopped();
                    assert_eq!(
                        self.memory.used(victim),
                        Err(MemoryError::Stale),
                        "stopped victim pages not reclaimed"
                    );
                }
                Allocation::Denied(error) => return Err(error),
            }
        }
        Err(MemoryError::Exhausted)
    }
}
static mut KERNEL: MaybeUninit<Kernel> = MaybeUninit::uninit();
static HOG_A: AtomicU64 = AtomicU64::new(0);
static HOG_B: AtomicU64 = AtomicU64::new(0);
static WITNESS: AtomicU64 = AtomicU64::new(0);
static PERIODS: AtomicU64 = AtomicU64::new(0);
static IO_LAST: AtomicU64 = AtomicU64::new(u64::MAX);
static IO_DONE: AtomicU64 = AtomicU64::new(0);
macro_rules! log {($($arg:tt)*)=>{machine::print(format_args!($($arg)*))};}
fn kernel<T>(f: impl FnOnce(&mut Kernel) -> T) -> T {
    let enabled = machine::disable();
    let result = unsafe { f((&mut *core::ptr::addr_of_mut!(KERNEL)).assume_init_mut()) };
    machine::restore(enabled);
    result
}
fn now() -> u64 {
    kernel(|k| k.scheduler.now())
}
fn yield_now() {
    machine::reschedule();
}
fn sleep_until(deadline: u64) {
    let enabled = machine::disable();
    let sleeping = kernel(|k| {
        if deadline <= k.scheduler.now() {
            return false;
        }
        let key = k.scheduler.current().unwrap();
        k.wheel.schedule(deadline, Event::Wake(key)).unwrap();
        k.scheduler.sleep(key).unwrap();
        true
    });
    if sleeping {
        yield_now();
    }
    machine::restore(enabled);
}
fn exit_task() -> ! {
    let enabled = machine::disable();
    kernel(|k| {
        let key = k.scheduler.current().unwrap();
        k.wheel.cancel_task(key);
        k.scheduler.stop(key, StopReason::Exited).unwrap();
    });
    yield_now();
    machine::restore(enabled);
    panic!("stopped task resumed")
}
fn unlock(lock: u8) {
    kernel(|k| {
        let key = k.scheduler.current().unwrap();
        k.scheduler.unlock(key, lock).unwrap();
    });
    yield_now();
}
fn lock(lock: u8) {
    let enabled = machine::disable();
    let result = kernel(|k| {
        let key = k.scheduler.current().unwrap();
        k.scheduler.lock(key, lock).unwrap()
    });
    if matches!(result, LockResult::Blocked { .. }) {
        yield_now();
    }
    machine::restore(enabled);
}
extern "C" fn idle() -> ! {
    loop {
        machine::halt();
    }
}
extern "C" fn hog_a() -> ! {
    loop {
        HOG_A.fetch_add(1, Ordering::Relaxed);
    }
}
extern "C" fn hog_b() -> ! {
    loop {
        HOG_B.fetch_add(1, Ordering::Relaxed);
    }
}
extern "C" fn periodic() -> ! {
    loop {
        let start = now();
        while now() == start {
            core::hint::spin_loop();
        }
        PERIODS.fetch_add(1, Ordering::Relaxed);
        let enabled = machine::disable();
        kernel(|k| {
            let key = k.scheduler.current().unwrap();
            k.scheduler.complete_period(key).unwrap();
        });
        yield_now();
        machine::restore(enabled);
    }
}
extern "C" fn low_owner() -> ! {
    let start = now();
    while now() < start + 2 {
        HOG_A.fetch_add(1, Ordering::Relaxed);
    }
    WITNESS.fetch_or(1, Ordering::SeqCst);
    unlock(0);
    exit_task()
}
extern "C" fn middle_owner() -> ! {
    assert_eq!(WITNESS.load(Ordering::SeqCst) & 1, 1);
    WITNESS.fetch_or(2, Ordering::SeqCst);
    unlock(0);
    unlock(1);
    exit_task()
}
extern "C" fn high_waiter() -> ! {
    assert_eq!(WITNESS.load(Ordering::SeqCst) & 3, 3);
    assert_eq!(
        HOG_B.load(Ordering::Relaxed),
        0,
        "medium task ran ahead of donated owners"
    );
    WITNESS.fetch_or(4, Ordering::SeqCst);
    unlock(1);
    exit_task()
}
extern "C" fn sleeper() -> ! {
    assert_eq!(now(), 33);
    WITNESS.fetch_or(8, Ordering::SeqCst);
    exit_task()
}
extern "C" fn supervisor() -> ! {
    kernel(|k| match k.scenario {
        0 => {
            assert!(HOG_A.load(Ordering::Relaxed) > 0 && HOG_B.load(Ordering::Relaxed) > 0);
            assert!(k.switches >= 4);
            log!(
                "PASS preemption ticks={} switches={} nonyield_a={} nonyield_b={}\n",
                k.scheduler.now(),
                k.switches,
                HOG_A.load(Ordering::Relaxed),
                HOG_B.load(Ordering::Relaxed)
            );
        }
        1 => {
            assert!(PERIODS.load(Ordering::Relaxed) >= 3);
            assert_eq!(
                k.scheduler.state(k.keys[2].unwrap()),
                Ok(State::Stopped(StopReason::BudgetExceeded))
            );
            assert_eq!(
                k.scheduler.state(k.keys[3].unwrap()),
                Ok(State::Stopped(StopReason::DeadlineMiss))
            );
            log!("PASS realtime periods={} overrun=stopped missed_deadline=stopped admission=bounded ticks={}\n",PERIODS.load(Ordering::Relaxed),k.scheduler.now());
        }
        2 => {
            assert_eq!(
                WITNESS.load(Ordering::SeqCst) & 7,
                7,
                "PI chain did not complete; low_work={} medium_work={}",
                HOG_A.load(Ordering::Relaxed),
                HOG_B.load(Ordering::Relaxed)
            );
            assert_eq!(k.scheduler.priority(k.keys[1].unwrap()), Ok(90));
            assert_eq!(k.scheduler.priority(k.keys[2].unwrap()), Ok(80));
            log!("PASS inheritance transitive_chain=3 medium_bypass=0 donation_reverted=true\n");
        }
        3 => {
            assert_eq!(WITNESS.load(Ordering::SeqCst) & 8, 8);
            assert_eq!(k.signals, 7);
            assert!(k.wheel.is_empty());
            log!("PASS wheel physical_irq=true wake_tick=33 wrap_event=65 cancelled_absent=true\n");
        }
        7 => {
            let low = k.keys[1].unwrap();
            let high = k.keys[2].unwrap();
            assert_eq!(
                k.scheduler.state(low),
                Ok(State::Stopped(StopReason::OutOfMemory))
            );
            assert_eq!(
                k.scheduler.state(high),
                Ok(State::Stopped(StopReason::Exited))
            );
            assert_eq!(k.oom_victims, 1);
            assert_eq!(k.memory.used(low), Err(MemoryError::Stale));
            assert_eq!(k.memory.used(high), Err(MemoryError::Stale));
            assert_eq!(k.memory.free(), 254);
            assert!(
                k.retired_pages >= 254,
                "task memory did not return to shared pool"
            );
            assert_eq!(WITNESS.load(Ordering::SeqCst), 16);
        }
        8 => {
            let high = k.keys[2].unwrap();
            assert!(
                !matches!(
                    k.scheduler.state(high),
                    Ok(State::Stopped(StopReason::BudgetExceeded))
                ),
                "lock blocking consumed own WCET"
            );
            assert_eq!(WITNESS.load(Ordering::SeqCst), 32);
            assert_eq!(k.scheduler.state(high), Ok(State::PeriodWait));
            assert!(k.scheduler.remaining(high).unwrap() >= 2);
            assert!(k.scheduler.blocking_remaining(high).unwrap() < 4);
            log!("PASS realtime_inheritance execution_budget_preserved=true blocking_bounded=true medium_bypass=0\n");
        }
        _ => panic!("unexpected supervisor scenario"),
    });
    if kernel(|k| k.scenario) == 7 {
        let recycled = kernel(|k| {
            let old = k.keys[1].unwrap();
            k.scheduler.reap(old).unwrap();
            let new = spawn(k, 1, None, recycled_task);
            assert_eq!(new.slot(), old.slot());
            assert_ne!(new, old);
            new
        });
        sleep_until(now() + 2);
        kernel(|k| {
            assert_eq!(WITNESS.load(Ordering::SeqCst), 80);
            assert_eq!(
                k.scheduler.state(recycled),
                Ok(State::Stopped(StopReason::Exited))
            );
            assert_eq!(
                k.memory.used(recycled),
                Err(MemoryError::Stale),
                "reused task slot leaked physical pages"
            );
            assert_eq!(
                k.memory.free(),
                254,
                "reused task slot leaked physical pages"
            );
            assert_eq!(
                k.io.admit(recycled, 512, k.scheduler.now()),
                IoAdmission::Denied(IoError::Stale)
            );
        });
        log!("PASS memory_lifecycle running_victim=true off_cpu_reclaim=true exit_reclaimed=true reused_slot=true free=254 managed=256 reserved_stack_bytes=524288\n");
    }
    log!("ELARA_BAREMETAL_ACCEPTANCE_OK\n");
    machine::exit(true)
}
fn spawn(
    k: &mut Kernel,
    priority: u8,
    rt: Option<Realtime>,
    entry: extern "C" fn() -> !,
) -> TaskKey {
    let key = k.scheduler.spawn(priority, None, rt).unwrap();
    k.retired[key.slot()] = false;
    k.memory
        .register(
            key,
            MemoryLimit {
                pages: 256,
                priority,
                protected: priority <= 1 || priority == 255,
                killable: priority > 1 && priority != 255,
            },
        )
        .unwrap();
    k.workspaces[key.slot()] = Some(k.allocate(key).unwrap());
    k.io.register(
        key,
        Bandwidth {
            bytes: 512,
            period: 7,
            burst: 512,
        },
    )
    .unwrap();
    k.stacks[key.slot()] = machine::context(key.slot(), entry);
    k.keys[key.slot()] = Some(key);
    key
}
fn sleeping(k: &mut Kernel, key: TaskKey, deadline: u64) {
    k.scheduler.sleep(key).unwrap();
    k.wheel.schedule(deadline, Event::Wake(key)).unwrap();
}
#[no_mangle]
extern "C" fn kernel_main(magic: u32, info: u32) -> ! {
    machine::serial_init();
    let region = machine::boot_region(magic, info);
    let scenario = machine::boot_command(info);
    log!(
        "ELARA runtime-kernel x86_64 scenario={} usable_start={:#x} managed_frames={}\n",
        scenario,
        region.0,
        region.1
    );
    if scenario == 4 {
        memory_acceptance(region.0);
        log!("ELARA_BAREMETAL_ACCEPTANCE_OK\n");
        machine::exit(true);
    }
    let rate = Bandwidth {
        bytes: 512,
        period: 5,
        burst: 512,
    };
    let mut k = Kernel {
        scheduler: Scheduler::new(),
        wheel: TimerWheel::new(),
        stacks: [0; TASKS],
        keys: [None; TASKS],
        signals: 0,
        switches: 0,
        scenario,
        io: IoShaper::new(rate).unwrap(),
        memory: FramePool::new(region.0, region.1, 2).unwrap(),
        workspaces: core::array::from_fn(|_| None),
        retired: [false; TASKS],
        retired_pages: 0,
        oom_victims: 0,
    };
    if matches!(scenario, 5 | 6) {
        spawn(&mut k, 1, None, io_task);
        if scenario == 6 {
            spawn(&mut k, 1, None, io_task);
        }
    } else if scenario == 9 {
        spawn(&mut k, 1, None, io_fault_task);
    } else {
        let supervisor = spawn(&mut k, 0, None, supervisor);
        sleeping(
            &mut k,
            supervisor,
            match scenario {
                0 => 8,
                1 => 32,
                2 => 10,
                3 => 70,
                7 => 15,
                8 => 12,
                _ => panic!("unknown scenario"),
            },
        );
        match scenario {
            0 => {
                spawn(&mut k, 80, None, hog_a);
                spawn(&mut k, 80, None, hog_b);
            }
            1 => {
                spawn(
                    &mut k,
                    40,
                    Some(Realtime {
                        budget: 3,
                        period: 10,
                        blocking: 0,
                    }),
                    periodic,
                );
                spawn(
                    &mut k,
                    50,
                    Some(Realtime {
                        budget: 2,
                        period: 20,
                        blocking: 0,
                    }),
                    hog_a,
                );
                let missed = spawn(
                    &mut k,
                    60,
                    Some(Realtime {
                        budget: 1,
                        period: 30,
                        blocking: 0,
                    }),
                    hog_b,
                );
                k.scheduler.sleep(missed).unwrap();
                assert_eq!(
                    k.scheduler.spawn(
                        0,
                        None,
                        Some(Realtime {
                            budget: 9,
                            period: 10,
                            blocking: 0
                        })
                    ),
                    Err(ScheduleError::Admission)
                );
                spawn(&mut k, 80, None, hog_b);
            }
            2 => {
                let low = spawn(&mut k, 90, None, low_owner);
                let middle = spawn(&mut k, 80, None, middle_owner);
                let high = spawn(&mut k, 1, None, high_waiter);
                spawn(&mut k, 50, None, hog_b);
                k.scheduler.lock(low, 0).unwrap();
                k.scheduler.lock(middle, 1).unwrap();
                k.scheduler.lock(middle, 0).unwrap();
                k.scheduler.lock(high, 1).unwrap();
            }
            3 => {
                let sleeper = spawn(&mut k, 1, None, sleeper);
                sleeping(&mut k, sleeper, 33);
                k.wheel.schedule(1, Event::Signal(1)).unwrap();
                k.wheel.schedule(33, Event::Signal(2)).unwrap();
                k.wheel.schedule(65, Event::Signal(4)).unwrap();
                let cancelled = k.wheel.schedule(33, Event::Signal(128)).unwrap();
                k.wheel.cancel(cancelled).unwrap();
                spawn(&mut k, 80, None, hog_a);
            }
            7 => {
                spawn(&mut k, 100, None, hog_a);
                let high = spawn(&mut k, 1, None, oom_task);
                sleeping(&mut k, high, 3);
            }
            8 => {
                let low = spawn(&mut k, 100, None, rt_low_owner);
                let high = spawn(
                    &mut k,
                    1,
                    Some(Realtime {
                        budget: 3,
                        period: 20,
                        blocking: 4,
                    }),
                    rt_waiter,
                );
                spawn(&mut k, 50, None, hog_b);
                k.scheduler.lock(low, 0).unwrap();
                k.scheduler.lock(high, 0).unwrap();
            }
            _ => panic!("unknown scenario"),
        }
    }
    spawn(&mut k, 255, None, idle);
    if scenario == 7 {
        let low = k.keys[1].unwrap();
        while k.memory.free() > 2 {
            let frame = k.allocate(low).unwrap();
            machine::page_pattern(frame.address(), 0xa5);
        }
    }
    let Dispatch::Run(first) = k.scheduler.dispatch() else {
        panic!("no initial task")
    };
    let stack = k.stacks[first.slot()];
    unsafe {
        core::ptr::addr_of_mut!(KERNEL).write(MaybeUninit::new(k));
    }
    machine::initialize_interrupts();
    machine::start(stack)
}
#[no_mangle]
extern "C" fn kernel_interrupt(stack: usize, software: u64) -> usize {
    kernel(|k| {
        if let Some(key) = k.scheduler.current() {
            k.stacks[key.slot()] = stack;
        }
        let next = if software == 0 {
            machine::acknowledge_timer();
            k.scheduler.advance_tick().unwrap();
            k.retire_stopped();
            let due = k.wheel.advance(k.scheduler.now()).unwrap();
            for event in due.iter() {
                match event {
                    Event::Wake(key) => {
                        k.scheduler.wake(key).unwrap();
                    }
                    Event::Signal(value) => k.signals |= u64::from(value),
                }
            }
            if k.scheduler.now() > 500 {
                panic!("kernel scenario watchdog");
            }
            if k.scenario == 0 && k.scheduler.now() == 12 {
                assert!(
                    HOG_B.load(Ordering::Relaxed) > 0,
                    "non-yielding task was not preempted"
                );
            }
            if k.scenario == 3 && k.scheduler.now() == 72 {
                assert_eq!(
                    WITNESS.load(Ordering::SeqCst) & 8,
                    8,
                    "timer wheel did not wake sleeping task"
                );
            }
            k.scheduler.dispatch()
        } else {
            k.scheduler.dispatch()
        };
        k.retire_stopped();
        match next {
            Dispatch::Run(key) => {
                assert!(
                    k.memory.used(key).unwrap() > 0,
                    "task has no managed memory"
                );
                if k.stacks[key.slot()] != stack {
                    k.switches += 1;
                }
                k.stacks[key.slot()]
            }
            Dispatch::Idle => panic!("idle task missing"),
        }
    })
}
#[no_mangle]
extern "C" fn kernel_fault() -> ! {
    log!("FAIL hardware exception\n");
    machine::exit(false)
}
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    log!("FAIL kernel panic {}\n", info);
    machine::exit(false)
}

fn memory_acceptance(start: u64) {
    let mut scheduler = Scheduler::new();
    let low = scheduler.spawn(100, None, None).unwrap();
    let high = scheduler.spawn(1, None, None).unwrap();
    let mut pool = FramePool::new(start, 8, 2).unwrap();
    pool.register(
        low,
        MemoryLimit {
            pages: 8,
            priority: 100,
            protected: false,
            killable: true,
        },
    )
    .unwrap();
    pool.register(
        high,
        MemoryLimit {
            pages: 3,
            priority: 1,
            protected: true,
            killable: false,
        },
    )
    .unwrap();
    let mut old: Option<Frame> = None;
    for _ in 0..6 {
        let Allocation::Allocated(frame) = pool.allocate(low) else {
            panic!("low allocation")
        };
        machine::zero_page(frame.address());
        machine::page_pattern(frame.address(), 0xa5);
        machine::check_page(frame.address(), 0xa5);
        old = Some(frame);
    }
    assert_eq!(
        pool.allocate(low),
        Allocation::Denied(MemoryError::Reserved)
    );
    for _ in 0..2 {
        let Allocation::Allocated(frame) = pool.allocate(high) else {
            panic!("protected reserve")
        };
        machine::zero_page(frame.address());
        machine::check_page(frame.address(), 0);
    }
    assert_eq!(pool.allocate(high), Allocation::Evict { victim: low });
    assert_eq!(pool.free(), 0);
    scheduler.stop(low, StopReason::OutOfMemory).unwrap();
    assert_eq!(pool.reclaim(scheduler.reap(low).unwrap()), Ok(6));
    assert!(matches!(
        pool.release(old.unwrap()),
        Err((MemoryError::Stale, _))
    ));
    let Allocation::Allocated(frame) = pool.allocate(high) else {
        panic!("reclaimed allocation")
    };
    machine::zero_page(frame.address());
    machine::check_page(frame.address(), 0);
    assert_eq!(pool.allocate(high), Allocation::Denied(MemoryError::Quota));
    log!("PASS memory physical_pages=true reserve=2 jetsam_reclaimed=6 stale_revoked=true quota=3 zero_on_reuse=true\n");
}
extern "C" fn oom_task() -> ! {
    assert!(HOG_A.load(Ordering::SeqCst) > 0, "jetsam victim never ran");
    for _ in 0..3 {
        let frame = kernel(|k| k.allocate(k.scheduler.current().unwrap()).unwrap());
        machine::check_page(frame.address(), 0);
    }
    let stopped_work = HOG_A.load(Ordering::SeqCst);
    sleep_until(now() + 3);
    assert_eq!(
        HOG_A.load(Ordering::SeqCst),
        stopped_work,
        "jetsam victim resumed"
    );
    WITNESS.store(16, Ordering::SeqCst);
    exit_task()
}
extern "C" fn recycled_task() -> ! {
    WITNESS.fetch_or(64, Ordering::SeqCst);
    exit_task()
}
extern "C" fn rt_low_owner() -> ! {
    let start = now();
    while now() < start + 2 {
        HOG_A.fetch_add(1, Ordering::Relaxed);
    }
    unlock(0);
    exit_task()
}
extern "C" fn rt_waiter() -> ! {
    assert_eq!(HOG_B.load(Ordering::Relaxed), 0);
    kernel(|k| {
        let key = k.scheduler.current().unwrap();
        assert_eq!(
            k.scheduler.remaining(key),
            Ok(3),
            "lock blocking consumed own WCET"
        );
        assert!(k.scheduler.blocking_remaining(key).unwrap() <= 2);
    });
    unlock(0);
    let start = now();
    while now() == start {
        core::hint::spin_loop();
    }
    WITNESS.store(32, Ordering::SeqCst);
    let enabled = machine::disable();
    kernel(|k| {
        k.scheduler
            .complete_period(k.scheduler.current().unwrap())
            .unwrap()
    });
    yield_now();
    machine::restore(enabled);
    panic!("unexpected next RT period in acceptance")
}
struct DeviceLease {
    permit: Option<IoPermit>,
    tick: u64,
}
impl DeviceLease {
    fn finish(mut self, bytes: u64) {
        let permit = self.permit.take().unwrap();
        kernel(|k| k.io.complete(permit, bytes).unwrap());
    }
}
impl Drop for DeviceLease {
    fn drop(&mut self) {
        if let Some(permit) = self.permit.take() {
            kernel(|k| k.io.complete(permit, 0).unwrap());
        }
        unlock(7);
    }
}
fn io_permit() -> DeviceLease {
    loop {
        lock(7);
        match kernel(|k| {
            let key = k.scheduler.current().unwrap();
            k.io.admit(key, 512, k.scheduler.now())
        }) {
            IoAdmission::Permit(p) => {
                kernel(|k| k.io.validate(&p).unwrap());
                assert_eq!(p.bytes(), 512);
                let tick = now();
                let previous = IO_LAST.swap(tick, Ordering::SeqCst);
                assert!(
                    previous == u64::MAX || tick >= previous + 5,
                    "IO bypassed global shaping"
                );
                return DeviceLease {
                    permit: Some(p),
                    tick,
                };
            }
            IoAdmission::Wait { until } => {
                unlock(7);
                sleep_until(until);
            }
            IoAdmission::Denied(e) => {
                unlock(7);
                panic!("IO admission {e:?}");
            }
        }
    }
}
extern "C" fn io_task() -> ! {
    let begin = now();
    let (scenario, slot) = kernel(|k| (k.scenario, k.scheduler.current().unwrap().slot()));
    let base = 8 + slot as u32 * 4;
    let mut previous = None;
    for sector in base..base + 4 {
        let permit = io_permit();
        let tick = permit.tick;
        if let Some(last) = previous {
            assert!(tick >= last + 7, "IO bypassed per-task shaping");
        }
        previous = Some(tick);
        let words = [0xa000 | sector as u16; 256];
        let result = machine::sector_write(sector, &words);
        permit.finish(result.as_ref().copied().unwrap_or_else(|e| e.transferred));
        result.unwrap();
    }
    lock(7);
    machine::flush().unwrap();
    unlock(7);
    for sector in base..base + 4 {
        let permit = io_permit();
        let mut words = [0u16; 256];
        let result = machine::sector_read(sector, &mut words);
        permit.finish(result.as_ref().copied().unwrap_or_else(|e| e.transferred));
        result.unwrap();
        assert_eq!(words, [0xa000 | sector as u16; 256]);
    }
    let done = IO_DONE.fetch_add(1, Ordering::SeqCst) + 1;
    if scenario == 6 && done < 2 {
        exit_task();
    }
    let bytes = if scenario == 6 { 8192 } else { 4096 };
    let minimum = if scenario == 6 { 75 } else { 49 };
    assert!(now() >= begin + minimum);
    assert_eq!(kernel(|k| k.io.totals()), (bytes, bytes));
    log!(
        "PASS {} device=ata-pio bytes={} minimum_ticks={} elapsed_ticks={} readback=true\n",
        if scenario == 6 { "io_global" } else { "io" },
        bytes,
        minimum,
        now() - begin
    );
    log!("ELARA_BAREMETAL_ACCEPTANCE_OK\n");
    machine::exit(true)
}

extern "C" fn io_fault_task() -> ! {
    let permit = io_permit();
    let tick = permit.tick;
    let failure =
        machine::sector_write(8, &[0xa508; 256]).expect_err("disk fault was not injected");
    assert_eq!(failure.error, machine::DeviceError::Fault);
    assert_eq!(failure.transferred, 512);
    permit.finish(failure.transferred);
    kernel(|k| {
        assert_eq!(k.io.totals(), (512, 512), "failed transfer progress lost");
        assert_eq!(
            k.io.admit(k.scheduler.current().unwrap(), 512, tick),
            IoAdmission::Wait { until: tick + 7 }
        );
    });
    let permit = io_permit();
    let mut words = [1u16; 256];
    let bytes = machine::sector_read(8, &mut words).unwrap();
    permit.finish(bytes);
    assert_eq!(words, [0u16; 256], "failed write incorrectly persisted");
    log!("PASS io_failure device=ata-pio injected=EIO transferred=512 charged=512 durable=false retry_free=false unchanged=true\n");
    log!("ELARA_BAREMETAL_ACCEPTANCE_OK\n");
    machine::exit(true)
}
