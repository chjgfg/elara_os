#![no_std]
#![no_main]
#[path = "../../device/baremetal/rtc.rs"]
mod cmos;
#[allow(dead_code)]
#[path = "../../task_runtime/baremetal/machine.rs"]
mod machine;
#[allow(dead_code, unused_imports)]
#[path = "../../task_runtime/policy/mod.rs"]
mod policy;
#[path = "../../device/rtc.rs"]
mod rtc_device;
#[allow(dead_code, unused_imports)]
#[path = "../mod.rs"]
mod timekeeping;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU64, Ordering};
use core::{assert, assert_eq, format_args, panic};
use policy::{Dispatch, Event, Realtime, Scheduler, State, StopReason, TaskKey, TimerWheel};
use timekeeping::*;
macro_rules! log{($($a:tt)*)=>{machine::print(format_args!($($a)*))}}
struct Kernel {
    scheduler: Scheduler,
    wheel: TimerWheel,
    stacks: [usize; 16],
    measurement: Measurement,
    events: [(u64, u32); 8],
    count: usize,
    mode: u8,
}
#[derive(Clone, Copy)]
enum Measurement {
    NotStarted,
    Running {
        epoch: u64,
        hog: TaskKey,
        sleeper: TaskKey,
    },
}
static mut KERNEL: MaybeUninit<Kernel> = MaybeUninit::uninit();
static WOKE: AtomicU64 = AtomicU64::new(0);
fn kernel<T>(f: impl FnOnce(&mut Kernel) -> T) -> T {
    let enabled = machine::disable();
    // SAFETY: constructed before interrupts start; this single-core entry masks
    // IRQs for the whole borrow. NMI never accesses KERNEL. Closures do not reenter.
    let r = unsafe { f((&mut *core::ptr::addr_of_mut!(KERNEL)).assume_init_mut()) };
    machine::restore(enabled);
    r
}
fn now() -> u64 {
    kernel(|k| k.scheduler.now())
}
fn sleep(deadline: u64) {
    let enabled = machine::disable();
    kernel(|k| {
        let key = k.scheduler.current().unwrap();
        assert!(deadline > k.scheduler.now());
        k.wheel.schedule(deadline, Event::Wake(key)).unwrap();
        k.scheduler.sleep(key).unwrap();
    });
    machine::reschedule();
    machine::restore(enabled);
}
fn complete_controller_period() {
    let enabled = machine::disable();
    kernel(|k| {
        let key = k.scheduler.current().unwrap();
        k.scheduler.complete_period(key).unwrap();
    });
    machine::reschedule();
    machine::restore(enabled);
}
extern "C" fn idle() -> ! {
    loop {
        machine::halt()
    }
}
extern "C" fn hog() -> ! {
    loop {
        core::hint::spin_loop()
    }
}
extern "C" fn sleeper() -> ! {
    WOKE.store(now(), Ordering::SeqCst);
    let enabled = machine::disable();
    kernel(|k| {
        let key = k.scheduler.current().unwrap();
        k.scheduler.stop(key, StopReason::Exited).unwrap();
    });
    machine::reschedule();
    machine::restore(enabled);
    panic!("stopped task resumed")
}
fn rtc_read() -> UtcDateTime {
    rtc_device::read(
        &mut cmos::Cmos::acquire().unwrap(),
        CenturyPolicy::Register(0x32),
    )
    .expect("RTC hardware read")
}
fn display(d: UtcDateTime) {
    log!(
        "RTC {:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z unix={} century=0x32\n",
        d.year,
        d.month,
        d.day,
        d.hour,
        d.minute,
        d.second,
        d.to_timestamp().unwrap().unix_seconds()
    );
}
struct HardwareRtc;
impl CommandRtc for HardwareRtc {
    fn read(&mut self) -> Result<UtcDateTime, RtcError> {
        rtc_device::RtcCommandAdapter {
            bus: &mut cmos::Cmos::acquire()?,
            policy: CenturyPolicy::Register(0x32),
        }
        .read()
    }
    fn write(
        &mut self,
        date: UtcDateTime,
        service: &TimeService,
        permit: &RtcWritePermit,
    ) -> Result<UtcDateTime, RtcError> {
        rtc_device::RtcCommandAdapter {
            bus: &mut cmos::Cmos::acquire()?,
            policy: CenturyPolicy::Register(0x32),
        }
        .write(date, service, permit)
    }
}
fn command(
    service: &mut TimeService,
    domain: &ClockDomain,
    authority: CommandAuthority<'_>,
    text: &str,
) {
    let result = execute_command(
        service,
        domain.sample(now()),
        &mut HardwareRtc,
        authority,
        text,
    )
    .expect("hardware command");
    log!("COMMAND {} => {} exit=0\n", text, result.as_str());
}
extern "C" fn controller() -> ! {
    let measurement_flags = machine::disable();
    let initial = rtc_read();
    display(initial);
    let mode = kernel(|k| k.mode);
    if mode == 1 && initial.year == 2042 {
        assert_eq!(initial.month, 12);
        assert_eq!(initial.day, 31);
        log!("PASS rtc_retained_same_vm_reset\nTIMEKEEPING_ACCEPTANCE_OK\n");
        machine::exit(true)
    }
    // Establish the measurement only after RTC/composition setup. Between waits,
    // keep IRQs masked so serial output cannot consume the workload's ticks.
    // The original task contexts run with IRQs enabled during every wait.
    let domain = ClockDomain::new(TickRate::new(1193182, 11932).unwrap()).unwrap();
    let (mut service, control, rtc_permit) = TimeService::bootstrap(&domain).unwrap();
    service
        .initialize(
            domain.sample(now()),
            initial.to_timestamp().unwrap(),
            ClockSource::Rtc,
            &control,
        )
        .unwrap();
    let epoch = kernel(|k| {
        let epoch = k.scheduler.now();
        let h = k
            .scheduler
            .spawn(
                1,
                None,
                Some(Realtime {
                    budget: 3,
                    period: 40,
                    blocking: 0,
                }),
            )
            .unwrap();
        k.stacks[h.slot()] = machine::context(h.slot(), hog);
        let s = k.scheduler.spawn(1, None, None).unwrap();
        k.stacks[s.slot()] = machine::context(s.slot(), sleeper);
        k.scheduler.sleep(s).unwrap();
        k.wheel.schedule(epoch + 12, Event::Wake(s)).unwrap();
        for (tick, value) in [(5, 1), (8, 2), (12, 3)] {
            k.wheel
                .schedule(epoch + tick, Event::Signal(value))
                .unwrap();
        }
        k.measurement = Measurement::Running {
            epoch,
            hog: h,
            sleeper: s,
        };
        epoch
    });
    for (tick, utc, offset) in [
        (1, 253402300000i64, 0),
        (2, -62135500000, 480),
        (4, 0, -300),
    ] {
        sleep(epoch + tick);
        let enabled = machine::disable();
        let n = now();
        assert_eq!(
            n,
            epoch + tick,
            "controller missed its exact monotonic wake"
        );
        if tick < 3 {
            kernel(|k| {
                let Measurement::Running { hog, .. } = k.measurement else {
                    panic!("measurement not started")
                };
                assert_eq!(k.scheduler.state(hog), Ok(State::Ready));
                assert_eq!(
                    k.scheduler.remaining(hog),
                    Ok(3 - tick),
                    "jump must occur with budget still pending"
                );
            });
        }
        let old = service.read(domain.sample(n)).unwrap();
        service
            .set(
                domain.sample(n),
                UtcTimestamp::from_unix_seconds(utc).unwrap(),
                0,
                ClockSource::Manual,
                &control,
            )
            .unwrap();
        service.set_offset(offset, &control).unwrap();
        assert_eq!(now(), n, "wall mutation changed scheduler tick");
        let new = service.read(domain.sample(n)).unwrap();
        assert_eq!(new.utc.unix_seconds(), utc);
        log!(
            "JUMP tick={} old={} new={} offset={}\n",
            n - epoch,
            old.utc.unix_seconds(),
            new.utc.unix_seconds(),
            offset
        );
        machine::restore(enabled);
    }
    sleep(epoch + 15);
    kernel(|k| {
        let Measurement::Running { hog, sleeper, .. } = k.measurement else {
            panic!("measurement not started")
        };
        assert_eq!(
            k.scheduler.state(hog),
            Ok(State::Stopped(StopReason::BudgetExceeded)),
            "wall jump reset execution budget"
        );
        assert_eq!(
            k.scheduler.state(sleeper),
            Ok(State::Stopped(StopReason::Exited))
        );
        assert_eq!(
            WOKE.load(Ordering::SeqCst),
            epoch + 12,
            "wall jump changed sleep deadline"
        );
        assert_eq!(
            &k.events[..k.count],
            &[(5, 1), (8, 2), (12, 3)],
            "wall jump changed timer order/count/deadline"
        );
        log!("PASS monotonic_isolation physical_pit_irq=true budget_stop=3 wake=12 timers=5,8,12 tick={} epoch={}\n",k.scheduler.now() - epoch, epoch);
    });
    command(&mut service, &domain, CommandAuthority::ReadOnly, "utc");
    command(
        &mut service,
        &domain,
        CommandAuthority::Control(&control),
        "offset 480",
    );
    command(&mut service, &domain, CommandAuthority::ReadOnly, "local");
    command(&mut service, &domain, CommandAuthority::ReadOnly, "unix");
    command(&mut service, &domain, CommandAuthority::ReadOnly, "status");
    command(
        &mut service,
        &domain,
        CommandAuthority::ReadOnly,
        "rtc-read",
    );
    assert_eq!(
        execute_command(
            &mut service,
            domain.sample(now()),
            &mut HardwareRtc,
            CommandAuthority::ReadOnly,
            "set 2030-01-01T00:00:00Z"
        )
        .err(),
        Some(CommandError::Unauthorized)
    );
    assert_eq!(
        execute_command(
            &mut service,
            domain.sample(now()),
            &mut HardwareRtc,
            CommandAuthority::ReadOnly,
            "rtc-write 2030-01-01T00:00:00Z"
        )
        .err(),
        Some(CommandError::Unauthorized)
    );
    let before = rtc_read().to_timestamp().unwrap();
    command(
        &mut service,
        &domain,
        CommandAuthority::Control(&control),
        "set 2030-01-01T00:00:00Z",
    );
    let after = rtc_read().to_timestamp().unwrap();
    assert!(
        (0..=1).contains(&(after.unix_seconds() - before.unix_seconds())),
        "wall set unexpectedly wrote RTC"
    );
    log!("PASS hardware_commands read_write_permissions_separate=true denied_exit=3 wall_set_did_not_write_rtc=true\n");
    if mode == 1 {
        let target = UtcDateTime::new(2042, 12, 31, 23, 59, 58).unwrap();
        command(
            &mut service,
            &domain,
            CommandAuthority::RtcWrite(&rtc_permit),
            "rtc-write 2042-12-31T23:59:58Z",
        );
        assert_eq!(rtc_read(), target);
        log!("PASS rtc_explicit_write_readback\nREADY_SYSTEM_RESET\n");
        machine::restore(measurement_flags);
        loop {
            machine::halt()
        }
    }
    // Realtime contexts must finish each reservation before its deadline. Use
    // the original period-release API rather than sleeping past an RT deadline.
    while now() < epoch + 330 {
        complete_controller_period();
    }
    let later = rtc_read();
    display(later);
    assert!(
        later.to_timestamp().unwrap().unix_seconds()
            > initial.to_timestamp().unwrap().unix_seconds()
    );
    if initial.year == 1999 {
        assert_eq!(later.year, 2000);
        assert_eq!(later.month, 1);
        assert_eq!(later.day, 1);
    }
    if initial.year == 2000 && initial.month == 2 && initial.day == 28 {
        assert_eq!(later.month, 2);
        assert_eq!(later.day, 29);
    }
    log!("PASS rtc_progress_and_calendar_boundary\nTIMEKEEPING_ACCEPTANCE_OK\n");
    machine::restore(measurement_flags);
    machine::exit(true)
}
#[no_mangle]
extern "C" fn kernel_main(magic: u32, info: u32) -> ! {
    machine::serial_init();
    let _ = machine::boot_region(magic, info);
    let mode = machine::boot_command(info);
    log!("ELARA_TIMEKEEPING_BOOT mode={}\n", mode);
    let mut scheduler = Scheduler::new();
    let wheel = TimerWheel::new();
    let mut stacks = [0; 16];
    // EDF ranks deadlines before base priority. Give the bounded controller a
    // real admitted reservation, earlier than the hog; never bypass dispatch.
    let c = scheduler
        .spawn(
            0,
            None,
            Some(Realtime {
                budget: 2,
                period: 32,
                blocking: 0,
            }),
        )
        .unwrap();
    stacks[c.slot()] = machine::context(c.slot(), controller);
    let i = scheduler.spawn(255, None, None).unwrap();
    stacks[i.slot()] = machine::context(i.slot(), idle);
    let Dispatch::Run(first) = scheduler.dispatch() else {
        panic!("no first task")
    };
    let stack = stacks[first.slot()];
    unsafe {
        core::ptr::addr_of_mut!(KERNEL).write(MaybeUninit::new(Kernel {
            scheduler,
            wheel,
            stacks,
            measurement: Measurement::NotStarted,
            events: [(0, 0); 8],
            count: 0,
            mode,
        }));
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
        if software == 0 {
            machine::acknowledge_timer();
            k.scheduler.advance_tick().unwrap();
            let tick = k.scheduler.now();
            if let Measurement::Running { epoch, hog, .. } = k.measurement {
                if tick == epoch + 3 {
                    assert_eq!(
                        k.scheduler.state(hog),
                        Ok(State::Stopped(StopReason::BudgetExceeded)),
                        "hardware execution budget delayed"
                    );
                }
            }
            let due = k.wheel.advance(tick).unwrap();
            for e in due.iter() {
                match e {
                    Event::Wake(key) => k.scheduler.wake(key).unwrap(),
                    Event::Signal(v) => {
                        assert!(k.count < 8);
                        let Measurement::Running { epoch, .. } = k.measurement else {
                            panic!("unmeasured signal")
                        };
                        k.events[k.count] = (tick - epoch, v);
                        k.count += 1;
                    }
                }
            }
            assert!(tick < 600, "hardware watchdog");
        }
        let Dispatch::Run(next) = k.scheduler.dispatch() else {
            panic!("no runnable task")
        };
        k.stacks[next.slot()]
    })
}
#[no_mangle]
extern "C" fn kernel_fault() -> ! {
    log!("FAIL CPU_FAULT\n");
    machine::exit(false)
}
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    log!("FAIL {}\n", info);
    machine::exit(false)
}
