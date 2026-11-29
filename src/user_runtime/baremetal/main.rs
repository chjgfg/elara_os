#![no_std]
#![no_main]
extern crate alloc;
#[path = "../../task_runtime/policy/mod.rs"]
pub mod runtime_policy;
pub mod task_runtime {
    pub use crate::runtime_policy as policy;
}
#[path = "../../memory/baremetal/acpi.rs"]
mod acpi;
#[path = "../../memory/baremetal/allocator.rs"]
mod allocator;
#[path = "../../memory/baremetal/disk.rs"]
mod disk;
#[allow(dead_code)]
#[path = "../../memory/baremetal/machine.rs"]
mod machine;
#[path = "../../memory/mod.rs"]
pub mod memory;
#[allow(dead_code)]
#[path = "../../memory/baremetal/paging.rs"]
mod paging;
#[allow(dead_code)]
#[path = "../../memory/baremetal/smp.rs"]
mod smp;
#[path = "../mod.rs"]
pub mod user_runtime;
use core::{
    arch::{asm, global_asm},
    cell::UnsafeCell,
    format_args, matches,
    ptr::addr_of_mut,
};
use memory::{Access, MemoryManager, PageRun, SwapStore, Swapping};
use user_runtime::{Boot, Call, DeviceIo, Errno, Exit, IoResult, Pid, Runtime, Spawn, SysResult};
global_asm!(include_str!("context.S"));
#[global_allocator]
static ALLOCATOR: allocator::KernelAllocator = allocator::KernelAllocator::new();
type Processes = Runtime<Swapping<paging::Paging, disk::Ata, 16>, 32768, 128, 1024, 8>;
const APP: &[u8] = include_bytes!(env!("ELARA_USER_ELF"));
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct Context {
    fx: [u8; 512],
    frame: [u64; 22],
}
impl Context {
    const EMPTY: Self = Self {
        fx: [0; 512],
        frame: [0; 22],
    };
    fn user(boot: Boot, mode: u64, output: u64, input: u64, child: u64) -> Self {
        let mut c = Self::EMPTY;
        // x87 control, MXCSR defaults; no inherited supervisor register contents.
        c.fx[..2].copy_from_slice(&0x37fu16.to_le_bytes());
        c.fx[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
        c.frame[0] = input;
        c.frame[1] = child;
        c.frame[2] = output;
        c.frame[3] = mode;
        c.frame[17] = boot.entry;
        c.frame[18] = 0x1b;
        c.frame[19] = 0x202;
        c.frame[20] = boot.stack;
        c.frame[21] = 0x23;
        c
    }
}
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct Stack([u8; 65536]);
static mut STACKS: [Stack; 16] = [Stack([0; 65536]); 16];
static mut CONTEXTS: [Context; 16] = [Context::EMPTY; 16];
struct Io {
    input: usize,
    reads: usize,
    writes: usize,
}
impl DeviceIo for Io {
    fn read(&mut self, object: u64, out: &mut [u8]) -> IoResult {
        assert_eq!(object, 2);
        self.reads += 1;
        let bytes = b"input-stream";
        let n = out.len().min(bytes.len() - self.input);
        out[..n].copy_from_slice(&bytes[self.input..self.input + n]);
        self.input += n;
        IoResult::Complete(n)
    }
    fn write(&mut self, object: u64, bytes: &[u8]) -> IoResult {
        assert_eq!(object, 1);
        self.writes += 1;
        for (completed, b) in bytes.iter().enumerate() {
            let mut ready = false;
            for _ in 0..100000 {
                let status: u8;
                unsafe {
                    asm!("in al, dx",in("dx")0x3fdu16,out("al")status,options(nomem,nostack));
                }
                if status & 0x20 != 0 {
                    ready = true;
                    break;
                }
            }
            if !ready {
                return IoResult::Failed {
                    completed,
                    error: Errno::Again,
                };
            }
            machine::out8(0x3f8, *b);
        }
        IoResult::Complete(bytes.len())
    }
}
struct Kernel {
    runtime: Processes,
    io: Io,
    boots: [Option<Boot>; 16],
    ticks: [usize; 16],
    faults: usize,
    switches: usize,
    last: Option<Pid>,
    free: usize,
    _arena: PageRun,
    stack_probe: bool,
}
struct Global(UnsafeCell<Option<Kernel>>);
unsafe impl Sync for Global {}
static GLOBAL: Global = Global(UnsafeCell::new(None));
// APs only serve TLB/allocator probes; they never access the BSP process state.
mod extended {
    pub fn heap_churn() -> u64 {
        let v = alloc::vec![0x55u8;128];
        assert_eq!(v[127], 0x55);
        v.len() as u64
    }
}
extern "C" {
    fn process_timer();
    fn process_call();
    fn process_pf();
    fn process_gp();
    fn process_ud();
    fn process_de();
    fn process_db();
    fn process_bp();
    fn process_mf();
    fn process_ac();
    fn process_xm();
    fn process_ts();
    fn process_np();
    fn process_ss();
    fn process_enter(context: usize) -> !;
}
fn pass(name: &str) {
    machine::print(format_args!("PASS {}\n", name));
}
fn initialize_traps() {
    unsafe {
        asm!("cli", options(nostack));
        // Memory SMP masks all LVTs. Route the legacy PIT through BSP ExtINT;
        // APs retain masked LINT0 and only service shootdown IPIs.
        (0xfee0_0350 as *mut u32).write_volatile(0x700);
    }
    for (v, e, dpl) in [
        (32, process_timer as *const () as usize, 0),
        (128, process_call as *const () as usize, 3),
        (14, process_pf as *const () as usize, 0),
        (13, process_gp as *const () as usize, 0),
        (6, process_ud as *const () as usize, 0),
        (0, process_de as *const () as usize, 0),
        (1, process_db as *const () as usize, 0),
        (3, process_bp as *const () as usize, 3),
        (16, process_mf as *const () as usize, 0),
        (17, process_ac as *const () as usize, 0),
        (19, process_xm as *const () as usize, 0),
        (10, process_ts as *const () as usize, 0),
        (11, process_np as *const () as usize, 0),
        (12, process_ss as *const () as usize, 0),
    ] {
        machine::set_gate(v, e, dpl);
    }
    for (p, v) in [
        (0x20, 0x11),
        (0xa0, 0x11),
        (0x21, 32),
        (0xa1, 40),
        (0x21, 4),
        (0xa1, 2),
        (0x21, 1),
        (0xa1, 1),
        (0x21, 0xfe),
        (0xa1, 0xff),
        (0x43, 0x36),
        (0x40, 0x9b),
        (0x40, 0x2e),
    ] {
        machine::out8(p, v);
    }
}
fn context_for(k: &mut Kernel, next: Boot) -> usize {
    if k.last != Some(next.pid) {
        k.switches += 1;
    }
    k.last = Some(next.pid);
    let i = next.task.slot();
    unsafe {
        if let Some(result) = next.resume {
            (*addr_of_mut!(CONTEXTS).cast::<Context>().add(i)).frame[14] = result as u64;
        }
        machine::set_rsp0(
            addr_of_mut!(STACKS)
                .cast::<Stack>()
                .add(i)
                .cast::<u8>()
                .add(65536) as u64,
        );
        addr_of_mut!(CONTEXTS).cast::<Context>().add(i) as usize
    }
}
#[no_mangle]
extern "C" fn kernel_main(magic: u32, information: u32) -> ! {
    machine::serial_init();
    machine::initialize();
    unsafe {
        asm!("mov rax, cr0","or rax, 0x40022","mov cr0, rax",out("rax") _,options(nostack));
    }
    machine::print(format_args!("ELARA_USER_BOOT\n"));
    let mut pool = machine::physical::<32768>(magic, information);
    let topology = acpi::topology();
    pool.configure_topology(topology).unwrap();
    let paging = paging::Paging::new(64 * 1024 * 1024);
    smp::initialize(&topology);
    smp::disable();
    let backend = Swapping::new(
        paging,
        SwapStore::new(disk::Ata::identify().expect("swap disk"), 16).unwrap(),
    );
    let mut memory = MemoryManager::new(pool, backend);
    let arena = memory.kernel_allocate(64, 1).unwrap();
    let address = memory.kernel_address(&arena).unwrap();
    ALLOCATOR.initialize(address as usize, 64 * 4096);
    {
        let v = alloc::vec![1u64;64];
        assert_eq!(v[63], 1);
    }
    assert_eq!(ALLOCATOR.allocated(), 0);
    let free = memory.stats().physical.free;
    let mut r = Processes::new(memory);
    pass("unified_boot_pool");
    let mut boots = [None; 16];
    for mode in 0..16 {
        let parent = if mode == 2 {
            Some(boots[1].as_ref().map(|b: &Boot| b.pid).unwrap())
        } else {
            None
        };
        let boot = r
            .spawn(
                APP,
                Spawn {
                    parent,
                    args: &[b"prog", b"argument"],
                    env: &[b"K=V"],
                    ..Spawn::default()
                },
            )
            .unwrap();
        let output = r.grant(boot.pid, 1, false, true).unwrap();
        let input = r.grant(boot.pid, 2, true, false).unwrap();
        unsafe {
            addr_of_mut!(CONTEXTS)
                .cast::<Context>()
                .add(boot.task.slot())
                .write(Context::user(boot, mode as u64, output, input, 0));
        }
        boots[mode] = Some(boot);
    }
    unsafe {
        (*addr_of_mut!(CONTEXTS)
            .cast::<Context>()
            .add(boots[1].unwrap().task.slot()))
        .frame[1] = boots[2].unwrap().pid.raw();
    }
    pass("static_elf_stack");
    let mut k = Kernel {
        runtime: r,
        io: Io {
            input: 0,
            reads: 0,
            writes: 0,
        },
        boots,
        ticks: [0; 16],
        faults: 0,
        switches: 0,
        last: None,
        free,
        _arena: arena,
        stack_probe: false,
    };
    let next = k.runtime.dispatch().unwrap().unwrap();
    let context = context_for(&mut k, next);
    unsafe {
        GLOBAL.0.get().write(Some(k));
    }
    initialize_traps();
    unsafe { process_enter(context) }
}
#[no_mangle]
extern "C" fn process_interrupt(frame: *const u64, fx: *const u8) -> usize {
    // Shootdown waits temporarily enable IF to serve IPIs. Keep PIT masked
    // until the outer trap returns, so the exclusive Runtime cannot reenter.
    machine::out8(0x21, 255);
    let k = unsafe { (*GLOBAL.0.get()).as_mut().expect("kernel") };
    let pid = k.runtime.current().expect("user context");
    let task = k.runtime.task(pid).unwrap();
    let i = task.slot();
    let context = unsafe { &mut *addr_of_mut!(CONTEXTS).cast::<Context>().add(i) };
    unsafe {
        core::ptr::copy_nonoverlapping(frame, context.frame.as_mut_ptr(), 22);
        core::ptr::copy_nonoverlapping(fx, context.fx.as_mut_ptr(), 512);
    }
    assert_eq!(context.frame[18] & 3, 3, "unexpected supervisor trap");
    let vector = context.frame[15];
    if vector == 32 {
        machine::out8(0x20, 0x20);
        k.ticks[i] += 1;
        k.runtime.tick().unwrap();
    } else if vector == 128 {
        if context.frame[14] == 2 && (context.frame[3] == 2 || context.frame[3] == 9) {
            let peer = if context.frame[3] == 2 { 9 } else { 2 };
            assert!(
                k.ticks[k.boots[peer].unwrap().task.slot()] > 0,
                "peer never ran before CPU-bound exit"
            );
        }
        if context.frame[14] == 2 && (context.frame[3] == 13 || context.frame[3] == 15) {
            assert_eq!(context.frame[8], 90, "capability probe failed before test");
            let cr0: u64;
            let cr4: u64;
            unsafe {
                asm!("mov {},cr0",out(reg)cr0);
                asm!("mov {},cr4",out(reg)cr4);
            }
            if context.frame[3] == 13 {
                assert_eq!(
                    u32::from_le_bytes(context.fx[24..28].try_into().unwrap()) & 0x204,
                    4,
                    "SSE probe must set unmasked divide flag"
                );
                assert_ne!(cr4 & 0x400, 0);
            } else {
                assert_ne!(context.frame[19] & 0x40000, 0);
                assert_ne!(cr0 & 0x40000, 0);
            }
            machine::print(format_args!(
                "UNVERIFIED mode={} reason=exception_not_delivered_by_backend\n",
                context.frame[3]
            ));
        }
        let result = k.runtime.syscall(
            Call {
                number: context.frame[14],
                args: [context.frame[8], context.frame[9], context.frame[12]],
            },
            &mut k.io,
        );
        context.frame[14] = result.abi() as u64;
        if !matches!(result, SysResult::Switch | SysResult::Exited) {
            return resume(context as *mut Context as usize);
        }
    } else {
        k.faults += 1;
        let address = if vector == 14 {
            let a;
            unsafe {
                asm!("mov {}, cr2",out(reg)a,options(nostack));
            }
            a
        } else {
            context.frame[17]
        };
        let access = if context.frame[16] & 16 != 0 {
            Access::Execute
        } else if context.frame[16] & 2 != 0 {
            Access::Write
        } else {
            Access::Read
        };
        if vector == 14 && k.runtime.fault(pid, address, access).is_ok() {
            return resume(context as *mut Context as usize);
        }
        let code = (vector << 32) | context.frame[16];
        machine::print(format_args!(
            "USER_FAULT mode={} vector={} error={} address={:#x}\n",
            context.frame[3], vector, context.frame[16], address
        ));
        k.runtime.exit(pid, Exit::Fault { address, code }).unwrap();
    }
    if let Some(next) = k.runtime.dispatch().unwrap() {
        return resume(context_for(k, next));
    }
    finish(k)
}
fn resume(context: usize) -> usize {
    machine::out8(0x21, 0xfe);
    context
}
fn finish(k: &mut Kernel) -> usize {
    machine::out8(0x21, 255);
    if k.stack_probe {
        let result = k.runtime.reap_root(k.boots[0].unwrap().pid).unwrap();
        assert!(
            matches!(result,Exit::Fault{code,..} if code==13<<32),
            "TCG noncanonical stack must terminate with the observed GP"
        );
        assert_eq!(k.runtime.stats().spaces, 0);
        assert_eq!(k.runtime.stats().physical.free, k.free);
        pass("noncanonical_stack_isolation");
        machine::print(format_args!(
            "USER_ACCEPTANCE_OK ticks={} switches={} faults={} free={}\n",
            k.runtime.now(),
            k.switches,
            k.faults,
            k.free
        ));
        machine::exit(true)
    }
    for mode in [0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15] {
        let boot = k.boots[mode].unwrap();
        let result = k.runtime.reap_root(boot.pid).unwrap();
        match mode {
            0 => assert_eq!(result, Exit::Code(41), "ELF syscall chain"),
            1 => assert_eq!(result, Exit::Code(17), "wait child result"),
            9 => assert_eq!(result, Exit::Code(7), "SIMD isolation"),
            13 | 15 => match result {
                Exit::Code(90) => {}
                Exit::Fault { code, .. } => {
                    assert_eq!(code, if mode == 13 { 19 << 32 } else { 17 << 32 })
                }
                _ => panic!("capability probe failed"),
            },
            _ => {
                let Exit::Fault { code, .. } = result else {
                    panic!("hardware permission fault did not happen mode={}", mode);
                };
                let expected = match mode {
                    3 => (14u64 << 32) | 7,
                    4 => (14 << 32) | 21,
                    5 => (14 << 32) | 5,
                    6 => 6 << 32,
                    7 => (14 << 32) | 6,
                    8 => 13 << 32,
                    10 => 1 << 32,
                    11 => 3 << 32,
                    12 => 0,
                    13 => 19 << 32,
                    14 => 16 << 32,
                    15 => 17 << 32,
                    _ => unreachable!(),
                };
                assert_eq!(code, expected, "exact user fault");
            }
        }
    }
    assert!(
        k.runtime.lookup(k.boots[2].unwrap().pid.raw()).is_err(),
        "wait must reap child"
    );
    pass("ring3_syscalls");
    pass("parent_wait_exit");
    pass("wx_nx_supervisor_guard_iopl_ud");
    assert!(
        k.ticks[k.boots[2].unwrap().task.slot()] >= 2,
        "child IRQ preemption"
    );
    assert!(
        k.ticks[k.boots[9].unwrap().task.slot()] >= 2,
        "peer IRQ preemption"
    );
    assert!(k.switches >= 10, "IRQ process switches");
    pass("irq_gpr_fx_isolation");
    assert_eq!(k.io.reads, 1, "invalid read consumed input");
    assert_eq!(k.io.writes, 1, "invalid write escaped");
    pass("usercopy_capability_gate");
    assert_eq!(k.runtime.stats().spaces, 0);
    assert_eq!(k.runtime.stats().physical.free, k.free);
    pass("offcpu_full_reclaim");
    // Reuse a fully reaped task slot to exercise a noncanonical user RSP.
    // The CPU must use TSS.rsp0 and terminate that process, not fault the kernel.
    k.stack_probe = true;
    let boot = k
        .runtime
        .spawn(
            APP,
            Spawn {
                args: &[b"prog", b"argument"],
                env: &[b"K=V"],
                ..Spawn::default()
            },
        )
        .unwrap();
    unsafe {
        addr_of_mut!(CONTEXTS)
            .cast::<Context>()
            .add(boot.task.slot())
            .write(Context::user(boot, 16, 0, 0, 0));
    }
    k.boots[0] = Some(boot);
    let next = k.runtime.dispatch().unwrap().unwrap();
    resume(context_for(k, next))
}
#[no_mangle]
extern "C" fn kernel_page_fault(_: usize) -> ! {
    panic!("supervisor page fault")
}
#[no_mangle]
extern "C" fn kernel_fatal() -> ! {
    panic!("supervisor fatal fault")
}
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    machine::print(format_args!("FAIL {}\n", info));
    machine::exit(false)
}
