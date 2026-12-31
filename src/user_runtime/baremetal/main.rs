#![no_std]
#![no_main]
extern crate alloc;
use alloc::format;
#[path = "../../task_runtime/policy/mod.rs"]
pub mod runtime_policy;
pub mod task_runtime {
    pub use crate::runtime_policy as policy;
}
#[path = "../../memory/baremetal/acpi.rs"]
mod acpi;
#[path = "../../memory/baremetal/allocator.rs"]
mod allocator;
mod cpu;
#[cfg(all(feature = "entropy-probe", not(feature = "network-tls-provider-probe")))]
mod entropy_probe;
#[cfg(feature = "network-tls-provider-probe")]
#[path = "tls_provider_probe.rs"]
mod entropy_probe;
#[cfg(any(
    feature = "entropy-probe",
    feature = "network-shell-probe",
    feature = "network-netd-ipv6-probe"
))]
mod platform_entropy;
#[cfg(any(
    feature = "network-tls-time-probe",
    feature = "network-https-shell-probe"
))]
mod platform_time;
#[cfg(any(
    feature = "network-tls-time-probe",
    feature = "network-https-shell-probe"
))]
#[cfg(not(feature = "network-authenticated-time"))]
use device::rtc as rtc_device;
#[cfg(any(
    feature = "network-tls-time-probe",
    feature = "network-https-shell-probe"
))]
#[allow(dead_code)]
#[cfg(not(feature = "network-authenticated-time"))]
#[path = "../../device/baremetal/rtc.rs"]
mod rtc_hardware;
#[cfg(any(
    feature = "entropy-probe",
    feature = "network-shell-probe",
    feature = "network-netd-ipv6-probe"
))]
pub use user_runtime::entropy::seed as entropy;
#[cfg(feature = "device-model")]
#[path = "../../device/mod.rs"]
pub mod device;
#[cfg(feature = "device-model")]
#[allow(dead_code)]
#[path = "../../device/baremetal/mod.rs"]
mod device_hardware;
#[path = "../../diagnostics/mod.rs"]
pub mod diagnostics;
#[path = "diagnostics.rs"]
mod diagnostics_hardware;
#[cfg(feature = "diagnostics-health-probe")]
mod diagnostics_health_probe;
#[path = "../../memory/baremetal/disk.rs"]
mod disk;
#[allow(dead_code)]
#[path = "../../memory/baremetal/machine.rs"]
mod machine;
#[path = "../../memory/mod.rs"]
pub mod memory;
#[cfg(feature = "network-socket-probe")]
#[path = "../../network/mod.rs"]
pub mod network;
#[cfg(all(feature = "network-irq-probe", not(feature = "network-external-probe")))]
#[path = "network.rs"]
mod network_probe;
#[cfg(feature = "network-external-probe")]
#[path = "external/mod.rs"]
mod network_probe;
#[cfg(feature = "network-socket-probe")]
#[path = "../../network_runtime/mod.rs"]
pub mod network_runtime;
#[allow(dead_code)]
#[path = "../../memory/baremetal/paging.rs"]
mod paging;
#[cfg(feature = "service-manager")]
#[path = "../../service_manager/kernel.rs"]
mod service_kernel;
#[path = "../../service_manager/mod.rs"]
pub mod service_manager;
#[allow(dead_code)]
#[path = "../../memory/baremetal/smp.rs"]
mod smp;
#[cfg(all(
    feature = "network-socket-probe",
    not(feature = "network-external-probe")
))]
mod socket_probe;
#[cfg(feature = "device-model")]
#[path = "../../timekeeping/mod.rs"]
pub mod timekeeping;
#[path = "../mod.rs"]
pub mod user_runtime;
use core::{
    arch::{asm, global_asm},
    cell::UnsafeCell,
    format_args, matches,
    mem::MaybeUninit,
    ptr::addr_of_mut,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
use memory::{Access, MemoryManager, PageRun, SwapStore, Swapping};
use task_runtime::policy::TaskKey;
use user_runtime::{
    Boot, Call, DeviceIo, Errno, Exit, FileServices, IoResult, Pid, Runtime, Spawn, SysResult,
};
global_asm!(include_str!("context.S"));
#[global_allocator]
static ALLOCATOR: allocator::KernelAllocator = allocator::KernelAllocator::new();
// Size the shared heap for the complete resident network state and TCP pools.
// Both external and two-interface socket probes use the same Service type.
const KERNEL_HEAP_PAGE_BYTES: usize = memory::PAGE_SIZE as usize;
#[cfg(feature = "large-exec")]
const EXEC_SNAPSHOT_HEAP_PAGES: usize = user_runtime::large_exec::HEAP_PAGES;
#[cfg(not(feature = "large-exec"))]
const EXEC_SNAPSHOT_HEAP_PAGES: usize = 0;
#[cfg(feature = "network-socket-probe")]
const NETWORK_HEAP_WORKING_BYTES: usize = 16 * 1024;
#[cfg(feature = "network-socket-probe")]
const NETWORK_TCP_HEAP_BYTES: usize = {
    use core::mem::{align_of, size_of};
    type Storage = crate::network::tcp::SocketStorage<'static>;
    type Buffers = Option<crate::network::tcp::channels::Buffers<'static>>;
    let metadata = size_of::<Storage>() + size_of::<Buffers>() + align_of::<Storage>() - 1
        + align_of::<Buffers>()
        - 1;
    // Existing profiles use at most two 4KiB RX/TX pairs, or eight 128B pairs.
    let streams = 2 * (metadata + 2 * 4096);
    let listeners = 8 * (metadata + 2 * 128);
    if streams > listeners {
        streams
    } else {
        listeners
    }
};
#[cfg(feature = "network-socket-probe")]
const KERNEL_HEAP_PAGES: usize = {
    use core::mem::{align_of, size_of};
    type Service = crate::network_runtime::sockets::Service<'static>;
    let bytes = size_of::<Service>() + align_of::<Service>() - 1
        + NETWORK_TCP_HEAP_BYTES
        + NETWORK_HEAP_WORKING_BYTES;
    let pages = bytes.div_ceil(KERNEL_HEAP_PAGE_BYTES);
    let original = if pages > 64 { pages } else { 64 };
    original + EXEC_SNAPSHOT_HEAP_PAGES
};
#[cfg(not(feature = "network-socket-probe"))]
const KERNEL_HEAP_PAGES: usize = 64 + EXEC_SNAPSHOT_HEAP_PAGES;
const KERNEL_HEAP_BYTES: usize = KERNEL_HEAP_PAGES * KERNEL_HEAP_PAGE_BYTES;
#[cfg(feature = "device-model")]
type BootDisk = device_hardware::DiskHandle;
#[cfg(not(feature = "device-model"))]
type BootDisk = disk::Ata;
fn open_disk() -> BootDisk {
    #[cfg(feature = "device-model")]
    {
        device_hardware::open().expect("shared device")
    }
    #[cfg(not(feature = "device-model"))]
    {
        disk::Ata::identify().expect("boot disk")
    }
}
type Processes = Runtime<Swapping<paging::Paging, BootDisk, 16>, 32768, 256, 2048, 8>;
const APP: &[u8] = include_bytes!(env!("ELARA_USER_ELF"));
const EXCEPTION_PROBES: bool = cfg!(feature = "exception-probes");
// The unchanged pressure ELF maps and touches 256 + 250 physical pages.
const PRESSURE_WORKING_PAGES: usize = 256 + 250;
// Runtime dispatch, cpu_irqs and process_ap use the existing two-CPU domain.
// Reserve one trap stack per supported CPU, rather than per process slot.
const RING3_CPU_CAPACITY: usize = 2;
#[repr(C, align(64))]
#[derive(Clone, Copy)]
struct Context {
    fx: [u8; 832],
    frame: [u64; 22],
    fs: u64,
}
impl Context {
    const EMPTY: Self = Self {
        fx: [0; 832],
        frame: [0; 22],
        fs: 0,
    };
    fn user(boot: Boot, mode: u64, output: u64, input: u64, child: u64) -> Self {
        let mut c = Self::EMPTY;
        // x87 control, MXCSR defaults; no inherited supervisor register contents.
        c.fx[..2].copy_from_slice(&0x37fu16.to_le_bytes());
        c.fx[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
        c.fx[512..520].copy_from_slice(&3u64.to_le_bytes());
        c.frame[0] = input;
        c.frame[1] = child;
        c.frame[2] = output;
        c.frame[3] = mode;
        c.frame[17] = boot.entry;
        c.frame[18] = 0x1b;
        c.frame[19] = 0x202;
        c.frame[20] = boot.stack;
        c.frame[21] = 0x23;
        c.frame[8] = boot.argument;
        c.fs = boot.tls;
        c
    }
}
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct Stack([u8; 65536]);
static mut STACKS: [Stack; RING3_CPU_CAPACITY] = [Stack([0; 65536]); RING3_CPU_CAPACITY];
static mut CONTEXTS: [Context; 16] = [Context::EMPTY; 16];
static mut SIGNAL_CONTEXTS: [Option<(TaskKey, memory::SpaceId, Context)>; 16] = [None; 16];
struct Io {
    #[cfg(any(
        feature = "network-tls-time-probe",
        feature = "network-https-shell-probe"
    ))]
    time: platform_time::Platform,
    #[cfg(any(
        feature = "entropy-probe",
        feature = "network-shell-probe",
        feature = "network-netd-ipv6-probe"
    ))]
    entropy: platform_entropy::Platform,
    #[cfg(feature = "network-irq-probe")]
    network: network_probe::Probe,
    #[cfg(feature = "device-async")]
    async_source: user_runtime::IoSource,
    #[cfg(feature = "device-async")]
    async_requests: [Option<(user_runtime::IoTicket, device_hardware::Submission)>; 16],
    #[cfg(feature = "device-async")]
    async_started: usize,
    #[cfg(feature = "device-async")]
    async_completed: usize,
    volume: user_runtime::archive::BootArchive<BootDisk>,
    input: usize,
    reads: usize,
    writes: usize,
    pressure_mask: u16,
    uart: [u8; 256],
    uart_head: usize,
    uart_len: usize,
}
impl Io {
    fn poll_terminal(&mut self, runtime: &mut Processes) {
        while self.uart_len < self.uart.len() {
            let status: u8;
            unsafe {
                asm!("in al,dx",in("dx")0x3fdu16,out("al")status,options(nomem,nostack));
            }
            if status & 1 == 0 {
                break;
            }
            let byte: u8;
            unsafe {
                asm!("in al,dx",in("dx")0x3f8u16,out("al")byte,options(nomem,nostack));
            }
            if runtime.terminal_input(byte).expect("terminal domain") {
                continue;
            }
            self.uart[(self.uart_head + self.uart_len) % 256] = byte;
            self.uart_len += 1;
        }
    }
}
impl DeviceIo for Io {
    #[cfg(feature = "network-authenticated-time")]
    fn begin_authenticated_time(
        &mut self,
        object: u64,
        ticks: u64,
        output: &mut [u8],
    ) -> Result<(), Errno> {
        if object != self.time.control_object() {
            return Err(Errno::Permission);
        }
        let mut seed = [0; crate::entropy::HEADER_BYTES + 32];
        match self.entropy.read(self.entropy.identity().object, &mut seed) {
            IoResult::Complete(n) if n == seed.len() => {}
            IoResult::Failed { error, .. } => return Err(error),
            _ => return Err(Errno::Io),
        }
        let mut nonce = [0; 32];
        nonce.copy_from_slice(&seed[crate::entropy::HEADER_BYTES..]);
        self.time.begin(object, ticks, nonce, output)
    }
    #[cfg(feature = "network-authenticated-time")]
    fn complete_authenticated_time(
        &mut self,
        object: u64,
        ticks: u64,
        response: &[u8],
    ) -> Result<(), Errno> {
        self.time.complete(object, ticks, response)
    }
    #[cfg(any(
        feature = "network-tls-time-probe",
        feature = "network-https-shell-probe"
    ))]
    fn read_tls_time(&mut self, object: u64, ticks: u64, output: &mut [u8]) -> IoResult {
        self.time.read(object, ticks, output)
    }
    #[cfg(any(feature = "entropy-probe", feature = "network-shell-probe"))]
    fn read_entropy(&mut self, object: u64, output: &mut [u8]) -> IoResult {
        self.entropy.read(object, output)
    }
    fn diagnostics_reserved(&self) -> u64 {
        diagnostics_hardware::reserved_bytes() as u64
    }
    fn diagnostics_history(&mut self, sequence: u64, out: &mut [u8]) -> Result<u64, Errno> {
        diagnostics_hardware::history(sequence, out)
    }
    fn diagnostics_history_clear(&mut self, generation: u64, through: u64) -> Result<u64, Errno> {
        diagnostics_hardware::history_clear(generation, through)
    }
    fn diagnostics_pmu(&self) -> [u64; 7] {
        diagnostics_hardware::pmu()
    }
    fn diagnostics_syscall(&self, cpu: usize, error: bool) -> user_runtime::SyscallTiming {
        diagnostics_hardware::syscall_timing(cpu, error)
    }
    fn diagnostics_service_stamp(&self) -> user_runtime::ServiceStamp {
        diagnostics_hardware::service_stamp()
    }
    fn diagnostics_reservation(&self, operation: u64, bytes: usize) -> u64 {
        if operation == 2 {
            1024
        } else {
            bytes as u64
        }
    }
    fn diagnostics_crash(
        &mut self,
        operation: u64,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, Errno> {
        diagnostics_hardware::crash_io(operation, offset, out)
    }
    #[cfg(feature = "device-async")]
    fn supports_async(&self, object: u64, input: bool) -> bool {
        object == 4 && input
    }
    #[cfg(feature = "device-async")]
    fn start_async(
        &mut self,
        object: u64,
        input: bool,
        _buffer: &[u8],
    ) -> Result<user_runtime::IoTicket, Errno> {
        if object != 4 || !input {
            return Err(Errno::Permission);
        }
        let at = self
            .async_requests
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Again)?;
        let ticket = self.async_source.issue()?;
        let disk = device_hardware::open().map_err(|_| Errno::Io)?;
        let request = device_hardware::start_async_read(memory::SectorDevice::sectors(&disk) - 1)
            .map_err(|e| {
            if e == device::Error::Busy {
                Errno::Again
            } else {
                Errno::Io
            }
        })?;
        self.async_requests[at] = Some((ticket, request));
        self.async_started += 1;
        machine::print(format_args!(
            "DEVICE_ASYNC_SUBMITTED {}\n",
            self.async_started
        ));
        Ok(ticket)
    }
    #[cfg(feature = "device-async")]
    fn poll_async(
        &mut self,
        ticket: user_runtime::IoTicket,
        out: &mut [u8],
    ) -> user_runtime::IoPoll {
        let fail = |error| {
            user_runtime::IoPoll::Complete(IoResult::Failed {
                completed: 0,
                error,
            })
        };
        let Some(at) = self
            .async_requests
            .iter()
            .position(|r| r.as_ref().is_some_and(|(t, _)| *t == ticket))
        else {
            return fail(Errno::Invalid);
        };
        let mut buffer = [0; 512];
        #[cfg(feature = "diagnostics-health-probe")]
        if diagnostics_health_probe::hold_poll() {
            return user_runtime::IoPoll::Pending;
        }
        let result = device_hardware::poll_async(
            &self.async_requests[at].as_ref().expect("owned request").1,
            &mut buffer,
        );
        match result {
            Ok(device_hardware::AsyncPoll::Pending) => user_runtime::IoPoll::Pending,
            Ok(device_hardware::AsyncPoll::Complete(512)) => {
                self.async_requests[at] = None;
                self.async_completed += 1;
                out.copy_from_slice(&buffer[..out.len()]);
                machine::print(format_args!(
                    "DEVICE_ASYNC_COMPLETED {} irq={}\n",
                    self.async_completed,
                    device_hardware::irq::count()
                ));
                user_runtime::IoPoll::Complete(IoResult::Complete(out.len()))
            }
            _ => {
                self.async_requests[at] = None;
                fail(Errno::Io)
            }
        }
    }
    fn reservation(&self, object: u64, input: bool, bytes: usize) -> u64 {
        if cfg!(feature = "device-async") && object == 4 {
            512
        } else if object >= 1024 {
            DeviceIo::reservation(&self.volume, object, input, bytes)
        } else {
            bytes as u64
        }
    }
    #[cfg(feature = "network-socket-probe")]
    fn sockets(&mut self) -> Option<&mut dyn user_runtime::SocketServices> {
        self.network.sockets()
    }
    fn files(&mut self) -> Option<&mut dyn FileServices> {
        Some(&mut self.volume)
    }
    fn read(&mut self, object: u64, out: &mut [u8]) -> IoResult {
        if object >= 1024 {
            return self.volume.read(object, out);
        }
        if object == 3 {
            let completed = out.len().min(self.uart_len);
            for (i, b) in out[..completed].iter_mut().enumerate() {
                *b = self.uart[(self.uart_head + i) % 256];
            }
            self.uart_head = (self.uart_head + completed) % 256;
            self.uart_len -= completed;
            return if completed > 0 || out.is_empty() {
                IoResult::Complete(completed)
            } else {
                IoResult::Failed {
                    completed: 0,
                    error: Errno::Again,
                }
            };
        }
        assert_eq!(object, 2);
        self.reads += 1;
        let bytes = b"input-stream";
        let n = out.len().min(bytes.len() - self.input);
        out[..n].copy_from_slice(&bytes[self.input..self.input + n]);
        self.input += n;
        IoResult::Complete(n)
    }
    fn write(&mut self, object: u64, bytes: &[u8]) -> IoResult {
        if object >= 1024 {
            return self.volume.write(object, bytes);
        }
        if (100..116).contains(&object) {
            self.pressure_mask |= 1 << (object - 100);
            return IoResult::Complete(bytes.len());
        }
        assert!(object == 1 || (cfg!(feature = "network-shell-probe") && object == 3));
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
    #[cfg(feature = "service-manager")]
    services: Option<alloc::boxed::Box<service_manager::Control>>,
    #[cfg(feature = "entropy-probe")]
    entropy_probe: bool,
    #[cfg(feature = "device-async")]
    async_probe: bool,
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
    service_probe: bool,
    context_keys: [Option<TaskKey>; 16],
    context_spaces: [Option<memory::SpaceId>; 16],
    smp_probe: bool,
    ran_cpus: [u64; 16],
    cpu_irqs: [usize; RING3_CPU_CAPACITY],
    concurrent: bool,
    link_probe: u8,
    shell_probe: bool,
    diagnostic_owner: Option<user_runtime::IoOwner>,
    diagnostic_health_checked: diagnostics::Stamp,
    diagnostic_resource_snapshot: Option<(diagnostics::Stamp, [u64; 8])>,
    #[cfg(feature = "network-socket-probe")]
    socket_probe: bool,
    sdk_probe: bool,
    thread_probe: bool,
    exec_probe: bool,
    thread_concurrent: bool,
    oom_probe: u8,
    oom_retries: usize,
}
struct Global(UnsafeCell<MaybeUninit<Kernel>>);
unsafe impl Sync for Global {}
static GLOBAL: Global = Global(UnsafeCell::new(MaybeUninit::uninit()));
static KERNEL_READY: AtomicBool = AtomicBool::new(false);
static LOCK: AtomicBool = AtomicBool::new(false);
static SMP_USER: AtomicBool = AtomicBool::new(false);
static PENDING_TICKS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "diagnostics-simultaneous-probe")]
static DIAGNOSTIC_FAULT_BARRIER: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "diagnostics-simultaneous-probe")]
extern "C" fn diagnostics_fault_peer(slot: usize) -> ! {
    smp::disable();
    cpu::initialize(slot);
    diagnostics_simultaneous_fault()
}
#[cfg(feature = "diagnostics-simultaneous-probe")]
fn diagnostics_simultaneous_fault() -> ! {
    smp::disable();
    DIAGNOSTIC_FAULT_BARRIER.fetch_add(1, Ordering::AcqRel);
    for _ in 0..50_000_000 {
        if DIAGNOSTIC_FAULT_BARRIER.load(Ordering::Acquire) == 2 {
            unsafe {
                asm!("mov rax, [0]", out("rax") _, options(nostack));
            }
            panic!("diagnostics null page unexpectedly mapped");
        }
        core::hint::spin_loop();
    }
    panic!("diagnostics simultaneous fault barrier timeout")
}
struct Guard;
// A nested IPI must preserve the outer trap's PIT mask. Unconditionally
// restoring the normal routing here can admit a timer on a deep syscall stack.
enum TrapPicMask {
    NotPicOwner,
    Saved(u8),
}
impl TrapPicMask {
    fn enter() -> Self {
        // The legacy PIC is shared; PIT/ExtINT is routed only to the BSP.
        // An AP restoring its stale mask could undo the BSP's outer trap mask.
        if smp::cpu() != 0 {
            return Self::NotPicOwner;
        }
        let mask: u8;
        unsafe {
            asm!("in al, dx", in("dx") 0x21u16, out("al") mask, options(nomem, nostack));
        }
        machine::out8(0x21, 255);
        Self::Saved(mask)
    }
}
impl Drop for TrapPicMask {
    fn drop(&mut self) {
        if let Self::Saved(mask) = self {
            machine::out8(0x21, *mask);
        }
    }
}
impl Guard {
    fn acquire() -> Self {
        while LOCK
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            smp::service_wait();
        }
        Self
    }
    fn kernel(&mut self) -> &mut Kernel {
        assert!(KERNEL_READY.load(Ordering::Acquire), "kernel publication");
        // Guard serializes all post-publication access to the initialized static.
        unsafe { (*GLOBAL.0.get()).assume_init_mut() }
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        LOCK.store(false, Ordering::Release);
    }
}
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
    fn process_reschedule();
    fn process_shootdown();
    fn process_crash_stop();
    #[cfg(feature = "device-model")]
    fn process_device_35();
    #[cfg(feature = "device-model")]
    fn process_device_36();
    #[cfg(feature = "device-model")]
    fn process_device_37();
    #[cfg(feature = "device-model")]
    fn process_device_38();
    #[cfg(feature = "device-model")]
    fn process_device_39();
    #[cfg(feature = "device-model")]
    fn process_device_40();
    #[cfg(feature = "device-model")]
    fn process_device_41();
    #[cfg(feature = "device-model")]
    fn process_device_42();
    #[cfg(feature = "device-model")]
    fn process_device_43();
    #[cfg(feature = "device-model")]
    fn process_device_44();
    #[cfg(feature = "device-model")]
    fn process_device_45();
    #[cfg(feature = "device-model")]
    fn process_device_46();
    #[cfg(feature = "device-model")]
    fn process_device_47();
    #[cfg(feature = "device-model")]
    fn process_device_96();
    #[cfg(feature = "device-model")]
    fn process_device_97();
    #[cfg(feature = "device-model")]
    fn process_device_98();
    #[cfg(feature = "device-model")]
    fn process_device_99();
    #[cfg(feature = "device-model")]
    fn process_device_100();
    #[cfg(feature = "device-model")]
    fn process_device_101();
    #[cfg(feature = "device-model")]
    fn process_device_102();
    #[cfg(feature = "device-model")]
    fn process_device_103();
    fn kernel_ipi();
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
        (240, process_reschedule as *const () as usize, 0),
        (241, process_shootdown as *const () as usize, 0),
        (242, process_crash_stop as *const () as usize, 0),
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
    #[cfg(feature = "device-model")]
    {
        use device::interrupt::routes::Dispatch;
        let routing = device_hardware::irq::routing();
        for vector in (35..48).chain(96..104) {
            if routing.dispatch(vector) != Dispatch::Unowned {
                machine::set_gate(vector as usize, device_entry(vector), 0);
            }
        }
    }
    restore_pic();
}
#[cfg(feature = "device-model")]
fn device_entry(vector: u8) -> usize {
    match vector {
        35 => process_device_35 as *const () as usize,
        36 => process_device_36 as *const () as usize,
        37 => process_device_37 as *const () as usize,
        38 => process_device_38 as *const () as usize,
        39 => process_device_39 as *const () as usize,
        40 => process_device_40 as *const () as usize,
        41 => process_device_41 as *const () as usize,
        42 => process_device_42 as *const () as usize,
        43 => process_device_43 as *const () as usize,
        44 => process_device_44 as *const () as usize,
        45 => process_device_45 as *const () as usize,
        46 => process_device_46 as *const () as usize,
        47 => process_device_47 as *const () as usize,
        96 => process_device_96 as *const () as usize,
        97 => process_device_97 as *const () as usize,
        98 => process_device_98 as *const () as usize,
        99 => process_device_99 as *const () as usize,
        100 => process_device_100 as *const () as usize,
        101 => process_device_101 as *const () as usize,
        102 => process_device_102 as *const () as usize,
        103 => process_device_103 as *const () as usize,
        _ => panic!("invalid device vector"),
    }
}
fn restore_pic() {
    if smp::cpu() != 0 {
        return;
    }
    #[cfg(feature = "device-model")]
    let masks = device_hardware::irq::routing().pic_masks(true);
    #[cfg(not(feature = "device-model"))]
    let masks = [0xfe, 0xff];
    machine::out8(0xa1, masks[1]);
    machine::out8(0x21, masks[0]);
}

fn context_for(k: &mut Kernel, next: Boot) -> usize {
    #[cfg(feature = "network-tls-provider-probe")]
    entropy_probe::check_stacks();
    assert!(smp::cpu() < RING3_CPU_CAPACITY, "Ring3 CPU capacity");
    cache_diagnostics(k, next.pid);
    if k.last != Some(next.pid) {
        k.switches += 1;
    }
    k.last = Some(next.pid);
    let i = next.task.slot();
    k.ran_cpus[i] |= 1 << smp::cpu();
    unsafe {
        if k.context_keys[i] != Some(next.task) || k.context_spaces[i] != Some(next.space) {
            (*addr_of_mut!(SIGNAL_CONTEXTS)
                .cast::<Option<(TaskKey, memory::SpaceId, Context)>>()
                .add(i)) = None;
            addr_of_mut!(CONTEXTS)
                .cast::<Context>()
                .add(i)
                .write(Context::user(next, 0, 0, 0, 0));
            k.context_keys[i] = Some(next.task);
            k.context_spaces[i] = Some(next.space);
        }
        if let Some(result) = next.resume {
            (*addr_of_mut!(CONTEXTS).cast::<Context>().add(i)).frame[14] = result as u64;
        }
        cpu::set_rsp0(
            smp::cpu(),
            addr_of_mut!(STACKS)
                .cast::<Stack>()
                .add(smp::cpu())
                .cast::<u8>()
                .add(65536) as u64,
        );
        let address = addr_of_mut!(CONTEXTS).cast::<Context>().add(i) as usize;
        deliver_signal(k, address)
    }
}
fn deliver_signal(k: &mut Kernel, address: usize) -> usize {
    let pid = k.runtime.current().expect("signal current");
    let task = k.runtime.current_task().expect("signal task");
    let context = unsafe { &mut *(address as *mut Context) };
    match k.runtime.prepare_signal(pid, context.frame[20]) {
        Ok(Some(signal)) => {
            let space = k.context_spaces[task.slot()].expect("context space");
            unsafe {
                *addr_of_mut!(SIGNAL_CONTEXTS)
                    .cast::<Option<(TaskKey, memory::SpaceId, Context)>>()
                    .add(task.slot()) = Some((task, space, *context));
            }
            context.frame[17] = signal.handler;
            context.frame[20] = signal.stack;
            context.frame[8] = signal.number as u64;
            address
        }
        Ok(None) => address,
        Err(_) => {
            k.runtime
                .exit(pid, Exit::Signal(11))
                .expect("signal stack failure");
            match k.runtime.dispatch_on(smp::cpu()).unwrap() {
                Some(next) => context_for(k, next),
                None => 1,
            }
        }
    }
}
// Separate the large boot ledger/MemoryManager temporaries from Kernel publication.
// No additional boot pages or alternate Runtime are allocated.
#[inline(never)]
fn boot_runtime(
    magic: u32,
    information: u32,
    destination: &mut MaybeUninit<Processes>,
) -> (PageRun, user_runtime::archive::BootArchive<BootDisk>, usize) {
    let mut pool = machine::physical::<32768>(magic, information);
    if !EXCEPTION_PROBES {
        pool.configure_topology(acpi::topology()).unwrap();
        assert!(
            pool.topology().cpu_affinities().count() <= RING3_CPU_CAPACITY,
            "Ring3 runtime CPU capacity"
        );
    }
    #[cfg(feature = "device-vtd")]
    device_hardware::firmware::prepare().expect("device ACPI boot handoff");
    let paging = paging::Paging::new(64 * 1024 * 1024);
    #[cfg(feature = "device-model")]
    {
        let selection = if cfg!(feature = "device-msix") {
            device_hardware::Selection::VirtioBlockMsix
        } else if cfg!(feature = "device-virtio") {
            device_hardware::Selection::VirtioBlock(if cfg!(feature = "device-async") {
                device::CompletionMode::Interrupt
            } else {
                device::CompletionMode::Polled
            })
        } else {
            device_hardware::Selection::Ata
        };
        let isolation = if cfg!(feature = "device-vtd") {
            device_hardware::Isolation::RequireVtd
        } else {
            device_hardware::Isolation::ExplicitUnisolated
        };
        device_hardware::initialize_global_with_isolation(&mut pool, selection, isolation)
            .expect("device framework");
        machine::print(format_args!(
            "DEVICE_DMA_PROTECTION {:?}\n",
            device_hardware::protection().unwrap()
        ));
        machine::print(format_args!(
            "DEVICE_FRAMEWORK_BOOT virtio={} completion={}\n",
            cfg!(feature = "device-virtio"),
            if cfg!(feature = "device-async") {
                "interrupt"
            } else {
                "polled"
            }
        ));
    }
    if EXCEPTION_PROBES {
        smp::initialize_bsp();
        machine::print(format_args!("EXCEPTION_PROBES cpus=1\n"));
    } else {
        smp::initialize(pool.topology());
    }
    smp::disable();
    let mode = cpu::enable_fpu();
    if !EXCEPTION_PROBES {
        assert_eq!(smp::remote(6, cpu::enable_fpu as *const () as u64, 0), mode);
    }
    machine::print(format_args!(
        "CONTEXT_MODE {}\n",
        if mode == 1 { "xsave-avx" } else { "fxsave-sse" }
    ));
    cpu::initialize(0);
    diagnostics_hardware::initialize();
    if cfg!(feature = "diagnostics-disabled-control") {
        diagnostics::set_enabled(false);
    }
    let backend = Swapping::new(paging, SwapStore::new(open_disk(), 16).unwrap());
    let mut memory = MemoryManager::new(pool, backend);
    let arena = memory.kernel_allocate(KERNEL_HEAP_PAGES, 1).unwrap();
    let address = memory.kernel_address(&arena).unwrap();
    ALLOCATOR.initialize(address as usize, KERNEL_HEAP_BYTES);
    #[cfg(feature = "network-socket-probe")]
    machine::print(format_args!(
        "NETWORK_KERNEL_HEAP pages={} bytes={} service={} tcp_reserve={} working={}\n",
        KERNEL_HEAP_PAGES,
        KERNEL_HEAP_BYTES,
        core::mem::size_of::<crate::network_runtime::sockets::Service<'static>>(),
        NETWORK_TCP_HEAP_BYTES,
        NETWORK_HEAP_WORKING_BYTES
    ));
    {
        let v = alloc::vec![1u64;64];
        assert_eq!(v[63], 1);
    }
    assert_eq!(ALLOCATOR.allocated(), 0);
    let free = memory.stats().physical.free;
    let volume = user_runtime::archive::BootArchive::mount_writable(open_disk(), 2048, 2048, 4096)
        .expect("USTAR boot volume");
    machine::print(format_args!("DATA_RECOVERY {:?}\n", volume.data_recovery()));
    destination.write(Processes::new(memory));
    (arena, volume, free)
}
#[no_mangle]
extern "C" fn kernel_main(magic: u32, information: u32) -> ! {
    machine::serial_init();
    machine::initialize();
    unsafe {
        asm!("mov rax, cr0","or rax, 0x40022","mov cr0, rax",out("rax") _,options(nostack));
    }
    machine::print(format_args!("ELARA_USER_BOOT\n"));
    // Initialize the large Runtime in its final field before constructing the
    // rest of Kernel. Only MaybeUninit is referenced during this first phase.
    let runtime = unsafe { addr_of_mut!((*GLOBAL.0.get().cast::<Kernel>()).runtime) };
    let (arena, volume, free) = boot_runtime(magic, information, unsafe {
        &mut *runtime.cast::<MaybeUninit<Processes>>()
    });
    // boot_runtime returned only after initializing this field.
    let r = unsafe { &mut *runtime };
    #[cfg(feature = "network-external-probe")]
    let network = match network_probe::Probe::open(r) {
        Ok(probe) => probe,
        Err(error) => {
            machine::print(format_args!(
                "NETWORK_STARTUP_REFUSED trusted_entropy={:?}\n",
                error
            ));
            machine::exit(false);
        }
    };
    #[cfg(all(feature = "network-irq-probe", not(feature = "network-external-probe")))]
    let network = network_probe::Probe::open(r);
    #[cfg(feature = "network-irq-probe")]
    let free = free - network_probe::DMA_PAGES;
    pass("unified_boot_pool");
    let mut boots = [None; 16];
    let modes: &[usize] = if cfg!(feature = "network-default-boot") {
        &[]
    } else if EXCEPTION_PROBES {
        &[13, 15, 0]
    } else {
        &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
    };
    for &mode in modes {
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
    if !EXCEPTION_PROBES && !cfg!(feature = "network-default-boot") {
        unsafe {
            (*addr_of_mut!(CONTEXTS)
                .cast::<Context>()
                .add(boots[1].unwrap().task.slot()))
            .frame[1] = boots[2].unwrap().pid.raw();
        }
    }
    pass("static_elf_stack");
    let mut context_keys = [None; 16];
    let mut context_spaces = [None; 16];
    for boot in boots.iter().flatten() {
        context_keys[boot.task.slot()] = Some(boot.task);
        context_spaces[boot.task.slot()] = Some(boot.space);
    }
    // BSP only, interrupts disabled and KERNEL_READY still false. Construct
    // directly in final storage, avoiding another large Kernel/Option copy.
    macro_rules! initialize_kernel {
        ($($(#[$attribute:meta])* $field:ident: $value:expr),* $(,)?) => {{
            // This never-called closure checks field completeness at compile time.
            let _coverage = |value: Kernel| {
                let Kernel { runtime: _, $($(#[$attribute])* $field: _,)* } = value;
            };
            let destination = GLOBAL.0.get().cast::<Kernel>();
            // Single BSP, interrupts disabled. No reference exists before every
            // field is written, and no observer can pass KERNEL_READY yet.
            unsafe {
                $($(#[$attribute])* addr_of_mut!((*destination).$field).write($value);)*
                &mut *destination
            }
        }};
    }
    let k = initialize_kernel! {
        #[cfg(feature = "entropy-probe")]
        entropy_probe: false,
        #[cfg(feature = "device-async")]
        async_probe: false,
        io: Io {
            #[cfg(any(feature = "network-tls-time-probe", feature = "network-https-shell-probe"))]
            time: platform_time::Platform::new(),
            #[cfg(any(feature = "entropy-probe", feature = "network-shell-probe", feature = "network-netd-ipv6-probe"))]
            entropy: platform_entropy::Platform::new(),
            #[cfg(feature = "network-irq-probe")]
            network,
            #[cfg(feature = "device-async")]
            async_source: user_runtime::IoSource::new(),
            #[cfg(feature = "device-async")]
            async_requests: [const { None }; 16],
            #[cfg(feature = "device-async")]
            async_started: 0,
            #[cfg(feature = "device-async")]
            async_completed: 0,
            volume,
            input: 0,
            reads: 0,
            writes: 0,
            pressure_mask: 0,
            uart: [0; 256],
            uart_head: 0,
            uart_len: 0,
        },
        boots: boots,
        ticks: [0; 16],
        faults: 0,
        switches: 0,
        last: None,
        free: free,
        _arena: arena,
        stack_probe: false,
        service_probe: false,
        context_keys: context_keys,
        context_spaces: context_spaces,
        smp_probe: false,
        ran_cpus: [0; 16],
        cpu_irqs: [0; RING3_CPU_CAPACITY],
        concurrent: false,
        link_probe: 0,
        shell_probe: false,
        #[cfg(feature = "service-manager")]
        services: None,
        diagnostic_owner: None,
        diagnostic_health_checked: diagnostics::Stamp::UNKNOWN,
        diagnostic_resource_snapshot: None,
        #[cfg(feature = "network-socket-probe")]
        socket_probe: false,
        sdk_probe: false,
        thread_probe: false,
        exec_probe: false,
        thread_concurrent: false,
        oom_probe: 0,
        oom_retries: 0,
    };
    #[cfg(feature = "network-tls-provider-probe")]
    entropy_probe::prepare_stacks();
    KERNEL_READY.store(true, Ordering::Release);
    initialize_traps();
    let context = if cfg!(feature = "network-default-boot") {
        #[cfg(feature = "network-default-boot")]
        {
            machine::print(format_args!(
                "NETWORK_DEFAULT_BOOT entry=init acceptance_probes=false\n"
            ));
            service_kernel::launch(k)
        }
        #[cfg(not(feature = "network-default-boot"))]
        unreachable!()
    } else {
        let next = k.runtime.dispatch().unwrap().unwrap();
        context_for(k, next)
    };
    #[cfg(feature = "diagnostics-simultaneous-probe")]
    if cfg!(feature = "diagnostics-simultaneous-probe") {
        smp::start_remote(5, diagnostics_fault_peer as *const () as u64, 0);
        diagnostics_simultaneous_fault();
    }
    if cfg!(feature = "diagnostics-panic-probe") {
        let _held_runtime = Guard::acquire();
        machine::print(format_args!(
            "DIAG_PROBE_RUNTIME_LOCK held={}\n",
            LOCK.load(Ordering::Acquire)
        ));
        panic!("diagnostics real kernel panic acceptance");
    }
    if cfg!(feature = "diagnostics-fault-probe") {
        unsafe {
            asm!("mov rax, [0]", out("rax") _, options(nostack));
        }
    }
    unsafe { process_enter(context) }
}
#[no_mangle]
extern "C" fn process_interrupt(frame: *const u64, fx: *const u8, fs: u64) -> usize {
    // Shootdown waits temporarily enable IF to serve IPIs. Keep PIT masked
    // until the outer trap returns, so the exclusive Runtime cannot reenter.
    let _pic_mask = TrapPicMask::enter();
    let vector = unsafe { *frame.add(15) };
    let _irq_measurement = diagnostics_hardware::IrqMeasurement::begin(vector);
    let ring = unsafe { *frame.add(18) } & 3;
    if vector == 242 && diagnostics_hardware::stop_requested() {
        let saved = unsafe { &*(frame as *const [u64; 22]) };
        diagnostics_hardware::peer_stop(saved);
    }
    let device_interrupt = cfg!(feature = "device-model")
        && ((35..48).contains(&vector) || (96..104).contains(&vector));
    #[cfg(feature = "device-model")]
    if device_interrupt {
        let _ = device_hardware::irq::acknowledge_vector(vector as u8);
    }
    if vector == 241 {
        unsafe {
            kernel_ipi();
        }
        return 0;
    }
    if vector == 32 {
        machine::out8(0x20, 0x20);
        PENDING_TICKS.fetch_add(1, Ordering::Relaxed);
        if SMP_USER.load(Ordering::Acquire) {
            smp::reschedule_others();
        }
    } else if vector == 240 {
        smp::end_interrupt();
    }
    if ring == 0 {
        if !(vector == 32 || vector == 240 || device_interrupt) {
            let mut fault = diagnostics::crash::Context::EMPTY;
            fault.kind = diagnostics::crash::FaultKind::KernelException;
            fault.registers = unsafe { *(frame as *const [u64; 22]) };
            fault.register_mask = (1 << 22) - 1;
            fault.flags &= !(diagnostics::crash::MISSING_REGISTERS
                | diagnostics::crash::VECTOR_UNAVAILABLE
                | diagnostics::crash::ERROR_UNAVAILABLE);
            fault.vector = vector;
            fault.error_code = fault.registers[16];
            if vector == 14 {
                unsafe {
                    asm!("mov {}, cr2",out(reg)fault.fault_address,options(nostack));
                }
                fault.flags &= !diagnostics::crash::ADDRESS_UNAVAILABLE;
            }
            diagnostics_hardware::fatal(fault);
        }
        if vector == 32 || device_interrupt {
            let saved = unsafe { &*(frame as *const [u64; 22]) };
            diagnostics_hardware::irq(
                smp::cpu(),
                saved,
                diagnostics::Identity::UNKNOWN,
                diagnostics_hardware::BUILD,
            );
        }
        return 0;
    }
    process_user_interrupt(frame, fx, fs, device_interrupt)
}
// Keep the syscall/exec stack frame out of same-ring timer and IPI entries.
// These can interrupt service_wait() on an already deep, 64KiB kernel stack.
#[inline(never)]
fn process_user_interrupt(
    frame: *const u64,
    fx: *const u8,
    fs: u64,
    device_interrupt: bool,
) -> usize {
    let mut guard = Guard::acquire();
    let k = guard.kernel();
    let cpu = smp::cpu();
    k.runtime.enter_cpu(cpu).unwrap();
    k.io.poll_terminal(&mut k.runtime);
    let (task, pid) = k.runtime.current_thread().expect("user context");
    cache_diagnostics(k, pid);
    let i = task.slot();
    let context = unsafe { &mut *addr_of_mut!(CONTEXTS).cast::<Context>().add(i) };
    unsafe {
        core::ptr::copy_nonoverlapping(frame, context.frame.as_mut_ptr(), 22);
        core::ptr::copy_nonoverlapping(fx, context.fx.as_mut_ptr(), 832);
        context.fs = fs;
    }
    assert_eq!(context.frame[18] & 3, 3, "unexpected supervisor trap");
    let vector = context.frame[15];
    if vector == 32 || vector == 240 || device_interrupt {
        diagnostics_hardware::irq(
            cpu,
            &context.frame,
            k.runtime.diagnostic_identity(pid).unwrap(),
            k.runtime.diagnostic_image(pid).unwrap(),
        );
    }
    if vector == 32 || vector == 240 {
        k.ticks[i] += 1;
        k.cpu_irqs[cpu] += 1;
        for _ in 0..PENDING_TICKS.swap(0, Ordering::Relaxed) {
            k.runtime.tick().unwrap();
        }
        observe_diagnostics_health(k, false);
        #[cfg(feature = "diagnostics-health-probe")]
        diagnostics_health_probe::tick(k);
        if k.runtime.current_on(0).is_some() && k.runtime.current_on(1).is_some() {
            k.concurrent = true;
        }
        if k.thread_probe
            && k.runtime.current_on(0) == Some(pid)
            && k.runtime.current_on(1) == Some(pid)
        {
            k.thread_concurrent = true;
        }
    } else if device_interrupt {
        k.runtime.complete_device_io(&mut k.io).unwrap();
    } else if k.runtime.trap_disposition().unwrap() == user_runtime::TrapDisposition::Reschedule {
        if vector == 128 && k.runtime.state(pid).unwrap() == user_runtime::ProcessState::Suspended {
            // int 0x80 already advanced RIP, but this syscall has not executed.
            // A continued context must enter it once; terminal tasks never replay.
            let instruction = context.frame[17]
                .checked_sub(2)
                .expect("suspended int80 RIP");
            assert!((user_runtime::USER_BASE..user_runtime::USER_END).contains(&instruction));
            context.frame[17] = instruction;
        }
        // A remote sibling may stop this context before it acquires the lock.
        // Keep the first exit/fault status and proceed to the common detach.
        smp::reschedule_others();
    } else if vector == 128 {
        if !cfg!(feature = "network-default-boot")
            && !k.stack_probe
            && context.frame[14] == 2
            && (context.frame[3] == 2 || context.frame[3] == 9)
        {
            let peer = if context.frame[3] == 2 { 9 } else { 2 };
            assert!(
                k.ticks[k.boots[peer].unwrap().task.slot()] > 0,
                "peer never ran before CPU-bound exit"
            );
        }
        if !cfg!(feature = "network-default-boot")
            && !EXCEPTION_PROBES
            && !k.stack_probe
            && context.frame[14] == 2
            && (context.frame[3] == 13 || context.frame[3] == 15)
        {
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
        // Only the synchronous service is timed: Guard acquisition, later
        // blocking and dispatch are outside this CPU-local measurement.
        let syscall_cpu = k.runtime.current_cpu();
        let syscall_start =
            k.io.diagnostics_service_stamp()
                .sample(syscall_cpu, k.runtime.now());
        let call = Call {
            number: context.frame[14],
            args: [context.frame[8], context.frame[9], context.frame[12]],
        };
        #[cfg(feature = "network-netd-ipv6-probe")]
        let before = k.runtime.io_totals();
        #[cfg(feature = "service-manager")]
        let result = service_kernel::syscall(k, call);
        #[cfg(not(feature = "service-manager"))]
        let result = k.runtime.syscall(call, &mut k.io);
        let syscall_end =
            k.io.diagnostics_service_stamp()
                .sample(k.runtime.current_cpu(), k.runtime.now());
        #[cfg(feature = "network-netd-ipv6-probe")]
        if call.number == 49 && call.args[0] == 17 {
            let after = k.runtime.io_totals();
            machine::print(format_args!(
                "NETD_IPV6_ABI pid={} tick={} result={} charged={} completed={}\n",
                pid.raw(),
                k.runtime.now(),
                result.abi(),
                after.0 - before.0,
                after.1 - before.1
            ));
        }
        let _ = diagnostics::SYSCALLS.record_service(
            syscall_cpu,
            syscall_start,
            syscall_end,
            result.abi() < 0,
        );
        context.frame[14] = result.abi() as u64;
        context.fs = k.runtime.tls(pid).unwrap();
        if result == SysResult::SignalReturn {
            let saved = unsafe {
                (*addr_of_mut!(SIGNAL_CONTEXTS)
                    .cast::<Option<(TaskKey, memory::SpaceId, Context)>>()
                    .add(i))
                .take()
            };
            let (key, space, original) = saved.expect("kernel signal context");
            assert_eq!(key, task);
            assert_eq!(Some(space), k.context_spaces[i]);
            *context = original;
            return resume(deliver_signal(k, context as *mut Context as usize));
        }
        if let SysResult::Forked(boot) = result {
            let mut child = *context;
            child.frame[14] = 0;
            unsafe {
                addr_of_mut!(CONTEXTS)
                    .cast::<Context>()
                    .add(boot.task.slot())
                    .write(child);
            }
            k.context_keys[boot.task.slot()] = Some(boot.task);
            k.context_spaces[boot.task.slot()] = Some(boot.space);
            return resume(context as *mut Context as usize);
        }
        if let SysResult::Replaced(boot) = result {
            *context = Context::user(boot, 0, 0, 0, 0);
            k.context_spaces[boot.task.slot()] = Some(boot.space);
            return resume(context as *mut Context as usize);
        }
        if result == SysResult::Switch
            && k.runtime.state(pid).unwrap() == user_runtime::ProcessState::Executing
        {
            smp::reschedule_others();
        }
        if !matches!(result, SysResult::Switch | SysResult::Exited) {
            return resume(deliver_signal(k, context as *mut Context as usize));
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
        let retry = if vector == 14 {
            match k.runtime.fault_action(pid, address, access).unwrap() {
                user_runtime::FaultAction::Resolved(_) => {
                    return resume(context as *mut Context as usize)
                }
                user_runtime::FaultAction::RetryAfterStop { .. } => {
                    k.oom_retries += 1;
                    smp::reschedule_others();
                    true
                }
                user_runtime::FaultAction::Rejected(_) => false,
            }
        } else {
            false
        };
        let code = (vector << 32) | context.frame[16];
        diagnostics_hardware::user_exception(
            &context.frame,
            k.runtime.diagnostic_identity(pid).unwrap(),
            address,
            k.runtime.diagnostic_image(pid).unwrap(),
        );
        machine::print(format_args!(
            "USER_FAULT mode={} vector={} error={} address={:#x}\n",
            context.frame[3], vector, context.frame[16], address
        ));
        if !retry {
            k.runtime.exit(pid, Exit::Fault { address, code }).unwrap();
        }
    }
    if k.oom_probe == 1 && k.io.pressure_mask & 0x3 == 0x3 {
        k.oom_probe = 2;
        pressure_spawn(k, 2, 3, 1);
        let free = k.runtime.stats().physical.free;
        assert!(
            free < PRESSURE_WORKING_PAGES,
            "third pressure working set must require OOM"
        );
        machine::print(format_args!(
            "RING3_OOM_CAPACITY phase=high free={} working={}\n",
            free, PRESSURE_WORKING_PAGES
        ));
    }
    if k.oom_probe == 2 && k.io.pressure_mask & 0x4 == 0x4 {
        assert!(
            k.oom_retries > 0,
            "Ring3 pressure never entered OOM stop/retry"
        );
        for i in 0..3 {
            let pid = k.boots[i].unwrap().pid;
            if !matches!(
                k.runtime.state(pid).unwrap(),
                user_runtime::ProcessState::Zombie { .. }
            ) {
                k.runtime.exit(pid, Exit::Code(67)).unwrap();
            }
        }
        smp::reschedule_others();
    }
    #[cfg(feature = "network-irq-probe")]
    k.io.network.poll(&k.runtime);
    #[cfg(feature = "network-socket-probe")]
    k.io.network.service(
        &mut k.runtime,
        #[cfg(any(
            feature = "network-ipv6-nud-probe",
            feature = "network-netd-ipv6-probe"
        ))]
        &mut k.io.entropy,
    );
    k.runtime.poll_io(&mut k.io).unwrap();
    k.runtime.flush_io(&mut k.io).unwrap();
    #[cfg(feature = "service-manager")]
    service_kernel::poll(k);
    if let Some(next) = k.runtime.dispatch_on(cpu).unwrap() {
        return resume(context_for(k, next));
    }
    #[cfg(feature = "service-manager")]
    service_kernel::poll(k);
    if cpu == 0 && k.runtime.stats().spaces == 0 {
        finish(k)
    } else {
        1
    }
}
fn cache_diagnostics(k: &mut Kernel, pid: Pid) {
    // These are labelled stale observations, never an accounting authority.
    // Bound the full resource scan to once per Runtime tick under the Guard;
    // every trap still publishes its current CPU identity below.
    let stamp = k.runtime.diagnostic_clock();
    let resources = match k.diagnostic_resource_snapshot {
        Some((observed, resources)) if observed == stamp => resources,
        _ => {
            let stats = k.runtime.stats();
            let resources = [
                stamp.ticks,
                stats.spaces as u64,
                stats.physical.free as u64,
                stats.physical.resident as u64,
                stats.physical.pinned as u64,
                stats.regions as u64,
                stats.mappings as u64,
                k.io.volume.open_descriptions() as u64,
            ];
            k.diagnostic_resource_snapshot = Some((stamp, resources));
            resources
        }
    };
    let identity = k
        .runtime
        .diagnostic_identity(pid)
        .unwrap_or(diagnostics::Identity::UNKNOWN);
    diagnostics_hardware::cache(smp::cpu(), identity, resources);
}
fn observe_diagnostics_health(k: &mut Kernel, idle: bool) {
    // Observe the authoritative Runtime clock once per BSP tick, including
    // idle with no current task. Context switches and syscalls are not checks.
    if smp::cpu() == 0 && diagnostics::enabled() {
        let stamp = k.runtime.diagnostic_clock();
        if stamp.flags & diagnostics::STAMP_VALID == 0 || stamp == k.diagnostic_health_checked {
            return;
        }
        let stats = k.runtime.stats();
        let mut total_lost = 0u64;
        for cpu in 0..2 {
            let Ok(status) = diagnostics::EVENTS.status(cpu) else {
                return; // Busy snapshots are unavailable; never invent a zero.
            };
            let loss = status.losses;
            if loss.overflow {
                return;
            }
            for value in [
                loss.overwritten,
                loss.capacity,
                loss.contention,
                loss.backend,
                loss.encoding,
                loss.frozen,
            ] {
                let Some(sum) = total_lost.checked_add(value) else {
                    return;
                };
                total_lost = sum;
            }
        }
        let Ok((backlog, log_oldest)) =
            diagnostics_hardware::health_drain(stamp.ticks, stamp.domain)
        else {
            return;
        };
        let (pending, device_oldest) = match k.runtime.diagnostic_device_health() {
            user_runtime::DiagnosticDeviceHealth::Idle => (0, diagnostics::Stamp::UNKNOWN),
            user_runtime::DiagnosticDeviceHealth::Pending { requests, oldest } => {
                if oldest.flags & diagnostics::STAMP_VALID == 0
                    || oldest.domain != stamp.domain
                    || oldest.ticks > stamp.ticks
                {
                    return;
                }
                (requests, oldest)
            }
        };
        let oldest_request = if device_oldest.flags & diagnostics::STAMP_VALID != 0
            && (log_oldest.flags & diagnostics::STAMP_VALID == 0
                || device_oldest.ticks < log_oldest.ticks)
        {
            device_oldest
        } else {
            log_oldest
        };
        let Some(queue_depth) = pending.checked_add(backlog) else {
            return;
        };
        let input = diagnostics::HealthInput {
            stamp,
            queue_depth,
            total_lost,
            free_pages: stats.physical.free as u64,
            oldest_request,
        };
        let Ok(result) = diagnostics::HEALTH.check(input) else {
            return;
        };
        k.diagnostic_health_checked = stamp;
        #[cfg(feature = "diagnostics-health-probe")]
        diagnostics_health_probe::observe(k, input, result, idle, log_oldest);
        #[cfg(not(feature = "diagnostics-health-probe"))]
        let _ = idle;
        if let diagnostics::HealthResult::Alert { flags } = result {
            let mut event = diagnostics::Event::new(diagnostics::Kind::Health, u32::from(flags), 0);
            event.severity = diagnostics::Severity::Warning;
            event.clock = stamp;
            event.values = [
                queue_depth,
                total_lost,
                stats.physical.free as u64,
                oldest_request.ticks,
            ];
            event.set_text(b"report only; queue includes device I/O and diagnostic backlog");
            let _ = diagnostics::EVENTS.emit(event);
        }
    }
}
fn resume(context: usize) -> usize {
    restore_pic();
    context
}
fn finish(k: &mut Kernel) -> usize {
    machine::out8(0x21, 255);
    k.runtime.flush_io(&mut k.io).unwrap();
    #[cfg(feature = "network-tls-provider-probe")]
    machine::print(format_args!(
        "TLS_PROVIDER_STAGE entropy={} link={} oom={} shell={}\n",
        k.entropy_probe, k.link_probe, k.oom_probe, k.shell_probe
    ));
    #[cfg(feature = "service-manager")]
    if k.services.is_some() {
        service_kernel::finish(k);
    }
    #[cfg(feature = "entropy-probe")]
    if k.entropy_probe {
        entropy_probe::finish(k);
        k.entropy_probe = false;
        k.shell_probe = true;
        return launch_file(k, "/bin/shell", &[b"shell"]);
    }
    #[cfg(feature = "device-async")]
    if k.async_probe {
        for i in 0..2 {
            assert_eq!(
                k.runtime.reap_root(k.boots[i].unwrap().pid).unwrap(),
                Exit::Code(77),
                "IRQ resumed Ring3 read"
            );
        }
        assert_eq!(k.io.async_started, 2);
        assert_eq!(k.io.async_completed, 2);
        assert_eq!(k.runtime.pending_device_io(), 0);
        assert_eq!(k.runtime.stats().physical.free, k.free);
        #[cfg(feature = "diagnostics-health-probe")]
        diagnostics_health_probe::complete(k);
        #[cfg(feature = "diagnostics-health-probe")]
        {
            k.diagnostic_owner = None;
        }
        pass("ring3_async_device_block_irq_wake_shared_runtime");
        k.async_probe = false;
        k.link_probe = 1;
        return launch_file(k, "/bin/linked", &[b"linked"]);
    }
    if EXCEPTION_PROBES {
        for (mode, vector) in [(13, 19), (15, 17)] {
            let result = k.runtime.reap_root(k.boots[mode].unwrap().pid).unwrap();
            assert!(
                matches!(result, Exit::Fault { code, .. } if code == vector << 32),
                "required hardware exception mode={} vector={} got={:?}",
                mode,
                vector,
                result
            );
        }
        assert_eq!(
            k.runtime.reap_root(k.boots[0].unwrap().pid).unwrap(),
            Exit::Code(41),
            "exception survivor syscall chain"
        );
        assert_eq!(k.runtime.stats().spaces, 0);
        assert_eq!(k.runtime.stats().physical.free, k.free);
        assert_eq!(k.io.reads, 1);
        assert_eq!(k.io.writes, 1);
        machine::print(format_args!(
            "EXCEPTION_ACCEPTANCE_OK faults={} free={}\n",
            k.faults, k.free
        ));
        // Bochs' shutdown device, after all guest assertions have passed.
        exception_shutdown();
        machine::exit(true)
    }
    #[cfg(feature = "network-socket-probe")]
    if k.socket_probe {
        let results = core::array::from_fn::<_, 2, _>(|i| {
            k.runtime.reap_root(k.boots[i].unwrap().pid).unwrap()
        });
        for (i, result) in results.into_iter().enumerate() {
            machine::print(format_args!(
                "RING3_SOCKET_EXIT index={} result={:?}\n",
                i, result
            ));
        }
        for result in results {
            assert_eq!(result, Exit::Code(80), "RING3_SOCKET_PROGRAM");
        }
        k.io.network.socket_done();
        assert_eq!(
            k.runtime.stats().physical.free,
            k.free,
            "RING3_SOCKET_RECLAIM"
        );
        assert_eq!(k.io.volume.open_descriptions(), 0);
        assert_eq!(k.io.volume.bound_processes(), 0);
        pass(if cfg!(feature = "network-dhcp-dns-probe") {
            "ring3_dhcp_dns_applied_query_binding_revocation"
        } else if cfg!(feature = "network-rx-owner-probe") {
            "ring3_udp_rx_owner_exact_peer_wait_fallback_inherited"
        } else if cfg!(feature = "network-tcp-rx-probe") {
            "ring3_tcp4_established_rx_data_ack_wait_and_wire_charge"
        } else if cfg!(feature = "network-external-probe") {
            "ring3_external_dns_tcp_http_original_runtime"
        } else if cfg!(feature = "network-user-edns-probe") {
            "ring3_edns_explicit_wire_permission_deadline_reclaim"
        } else if cfg!(feature = "network-user-dns-pipeline-probe") {
            "ring3_dns_persistent_pipeline_permission_cancel_reclaim"
        } else if cfg!(feature = "network-user-dns-probe") {
            "ring3_dns_udp_tc_tcp_explicit_permission_and_reclaim"
        } else if cfg!(feature = "network-process-fair-probe") {
            "ring3_byte_fair_parent_child_continuous_backlog"
        } else if cfg!(feature = "network-fair-probe") {
            "ring3_byte_fair_two_socket_continuous_backlog"
        } else if cfg!(feature = "network-listener6-probe") {
            "ring3_tcp6_backlog_accept_and_independent_stream_lifetimes"
        } else if cfg!(feature = "network-listener-probe") {
            "ring3_tcp_backlog_accept_and_independent_stream_lifetimes"
        } else if cfg!(feature = "network-tcp6-finwait-rx-probe") {
            "ring3_tcp6_finwait_exact_phase_actual_owner_and_payload"
        } else if cfg!(feature = "network-tcp6-fin-rx-probe") {
            "ring3_tcp6_first_fin_rx_wait_actual_owner_and_eof"
        } else if cfg!(feature = "network-tcp6-rx-probe") {
            "ring3_tcp6_established_rx_data_ack_wait_and_wire_charge"
        } else if cfg!(feature = "network-tcp6-probe") {
            "ring3_tcp6_ethernet_dad_nd_stream_fork_exec_reclaim"
        } else if cfg!(feature = "network-tcp-probe") {
            "ring3_tcp_capability_usercopy_blocking_and_half_close"
        } else if cfg!(feature = "network-udp6-rx-owner-probe") {
            "ring3_udp6_rx_owner_exact_peer_wait_fallback_inherited"
        } else if cfg!(feature = "network-udp6-probe") {
            "ring3_udp6_ethernet_dad_nd_capability_fork_exec_reclaim"
        } else {
            "ring3_udp_capability_usercopy_blocking_dup_and_reclaim"
        });
        k.socket_probe = false;
        k.shell_probe = true;
        return launch_file(k, "/bin/shell", &[b"shell"]);
    }
    if k.shell_probe {
        #[cfg(feature = "network-shell-probe")]
        k.io.entropy.finish();
        if cfg!(feature = "diagnostics-interactive") {
            let status = k.runtime.reap_root(k.boots[0].unwrap().pid).unwrap();
            assert_eq!(k.io.volume.open_descriptions(), 0);
            assert_eq!(k.io.volume.bound_processes(), 0);
            assert_eq!(k.runtime.stats().physical.free, k.free);
            machine::print(format_args!(
                "DIAG_INTERACTIVE_EXIT {:?} resources_reclaimed=true\n",
                status
            ));
            machine::exit(true)
        }
        assert_eq!(
            k.runtime.reap_root(k.boots[0].unwrap().pid).unwrap(),
            Exit::Code(47),
            "Ring3 shell exec"
        );
        assert_eq!(k.io.volume.open_descriptions(), 0);
        assert_eq!(k.io.volume.bound_processes(), 0);
        assert_eq!(k.runtime.stats().physical.free, k.free);
        #[cfg(feature = "network-shell-probe")]
        if !cfg!(feature = "network-shell-denied-control") {
            k.io.network.socket_done();
            pass(if cfg!(feature = "network-ping6-probe") {
                "ring3_shell_ping6_literal_initial_grant_dad_nd_and_reader_charge"
            } else if cfg!(feature = "network-echo6-rx-probe") {
                "ring3_echo6_rx_actual_reader_wait_inheritance_and_control"
            } else if cfg!(feature = "network-echo-rx-probe") {
                "ring3_echo4_rx_actual_reader_wait_inheritance_and_control"
            } else if cfg!(feature = "network-diagnostic-only-control") {
                "ring3_shell_ss_diagnostic_only_no_socket_or_query"
            } else if cfg!(feature = "network-diagnostic-query-control") {
                "ring3_shell_ss_query_without_diagnostic"
            } else if cfg!(feature = "network-diagnostic-probe") {
                "ring3_shell_ss_ipv4_live_descriptions"
            } else if cfg!(feature = "network-config-probe") {
                "ring3_shell_ip_dhcp_control_inherited_network"
            } else {
                "ring3_shell_getent_curl_inherited_network"
            });
        }
        pass("interactive_user_shell_uart_cat_spawn_exec");
        #[cfg(feature = "service-manager")]
        {
            k.shell_probe = false;
            return service_kernel::launch(k);
        }
        #[cfg(not(feature = "service-manager"))]
        {
            #[cfg(feature = "network-irq-probe")]
            {
                k.io.network.stop(&mut k.runtime);
                k.free += network_probe::DMA_PAGES;
                assert_eq!(k.runtime.stats().physical.free, k.free);
            }
            machine::print(format_args!("USER_ACCEPTANCE_OK ticks={} switches={} faults={} free={} cpu-irqs={:?} migrations={}\n",k.runtime.now(),k.switches,k.faults,k.free,k.cpu_irqs,k.ran_cpus.iter().filter(|m|**m==3).count()));
            machine::exit(true)
        }
    }
    if k.oom_probe != 0 {
        let mut victims = 0;
        let mut survivors = 0;
        for i in 0..3 {
            match k.runtime.reap_root(k.boots[i].unwrap().pid).unwrap() {
                Exit::Code(67) => survivors += 1,
                Exit::Stopped(runtime_policy::StopReason::OutOfMemory) => victims += 1,
                other => panic!("unexpected pressure exit {:?}", other),
            }
        }
        assert!(victims > 0 && survivors >= 1, "Ring3 OOM outcomes");
        assert_eq!(k.runtime.stats().physical.free, k.free);
        machine::print(format_args!(
            "RING3_OOM victims={} survivors={} retries={} completed={:#x} free={}\n",
            victims, survivors, k.oom_retries, k.io.pressure_mask, k.free
        ));
        pass("ring3_physical_exhaustion_oom_stop_offcpu_retry");
        k.oom_probe = 0;
        #[cfg(feature = "entropy-probe")]
        {
            k.entropy_probe = true;
            return entropy_probe::launch(k);
        }
        #[cfg(feature = "network-socket-probe")]
        {
            if cfg!(feature = "network-shell-probe") {
                k.shell_probe = true;
                return launch_file(k, "/bin/shell", &[b"shell"]);
            }
            return launch_network(k);
        }
        #[cfg(all(not(feature = "entropy-probe"), not(feature = "network-socket-probe")))]
        {
            k.shell_probe = true;
            return launch_file(k, "/bin/shell", &[b"shell"]);
        }
    }
    if k.thread_probe {
        assert_eq!(
            k.runtime.reap_root(k.boots[0].unwrap().pid).unwrap(),
            Exit::Code(75),
            "kernel scheduled thread probe"
        );
        assert!(
            k.thread_concurrent,
            "no simultaneous threads in one address space"
        );
        assert!(
            k.cpu_irqs[0] >= 2 && k.cpu_irqs[1] >= 2,
            "kernel thread per-CPU IRQ preemption"
        );
        assert_eq!(k.io.volume.open_descriptions(), 0);
        assert_eq!(k.io.volume.bound_processes(), 0);
        assert_eq!(k.runtime.stats().physical.free, k.free);
        pass("kernel_threads_shared_vm_irq_tls_group_reclaim");
        k.thread_probe = false;
        k.exec_probe = true;
        return launch_file(k, "/bin/exec_threads", &[b"exec_threads"]);
    }
    if k.exec_probe {
        assert_eq!(
            k.runtime.reap_root(k.boots[0].unwrap().pid).unwrap(),
            Exit::Code(76),
            "multithread exec probe"
        );
        assert_eq!(k.io.volume.open_descriptions(), 0);
        assert_eq!(k.io.volume.bound_processes(), 0);
        assert_eq!(k.runtime.stats().physical.free, k.free);
        pass("multithread_exec_offcpu_commit_tid_budget_cloexec");
        #[cfg(feature = "network-https-shell-probe")]
        {
            machine::print(format_args!(
                "HTTPS_OOM_SKIPPED free={} working={} kernel_pages={} reason=large_exec_reserve\n",
                k.runtime.stats().physical.free,
                PRESSURE_WORKING_PAGES,
                KERNEL_HEAP_PAGES
            ));
            k.exec_probe = false;
            k.oom_probe = 0;
            #[cfg(feature = "network-https-lifecycle-probe")]
            {
                k.shell_probe = false;
                return service_kernel::launch(k);
            }
            #[cfg(not(feature = "network-https-lifecycle-probe"))]
            {
                k.shell_probe = true;
                return launch_file(k, "/bin/shell", &[b"shell"]);
            }
        }
        #[cfg(not(feature = "network-https-shell-probe"))]
        {
            k.exec_probe = false;
            k.oom_probe = 1;
            pressure_spawn(k, 0, 2, 200);
            let free = k.runtime.stats().physical.free;
            assert!(
                free >= 2 * PRESSURE_WORKING_PAGES,
                "both low pressure working sets must fit"
            );
            machine::print(format_args!(
                "RING3_OOM_CAPACITY phase=lows free={} working={} tasks=2\n",
                free, PRESSURE_WORKING_PAGES
            ));
            let next = k.runtime.dispatch_on(0).unwrap().unwrap();
            return resume(context_for(k, next));
        }
    }
    if k.sdk_probe {
        assert_eq!(
            k.runtime.reap_root(k.boots[0].unwrap().pid).unwrap(),
            Exit::Code(61),
            "SDK allocation/thread/cancel/data probe"
        );
        assert_eq!(k.runtime.stats().physical.free, k.free);
        pass("sdk_allocator_user_threads_interrupt_restart");
        pass("durable_data_volume");
        k.sdk_probe = false;
        k.thread_probe = true;
        k.cpu_irqs = [0; 2];
        return launch_file(k, "/bin/kthreads", &[b"kthreads"]);
    }
    if k.link_probe != 0 {
        let result = k.runtime.reap_root(k.boots[0].unwrap().pid).unwrap();
        if k.link_probe == 1 {
            assert_eq!(result, Exit::Code(47), "dynamic ELF TLS fork/IRQ");
            machine::print(format_args!("SYMBOL_VERSIONS_DEFAULT_LEGACY_TLS_OK\n"));
            k.link_probe = 2;
            return launch_file(k, "/bin/linked", &[b"linked", b"relro"]);
        }
        if k.link_probe == 2 {
            assert!(
                matches!(result,Exit::Fault{code,..} if code==(14u64<<32)|7),
                "RELRO write must fault"
            );
            pass("dynamic_pie_dependencies_relocations_relro_tls");
            k.link_probe = 3;
            return launch_file(k, "/bin/interpreted", &[b"interpreted"]);
        }
        if k.link_probe == 3 {
            assert_eq!(result, Exit::Code(49), "interpreter handoff and exec");
            machine::print(format_args!("INTERPRETER_PHDR_HANDOFF_EXEC_TLS_OK\n"));
            k.link_probe = 4;
            return launch_file(k, "/bin/interpreted", &[b"interpreted", b"relro"]);
        }
        assert!(
            matches!(result,Exit::Fault{code,..} if code==(14u64<<32)|7),
            "RELRO write must fault"
        );
        assert_eq!(k.io.volume.open_descriptions(), 0);
        assert_eq!(k.io.volume.bound_processes(), 0);
        assert_eq!(k.runtime.stats().physical.free, k.free);
        pass("interpreter_phdr_auxv_entry_exec_fork_tls_relro");
        k.sdk_probe = true;
        return launch_file(k, "/bin/sdk", &[b"sdk"]);
    }
    if k.smp_probe {
        for i in 0..3 {
            assert_eq!(
                k.runtime.reap_root(k.boots[i].unwrap().pid).unwrap(),
                Exit::Code(7)
            );
        }
        assert!(k.concurrent, "no simultaneous Ring3 tasks");
        assert!(
            k.cpu_irqs[0] >= 2 && k.cpu_irqs[1] >= 2,
            "missing per-CPU IRQ preemption"
        );
        assert!(
            k.ran_cpus.contains(&3),
            "no real cross-CPU context migration"
        );
        assert_eq!(k.runtime.stats().physical.free, k.free);
        pass("smp_ring3_preemption_migration_reclaim");
        #[cfg(feature = "device-async")]
        {
            k.async_probe = true;
            for i in 0..2 {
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
                let input = k.runtime.grant(boot.pid, 4, true, false).unwrap();
                unsafe {
                    addr_of_mut!(CONTEXTS)
                        .cast::<Context>()
                        .add(boot.task.slot())
                        .write(Context::user(boot, 31, 0, input, 0));
                }
                k.context_keys[boot.task.slot()] = Some(boot.task);
                k.context_spaces[boot.task.slot()] = Some(boot.space);
                k.boots[i] = Some(boot);
            }
            #[cfg(feature = "diagnostics-health-probe")]
            {
                let owner = k.boots[0].expect("health probe device owner").pid;
                k.diagnostic_owner =
                    Some(k.runtime.io_owner(owner).expect("health probe I/O owner"));
            }
            let next = k.runtime.dispatch_on(0).unwrap().unwrap();
            return resume(context_for(k, next));
        }
        #[cfg(not(feature = "device-async"))]
        {
            k.link_probe = 1;
            return launch_file(k, "/bin/linked", &[b"linked"]);
        }
    }
    if k.service_probe {
        assert_eq!(
            k.runtime.reap_root(k.boots[0].unwrap().pid).unwrap(),
            Exit::Code(39),
            "disk shell spawn/wait/exec"
        );
        assert_eq!(k.io.volume.open_descriptions(), 0);
        assert_eq!(k.io.volume.bound_processes(), 0);
        assert_eq!(k.runtime.stats().spaces, 0);
        assert_eq!(k.runtime.stats().physical.free, k.free);
        pass("disk_path_spawn_wait_exec");
        k.smp_probe = true;
        k.concurrent = false;
        k.ran_cpus = [0; 16];
        k.cpu_irqs = [0; 2];
        for i in 0..3 {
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
                    .write(Context::user(boot, 18 + i as u64, 0, 0, 0));
            }
            k.context_keys[boot.task.slot()] = Some(boot.task);
            k.context_spaces[boot.task.slot()] = Some(boot.space);
            k.boots[i] = Some(boot);
        }
        SMP_USER.store(true, Ordering::Release);
        smp::start_remote(5, process_ap as *const () as u64, 0);
        let next = k.runtime.dispatch_on(0).unwrap().unwrap();
        return resume(context_for(k, next));
    }
    if k.stack_probe {
        let result = k.runtime.reap_root(k.boots[0].unwrap().pid).unwrap();
        assert!(
            matches!(result,Exit::Fault{code,..} if code==13<<32),
            "TCG noncanonical stack must terminate with the observed GP"
        );
        assert_eq!(k.runtime.stats().spaces, 0);
        assert_eq!(k.runtime.stats().physical.free, k.free);
        pass("noncanonical_stack_isolation");
        k.service_probe = true;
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
        k.io.volume.bind(boot.pid).unwrap();
        unsafe {
            addr_of_mut!(CONTEXTS)
                .cast::<Context>()
                .add(boot.task.slot())
                .write(Context::user(boot, 17, 0, 0, 0));
        }
        k.context_keys[boot.task.slot()] = Some(boot.task);
        k.context_spaces[boot.task.slot()] = Some(boot.space);
        k.boots[0] = Some(boot);
        let next = k.runtime.dispatch().unwrap().unwrap();
        return resume(context_for(k, next));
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
    k.context_keys[boot.task.slot()] = Some(boot.task);
    k.context_spaces[boot.task.slot()] = Some(boot.space);
    let next = k.runtime.dispatch().unwrap().unwrap();
    resume(context_for(k, next))
}
fn pressure_spawn(k: &mut Kernel, start: usize, end: usize, priority: u8) {
    for i in start..end {
        let boot = k
            .runtime
            .spawn(
                APP,
                Spawn {
                    priority,
                    pages: 600,
                    args: &[b"prog", b"argument"],
                    env: &[b"K=V"],
                    ..Spawn::default()
                },
            )
            .unwrap();
        let output = k
            .runtime
            .grant(boot.pid, 100 + boot.task.slot() as u64, false, true)
            .unwrap();
        unsafe {
            addr_of_mut!(CONTEXTS)
                .cast::<Context>()
                .add(boot.task.slot())
                .write(Context::user(boot, 21, output, 0, 0));
        }
        k.context_keys[boot.task.slot()] = Some(boot.task);
        k.context_spaces[boot.task.slot()] = Some(boot.space);
        k.boots[i] = Some(boot);
    }
}
#[cfg(feature = "network-socket-probe")]
#[inline(never)]
fn launch_network(k: &mut Kernel) -> usize {
    #[cfg(feature = "network-netd-supervision")]
    if cfg!(feature = "network-netd-supervision") {
        return service_kernel::launch(k);
    }
    let parent = k.runtime.spawn(APP, Spawn::default()).unwrap();
    k.io.volume.bind(parent.pid).unwrap();
    let output = k.runtime.grant(parent.pid, 1, false, true).unwrap();
    let env = format!("ELARA_STDOUT={output}");
    // Both programs run concurrently. A real inherited local stream orders
    // listen before connect; scheduler/storage timing is not readiness proof.
    let ready =
        cfg!(feature = "network-tcp-probe").then(|| k.runtime.pipe(parent.pid, true).unwrap());
    for i in 0..2 {
        k.runtime.tick().unwrap();
        let role: &[u8] = if i == 0 { b"0" } else { b"1" };
        let endpoint = ready.map(|pair| pair[i]);
        let ready_text = format!("{}", endpoint.unwrap_or(0));
        let args: &[&[u8]] = if cfg!(feature = "network-external-probe") {
            &[b"network", b"external", role]
        } else if cfg!(feature = "network-user-edns-probe") {
            let deny: &[u8] = if cfg!(feature = "network-user-edns-deny-control") {
                b"1"
            } else {
                b"0"
            };
            &[b"network", b"dns-user", role, ready_text.as_bytes(), deny]
        } else if cfg!(feature = "network-user-dns-pipeline-probe") {
            let deny: &[u8] = if cfg!(feature = "network-user-dns-pipeline-deny-control") {
                b"1"
            } else {
                b"0"
            };
            &[
                b"network",
                b"dns-pipeline",
                role,
                ready_text.as_bytes(),
                deny,
            ]
        } else if cfg!(feature = "network-user-dns-probe") {
            let deny: &[u8] = if cfg!(feature = "network-user-dns-deny-control") {
                b"1"
            } else {
                b"0"
            };
            &[b"network", b"dns-user", role, ready_text.as_bytes(), deny]
        } else if cfg!(feature = "network-process-fair-probe") {
            let retain: &[u8] = if cfg!(feature = "network-process-retain-control") {
                b"1"
            } else {
                b"0"
            };
            &[b"network", b"fair-process", role, retain]
        } else if cfg!(feature = "network-fair-probe") {
            &[b"network", b"fair", role]
        } else if cfg!(feature = "network-listener-probe") {
            &[b"network", b"backlog", role, ready_text.as_bytes()]
        } else if cfg!(feature = "network-tcp-rx-probe") {
            &[b"network", b"tcp-rx", role, ready_text.as_bytes()]
        } else if cfg!(feature = "network-tcp-probe") {
            &[b"network", b"tcp", role, ready_text.as_bytes()]
        } else {
            &[b"network", role]
        };
        let inherited = [output, endpoint.unwrap_or(0)];
        let inherited = &inherited[..if endpoint.is_some() { 2 } else { 1 }];
        let child = k
            .runtime
            .spawn_path(
                parent.pid,
                "/bin/network",
                args,
                &[env.as_bytes()],
                inherited,
                &mut k.io,
            )
            .unwrap();
        k.boots[i] = Some(child);
    }
    k.io.network.socket_start(
        &mut k.runtime,
        [k.boots[0].unwrap().pid, k.boots[1].unwrap().pid],
    );
    k.runtime.exit(parent.pid, Exit::Code(0)).unwrap();
    k.runtime.flush_io(&mut k.io).unwrap();
    k.socket_probe = true;
    let next = k.runtime.dispatch_on(0).unwrap().unwrap();
    k.runtime.reap_root(parent.pid).unwrap();
    resume(context_for(k, next))
}
fn launch_file(k: &mut Kernel, path: &str, args: &[&[u8]]) -> usize {
    let parent = k
        .runtime
        .spawn(
            APP,
            Spawn {
                // The SDK fixture keeps 128 one-page allocations live alongside
                // its image, stack and TLS mappings. Bound the larger quota to
                // that explicit capacity probe.
                pages: if path == "/bin/sdk" || cfg!(feature = "network-https-shell-probe") {
                    512
                } else {
                    128
                },
                bandwidth: if cfg!(feature = "network-https-shell-probe") {
                    runtime_policy::Bandwidth {
                        bytes: 1048576,
                        period: 1,
                        burst: 1048576,
                    }
                } else {
                    Spawn::default().bandwidth
                },
                ..Spawn::default()
            },
        )
        .unwrap();
    k.io.volume.bind(parent.pid).unwrap();
    let child = if matches!(
        path,
        "/bin/shell" | "/bin/sdk" | "/bin/kthreads" | "/bin/exec_threads"
    ) {
        // A network Shell already owns UART input and output authority. Sharing
        // that endpoint leaves one slot for its explicit read-only seed grant.
        let duplex = cfg!(feature = "network-shell-probe") && path == "/bin/shell";
        let input = k.runtime.grant(parent.pid, 3, true, duplex).unwrap();
        let output = if duplex {
            input
        } else {
            k.runtime.grant(parent.pid, 1, false, true).unwrap()
        };
        let env_in = format!("ELARA_STDIN={input}");
        let env_out = format!("ELARA_STDOUT={output}");
        #[cfg(feature = "network-shell-probe")]
        if path == "/bin/shell" {
            let entropy = k
                .runtime
                .grant(parent.pid, k.io.entropy.identity().object, true, false)
                .expect("explicit Shell read-only entropy capability");
            let env_entropy = format!("ELARA_ENTROPY={entropy}");
            #[cfg(feature = "network-https-shell-probe")]
            {
                k.io.time.prepare(k.runtime.now());
                let time = k.runtime.grant(parent.pid, k.io.time.object(), true, false)
                    .expect("explicit Shell read-only TLS time capability");
                let env_time = format!("ELARA_TLS_TIME={time}");
                let entropy_allowed =
                    !cfg!(feature = "network-https-shell-entropy-denied-control");
                let time_allowed =
                    !cfg!(feature = "network-https-shell-time-denied-control");
                let inherited: &[u64] = match (entropy_allowed, time_allowed) {
                    (true, true) => &[input, entropy, time],
                    (true, false) => &[input, entropy],
                    (false, true) => &[input, time],
                    (false, false) => &[input],
                };
                machine::print(format_args!("HTTPS_SHELL_GRANTS time={} entropy={} fixture_time=true\n", time, entropy));
                k.runtime.spawn_path(parent.pid, path, args,
                    &[env_in.as_bytes(), env_out.as_bytes(), env_entropy.as_bytes(), env_time.as_bytes()],
                    inherited, &mut k.io)
            }
            #[cfg(not(feature = "network-https-shell-probe"))]
            {
            let identity = k.io.entropy.identity();
            machine::print(format_args!("NETWORK_CLI_UART_DUPLEX object=3 token={} stream_handles=1\n", input));
            machine::print(format_args!("NETWORK_CLI_ENTROPY_GRANT instance={} generation={} object={} token={} readable=true inherited={}\n",
                identity.instance, identity.generation, identity.object, entropy, !cfg!(feature = "network-cli-entropy-denied-control")));
            let inherited: &[u64] = if cfg!(feature = "network-cli-entropy-denied-control") {
                &[input]
            } else {
                &[input, entropy]
            };
            k.runtime.spawn_path(
                parent.pid,
                path,
                args,
                &[env_in.as_bytes(), env_out.as_bytes(), env_entropy.as_bytes()],
                inherited,
                &mut k.io,
            )
            }
        } else {
            k.runtime.spawn_path(
                parent.pid,
                path,
                args,
                &[env_in.as_bytes(), env_out.as_bytes()],
                &[input, output],
                &mut k.io,
            )
        }
        #[cfg(not(feature = "network-shell-probe"))]
        k.runtime.spawn_path(
            parent.pid,
            path,
            args,
            &[env_in.as_bytes(), env_out.as_bytes()],
            &[input, output],
            &mut k.io,
        )
    } else {
        k.runtime
            .spawn_path(parent.pid, path, args, &[], &[], &mut k.io)
    }
    .inspect_err(|_| {
        #[cfg(feature = "network-tls-provider-probe")]
        entropy_probe::check_stacks();
    })
    .expect("boot path launch");
    if path == "/bin/shell" {
        k.runtime
            .grant_diagnostics(child.pid, user_runtime::DIAG_ALL)
            .expect("diagnostic shell grant");
        k.diagnostic_owner = Some(
            k.runtime
                .io_owner(child.pid)
                .expect("diagnostic drain owner"),
        );
        k.runtime
            .bind_terminal(child.pid, 3)
            .expect("shell terminal");
        #[cfg(feature = "network-shell-probe")]
        k.io.network.shell_start(&mut k.runtime, child.pid);
    }
    k.runtime.exit(parent.pid, Exit::Code(0)).unwrap();
    k.runtime.flush_io(&mut k.io).unwrap();
    k.boots[0] = Some(child);
    let next = k.runtime.dispatch_on(0).unwrap().unwrap();
    k.runtime.reap_root(parent.pid).unwrap();
    resume(context_for(k, next))
}
#[no_mangle]
extern "C" fn process_idle_stack() -> u64 {
    cpu::stack(smp::cpu())
}
#[no_mangle]
extern "C" fn process_idle_loop() -> ! {
    loop {
        smp::disable();
        let mut drain = None;
        let context = {
            let mut guard = Guard::acquire();
            let k = guard.kernel();
            let cpu = smp::cpu();
            for _ in 0..PENDING_TICKS.swap(0, Ordering::Relaxed) {
                k.runtime.tick().unwrap();
            }
            observe_diagnostics_health(k, true);
            #[cfg(feature = "diagnostics-health-probe")]
            diagnostics_health_probe::tick(k);
            k.io.poll_terminal(&mut k.runtime);
            #[cfg(feature = "network-irq-probe")]
            k.io.network.poll(&k.runtime);
            #[cfg(feature = "network-socket-probe")]
            k.io.network.service(
                &mut k.runtime,
                #[cfg(any(
                    feature = "network-ipv6-nud-probe",
                    feature = "network-netd-ipv6-probe"
                ))]
                &mut k.io.entropy,
            );
            k.runtime.poll_io(&mut k.io).unwrap();
            #[cfg(feature = "service-manager")]
            service_kernel::poll(k);
            let next = k.runtime.dispatch_on(cpu).unwrap();
            k.runtime.flush_io(&mut k.io).unwrap();
            #[cfg(feature = "service-manager")]
            if next.is_none() {
                service_kernel::poll(k);
            }
            match next {
                Some(next) => context_for(k, next),
                None if cpu == 0 && k.runtime.stats().spaces == 0 => finish(k),
                None => {
                    if cpu == 0 {
                        if let Some(owner) = k.diagnostic_owner {
                            if let Some((event, next)) =
                                diagnostics_hardware::drain_candidate(k.runtime.now())
                            {
                                if let user_runtime::ServiceIoStart::Admitted(lease) =
                                    k.runtime.begin_service_io(owner, 512)
                                {
                                    drain = Some((lease, event, next));
                                }
                            }
                        }
                    }
                    1
                }
            }
        };
        if let Some((lease, event, next)) = drain {
            restore_pic();
            unsafe {
                asm!("sti", options(nomem, nostack));
            }
            let completed = diagnostics_hardware::drain_write(event, next);
            smp::disable();
            let mut guard = Guard::acquire();
            guard
                .kernel()
                .runtime
                .complete_service_io(lease, completed)
                .expect("diagnostic original I/O lease");
        }
        if context > 1 {
            resume(context);
            unsafe { process_enter(context) }
        }
        // A blocking syscall can leave every CPU idle. The trap masks PIT on
        // entry; it must be re-enabled even when there is no Ring3 return yet.
        restore_pic();
        unsafe {
            asm!("sti", "hlt", "cli", options(nostack));
        }
    }
}
extern "C" fn process_ap(slot: usize) -> ! {
    smp::disable();
    cpu::initialize(slot);
    process_idle_loop()
}
#[no_mangle]
extern "C" fn kernel_page_fault(saved: *const u64) -> ! {
    let address: u64;
    let (error, rip, rsp) = unsafe {
        asm!("mov {}, cr2",out(reg)address,options(nostack));
        // boot.S saves fifteen general registers before the CPU's error,
        // RIP, CS, RFLAGS, RSP and SS frame. Read without assuming alignment.
        (
            saved.add(15).read_unaligned(),
            saved.add(16).read_unaligned(),
            saved.add(19).read_unaligned(),
        )
    };
    let mut context = diagnostics::crash::Context::EMPTY;
    context.kind = diagnostics::crash::FaultKind::KernelException;
    context.vector = 14;
    context.error_code = error;
    context.fault_address = address;
    context.flags &= !(diagnostics::crash::MISSING_REGISTERS
        | diagnostics::crash::ADDRESS_UNAVAILABLE
        | diagnostics::crash::VECTOR_UNAVAILABLE
        | diagnostics::crash::ERROR_UNAVAILABLE);
    for i in 0..15 {
        context.registers[i] = unsafe { saved.add(i).read_unaligned() };
    }
    context.registers[15] = 14;
    context.registers[16] = error;
    context.registers[17] = rip;
    context.registers[20] = rsp;
    for (destination, source) in [(18, 17), (19, 18), (21, 20)] {
        context.registers[destination] = unsafe { saved.add(source).read_unaligned() };
    }
    context.register_mask = (1 << 22) - 1;
    diagnostics_hardware::fatal(context)
}
#[no_mangle]
extern "C" fn kernel_fatal() -> ! {
    let mut context = diagnostics::crash::Context::EMPTY;
    context.kind = diagnostics::crash::FaultKind::KernelException;
    diagnostics_hardware::fatal(context)
}
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    let _ = machine::serial_write_bounded(b"FAIL panic\n");
    #[cfg(any(
        feature = "network-tls-provider-probe",
        feature = "network-https-lifecycle-probe",
        feature = "network-netd-supervision"
    ))]
    machine::print(format_args!("TLS_PROVIDER_PANIC {_info}\n"));
    if EXCEPTION_PROBES {
        exception_shutdown();
    }
    let mut context = diagnostics::crash::Context::EMPTY;
    context.kind = diagnostics::crash::FaultKind::Panic;
    diagnostics_hardware::fatal(context)
}
fn exception_shutdown() {
    // A THRE write can leave two final UART bytes in flight. Drain the
    // transmitter before the emulator closes the serial device.
    for _ in 0..100000 {
        let status: u8;
        unsafe {
            asm!("in al,dx", in("dx")0x3fdu16, out("al")status, options(nomem,nostack));
        }
        if status & 0x60 == 0x60 {
            break;
        }
    }
    for b in b"Shutdown" {
        machine::out8(0x8900, *b);
    }
}
