//! xAPIC boot and synchronous shootdown. IPI never takes the VM manager lock.
use crate::{machine, memory::Topology};
use core::{
    arch::asm,
    ptr::{addr_of, addr_of_mut},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
const MAX: usize = 16;
const APIC: usize = 0xfee0_0000;
static ONLINE: AtomicUsize = AtomicUsize::new(1);
static IDS: [AtomicUsize; MAX] = [const { AtomicUsize::new(usize::MAX) }; MAX];
static ROOTS: [AtomicU64; MAX] = [const { AtomicU64::new(0) }; MAX];
struct ShootdownMailbox {
    publishing: AtomicBool,
    epoch: AtomicU64,
    root: AtomicU64,
    acknowledgements: [AtomicU64; MAX],
}
#[derive(Debug, PartialEq, Eq)]
enum PublishError {
    Busy,
    Exhausted,
}
struct Publication<'a> {
    mailbox: &'a ShootdownMailbox,
    epoch: u64,
}
impl ShootdownMailbox {
    const fn new() -> Self {
        Self {
            publishing: AtomicBool::new(false),
            epoch: AtomicU64::new(0),
            root: AtomicU64::new(0),
            acknowledgements: [const { AtomicU64::new(0) }; MAX],
        }
    }
    fn claim(&self) -> bool {
        self.publishing
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }
    fn publish(&self, root: u64) -> Result<Publication<'_>, PublishError> {
        if !self.claim() {
            return Err(PublishError::Busy);
        }
        let Some(epoch) = self.epoch.load(Ordering::Relaxed).checked_add(1) else {
            self.publishing.store(false, Ordering::Release);
            return Err(PublishError::Exhausted);
        };
        self.root.store(root, Ordering::Relaxed);
        self.epoch.store(epoch, Ordering::Release);
        Ok(Publication {
            mailbox: self,
            epoch,
        })
    }
    fn request(&self) -> (u64, u64) {
        let epoch = self.epoch.load(Ordering::Acquire);
        (epoch, self.root.load(Ordering::Relaxed))
    }
    fn acknowledge(&self, cpu: usize, epoch: u64) {
        self.acknowledgements[cpu].store(epoch, Ordering::Release);
    }
}
impl Publication<'_> {
    fn acknowledged(&self, cpu: usize) -> bool {
        self.mailbox.acknowledgements[cpu].load(Ordering::Acquire) == self.epoch
    }
}
impl Drop for Publication<'_> {
    fn drop(&mut self) {
        self.mailbox.publishing.store(false, Ordering::Release);
    }
}
static SHOOTDOWN: ShootdownMailbox = ShootdownMailbox::new();
// The independent publication gate remains held until every exact ACK.
// Timeout fields retain the identity of that still-owned command.
static LAST_PUBLISHER_CPU: AtomicUsize = AtomicUsize::new(usize::MAX);
static LAST_PUBLISHER_ROOT: AtomicU64 = AtomicU64::new(0);
static LAST_PUBLISHER_EPOCH: AtomicU64 = AtomicU64::new(0);
static COMMAND: AtomicUsize = AtomicUsize::new(0);
static DONE: AtomicUsize = AtomicUsize::new(0);
static ARG: AtomicU64 = AtomicU64::new(0);
static VALUE: AtomicU64 = AtomicU64::new(0);
static RESULT: AtomicU64 = AtomicU64::new(0);
static EXPECTED: AtomicU64 = AtomicU64::new(u64::MAX);
static EXPECT_ADDRESS: AtomicU64 = AtomicU64::new(0);
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct Stack([u8; 65536]);
static mut STACKS: [Stack; MAX] = [Stack([0; 65536]); MAX];
extern "C" {
    static ap_begin: u8;
    static ap_end: u8;
    static boot_pml4: u64;
}
fn read(offset: usize) -> u32 {
    unsafe { ((APIC + offset) as *const u32).read_volatile() }
}
fn write(offset: usize, value: u32) {
    unsafe {
        ((APIC + offset) as *mut u32).write_volatile(value);
    }
}
pub fn disable() -> bool {
    let flags: u64;
    unsafe {
        asm!("pushfq","pop {}","cli",out(reg)flags);
    }
    flags & 512 != 0
}
pub fn restore(enabled: bool) {
    if enabled {
        unsafe {
            asm!("sti", options(nostack));
        }
    }
}
pub fn service_wait() {
    unsafe {
        asm!("sti", "pause", "cli", options(nostack));
    }
}
pub fn root() -> u64 {
    let r;
    unsafe {
        asm!("mov {}, cr3",out(reg)r,options(nostack));
    }
    r
}
fn flush() {
    let r = root();
    unsafe {
        asm!("mov cr3, {}",in(reg)r,options(nostack));
    }
}
pub fn cpu() -> usize {
    let id = (read(0x20) >> 24) as usize;
    IDS.iter()
        .position(|v| v.load(Ordering::Relaxed) == id)
        .expect("unknown APIC")
}
pub fn local_activate(root: u64) {
    unsafe {
        asm!("mov cr3, {}",in(reg)root,options(nostack));
    }
    ROOTS[cpu()].store(root, Ordering::Release);
}
pub fn active(root: u64) -> bool {
    ROOTS[..ONLINE.load(Ordering::Acquire)]
        .iter()
        .any(|r| r.load(Ordering::Acquire) == root)
}
fn enabled() {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!("rdmsr",in("ecx")0x1bu32,out("eax")lo,out("edx")hi,options(nostack));
        assert_eq!(lo & 0xfffff000, APIC as u32);
        assert_eq!(lo & (1 << 10), 0, "x2APIC requires different backend");
        asm!("wrmsr",in("ecx")0x1bu32,in("eax")(lo|0x800),in("edx")hi,options(nostack));
    }
    write(0xf0, 0x1ff);
    write(0x80, 0);
    for offset in [0x320, 0x330, 0x340, 0x350, 0x360, 0x370] {
        write(offset, 1 << 16);
    }
}
fn send(id: usize, command: u32) {
    for _ in 0..10_000_000 {
        if read(0x300) & (1 << 12) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    assert_eq!(read(0x300) & (1 << 12), 0, "APIC delivery timeout");
    write(0x310, (id as u32) << 24);
    write(0x300, command);
}
fn delay() {
    for _ in 0..40000 {
        machine::out8(0x80, 0);
    }
}
/// Initialize only the local xAPIC. The userspace exception probe is explicitly
/// uniprocessor; the normal SMP entry still requires at least two online CPUs.
pub fn initialize_bsp() {
    machine::out8(0x21, 255);
    machine::out8(0xa1, 255);
    IDS[0].store((read(0x20) >> 24) as usize, Ordering::Relaxed);
    ROOTS[0].store(root(), Ordering::Release);
    enabled();
}
pub fn initialize(topology: &Topology) {
    initialize_bsp();
    let len = addr_of!(ap_end) as usize - addr_of!(ap_begin) as usize;
    assert!(len < 0xfe0);
    unsafe {
        core::ptr::copy_nonoverlapping(addr_of!(ap_begin), 0x8000 as *mut u8, len);
    }
    crate::paging::trampoline(true);
    for a in topology.cpu_affinities() {
        let id = a.apic as usize;
        if id == IDS[0].load(Ordering::Relaxed) {
            continue;
        }
        assert!(id < 256, "xAPIC ID out of range");
        let slot = ONLINE.load(Ordering::Acquire);
        assert!(slot < MAX);
        IDS[slot].store(id, Ordering::Relaxed);
        unsafe {
            (0x9ff0 as *mut u64).write_volatile(addr_of!(boot_pml4) as u64);
            (0x9fe8 as *mut u64).write_volatile(
                addr_of_mut!(STACKS)
                    .cast::<Stack>()
                    .add(slot)
                    .cast::<u8>()
                    .add(65536) as u64,
            );
            (0x9fe0 as *mut u32).write_volatile(slot as u32);
        }
        send(id, 0xc500);
        delay();
        send(id, 0x8500);
        delay();
        send(id, 0x608);
        delay();
        if ONLINE.load(Ordering::Acquire) == slot {
            send(id, 0x608);
        }
        for _ in 0..50_000_000 {
            if ONLINE.load(Ordering::Acquire) > slot {
                break;
            }
            core::hint::spin_loop();
        }
        assert_eq!(ONLINE.load(Ordering::Acquire), slot + 1, "AP boot timeout");
    }
    assert!(
        ONLINE.load(Ordering::Acquire) >= 2,
        "SMP acceptance requires two CPUs"
    );
    machine::print(format_args!(
        "SMP_ONLINE cpus={}\n",
        ONLINE.load(Ordering::Acquire)
    ));
    crate::paging::trampoline(false);
    restore(true);
}
pub fn invalidate(root: u64) {
    let local = cpu();
    // Do not rely on a caller's VM/Runtime lock: publishers on different CPUs
    // must not replace the global command while its owner is still waiting.
    // Contenders keep servicing IPIs; the IPI handler never takes this gate
    // or a VM/Runtime lock, so a waiter can acknowledge the owner's flush.
    let mut publication = None;
    for _ in 0..50_000_000 {
        match SHOOTDOWN.publish(root) {
            Ok(published) => {
                publication = Some(published);
                break;
            }
            Err(PublishError::Busy) => service_wait(),
            Err(PublishError::Exhausted) => panic!("shootdown epoch overflow; no frame reuse"),
        }
    }
    let publication = publication.expect("TLB publisher timeout; no frame reuse");
    let epoch = publication.epoch;
    LAST_PUBLISHER_CPU.store(local, Ordering::Relaxed);
    LAST_PUBLISHER_ROOT.store(root, Ordering::Relaxed);
    LAST_PUBLISHER_EPOCH.store(epoch, Ordering::Release);
    let count = ONLINE.load(Ordering::Acquire);
    for (i, id) in IDS.iter().enumerate().take(count) {
        if i == local {
            if self::root() == root {
                flush();
            }
            SHOOTDOWN.acknowledge(i, epoch);
        } else {
            send(id.load(Ordering::Relaxed), 0xf1);
        }
    }
    for slot in 0..count {
        for _ in 0..50_000_000 {
            if publication.acknowledged(slot) {
                break;
            }
            service_wait();
        }
        let observed_ack = SHOOTDOWN.acknowledgements[slot].load(Ordering::Acquire);
        if observed_ack != epoch {
            report_ack_timeout(slot, epoch, root, observed_ack, count);
            panic!("TLB acknowledgement timeout; no frame reuse");
        }
    }
}
fn report_ack_timeout(
    wait_slot: usize,
    wait_epoch: u64,
    wait_root: u64,
    observed_ack: u64,
    count: usize,
) {
    let publisher_epoch = LAST_PUBLISHER_EPOCH.load(Ordering::Acquire);
    let publisher_cpu = LAST_PUBLISHER_CPU.load(Ordering::Relaxed);
    let publisher_root = LAST_PUBLISHER_ROOT.load(Ordering::Relaxed);
    machine::print(format_args!(
        "TLB_ACK_TIMEOUT cpu={} slot={} wait_root={:#x} mailbox_root={:#x} wait_epoch={} global_epoch={} ack={} last_publisher_cpu={} last_publisher_root={:#x} last_publisher_epoch={}\n",
        cpu(),
        wait_slot,
        wait_root,
        SHOOTDOWN.root.load(Ordering::Acquire),
        wait_epoch,
        SHOOTDOWN.epoch.load(Ordering::Acquire),
        observed_ack,
        publisher_cpu,
        publisher_root,
        publisher_epoch
    ));
    // MAX is fixed at 16, so the failure-only snapshot is strictly bounded.
    for (slot, ack) in SHOOTDOWN
        .acknowledgements
        .iter()
        .enumerate()
        .take(count.min(MAX))
    {
        machine::print(format_args!(
            "TLB_ACK_SLOT slot={} apic_id={} ack={} root={:#x}\n",
            slot,
            IDS[slot].load(Ordering::Relaxed),
            ack.load(Ordering::Acquire),
            ROOTS[slot].load(Ordering::Acquire)
        ));
    }
}
#[no_mangle]
extern "C" fn kernel_ipi() {
    let (epoch, target_root) = SHOOTDOWN.request();
    if root() == target_root {
        flush();
    }
    SHOOTDOWN.acknowledge(cpu(), epoch);
    write(0xb0, 0);
}
#[no_mangle]
extern "C" fn ap_main(slot: usize) -> ! {
    machine::load_idt();
    enabled();
    ROOTS[slot].store(root(), Ordering::Release);
    assert_eq!(cpu(), slot);
    ONLINE.store(slot + 1, Ordering::Release);
    restore(true);
    loop {
        let command = COMMAND.load(Ordering::Acquire);
        if slot != 1 || command == 0 {
            core::hint::spin_loop();
            continue;
        }
        let address = ARG.load(Ordering::Relaxed);
        let result = match command {
            1 => {
                local_activate(address);
                0
            }
            2 => unsafe { machine::probe_read(address) },
            3 => {
                unsafe {
                    machine::probe_write(address, VALUE.load(Ordering::Relaxed));
                }
                0
            }
            4 => crate::extended::heap_churn(),
            5 => {
                // Trusted kernel-only handoff. User pointers never enter this mailbox.
                let entry: extern "C" fn(usize) -> ! =
                    unsafe { core::mem::transmute(address as usize) };
                entry(slot)
            }
            6 => {
                let entry: extern "C" fn() -> u64 =
                    unsafe { core::mem::transmute(address as usize) };
                entry()
            }
            _ => panic!("unknown AP command"),
        };
        RESULT.store(result, Ordering::Relaxed);
        COMMAND.store(0, Ordering::Release);
        DONE.store(1, Ordering::Release);
    }
}
/// Called only while the manager lock excludes competing CR3 switches.
pub fn remote(command: usize, address: u64, value: u64) -> u64 {
    start_remote(command, address, value);
    finish_remote()
}
pub fn start_remote(command: usize, address: u64, value: u64) {
    assert_eq!(cpu(), 0);
    assert_eq!(COMMAND.load(Ordering::Acquire), 0);
    DONE.store(0, Ordering::Relaxed);
    ARG.store(address, Ordering::Relaxed);
    VALUE.store(value, Ordering::Relaxed);
    COMMAND.store(command, Ordering::Release);
}
pub fn finish_remote() -> u64 {
    for _ in 0..50_000_000 {
        if DONE.load(Ordering::Acquire) != 0 {
            return RESULT.load(Ordering::Relaxed);
        }
        service_wait();
    }
    panic!("AP command timeout")
}
pub fn expect_write_fault(address: u64, code: u64) {
    EXPECT_ADDRESS.store(address, Ordering::Relaxed);
    EXPECTED.store(code, Ordering::Release);
    remote(3, address, 0xdead);
    assert_eq!(
        EXPECTED.load(Ordering::Acquire),
        u64::MAX,
        "remote CPU did not fault"
    );
}
pub fn expected_fault(address: u64, code: u64) -> bool {
    if cpu() != 1 {
        return false;
    }
    let expected = EXPECTED.swap(u64::MAX, Ordering::AcqRel);
    if expected == u64::MAX {
        return false;
    }
    assert_eq!(address, EXPECT_ADDRESS.load(Ordering::Relaxed));
    assert_eq!(code, expected);
    true
}
#[allow(dead_code)]
pub fn reschedule_others() {
    let local = cpu();
    for (i, id) in IDS.iter().enumerate().take(ONLINE.load(Ordering::Acquire)) {
        if i != local {
            send(id.load(Ordering::Relaxed), 0xf0);
        }
    }
}
#[allow(dead_code)]
pub fn end_interrupt() {
    write(0xb0, 0);
}
/// Emergency IPI has its own vector and never waits for the Runtime or TLB
/// mailbox. A busy ICR returns false; callers must record a partial capture.
#[allow(dead_code)]
pub fn diagnostics_stop_others() -> bool {
    let local = cpu();
    let mut delivered = true;
    for (slot, id) in IDS.iter().enumerate().take(ONLINE.load(Ordering::Acquire)) {
        if slot == local {
            continue;
        }
        let mut ready = false;
        for _ in 0..10000 {
            if read(0x300) & (1 << 12) == 0 {
                ready = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !ready {
            delivered = false;
            continue;
        }
        write(0x310, (id.load(Ordering::Relaxed) as u32) << 24);
        write(0x300, 242);
    }
    delivered
}

#[cfg(test)]
#[path = "../../../tests/diagnostics/shootdown.rs"]
mod tests;
