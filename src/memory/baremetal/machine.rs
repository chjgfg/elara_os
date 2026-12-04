//! x86-64 boundary. Boot-owned memory stays reserved for the boot.
use crate::memory::{MemoryKind, MemoryRegion, PhysicalMemory, Span};
use core::sync::atomic::{AtomicU64, Ordering};
use core::{
    arch::{asm, global_asm},
    fmt::{self, Write},
    ptr::{addr_of, addr_of_mut, read_unaligned},
};
static NODE1_END: AtomicU64 = AtomicU64::new(0);
pub fn initial_node1_span() -> Span {
    let end = NODE1_END.load(Ordering::Relaxed);
    assert!(end > 32 * 1024 * 1024);
    Span {
        start: 32 * 1024 * 1024,
        bytes: end - 32 * 1024 * 1024,
    }
}
global_asm!(concat!(include_str!("boot.S"), "\n", include_str!("ap.S")));
extern "C" {
    fn page_fault_entry();
    fn fatal_entry();
    fn user_return();
    fn ipi_entry();
    fn spurious_entry();
    pub fn probe_write(address: u64, value: u64);
    pub fn probe_read(address: u64) -> u64;
    pub fn probe_exec(address: u64);
    pub fn probe_recover();
    pub fn enter_user(code: u64, stack: u64, operation: u64, target: u64, value: u64) -> u64;
    pub static user_begin: u8;
    pub static user_done: u8;
    pub static user_end: u8;
    pub static __bss_end: u8;
    static mut gdt: u64;
}
pub fn out8(port: u16, value: u8) {
    unsafe {
        asm!("out dx, al",in("dx")port,in("al")value,options(nomem,nostack,preserves_flags));
    }
}
fn in8(port: u16) -> u8 {
    let value;
    unsafe {
        asm!("in al, dx",in("dx")port,out("al")value,options(nomem,nostack,preserves_flags));
    }
    value
}
pub fn serial_init() {
    for (p, v) in [
        (0x3f9, 0),
        (0x3fb, 0x80),
        (0x3f8, 1),
        (0x3f9, 0),
        (0x3fb, 3),
        (0x3fa, 0xc7),
        (0x3fc, 0x0b),
    ] {
        out8(p, v);
    }
}
struct Serial;
/// Existing UART driver, with an observable bounded failure for crash framing.
pub fn serial_write_bounded(bytes: &[u8]) -> bool {
    for &byte in bytes {
        let mut ready = false;
        for _ in 0..100000 {
            if in8(0x3fd) & 0x20 != 0 {
                ready = true;
                break;
            }
        }
        if !ready {
            return false;
        }
        out8(0x3f8, byte);
    }
    true
}
impl Write for Serial {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if !serial_write_bounded(s.as_bytes()) {
            return Err(fmt::Error);
        }
        Ok(())
    }
}
pub fn print(args: fmt::Arguments<'_>) {
    let _ = Serial.write_fmt(args);
}
pub fn exit(success: bool) -> ! {
    unsafe {
        asm!("cli","out dx, eax",in("dx")0xf4u16,in("eax")if success{0x10u32}else{0x11u32},options(nomem,nostack));
    }
    loop {
        unsafe {
            asm!("hlt", options(nomem, nostack));
        }
    }
}
#[repr(C, packed)]
#[derive(Clone, Copy)]
struct Gate {
    low: u16,
    selector: u16,
    ist: u8,
    flags: u8,
    middle: u16,
    high: u32,
    reserved: u32,
}
impl Gate {
    const EMPTY: Self = Self {
        low: 0,
        selector: 8,
        ist: 0,
        flags: 0,
        middle: 0,
        high: 0,
        reserved: 0,
    };
    fn new(address: usize, dpl: u8) -> Self {
        Self {
            low: address as u16,
            selector: 8,
            ist: 0,
            flags: 0x8e | (dpl << 5),
            middle: (address >> 16) as u16,
            high: (address >> 32) as u32,
            reserved: 0,
        }
    }
}
static mut IDT: [Gate; 256] = [Gate::EMPTY; 256];
#[repr(C, packed)]
struct Tss {
    reserved: u32,
    rsp: [u64; 3],
    reserved2: u64,
    ist: [u64; 7],
    reserved3: u64,
    reserved4: u16,
    iomap: u16,
}
static mut TSS: Tss = Tss {
    reserved: 0,
    rsp: [0; 3],
    reserved2: 0,
    ist: [0; 7],
    reserved3: 0,
    reserved4: 0,
    iomap: 104,
};
#[repr(C, align(16))]
struct Stack([u8; 32768]);
static mut EXCEPTION_STACK: Stack = Stack([0; 32768]);
pub fn initialize() {
    unsafe {
        let table = addr_of_mut!(IDT).cast::<Gate>();
        for i in 0..256 {
            table
                .add(i)
                .write(Gate::new(fatal_entry as *const () as usize, 0));
        }
        table
            .add(14)
            .write(Gate::new(page_fault_entry as *const () as usize, 0));
        table
            .add(128)
            .write(Gate::new(user_return as *const () as usize, 3));
        table
            .add(0xf1)
            .write(Gate::new(ipi_entry as *const () as usize, 0));
        table
            .add(0xff)
            .write(Gate::new(spurious_entry as *const () as usize, 0));
        #[repr(C, packed)]
        struct Descriptor {
            limit: u16,
            address: u64,
        }
        let descriptor = Descriptor {
            limit: 4095,
            address: table as u64,
        };
        asm!("lidt [{}]",in(reg)&descriptor,options(readonly,nostack));
        addr_of_mut!(TSS.rsp)
            .cast::<u64>()
            .write_unaligned(addr_of_mut!(EXCEPTION_STACK).cast::<u8>().add(32768) as u64);
        let base = addr_of!(TSS) as u64;
        let low = 103 | ((base & 0xffffff) << 16) | (0x89 << 40) | (((base >> 24) & 255) << 56);
        let entries = addr_of_mut!(gdt);
        entries.add(5).write(low);
        entries.add(6).write(base >> 32);
        asm!("ltr ax",in("ax")0x28u16,options(nostack));
    }
}
pub fn load_idt() {
    #[repr(C, packed)]
    struct Descriptor {
        limit: u16,
        address: u64,
    }
    let d = Descriptor {
        limit: 4095,
        address: addr_of!(IDT) as u64,
    };
    unsafe {
        asm!("lidt [{}]",in(reg)&d,options(readonly,nostack));
    }
}
/// Install an architecture-owned entry while local interrupts are disabled.
#[allow(dead_code)] // Shared with the user-runtime image.
pub fn set_gate(vector: usize, entry: usize, dpl: u8) {
    assert!(vector < 256 && dpl <= 3);
    unsafe {
        addr_of_mut!(IDT)
            .cast::<Gate>()
            .add(vector)
            .write(Gate::new(entry, dpl));
    }
}
/// BSP ring transitions use the selected process's supervisor stack.
#[allow(dead_code)] // Shared with the user-runtime image.
pub fn set_rsp0(top: u64) {
    assert!(top != 0 && top.is_multiple_of(16));
    unsafe {
        addr_of_mut!(TSS.rsp).cast::<u64>().write_unaligned(top);
    }
}
fn u32_at(address: usize) -> u32 {
    assert!(address.checked_add(4).is_some_and(|end| end < 1 << 30));
    unsafe { read_unaligned(address as *const u32) }
}
fn u64_at(address: usize) -> u64 {
    assert!(address.checked_add(8).is_some_and(|end| end < 1 << 30));
    unsafe { read_unaligned(address as *const u64) }
}
pub fn physical<const N: usize>(magic: u32, information: u32) -> PhysicalMemory<N> {
    assert_eq!(magic, 0x2badb002);
    let info = information as usize;
    let flags = u32_at(info);
    assert_ne!(flags & 64, 0, "firmware map required");
    let mut reservations = [Span { start: 0, bytes: 0 }; 130];
    let mut reserved_count = 1;
    if flags & 8 != 0 {
        let count = u32_at(info + 20) as usize;
        let list = u32_at(info + 24) as usize;
        assert!(count <= 128);
        let list_end = list.checked_add(count * 16).expect("module list overflow");
        assert!(list_end < 1 << 30);
        reservations[reserved_count] = Span {
            start: list as u64,
            bytes: (count * 16) as u64,
        };
        reserved_count += 1;
        for i in 0..count {
            let start = u32_at(list + i * 16) as u64;
            let end = u32_at(list + i * 16 + 4) as u64;
            assert!(start <= end);
            reservations[reserved_count] = Span {
                start,
                bytes: end - start,
            };
            reserved_count += 1;
        }
    }
    let address = u32_at(info + 48) as usize;
    let length = u32_at(info + 44) as usize;
    assert!(length <= 65536);
    let end = address.checked_add(length).expect("mmap overflow");
    assert!(end < 1 << 30);
    let empty = MemoryRegion {
        start: 0,
        bytes: 0,
        kind: MemoryKind::Reserved,
    };
    let mut regions = [empty; 128];
    let mut count = 0;
    let mut cursor = address;
    while cursor < end {
        assert!(cursor + 4 <= end);
        let size = u32_at(cursor) as usize;
        assert!(size >= 20 && cursor + 4 + size <= end && count < regions.len());
        let kind = match u32_at(cursor + 20) {
            1 => MemoryKind::Usable,
            3 => MemoryKind::AcpiReclaimable,
            5 => MemoryKind::Bad,
            _ => MemoryKind::Reserved,
        };
        regions[count] = MemoryRegion {
            start: u64_at(cursor + 4),
            bytes: u64_at(cursor + 12),
            kind,
        };
        if kind == MemoryKind::Usable
            && regions[count].start <= 32 * 1024 * 1024
            && regions[count].start + regions[count].bytes > 32 * 1024 * 1024
        {
            NODE1_END.store(
                regions[count].start + regions[count].bytes,
                Ordering::Relaxed,
            );
        }
        count += 1;
        cursor += size + 4;
    }
    let kernel_end = addr_of!(__bss_end) as u64;
    // Keep the complete boot handoff range resident. Kernel code, tables, TSS,
    // metadata, allocator ledger and stacks are all below __bss_end.
    let reserved = kernel_end
        .max(end as u64)
        .max(info as u64 + 116)
        .max(0x100000);
    assert!(
        reserved < (N as u64) * 4096,
        "tracking window too small for boot"
    );
    print(format_args!(
        "MEMORY_MAP entries={} reserved_end={:#x} tracked_pages={}\n",
        count, reserved, N
    ));
    reservations[0] = Span {
        start: 0,
        bytes: reserved,
    };
    PhysicalMemory::new(0, &regions[..count], &reservations[..reserved_count], 8)
        .expect("verified physical map")
}
