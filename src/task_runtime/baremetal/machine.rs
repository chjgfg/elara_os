//! x86-64 single-CPU hardware boundary. All port/raw-memory operations stay here.
use core::arch::{asm, global_asm};
use core::fmt::{self, Write};
use core::ptr::{addr_of_mut, read_unaligned, write_volatile};
use core::sync::atomic::{AtomicU64, Ordering};
static FRAME_START: AtomicU64 = AtomicU64::new(0);
global_asm!(include_str!("boot.S"));
extern "C" {
    fn timer_entry();
    fn yield_entry();
    fn fault_entry();
    fn enter_context(stack: usize) -> !;
    static __bss_end: u8;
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
        selector: 0,
        ist: 0,
        flags: 0,
        middle: 0,
        high: 0,
        reserved: 0,
    };
    fn new(address: usize) -> Self {
        Self {
            low: address as u16,
            selector: 8,
            ist: 0,
            flags: 0x8e,
            middle: (address >> 16) as u16,
            high: (address >> 32) as u32,
            reserved: 0,
        }
    }
}
static mut IDT: [Gate; 256] = [Gate::EMPTY; 256];
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct Stack([u8; 32768]);
static mut STACKS: [Stack; 16] = [Stack([0; 32768]); 16];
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
fn out16(port: u16, value: u16) {
    unsafe {
        asm!("out dx, ax",in("dx")port,in("ax")value,options(nomem,nostack,preserves_flags));
    }
}
fn in16(port: u16) -> u16 {
    let value;
    unsafe {
        asm!("in ax, dx",in("dx")port,out("ax")value,options(nomem,nostack,preserves_flags));
    }
    value
}
pub fn disable() -> bool {
    let flags: u64;
    unsafe {
        // Interrupt masking is also a compiler memory barrier for ISR-owned state.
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
pub fn halt() {
    unsafe {
        asm!("sti", "hlt", options(nostack));
    }
}
pub fn reschedule() {
    unsafe {
        asm!("int 0x80", options(nostack));
    }
}
pub fn serial_init() {
    out8(0x3f9, 0);
    out8(0x3fb, 0x80);
    out8(0x3f8, 1);
    out8(0x3f9, 0);
    out8(0x3fb, 3);
    out8(0x3fa, 0xc7);
    out8(0x3fc, 0x0b);
}
struct Serial;
impl Write for Serial {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            for _ in 0..10000 {
                if in8(0x3fd) & 0x20 != 0 {
                    break;
                }
            }
            out8(0x3f8, b);
        }
        Ok(())
    }
}
pub fn print(args: fmt::Arguments<'_>) {
    let enabled = disable();
    let _ = Serial.write_fmt(args);
    restore(enabled);
}
pub fn exit(success: bool) -> ! {
    disable();
    // Use an explicit 32-bit debug-exit value; the runner must permit VM shutdown.
    let value: u32 = if success { 0x10 } else { 0x11 };
    unsafe {
        asm!("out dx, eax",in("dx")0xf4u16,in("eax")value,options(nomem,nostack));
    }
    loop {
        unsafe {
            asm!("hlt", options(nomem, nostack));
        }
    }
}
pub fn initialize_interrupts() {
    // SAFETY: boot is single-CPU with IF clear; IDT stays resident for the boot.
    unsafe {
        let table = addr_of_mut!(IDT) as *mut Gate;
        for i in 0..256 {
            table
                .add(i)
                .write(Gate::new(fault_entry as *const () as usize));
        }
        table
            .add(32)
            .write(Gate::new(timer_entry as *const () as usize));
        table
            .add(128)
            .write(Gate::new(yield_entry as *const () as usize));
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
    }
    out8(0x20, 0x11);
    out8(0xa0, 0x11);
    out8(0x21, 0x20);
    out8(0xa1, 0x28);
    out8(0x21, 4);
    out8(0xa1, 2);
    out8(0x21, 1);
    out8(0xa1, 1);
    out8(0x21, 0xfe);
    out8(0xa1, 0xff);
    // PIT channel 0, mode 2: 1,193,182 / 11,932 = approximately 100 Hz.
    out8(0x43, 0x34);
    out8(0x40, (11932 & 255) as u8);
    out8(0x40, (11932 >> 8) as u8);
}
pub fn acknowledge_timer() {
    out8(0x20, 0x20);
}
pub fn context(slot: usize, entry: extern "C" fn() -> !) -> usize {
    assert!(slot < 16);
    // SAFETY: each admitted slot owns a distinct static stack, before it runs.
    unsafe {
        let base = addr_of_mut!(STACKS).cast::<Stack>().add(slot).cast::<u8>();
        let top = base.add(32768) as usize - 8;
        let frame = (top - 20 * 8) as *mut u64;
        for i in 0..20 {
            frame.add(i).write(0);
        }
        frame.add(15).write(entry as *const () as u64);
        frame.add(16).write(8);
        frame.add(17).write(0x202);
        frame.add(18).write(top as u64);
        frame.add(19).write(0x10);
        frame as usize
    }
}
pub fn start(stack: usize) -> ! {
    unsafe { enter_context(stack) }
}
fn u32_at(address: usize) -> u32 {
    unsafe { read_unaligned(address as *const u32) }
}
fn u64_at(address: usize) -> u64 {
    unsafe { read_unaligned(address as *const u64) }
}
pub fn boot_region(magic: u32, info: u32) -> (u64, usize) {
    assert_eq!(magic, 0x2badb002);
    let info = info as usize;
    assert_ne!(u32_at(info) & 64, 0);
    let length = u32_at(info + 44) as usize;
    let address = u32_at(info + 48) as usize;
    assert!(length <= 65536);
    let map_end = address.checked_add(length).expect("boot mmap overflow");
    let kernel_end = unsafe { &__bss_end as *const u8 as u64 };
    let reserved_end = kernel_end.max(map_end as u64).max((info + 116) as u64);
    let mut cursor = address;
    while cursor < map_end {
        let size = u32_at(cursor) as usize;
        assert!(size >= 20 && cursor + size + 4 <= map_end);
        let base = u64_at(cursor + 4);
        let end = base
            .checked_add(u64_at(cursor + 12))
            .expect("boot mmap span")
            .min(1 << 30);
        let start = (base.max(reserved_end) + 4095) & !4095;
        if u32_at(cursor + 20) == 1 && end >= start + 256 * 4096 {
            FRAME_START.store(start, Ordering::SeqCst);
            return (start, 256);
        }
        cursor += size + 4;
    }
    panic!("no verified usable physical frame region")
}
pub fn boot_command(info: u32) -> u8 {
    let info = info as usize;
    if u32_at(info) & 4 == 0 {
        return 0;
    }
    let pointer = u32_at(info + 16) as usize;
    // Bootloader owns a NUL-terminated command line; only bounded ASCII is read.
    // The image path can contain digits: parse the final complete token only.
    let mut last = 0u8;
    let mut length = 0;
    unsafe {
        for n in 0..256 {
            let b = (pointer as *const u8).add(n).read();
            if b == 0 {
                return if length == 1 && last.is_ascii_digit() {
                    last - b'0'
                } else {
                    0
                };
            }
            if b == b' ' {
                length = 0;
            } else {
                length += 1;
                last = b;
            }
        }
    }
    panic!("unterminated boot command")
}
pub fn zero_page(address: u64) {
    checked_page(address);
    unsafe {
        for n in 0..4096 {
            write_volatile((address as *mut u8).add(n), 0);
        }
    }
}
pub fn page_pattern(address: u64, value: u8) {
    checked_page(address);
    unsafe {
        for n in 0..4096 {
            write_volatile((address as *mut u8).add(n), value);
        }
    }
}
pub fn check_page(address: u64, value: u8) {
    checked_page(address);
    unsafe {
        for n in 0..4096 {
            assert_eq!((address as *const u8).add(n).read_volatile(), value);
        }
    }
}
fn checked_page(address: u64) {
    let start = FRAME_START.load(Ordering::SeqCst);
    assert!(
        start != 0
            && address.is_multiple_of(4096)
            && address >= start
            && address < start + 256 * 4096,
        "page outside boot-verified RAM"
    );
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceError {
    Missing,
    Timeout,
    Fault,
    InvalidSector,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceFailure {
    pub transferred: u64,
    pub error: DeviceError,
}
fn ata_wait(data: bool, command_start: bool) -> Result<(), DeviceError> {
    for _ in 0..200_000 {
        let status = in8(0x1f7);
        if status == 0 || status == 255 {
            return Err(DeviceError::Missing);
        }
        if status & 0x80 == 0 {
            // ERR can remain latched after a failed command; the next command clears it.
            if status & 0x20 != 0 || (!command_start && status & 1 != 0) {
                return Err(DeviceError::Fault);
            }
            if (status & 8 != 0) == data {
                return Ok(());
            }
        }
        core::hint::spin_loop();
    }
    Err(DeviceError::Timeout)
}
fn ata_command(lba: u32, write: bool) -> Result<(), DeviceError> {
    if !(8..32).contains(&lba) {
        return Err(DeviceError::InvalidSector);
    }
    out8(0x1f6, 0xe0 | ((lba >> 24) as u8 & 15));
    for _ in 0..4 {
        in8(0x3f6);
    }
    ata_wait(false, true)?;
    out8(0x1f2, 1);
    out8(0x1f3, lba as u8);
    out8(0x1f4, (lba >> 8) as u8);
    out8(0x1f5, (lba >> 16) as u8);
    out8(0x1f7, if write { 0x30 } else { 0x20 });
    for _ in 0..4 {
        in8(0x3f6);
    }
    ata_wait(true, false)
}
pub fn sector_write(lba: u32, data: &[u16; 256]) -> Result<u64, DeviceFailure> {
    ata_command(lba, true).map_err(|error| DeviceFailure {
        transferred: 0,
        error,
    })?;
    for &word in data {
        out16(0x1f0, word);
    }
    ata_wait(false, false).map_err(|error| DeviceFailure {
        transferred: 512,
        error,
    })?;
    Ok(512)
}
pub fn sector_read(lba: u32, data: &mut [u16; 256]) -> Result<u64, DeviceFailure> {
    ata_command(lba, false).map_err(|error| DeviceFailure {
        transferred: 0,
        error,
    })?;
    for word in data {
        *word = in16(0x1f0);
    }
    ata_wait(false, false).map_err(|error| DeviceFailure {
        transferred: 512,
        error,
    })?;
    Ok(512)
}
pub fn flush() -> Result<(), DeviceError> {
    ata_wait(false, true)?;
    out8(0x1f7, 0xe7);
    for _ in 0..4 {
        in8(0x3f6);
    }
    ata_wait(false, false)
}
