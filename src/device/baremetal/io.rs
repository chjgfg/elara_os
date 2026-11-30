//! x86 boundary. PCI address/data cycles are one interrupt-safe critical section.
use crate::device::{
    pci::{Address, Config},
    Error,
};
use core::{
    arch::asm,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
static PCI_LOCK: AtomicBool = AtomicBool::new(false);
static TICKS: AtomicU64 = AtomicU64::new(0);
pub fn out8(port: u16, value: u8) {
    unsafe {
        asm!("out dx, al",in("dx")port,in("al")value,options(nomem,nostack,preserves_flags));
    }
}
pub fn in8(port: u16) -> u8 {
    let v;
    unsafe {
        asm!("in al, dx",in("dx")port,out("al")v,options(nomem,nostack,preserves_flags));
    }
    v
}
fn out32(port: u16, value: u32) {
    unsafe {
        asm!("out dx, eax",in("dx")port,in("eax")value,options(nomem,nostack,preserves_flags));
    }
}
fn in32(port: u16) -> u32 {
    let v;
    unsafe {
        asm!("in eax, dx",in("dx")port,out("eax")v,options(nomem,nostack,preserves_flags));
    }
    v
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
pub struct Pci;
struct Guard(bool);
impl Guard {
    fn lock() -> Self {
        let enabled = disable();
        while PCI_LOCK
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        Self(enabled)
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        PCI_LOCK.store(false, Ordering::Release);
        restore(self.0);
    }
}
impl Config for Pci {
    fn read32(&mut self, a: Address, o: u16) -> Result<u32, Error> {
        let address = a.config_address(o)?;
        let _guard = Guard::lock();
        out32(0xcf8, address);
        Ok(in32(0xcfc))
    }
    fn write32(&mut self, a: Address, o: u16, v: u32) -> Result<(), Error> {
        let address = a.config_address(o)?;
        let _guard = Guard::lock();
        out32(0xcf8, address);
        out32(0xcfc, v);
        Ok(())
    }
}
fn timestamp() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!("lfence","rdtsc",out("eax")lo,out("edx")hi,options(nomem,nostack));
    }
    (hi as u64) << 32 | lo as u64
}
pub fn calibrate() -> Result<(), Error> {
    if TICKS.load(Ordering::Acquire) != 0 {
        return Ok(());
    }
    let enabled = disable();
    let saved = in8(0x61);
    out8(0x61, saved & !3);
    out8(0x43, 0xb0);
    out8(0x42, 11932u16 as u8);
    out8(0x42, (11932u16 >> 8) as u8);
    let start = timestamp();
    out8(0x61, (saved & !2) | 1);
    let mut elapsed = None;
    for _ in 0..10000000 {
        if in8(0x61) & 32 != 0 {
            elapsed = Some(timestamp().wrapping_sub(start));
            break;
        }
        core::hint::spin_loop();
    }
    out8(0x61, saved);
    restore(enabled);
    let rate = (elapsed.ok_or(Error::Unsupported)? as u128 * 1193182 / 11932 / 1000) as u64;
    if rate == 0 {
        return Err(Error::Unsupported);
    }
    TICKS.store(rate, Ordering::Release);
    Ok(())
}
pub fn now() -> u64 {
    timestamp() / TICKS.load(Ordering::Acquire).max(1)
}
pub fn read8(a: u64) -> u8 {
    unsafe { (a as *const u8).read_volatile() }
}
pub fn read16(a: u64) -> u16 {
    assert!(a.is_multiple_of(2));
    unsafe { (a as *const u16).read_volatile() }
}
pub fn read32(a: u64) -> u32 {
    assert!(a.is_multiple_of(4));
    unsafe { (a as *const u32).read_volatile() }
}
pub fn write8(a: u64, v: u8) {
    unsafe {
        (a as *mut u8).write_volatile(v);
    }
}
pub fn write16(a: u64, v: u16) {
    assert!(a.is_multiple_of(2));
    unsafe {
        (a as *mut u16).write_volatile(v);
    }
}
pub fn write32(a: u64, v: u32) {
    assert!(a.is_multiple_of(4));
    unsafe {
        (a as *mut u32).write_volatile(v);
    }
}
pub fn write64(a: u64, v: u64) {
    assert!(a.is_multiple_of(8));
    unsafe {
        (a as *mut u64).write_volatile(v);
    }
}
#[repr(C, align(4096))]
struct Table([u64; 512]);
static mut MMIO: Table = Table([0; 512]);
extern "C" {
    static mut boot_pdpt: u64;
}
/// Bootstrap-only mapping of the fixed QEMU PCI MMIO aperture. The caller has
/// already claimed the BAR; no RAM alias is made UC and no AP runs during init.
pub fn map_mmio(start: u64, bytes: u64) -> Result<(), Error> {
    if bytes == 0
        || start < 0xc0000000
        || start
            .checked_add(bytes)
            .is_none_or(|end| end > 0x1_0000_0000)
    {
        return Err(Error::Unsupported);
    }
    let enabled = disable();
    unsafe {
        let slot = core::ptr::addr_of_mut!(boot_pdpt).add(3);
        let existing = slot.read();
        if existing & 0x80 != 0 {
            restore(enabled);
            return Err(Error::Conflict);
        }
        let pd = if existing & 1 != 0 {
            (existing & 0x000f_ffff_ffff_f000) as *mut u64
        } else {
            core::ptr::addr_of_mut!(MMIO).cast::<u64>()
        };
        let first = (start - 0xc0000000) / 0x200000;
        let last = (start + bytes - 1 - 0xc0000000) / 0x200000;
        for n in first..=last {
            if [0xfec00000, 0xfee00000].contains(&(0xc0000000 + n * 0x200000)) {
                restore(enabled);
                return Err(Error::Conflict);
            }
        }
        for n in first..=last {
            pd.add(n as usize)
                .write((0xc0000000 + n * 0x200000) | 0x9b | (1 << 63));
        }
        slot.write(pd as u64 | 3);
        let cr3: u64;
        asm!("mov {}, cr3",out(reg)cr3,options(nostack));
        asm!("mov cr3, {}",in(reg)cr3,options(nostack));
    }
    restore(enabled);
    Ok(())
}
