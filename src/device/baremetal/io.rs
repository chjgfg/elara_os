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
pub fn out16(port: u16, value: u16) {
    unsafe {
        asm!("out dx, ax", in("dx")port, in("ax")value, options(nomem, nostack, preserves_flags));
    }
}
pub fn in16(port: u16) -> u16 {
    let value;
    unsafe {
        asm!("in ax, dx", in("dx")port, out("ax")value, options(nomem, nostack, preserves_flags));
    }
    value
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
#[derive(Clone, Copy)]
#[repr(C, align(4096))]
struct Table([u64; 512]);
static mut MMIO: [Table; 2] = [Table([0; 512]); 2];
static mut FINE: [Table; 16] = [Table([0; 512]); 16];
static mut FINE_USED: usize = 0;
extern "C" {
    static mut boot_pdpt: u64;
}
/// BSP-only identity mapping within the reserved PCI aperture. Fine pages let
/// IOMMU registers coexist with IOAPIC without widening permissions over either.
/// Existing mappings must be supervisor UC/NX identity mappings; never alias RAM.
pub fn map_mmio(start: u64, bytes: u64) -> Result<(), Error> {
    if bytes == 0
        || start < 0x80000000
        || start
            .checked_add(bytes)
            .is_none_or(|end| end > 0x1_0000_0000)
    {
        return Err(Error::Unsupported);
    }
    if start < 0xc0000000 && start + bytes > 0xc0000000 {
        map_mmio(start, 0xc0000000 - start)?;
        return map_mmio(0xc0000000, start + bytes - 0xc0000000);
    }
    let enabled = disable();
    let result = (|| unsafe {
        let slot = core::ptr::addr_of_mut!(boot_pdpt).add((start >> 30) as usize);
        let existing = slot.read();
        if existing & 0x80 != 0 {
            return Err(Error::Conflict);
        }
        let pd = if existing & 1 != 0 {
            (existing & 0x000f_ffff_ffff_f000) as *mut u64
        } else {
            core::ptr::addr_of_mut!(MMIO)
                .cast::<Table>()
                .add((start >> 30) as usize - 2)
                .cast::<u64>()
        };
        let first = start & !4095;
        let end = (start + bytes + 4095) & !4095;
        // Validate every touched PDE and reserve capacity before changing it.
        let mut needed = 0;
        for base in ((first & !0x1fffff)..end).step_by(0x200000) {
            let word = pd.add(((base >> 21) & 511) as usize).read();
            if word & 1 != 0
                && (word & 4 != 0
                    || (word & 0x80 != 0
                        && (word & 0x000f_ffff_ffe0_0000 != base
                            || word & 0x18 != 0x18
                            || word >> 63 == 0)))
            {
                return Err(Error::Conflict);
            }
            if word & 1 != 0 && word & 0x80 == 0 {
                let pt = (word & 0x000f_ffff_ffff_f000) as *const u64;
                for page in (first.max(base)..end.min(base + 0x200000)).step_by(4096) {
                    let old = pt.add(((page >> 12) & 511) as usize).read();
                    if old & 1 != 0 && old & !0x60 != page | 0x1b | (1 << 63) {
                        return Err(Error::Conflict);
                    }
                }
            }
            let whole = first <= base && end >= base + 0x200000;
            if !whole && word & 1 == 0 {
                needed += 1;
            }
        }
        if FINE_USED + needed > 16 {
            return Err(Error::Capacity);
        }
        for base in ((first & !0x1fffff)..end).step_by(0x200000) {
            let entry = pd.add(((base >> 21) & 511) as usize);
            let old = entry.read();
            if old & 0x80 != 0 {
                continue;
            } // identical, stricter existing huge mapping
            if first <= base && end >= base + 0x200000 && old & 1 == 0 {
                entry.write(base | 0x9b | (1 << 63));
                continue;
            }
            let pt = if old & 1 != 0 {
                (old & 0x000f_ffff_ffff_f000) as *mut u64
            } else {
                let table = core::ptr::addr_of_mut!(FINE)
                    .cast::<Table>()
                    .add(FINE_USED)
                    .cast::<u64>();
                FINE_USED += 1;
                entry.write(table as u64 | 3);
                table
            };
            for page in (first.max(base)..end.min(base + 0x200000)).step_by(4096) {
                let pte = pt.add(((page >> 12) & 511) as usize);
                let old = pte.read();
                let value = page | 0x1b | (1 << 63);
                if old & 1 == 0 {
                    pte.write(value);
                }
            }
        }
        slot.write(pd as u64 | 3);
        let cr3: u64;
        asm!("mov {}, cr3",out(reg)cr3,options(nostack));
        asm!("mov cr3, {}",in(reg)cr3,options(nostack));
        Ok(())
    })();
    restore(enabled);
    result
}
