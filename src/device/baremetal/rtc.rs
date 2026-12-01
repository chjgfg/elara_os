//! Exclusive CMOS owner for the independent timekeeping kernel. No other CMOS
//! driver or NMI handler may access 0x70/0x71. Port 0x70 is NOT readable state.
use crate::rtc_device::RtcBus;
use crate::timekeeping::RtcError;
use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};
static LOCK: AtomicBool = AtomicBool::new(false);
pub struct Cmos {
    enabled: bool,
}
impl Cmos {
    pub fn acquire() -> Result<Self, RtcError> {
        let flags: u64;
        unsafe {
            asm!("pushfq","pop {}","cli",out(reg)flags);
        }
        let enabled = flags & 512 != 0;
        if LOCK
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            if enabled {
                unsafe {
                    asm!("sti", options(nostack));
                }
            }
            return Err(RtcError::Io);
        }
        // Explicit platform policy: outside transactions NMI is enabled and selector
        // is D. During this bounded transaction NMI/IRQ are masked; no guessed readback.
        out8(0x70, 0x8d);
        Ok(Self { enabled })
    }
}
impl Drop for Cmos {
    fn drop(&mut self) {
        out8(0x70, 0x0d);
        LOCK.store(false, Ordering::Release);
        if self.enabled {
            unsafe {
                asm!("sti", options(nostack));
            }
        }
    }
}
impl RtcBus for Cmos {
    fn read(&mut self, r: u8) -> Result<u8, RtcError> {
        if r > 0x7f {
            return Err(RtcError::Io);
        }
        out8(0x70, r | 0x80);
        Ok(in8(0x71))
    }
    fn write(&mut self, r: u8, v: u8) -> Result<(), RtcError> {
        if r > 0x7f {
            return Err(RtcError::Io);
        }
        out8(0x70, r | 0x80);
        out8(0x71, v);
        Ok(())
    }
}
fn out8(p: u16, v: u8) {
    unsafe {
        asm!("out dx, al",in("dx")p,in("al")v,options(nomem,nostack,preserves_flags));
    }
}
fn in8(p: u16) -> u8 {
    let v;
    unsafe {
        asm!("in al, dx",in("dx")p,out("al")v,options(nomem,nostack,preserves_flags));
    }
    v
}
