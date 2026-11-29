//! Primary-master ATA PIO, exclusive scratch device supplied by the VM runner.
use crate::{
    machine::out8,
    memory::{BackendError, SectorDevice},
};
use core::arch::asm;
fn input(port: u16) -> u8 {
    let v;
    unsafe {
        asm!("in al, dx",in("dx")port,out("al")v,options(nomem,nostack,preserves_flags));
    }
    v
}
fn wait(data: bool, start: bool) -> Result<(), BackendError> {
    for _ in 0..1_000_000 {
        let s = input(0x1f7);
        if s == 0 || s == 255 {
            return Err(BackendError::Io);
        }
        if s & 0x80 == 0 {
            if s & 0x20 != 0 || (!start && s & 1 != 0) {
                return Err(BackendError::Io);
            }
            if (s & 8 != 0) == data {
                return Ok(());
            }
        }
        core::hint::spin_loop();
    }
    Err(BackendError::Io)
}
fn settle() {
    for _ in 0..4 {
        input(0x3f6);
    }
}
pub struct Ata {
    sectors: u64,
}
impl Ata {
    pub fn identify() -> Result<Self, BackendError> {
        out8(0x1f6, 0xe0);
        settle();
        wait(false, true)?;
        out8(0x3f6, 2);
        out8(0x1f2, 0);
        out8(0x1f3, 0);
        out8(0x1f4, 0);
        out8(0x1f5, 0);
        out8(0x1f7, 0xec);
        settle();
        wait(true, false)?;
        let mut words = [0u16; 256];
        for word in &mut words {
            unsafe {
                asm!("in ax, dx",in("dx")0x1f0u16,out("ax")*word,options(nomem,nostack,preserves_flags));
            }
        }
        wait(false, false)?;
        let sectors = words[60] as u64 | ((words[61] as u64) << 16);
        if sectors == 0 || words[83] & (1 << 12) == 0 {
            return Err(BackendError::Unsupported);
        }
        Ok(Self {
            sectors: sectors.min(1 << 28),
        })
    }
    fn command(&self, sector: u64, write: bool) -> Result<(), BackendError> {
        if sector >= self.sectors {
            return Err(BackendError::Capacity);
        }
        out8(0x1f6, 0xe0 | ((sector >> 24) as u8 & 15));
        settle();
        wait(false, true)?;
        out8(0x1f2, 1);
        out8(0x1f3, sector as u8);
        out8(0x1f4, (sector >> 8) as u8);
        out8(0x1f5, (sector >> 16) as u8);
        out8(0x1f7, if write { 0x30 } else { 0x20 });
        settle();
        wait(true, false)
    }
}
impl SectorDevice for Ata {
    fn sectors(&self) -> u64 {
        self.sectors
    }
    fn read_sector(&mut self, sector: u64, data: &mut [u8; 512]) -> Result<(), BackendError> {
        self.command(sector, false)?;
        for chunk in data.chunks_exact_mut(2) {
            let v: u16;
            unsafe {
                asm!("in ax, dx",in("dx")0x1f0u16,out("ax")v,options(nomem,nostack,preserves_flags));
            }
            chunk.copy_from_slice(&v.to_le_bytes());
        }
        wait(false, false)
    }
    fn write_sector(&mut self, sector: u64, data: &[u8; 512]) -> Result<(), BackendError> {
        self.command(sector, true)?;
        for chunk in data.chunks_exact(2) {
            let v = u16::from_le_bytes(chunk.try_into().unwrap());
            unsafe {
                asm!("out dx, ax",in("dx")0x1f0u16,in("ax")v,options(nomem,nostack,preserves_flags));
            }
        }
        wait(false, false)
    }
    fn flush(&mut self) -> Result<(), BackendError> {
        wait(false, true)?;
        out8(0x1f7, 0xe7);
        settle();
        wait(false, false)
    }
}
