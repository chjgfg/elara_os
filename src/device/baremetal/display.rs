//! Bochs/QEMU standard VGA linear framebuffer, with owned MMIO and index ports.
use super::io;
use crate::device::{
    pci::{Config, Function},
    Control, Error, Quiescence,
};
fn set(index: u16, value: u16) {
    io::out16(0x1ce, index);
    io::out16(0x1cf, value);
}
fn get(index: u16) -> u16 {
    io::out16(0x1ce, index);
    io::in16(0x1cf)
}
pub struct Display {
    function: Function,
    address: u64,
    bytes: u64,
    width: u16,
    height: u16,
    active: bool,
}
impl Display {
    pub fn new(function: Function, address: u64, bytes: u64) -> Self {
        Self {
            function,
            address,
            bytes,
            width: 0,
            height: 0,
            active: false,
        }
    }
    pub fn mode(&mut self, width: u16, height: u16) -> Result<(), Error> {
        if !(0xb0c0..=0xb0c5).contains(&get(0))
            || width == 0
            || height == 0
            || width as u64 * height as u64 * 4 > self.bytes
        {
            return Err(Error::Unsupported);
        }
        let command = io::Pci.read32(self.function.address, 4)? & 0xffff;
        io::Pci.write32(self.function.address, 4, (command | 3) & !4)?;
        set(4, 0);
        set(1, width);
        set(2, height);
        set(3, 32);
        set(6, width);
        set(8, 0);
        set(9, 0);
        set(4, 0x41);
        if get(1) != width || get(2) != height || get(3) != 32 || get(6) != width {
            return Err(Error::Io);
        }
        self.width = width;
        self.height = height;
        self.active = true;
        Ok(())
    }
    pub fn pixel(&mut self, x: u16, y: u16, rgb: u32) -> Result<(), Error> {
        if !self.active {
            return Err(Error::NotRunning);
        }
        if x >= self.width || y >= self.height || rgb >> 24 != 0 {
            return Err(Error::Invalid);
        }
        io::write32(
            self.address + (y as u64 * self.width as u64 + x as u64) * 4,
            rgb,
        );
        Ok(())
    }
}
impl Control for Display {
    fn quiesce(&mut self) -> Result<Quiescence, Error> {
        set(4, 0);
        super::disable_master(self.function)?;
        self.active = false;
        Ok(Quiescence::Complete)
    }
}
