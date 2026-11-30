//! SATA AHCI DMA, one owned port/command slot, 512-byte logical sectors.
use super::io;
use crate::device::{
    pci::{Config, Function},
    BlockBackend, CompletionMode, Control, Error, Operation, Quiescence,
};
use core::sync::atomic::{fence, Ordering};
fn wait(mut f: impl FnMut() -> bool) -> Result<(), Error> {
    let start = io::now();
    while !f() {
        if io::now().saturating_sub(start) > 5000 {
            return Err(Error::Timeout);
        }
        core::hint::spin_loop();
    }
    Ok(())
}
pub struct Ahci {
    function: Function,
    base: u64,
    port: u64,
    dma: u64,
    sectors: u64,
    active: bool,
}
impl Ahci {
    /// Caller retains two pinned, exclusively owned DMA pages through reset.
    pub fn new(function: Function, base: u64, dma: u64) -> Self {
        Self {
            function,
            base,
            port: 0,
            dma,
            sectors: 0,
            active: false,
        }
    }
    pub fn configure(&mut self) -> Result<(), Error> {
        io::calibrate()?;
        if io::read32(self.base + 0x24) & 1 != 0 {
            let bohc = io::read32(self.base + 0x28);
            io::write32(self.base + 0x28, bohc | 2);
            wait(|| io::read32(self.base + 0x28) & 0x11 == 0)?;
        }
        io::write32(self.base + 4, 1 << 31);
        io::write32(self.base + 4, (1 << 31) | 1);
        wait(|| io::read32(self.base + 4) & 1 == 0)?;
        io::write32(self.base + 4, 1 << 31);
        let ports = io::read32(self.base + 12);
        self.port = (0..32)
            .find(|i| {
                ports & (1 << i) != 0 && io::read32(self.base + 0x100 + i * 128 + 0x28) & 0xf == 3
            })
            .map(|i| self.base + 0x100 + i * 128)
            .ok_or(Error::Absent)?;
        let p = self.port;
        io::write32(p + 0x18, io::read32(p + 0x18) & !1);
        wait(|| io::read32(p + 0x18) & (1 << 15) == 0)?;
        io::write32(p + 0x18, io::read32(p + 0x18) & !16);
        wait(|| io::read32(p + 0x18) & (1 << 14) == 0)?;
        unsafe {
            core::ptr::write_bytes(self.dma as *mut u8, 0, 8192);
        }
        io::write64(p, self.dma);
        io::write64(p + 8, self.dma + 1024);
        io::write32(p + 0x14, 0);
        io::write32(p + 0x10, u32::MAX);
        io::write32(p + 0x30, u32::MAX);
        let command = io::Pci.read32(self.function.address, 4)? & 0xffff;
        io::Pci.write32(self.function.address, 4, command | 6 | (1 << 10))?;
        io::write32(p + 0x18, io::read32(p + 0x18) | 17);
        self.active = true;
        wait(|| io::read32(p + 0x24) == 0x101)?;
        self.issue(0xec, 0, false, true)?;
        let b = self.dma + 4096;
        let mut sectors = 0;
        for i in 0..4 {
            sectors |= (io::read16(b + 200 + i * 2) as u64) << (i * 16);
        }
        if sectors == 0 || sectors > 1 << 48 || io::read16(b + 166) & (1 << 10) == 0 {
            return Err(Error::Unsupported);
        }
        let logical = io::read16(b + 212);
        if logical & 0xc000 == 0x4000 && logical & (1 << 12) != 0 && io::read32(b + 234) != 256 {
            return Err(Error::Unsupported);
        }
        self.sectors = sectors;
        Ok(())
    }
    fn issue(&mut self, opcode: u8, sector: u64, write: bool, data: bool) -> Result<(), Error> {
        if !self.active {
            return Err(Error::NotRunning);
        }
        let p = self.port;
        wait(|| io::read32(p + 0x20) & 0x88 == 0)?;
        let table = self.dma + 2048;
        unsafe {
            core::ptr::write_bytes(self.dma as *mut u8, 0, 32);
            core::ptr::write_bytes(table as *mut u8, 0, 256);
        }
        io::write32(
            self.dma,
            5 | if write { 1 << 6 } else { 0 } | if data { 1 << 16 } else { 0 },
        );
        io::write64(self.dma + 8, table);
        io::write8(table, 0x27);
        io::write8(table + 1, 0x80);
        io::write8(table + 2, opcode);
        io::write8(table + 7, 0x40);
        for (n, offset) in [4, 5, 6, 8, 9, 10].into_iter().enumerate() {
            io::write8(table + offset, (sector >> (n * 8)) as u8);
        }
        if data {
            io::write8(table + 12, 1);
            io::write64(table + 128, self.dma + 4096);
            io::write32(table + 140, 511);
        }
        io::write32(p + 0x10, u32::MAX);
        fence(Ordering::SeqCst);
        io::write32(p + 0x38, 1);
        wait(|| io::read32(p + 0x38) & 1 == 0 || io::read32(p + 0x10) & (1 << 30) != 0)?;
        fence(Ordering::Acquire);
        if io::read32(p + 0x10) & (1 << 30) != 0
            || io::read32(p + 0x20) & 1 != 0
            || (data && io::read32(self.dma + 4) != 512)
        {
            return Err(Error::Io);
        }
        Ok(())
    }
}
impl BlockBackend for Ahci {
    fn sectors(&self) -> u64 {
        self.sectors
    }
    fn read_only(&self) -> bool {
        false
    }
    fn mode(&self) -> CompletionMode {
        CompletionMode::Polled
    }
    fn transfer(
        &mut self,
        op: Operation,
        sector: u64,
        data: &mut [u8; 512],
    ) -> Result<usize, Error> {
        if op != Operation::Flush && sector >= self.sectors {
            return Err(Error::Capacity);
        }
        if op == Operation::Write {
            for (i, b) in data.iter().enumerate() {
                io::write8(self.dma + 4096 + i as u64, *b);
            }
        }
        self.issue(
            match op {
                Operation::Read => 0x25,
                Operation::Write => 0x35,
                Operation::Flush => 0xea,
            },
            sector,
            op == Operation::Write,
            op != Operation::Flush,
        )?;
        if op == Operation::Read {
            for (i, b) in data.iter_mut().enumerate() {
                *b = io::read8(self.dma + 4096 + i as u64);
            }
        }
        Ok(if op == Operation::Flush { 0 } else { 512 })
    }
}
impl Control for Ahci {
    fn quiesce(&mut self) -> Result<Quiescence, Error> {
        io::write32(self.base + 4, (1 << 31) | 1);
        wait(|| io::read32(self.base + 4) & 1 == 0)?;
        super::disable_master(self.function)?;
        self.active = false;
        Ok(Quiescence::Complete)
    }
}
