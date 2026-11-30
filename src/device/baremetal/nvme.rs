//! NVM Express admin + I/O queue pairs; validated completions and 512-byte LBAs.
use super::io;
use crate::device::{
    pci::{Config, Function},
    BlockBackend, CompletionMode, Control, Error, Operation, Quiescence,
};
use core::sync::atomic::{fence, Ordering};
fn read64(a: u64) -> u64 {
    io::read32(a) as u64 | (io::read32(a + 4) as u64) << 32
}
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
struct Queue {
    sq: u64,
    cq: u64,
    tail: u16,
    head: u16,
    phase: bool,
}
impl Queue {
    fn new(sq: u64, cq: u64) -> Self {
        Self {
            sq,
            cq,
            tail: 0,
            head: 0,
            phase: true,
        }
    }
}
pub struct Nvme {
    function: Function,
    base: u64,
    dma: u64,
    admin: Queue,
    io: Queue,
    stride: u64,
    next: u16,
    sectors: u64,
    active: bool,
}
impl Nvme {
    /// Caller retains five pinned DMA pages until CC.EN=0/CSTS.RDY=0 and busmaster-off.
    pub fn new(function: Function, base: u64, dma: u64) -> Self {
        Self {
            function,
            base,
            dma,
            admin: Queue::new(dma, dma + 4096),
            io: Queue::new(dma + 8192, dma + 12288),
            stride: 4,
            next: 0,
            sectors: 0,
            active: false,
        }
    }
    pub fn configure(&mut self) -> Result<(), Error> {
        io::calibrate()?;
        self.active = false;
        let cap = read64(self.base);
        if cap & 65535 < 7 || cap & (1 << 37) == 0 || (cap >> 48) & 15 != 0 {
            return Err(Error::Unsupported);
        }
        self.stride = 4 << ((cap >> 32) & 15);
        if self.stride > 4096 {
            return Err(Error::Unsupported);
        }
        io::write32(self.base + 0x14, 0);
        wait(|| io::read32(self.base + 0x1c) & 1 == 0)?;
        self.admin = Queue::new(self.dma, self.dma + 4096);
        self.io = Queue::new(self.dma + 8192, self.dma + 12288);
        self.next = 0;
        unsafe {
            core::ptr::write_bytes(self.dma as *mut u8, 0, 20480);
        }
        io::write32(self.base + 0x24, 7 | (7 << 16));
        io::write64(self.base + 0x28, self.admin.sq);
        io::write64(self.base + 0x30, self.admin.cq);
        let command = io::Pci.read32(self.function.address, 4)? & 0xffff;
        io::Pci.write32(self.function.address, 4, command | 6 | (1 << 10))?;
        fence(Ordering::SeqCst);
        io::write32(self.base + 0x14, 1 | (6 << 16) | (4 << 20));
        wait(|| io::read32(self.base + 0x1c) & 1 != 0)?;
        self.active = true;
        let bounce = self.dma + 16384;
        let mut cmd = [0u32; 16];
        cmd[0] = 6;
        cmd[6] = bounce as u32;
        cmd[7] = (bounce >> 32) as u32;
        cmd[10] = 1;
        self.command(0, cmd)?;
        if io::read32(bounce + 516) == 0 {
            return Err(Error::Absent);
        }
        cmd[1] = 1;
        cmd[10] = 0;
        self.command(0, cmd)?;
        self.sectors = read64(bounce);
        let format = io::read8(bounce + 26) & 15;
        let lbaf = io::read32(bounce + 128 + format as u64 * 4);
        if self.sectors == 0 || lbaf & 65535 != 0 || (lbaf >> 16) & 255 != 9 {
            return Err(Error::Unsupported);
        }
        let mut cq = [0u32; 16];
        cq[0] = 5;
        cq[6] = self.io.cq as u32;
        cq[7] = (self.io.cq >> 32) as u32;
        cq[10] = 1 | (7 << 16);
        cq[11] = 1;
        self.command(0, cq)?;
        let mut sq = [0u32; 16];
        sq[0] = 1;
        sq[6] = self.io.sq as u32;
        sq[7] = (self.io.sq >> 32) as u32;
        sq[10] = 1 | (7 << 16);
        sq[11] = 1 | (1 << 16);
        self.command(0, sq)?;
        Ok(())
    }
    fn command(&mut self, qid: u16, mut words: [u32; 16]) -> Result<(), Error> {
        if !self.active {
            return Err(Error::NotRunning);
        }
        self.next = self.next.checked_add(1).ok_or(Error::Capacity)?;
        let cid = self.next;
        words[0] |= (cid as u32) << 16;
        let q = if qid == 0 {
            &mut self.admin
        } else {
            &mut self.io
        };
        let entry = q.sq + q.tail as u64 * 64;
        for (i, w) in words.into_iter().enumerate() {
            io::write32(entry + i as u64 * 4, w);
        }
        q.tail = (q.tail + 1) % 8;
        fence(Ordering::SeqCst);
        io::write32(
            self.base + 0x1000 + 2 * qid as u64 * self.stride,
            q.tail as u32,
        );
        let at = q.cq + q.head as u64 * 16;
        if let Err(e) = wait(|| io::read16(at + 14) & 1 == q.phase as u16) {
            self.active = false;
            return Err(e);
        }
        fence(Ordering::Acquire);
        let status = io::read16(at + 14);
        let got = io::read16(at + 12);
        let sqid = io::read16(at + 10);
        q.head = (q.head + 1) % 8;
        if q.head == 0 {
            q.phase = !q.phase;
        }
        io::write32(
            self.base + 0x1000 + (2 * qid as u64 + 1) * self.stride,
            q.head as u32,
        );
        if got != cid || sqid != qid {
            self.active = false;
            return Err(Error::Protocol);
        }
        if status >> 1 != 0 {
            return Err(Error::Io);
        }
        Ok(())
    }
}
impl BlockBackend for Nvme {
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
        let bounce = self.dma + 16384;
        if op == Operation::Write {
            for (i, b) in data.iter().enumerate() {
                io::write8(bounce + i as u64, *b);
            }
        }
        let mut words = [0u32; 16];
        words[0] = match op {
            Operation::Read => 2,
            Operation::Write => 1,
            Operation::Flush => 0,
        };
        words[1] = 1;
        if op != Operation::Flush {
            words[6] = bounce as u32;
            words[7] = (bounce >> 32) as u32;
            words[10] = sector as u32;
            words[11] = (sector >> 32) as u32;
        }
        self.command(1, words)?;
        if op == Operation::Read {
            for (i, b) in data.iter_mut().enumerate() {
                *b = io::read8(bounce + i as u64);
            }
        }
        Ok(if op == Operation::Flush { 0 } else { 512 })
    }
}
impl Control for Nvme {
    fn quiesce(&mut self) -> Result<Quiescence, Error> {
        io::write32(self.base + 0x14, 0);
        wait(|| io::read32(self.base + 0x1c) & 1 == 0)?;
        super::disable_master(self.function)?;
        self.active = false;
        Ok(Quiescence::Complete)
    }
}
