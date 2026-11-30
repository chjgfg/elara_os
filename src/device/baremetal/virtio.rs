//! Modern VirtIO 1.x PCI block, one eight-entry split queue.
use super::{io, irq};
use crate::device::{
    pci::{Config, Function, VirtioCaps},
    virtqueue::{Chain, Kind, Queue},
    BlockBackend, CompletionMode, Control, DeviceId, Error, Operation, Quiescence,
};
use core::sync::atomic::{fence, Ordering};
pub struct Virtio {
    pub function: Function,
    pub caps: VirtioCaps,
    address: u64,
    queue: Queue<8>,
    avail: u16,
    notify: u64,
    sectors: u64,
    readonly: bool,
    active: bool,
    config_epoch: u64,
    mode: CompletionMode,
}
impl Virtio {
    /// DMA page must be exclusively owned and pinned by the caller;
    /// publication is recorded before queue addresses become device-visible.
    pub fn new(
        function: Function,
        caps: VirtioCaps,
        address: u64,
        owner: DeviceId,
        mode: CompletionMode,
    ) -> Result<Self, Error> {
        Ok(Self {
            function,
            caps,
            address,
            queue: Queue::new(owner)?,
            avail: 0,
            notify: 0,
            sectors: 0,
            readonly: false,
            active: false,
            config_epoch: irq::config_changes(),
            mode,
        })
    }
    pub fn configure(&mut self) -> Result<(), Error> {
        io::calibrate()?;
        let c = self.caps.common.address;
        io::write8(c + 20, 0);
        let start = io::now();
        while io::read8(c + 20) != 0 {
            if io::now().saturating_sub(start) >= 5000 {
                return Err(Error::Timeout);
            }
        }
        io::write8(c + 20, 1);
        io::write8(c + 20, 3);
        io::write32(c, 1);
        let high = io::read32(c + 4);
        io::write32(c, 0);
        let low = io::read32(c + 4);
        if high & 1 == 0 || low & (1 << 9) == 0 {
            return Err(Error::Unsupported);
        }
        self.readonly = low & (1 << 5) != 0;
        io::write32(c + 8, 0);
        io::write32(c + 12, low & ((1 << 9) | (1 << 5)));
        io::write32(c + 8, 1);
        io::write32(c + 12, 1);
        io::write8(c + 20, 11);
        if io::read8(c + 20) & 8 == 0 {
            return Err(Error::Unsupported);
        }
        io::write16(c + 16, 0xffff);
        io::write16(c + 22, 0);
        if io::read16(c + 18) == 0 || io::read16(c + 24) < 8 || io::read16(c + 28) != 0 {
            return Err(Error::Unsupported);
        }
        io::write16(c + 24, 8);
        io::write16(c + 26, 0xffff);
        let offset = io::read16(c + 30) as u64 * self.caps.notify_multiplier as u64;
        if offset
            .checked_add(2)
            .is_none_or(|end| end > self.caps.notify.length as u64)
        {
            return Err(Error::Invalid);
        }
        self.notify = self.caps.notify.address + offset;
        if !self.notify.is_multiple_of(2) {
            return Err(Error::Invalid);
        }
        // SAFETY: one exclusively owned identity-mapped pool page. No device
        // can observe it until queue_enable is written below.
        unsafe {
            core::ptr::write_bytes(self.address as *mut u8, 0, 4096);
        }
        if self.mode == CompletionMode::Polled {
            io::write16(self.address + 128, 1);
        }
        // PCI common configuration is only 4-byte aligned. The transport
        // requires two aligned 32-bit accesses for every 64-bit register.
        for (offset, value) in [
            (32, self.address),
            (40, self.address + 128),
            (48, self.address + 256),
        ] {
            io::write32(c + offset, value as u32);
            io::write32(c + offset + 4, (value >> 32) as u32);
        }
        let mut capacity = None;
        for _ in 0..16 {
            let generation = io::read8(c + 21);
            let lo = io::read32(self.caps.device.address);
            let hi = io::read32(self.caps.device.address + 4);
            fence(Ordering::Acquire);
            if generation == io::read8(c + 21) {
                capacity = Some((hi as u64) << 32 | lo as u64);
                break;
            }
        }
        self.sectors = capacity.filter(|&s| s != 0).ok_or(Error::Protocol)?;
        if self.mode == CompletionMode::Interrupt {
            irq::initialize(self.function.irq, self.caps.isr.address)?;
        }
        let command = io::Pci.read32(self.function.address, 4)? & 0xffff;
        io::Pci.write32(
            self.function.address,
            4,
            if self.mode == CompletionMode::Interrupt {
                (command | 6) & !(1 << 10)
            } else {
                command | 6 | (1 << 10)
            },
        )?;
        fence(Ordering::SeqCst);
        io::write16(c + 28, 1);
        io::write8(c + 20, 15);
        if io::read8(c + 20) != 15 {
            return Err(Error::Protocol);
        }
        self.active = true;
        Ok(())
    }
    fn descriptor(&self, index: u16, address: u64, length: u32, flags: u16, next: u16) {
        let at = self.address + index as u64 * 16;
        io::write64(at, address);
        io::write32(at + 8, length);
        io::write16(at + 12, flags);
        io::write16(at + 14, next);
    }
    fn begin(
        &mut self,
        op: Operation,
        sector: u64,
        data: &[u8; 512],
        notify: bool,
        timeout: u64,
    ) -> Result<Chain, Error> {
        if !self.active || irq::config_changes() != self.config_epoch {
            return Err(Error::NotRunning);
        }
        if op != Operation::Flush && sector >= self.sectors {
            return Err(Error::Capacity);
        }
        if op != Operation::Read && self.readonly {
            return Err(Error::ReadOnly);
        }
        if self.queue.outstanding() != 0 {
            return Err(Error::Busy);
        }
        let kind = match op {
            Operation::Read => Kind::Read,
            Operation::Write => Kind::Write,
            Operation::Flush => Kind::Flush,
        };
        let chain = self.queue.submit(
            kind,
            if op == Operation::Flush { 0 } else { 512 },
            io::now(),
            timeout,
        )?;
        let h = self.address + 512;
        let b = self.address + 1024;
        let s = self.address + 1536;
        io::write32(
            h,
            match op {
                Operation::Read => 0,
                Operation::Write => 1,
                Operation::Flush => 4,
            },
        );
        io::write32(h + 4, 0);
        io::write64(h + 8, sector);
        io::write8(s, 255);
        if op == Operation::Write {
            for (i, &v) in data.iter().enumerate() {
                io::write8(b + i as u64, v);
            }
        }
        self.descriptor(chain.descriptors[0], h, 16, 1, chain.descriptors[1]);
        if op == Operation::Flush {
            self.descriptor(chain.descriptors[1], s, 1, 2, 0);
        } else {
            self.descriptor(
                chain.descriptors[1],
                b,
                512,
                1 | if op == Operation::Read { 2 } else { 0 },
                chain.descriptors[2],
            );
            self.descriptor(chain.descriptors[2], s, 1, 2, 0);
        }
        io::write16(
            self.address + 132 + (self.avail as u64 % 8) * 2,
            chain.ticket.head(),
        );
        fence(Ordering::SeqCst);
        self.avail = self.avail.wrapping_add(1);
        io::write16(self.address + 130, self.avail);
        fence(Ordering::SeqCst);
        if notify {
            io::write16(self.notify, 0);
        }
        Ok(chain)
    }
    fn finish(
        &mut self,
        chain: &Chain,
        op: Operation,
        data: &mut [u8; 512],
    ) -> Result<usize, Error> {
        loop {
            let used = io::read16(self.address + 258);
            if used != self.queue.used_index() {
                fence(Ordering::Acquire);
                let at = self.address + 260 + (self.queue.used_index() as u64 % 8) * 8;
                let head = io::read32(at);
                let length = io::read32(at + 4);
                let status = io::read8(self.address + 1536);
                let result = self
                    .queue
                    .complete(&chain.ticket, used, head, length, status);
                if result.is_ok() && op == Operation::Read {
                    for (i, v) in data.iter_mut().enumerate() {
                        *v = io::read8(self.address + 1024 + i as u64);
                    }
                }
                return result;
            }
            if self.queue.expire(&chain.ticket, io::now())? {
                return Err(Error::Timeout);
            }
            core::hint::spin_loop();
        }
    }
    pub fn cancellation_probe(&mut self) -> Result<(), Error> {
        let chain = self.begin(Operation::Read, 0, &[0; 512], false, 20)?;
        self.queue.cancel(&chain.ticket)?;
        if self.queue.outstanding() != 1 {
            return Err(Error::Protocol);
        }
        Ok(())
    }
    pub fn timeout_probe(&mut self) -> Result<(), Error> {
        let chain = self.begin(Operation::Read, 0, &[0; 512], false, 20)?;
        if self.finish(&chain, Operation::Read, &mut [0; 512]) != Err(Error::Timeout) {
            return Err(Error::Protocol);
        }
        Ok(())
    }
    pub fn malformed_probe(&mut self) -> Result<(), Error> {
        let chain = self.begin(Operation::Read, 0, &[0; 512], false, 20)?;
        let result = self.queue.complete(
            &chain.ticket,
            self.queue.used_index().wrapping_add(1),
            chain.ticket.head() as u32,
            514,
            0,
        );
        if result != Err(Error::Protocol) {
            return Err(Error::Protocol);
        }
        Ok(())
    }
}
impl BlockBackend for Virtio {
    fn sectors(&self) -> u64 {
        self.sectors
    }
    fn read_only(&self) -> bool {
        self.readonly
    }
    fn mode(&self) -> CompletionMode {
        self.mode
    }
    fn transfer(
        &mut self,
        op: Operation,
        sector: u64,
        data: &mut [u8; 512],
    ) -> Result<usize, Error> {
        let enabled = io::disable();
        if self.mode == CompletionMode::Interrupt {
            io::restore(true);
        }
        let result = (|| {
            let chain = self.begin(op, sector, data, true, 5000)?;
            self.finish(&chain, op, data)
        })();
        io::disable();
        io::restore(enabled);
        result
    }
}
impl Control for Virtio {
    fn quiesce(&mut self) -> Result<Quiescence, Error> {
        let enabled = io::disable();
        if self.mode == CompletionMode::Interrupt {
            irq::mask();
        }
        let c = self.caps.common.address;
        io::write8(c + 20, 0);
        let start = io::now();
        while io::read8(c + 20) != 0 {
            if io::now().saturating_sub(start) >= 5000 {
                io::restore(enabled);
                return Err(Error::Timeout);
            }
        }
        let result = (|| {
            let command = io::Pci.read32(self.function.address, 4)? & 0xffff;
            io::Pci.write32(self.function.address, 4, (command & !4) | (1 << 10))?;
            if io::Pci.read32(self.function.address, 4)? & 4 != 0 {
                return Err(Error::Io);
            }
            fence(Ordering::SeqCst);
            self.active = false;
            Ok(Quiescence::Complete)
        })();
        io::restore(enabled);
        result
    }
}
