//! Modern VirtIO 1.x PCI block; two independent eight-entry split queues.
use super::{io, irq};
use crate::device::{
    interrupt::{self, Delivery},
    pci::{Bar, Config, Function, VirtioCaps},
    virtqueue::{Chain, Kind, Queue},
    BlockBackend, CompletionMode, Control, DeviceId, Error, Operation, Quiescence,
};
use core::sync::atomic::{fence, Ordering};
pub struct Virtio {
    pub function: Function,
    pub caps: VirtioCaps,
    address: u64,
    owner: DeviceId,
    rings: [Option<Ring>; 2],
    requested: usize,
    cursor: usize,
    sectors: u64,
    readonly: bool,
    active: bool,
    config_epoch: u64,
    config_generation: u8,
    mode: CompletionMode,
    route: Option<irq::RouteId>,
}
struct Ring {
    address: u64,
    queue: Queue<8>,
    avail: u16,
    notify: u64,
    slots: [bool; 2],
}
pub struct Submission {
    ring: usize,
    chain: Chain,
    slot: usize,
    op: Operation,
    irq_epoch: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsyncPoll {
    Pending,
    Complete(usize),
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
            owner,
            rings: [None, None],
            requested: 1,
            cursor: 0,
            sectors: 0,
            readonly: false,
            active: false,
            config_epoch: irq::config_changes(),
            config_generation: 0,
            mode,
            route: None,
        })
    }
    /// The caller supplies one exclusive pinned DMA page per queue.
    pub fn request_queues(&mut self, count: usize) -> Result<(), Error> {
        if self.active || !(1..=2).contains(&count) {
            return Err(Error::Invalid);
        }
        self.requested = count;
        Ok(())
    }
    pub fn queues(&self) -> usize {
        self.rings.iter().flatten().count()
    }
    pub fn configure(&mut self) -> Result<(), Error> {
        self.configure_route(Delivery::Intx, None)
    }
    pub fn configure_messages(
        &mut self,
        delivery: Delivery,
        bars: &[Option<Bar>; 6],
    ) -> Result<(), Error> {
        self.configure_route(delivery, Some(bars))
    }
    fn configure_route(
        &mut self,
        delivery: Delivery,
        bars: Option<&[Option<Bar>; 6]>,
    ) -> Result<(), Error> {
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
        if self.requested > 1 && low & (1 << 12) == 0 {
            return Err(Error::Unsupported);
        }
        io::write32(c + 8, 0);
        io::write32(
            c + 12,
            low & ((1 << 9) | (1 << 5) | if self.requested > 1 { 1 << 12 } else { 0 }),
        );
        io::write32(c + 8, 1);
        io::write32(c + 12, 1);
        io::write8(c + 20, 11);
        if io::read8(c + 20) & 8 == 0 {
            return Err(Error::Unsupported);
        }
        io::write16(c + 16, 0xffff);
        if io::read16(c + 18) < self.requested as u16 {
            return Err(Error::Unsupported);
        }
        for index in 0..self.requested {
            io::write16(c + 22, index as u16);
            if io::read16(c + 24) < 8 || io::read16(c + 28) != 0 {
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
            let notify = self.caps.notify.address + offset;
            if !notify.is_multiple_of(2) {
                return Err(Error::Invalid);
            }
            let address = self.address + index as u64 * 4096;
            unsafe {
                core::ptr::write_bytes(address as *mut u8, 0, 4096);
            }
            if self.mode == CompletionMode::Polled {
                io::write16(address + 128, 1);
            }
            for (offset, value) in [(32, address), (40, address + 128), (48, address + 256)] {
                io::write32(c + offset, value as u32);
                io::write32(c + offset + 4, (value >> 32) as u32);
            }
            self.rings[index] = Some(Ring {
                address,
                queue: Queue::new(self.owner)?,
                avail: 0,
                notify,
                slots: [false; 2],
            });
        }
        let mut capacity = None;
        for _ in 0..16 {
            let generation = io::read8(c + 21);
            let lo = io::read32(self.caps.device.address);
            let hi = io::read32(self.caps.device.address + 4);
            fence(Ordering::Acquire);
            if generation == io::read8(c + 21) {
                self.config_generation = generation;
                capacity = Some((hi as u64) << 32 | lo as u64);
                break;
            }
        }
        self.sectors = capacity.filter(|&s| s != 0).ok_or(Error::Protocol)?;
        if self.mode == CompletionMode::Interrupt {
            let route = irq::register(self.function.irq, self.caps.isr.address, delivery)?;
            self.route = Some(route);
            self.config_epoch = irq::changes(route)?;
            let vector = irq::vector(route)?;
            match delivery {
                Delivery::Intx => {}
                Delivery::Msi => {
                    let caps = interrupt::capabilities(
                        &mut io::Pci,
                        self.function,
                        bars.ok_or(Error::Invalid)?,
                    )?;
                    interrupt::enable_msi(
                        &mut io::Pci,
                        self.function,
                        caps.msi.ok_or(Error::Unsupported)?,
                        0,
                        vector,
                    )?;
                }
                Delivery::Msix => {
                    let caps = interrupt::capabilities(
                        &mut io::Pci,
                        self.function,
                        bars.ok_or(Error::Invalid)?,
                    )?;
                    let cap = caps.msix.ok_or(Error::Unsupported)?;
                    let head = io::Pci.read32(self.function.address, cap.offset)?;
                    io::Pci.write32(self.function.address, cap.offset, head | (1 << 30))?;
                    io::write32(cap.table.address + 12, 1);
                    io::write32(cap.table.address, 0xfee00000);
                    io::write32(cap.table.address + 4, 0);
                    io::write32(cap.table.address + 8, vector as u32);
                    fence(Ordering::SeqCst);
                    io::Pci.write32(
                        self.function.address,
                        cap.offset,
                        (head | (1 << 31)) & !(1 << 30),
                    )?;
                    io::write16(c + 16, 0);
                    for index in 0..self.requested {
                        io::write16(c + 22, index as u16);
                        io::write16(c + 26, 0);
                        if io::read16(c + 26) != 0 {
                            return Err(Error::Unsupported);
                        }
                    }
                    if io::read16(c + 16) != 0 {
                        return Err(Error::Unsupported);
                    }
                    io::write32(cap.table.address + 12, 0);
                    if io::Pci.read32(self.function.address, cap.offset)? & (1 << 31) == 0 {
                        return Err(Error::Io);
                    }
                }
            }
        }
        let command = io::Pci.read32(self.function.address, 4)? & 0xffff;
        io::Pci.write32(
            self.function.address,
            4,
            if self.mode == CompletionMode::Interrupt && delivery == Delivery::Intx {
                (command | 6) & !(1 << 10)
            } else {
                command | 6 | (1 << 10)
            },
        )?;
        fence(Ordering::SeqCst);
        for index in 0..self.requested {
            io::write16(c + 22, index as u16);
            io::write16(c + 28, 1);
        }
        io::write8(c + 20, 15);
        if io::read8(c + 20) != 15 {
            return Err(Error::Protocol);
        }
        self.active = true;
        Ok(())
    }
    fn validate_config(&mut self) -> Result<(), Error> {
        let present = io::Pci.read32(self.function.address, 0)?
            == (self.function.vendor as u32 | (self.function.device as u32) << 16);
        if !self.active
            || !present
            || io::read8(self.caps.common.address + 21) != self.config_generation
            || self
                .route
                .is_some_and(|r| irq::changes(r) != Ok(self.config_epoch))
        {
            self.active = false;
            for ring in self.rings.iter_mut().flatten() {
                ring.queue.quarantine();
            }
            return Err(Error::NotRunning);
        }
        Ok(())
    }
    fn descriptor(
        queue_address: u64,
        index: u16,
        address: u64,
        length: u32,
        flags: u16,
        next: u16,
    ) {
        let at = queue_address + index as u64 * 16;
        io::write64(at, address);
        io::write32(at + 8, length);
        io::write16(at + 12, flags);
        io::write16(at + 14, next);
    }
    fn begin(
        &mut self,
        ring_index: usize,
        op: Operation,
        sector: u64,
        data: &[u8; 512],
        notify: bool,
        timeout: u64,
    ) -> Result<Submission, Error> {
        self.validate_config()?;
        if op != Operation::Flush && sector >= self.sectors {
            return Err(Error::Capacity);
        }
        if op != Operation::Read && self.readonly {
            return Err(Error::ReadOnly);
        }
        let ring = self
            .rings
            .get_mut(ring_index)
            .and_then(Option::as_mut)
            .ok_or(Error::Invalid)?;
        let slot = ring
            .slots
            .iter()
            .position(|&busy| !busy)
            .ok_or(Error::Busy)?;
        let kind = match op {
            Operation::Read => Kind::Read,
            Operation::Write => Kind::Write,
            Operation::Flush => Kind::Flush,
        };
        let chain = ring.queue.submit(
            kind,
            if op == Operation::Flush { 0 } else { 512 },
            io::now(),
            timeout,
        )?;
        ring.slots[slot] = true;
        let h = ring.address + 512 + slot as u64 * 1536;
        let b = h + 512;
        let s = h + 1024;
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
        Self::descriptor(
            ring.address,
            chain.descriptors[0],
            h,
            16,
            1,
            chain.descriptors[1],
        );
        if op == Operation::Flush {
            Self::descriptor(ring.address, chain.descriptors[1], s, 1, 2, 0);
        } else {
            Self::descriptor(
                ring.address,
                chain.descriptors[1],
                b,
                512,
                1 | if op == Operation::Read { 2 } else { 0 },
                chain.descriptors[2],
            );
            Self::descriptor(ring.address, chain.descriptors[2], s, 1, 2, 0);
        }
        let irq_epoch = self.route.map(irq::epoch).transpose()?.unwrap_or(0);
        io::write16(
            ring.address + 132 + (ring.avail as u64 % 8) * 2,
            chain.ticket.head(),
        );
        fence(Ordering::SeqCst);
        ring.avail = ring.avail.wrapping_add(1);
        io::write16(ring.address + 130, ring.avail);
        fence(Ordering::SeqCst);
        if notify {
            io::write16(ring.notify, ring_index as u16);
        }
        Ok(Submission {
            ring: ring_index,
            chain,
            slot,
            op,
            irq_epoch,
        })
    }
    pub fn start_async(
        &mut self,
        op: Operation,
        sector: u64,
        data: &[u8; 512],
    ) -> Result<Submission, Error> {
        if self.mode != CompletionMode::Interrupt {
            return Err(Error::Unsupported);
        }
        let index = (0..self.requested)
            .map(|n| (self.cursor + n) % self.requested)
            .find(|i| {
                self.rings[*i]
                    .as_ref()
                    .is_some_and(|r| r.slots.iter().any(|b| !b))
            })
            .ok_or(Error::Busy)?;
        self.cursor = (index + 1) % self.requested;
        self.begin(index, op, sector, data, true, 5000)
    }
    /// An integrated request is observed only after a real device IRQ.
    pub fn poll_async(
        &mut self,
        request: &Submission,
        data: &mut [u8; 512],
    ) -> Result<AsyncPoll, Error> {
        self.poll(request, data, true)
    }
    fn poll(
        &mut self,
        request: &Submission,
        data: &mut [u8; 512],
        irq_only: bool,
    ) -> Result<AsyncPoll, Error> {
        self.validate_config()?;
        let ring = self
            .rings
            .get_mut(request.ring)
            .and_then(Option::as_mut)
            .ok_or(Error::Stale)?;
        ring.queue.validate(&request.chain.ticket)?;
        if ring.queue.expire(&request.chain.ticket, io::now())? {
            return Err(Error::Timeout);
        }
        if irq_only && self.route.map(irq::epoch).transpose()?.unwrap_or(0) == request.irq_epoch {
            return Ok(AsyncPoll::Pending);
        }
        let used = io::read16(ring.address + 258);
        let available = used.wrapping_sub(ring.queue.used_index()) as usize;
        if available == 0 {
            return Ok(AsyncPoll::Pending);
        }
        if available > ring.queue.outstanding() {
            ring.queue.quarantine();
            return Err(Error::Protocol);
        }
        fence(Ordering::Acquire);
        let at = ring.address + 260 + (ring.queue.used_index() as u64 % 8) * 8;
        let head = io::read32(at);
        if !ring.queue.contains_head(head) {
            ring.queue.quarantine();
            return Err(Error::Protocol);
        }
        if head != request.chain.ticket.head() as u32 {
            return Ok(AsyncPoll::Pending);
        }
        let length = io::read32(at + 4);
        let base = ring.address + 512 + request.slot as u64 * 1536;
        let status = io::read8(base + 1024);
        let result = ring.queue.complete(
            &request.chain.ticket,
            ring.queue.used_index().wrapping_add(1),
            head,
            length,
            status,
        );
        // Protocol errors retain the slot until acknowledged controller reset.
        if ring.queue.state() == crate::device::virtqueue::QueueState::Ready {
            ring.slots[request.slot] = false
        }
        if result.is_ok() && request.op == Operation::Read {
            for (i, b) in data.iter_mut().enumerate() {
                *b = io::read8(base + 512 + i as u64)
            }
        }
        result.map(AsyncPoll::Complete)
    }
    fn finish(&mut self, request: &Submission, data: &mut [u8; 512]) -> Result<usize, Error> {
        loop {
            if let AsyncPoll::Complete(bytes) = self.poll(request, data, false)? {
                return Ok(bytes);
            }
            core::hint::spin_loop();
        }
    }
    pub fn cancellation_probe(&mut self) -> Result<(), Error> {
        let chain = self.begin(0, Operation::Read, 0, &[0; 512], false, 20)?;
        self.rings[0]
            .as_mut()
            .unwrap()
            .queue
            .cancel(&chain.chain.ticket)?;
        if self.rings[0].as_ref().unwrap().queue.outstanding() != 1 {
            return Err(Error::Protocol);
        }
        Ok(())
    }
    pub fn timeout_probe(&mut self) -> Result<(), Error> {
        let chain = self.begin(0, Operation::Read, 0, &[0; 512], false, 20)?;
        if self.finish(&chain, &mut [0; 512]) != Err(Error::Timeout) {
            return Err(Error::Protocol);
        }
        Ok(())
    }
    pub fn malformed_probe(&mut self) -> Result<(), Error> {
        let chain = self.begin(0, Operation::Read, 0, &[0; 512], false, 20)?;
        let ring = self.rings[0].as_mut().unwrap();
        let result = ring.queue.complete(
            &chain.chain.ticket,
            ring.queue.used_index().wrapping_add(1),
            chain.chain.ticket.head() as u32,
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
            let chain = self.begin(0, op, sector, data, true, 5000)?;
            self.finish(&chain, data)
        })();
        io::disable();
        io::restore(enabled);
        result
    }
}
impl Control for Virtio {
    fn quiesce(&mut self) -> Result<Quiescence, Error> {
        let enabled = io::disable();
        if let Err(e) = crate::device::pci::mask_message_interrupts(&mut io::Pci, self.function) {
            io::restore(enabled);
            return Err(e);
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
            if let Some(route) = self.route.take() {
                irq::release(route)?;
            }
            self.active = false;
            Ok(Quiescence::Complete)
        })();
        io::restore(enabled);
        result
    }
}
