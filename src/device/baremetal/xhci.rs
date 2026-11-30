//! xHCI command/event/control/interrupt rings for a directly attached USB keyboard.
use super::io;
use crate::device::{
    pci::{Config, Function},
    Control, DeviceId, Error, Quiescence, Registry, RequestContext, Transfer,
};
use crate::runtime_policy::{IoAdmission, IoShaper};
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
#[derive(Clone, Copy)]
struct Ring {
    base: u64,
    next: usize,
    cycle: bool,
}
impl Ring {
    fn new(base: u64) -> Self {
        Self {
            base,
            next: 0,
            cycle: true,
        }
    }
    fn push(&mut self, param: u64, status: u32, control: u32) -> u64 {
        if self.next == 15 {
            let link = self.base + 240;
            io::write64(link, self.base);
            io::write32(link + 8, 0);
            fence(Ordering::Release);
            io::write32(link + 12, (6 << 10) | 2 | self.cycle as u32);
            self.next = 0;
            self.cycle = !self.cycle;
        }
        let at = self.base + self.next as u64 * 16;
        io::write64(at, param);
        io::write32(at + 8, status);
        fence(Ordering::Release);
        io::write32(at + 12, control | self.cycle as u32);
        self.next += 1;
        at
    }
}
#[derive(Clone, Copy)]
struct Event {
    param: u64,
    status: u32,
    control: u32,
}
#[derive(Clone, Copy, Debug)]
pub enum Stage {
    Reset,
    Start,
    Port,
    EnableSlot,
    Address,
    Ready,
}
pub struct Xhci {
    owner: DeviceId,
    stage: Stage,
    function: Function,
    base: u64,
    op: u64,
    doorbell: u64,
    intr: u64,
    dma: u64,
    ctx: u64,
    command: Ring,
    control: Ring,
    keyboard: Ring,
    event: usize,
    event_cycle: bool,
    slot: u8,
    speed: u8,
    port: u8,
    dci: u8,
    active: bool,
}
impl Xhci {
    /// Four pages remain exclusively pinned by the caller until controller reset.
    pub fn new(owner: DeviceId, function: Function, base: u64, dma: u64) -> Self {
        Self {
            owner,
            stage: Stage::Reset,
            function,
            base,
            op: 0,
            doorbell: 0,
            intr: 0,
            dma,
            ctx: 32,
            command: Ring::new(dma + 2048),
            control: Ring::new(dma + 6144),
            keyboard: Ring::new(dma + 7168),
            event: 0,
            event_cycle: true,
            slot: 0,
            speed: 0,
            port: 0,
            dci: 0,
            active: false,
        }
    }
    pub fn diagnostic(&self) -> (Stage, u32, u32, u32, u32) {
        (
            self.stage,
            io::read32(self.op),
            io::read32(self.op + 4),
            io::read32(self.intr + 8),
            io::read32(self.dma + 2560 + self.event as u64 * 16 + 12),
        )
    }
    pub fn configure(&mut self) -> Result<(), Error> {
        io::calibrate()?;
        self.op = self.base + io::read8(self.base) as u64;
        self.doorbell = self.base + (io::read32(self.base + 0x14) & !3) as u64;
        self.intr = self.base + (io::read32(self.base + 0x18) & !31) as u64 + 0x20;
        self.ctx = if io::read32(self.base + 0x10) & 4 != 0 {
            64
        } else {
            32
        };
        let hcs2 = io::read32(self.base + 8);
        if hcs2 & 0xfbe00000 != 0 {
            return Err(Error::Unsupported);
        }
        io::write32(self.op, 0);
        wait(|| io::read32(self.op + 4) & 1 != 0)?;
        io::write32(self.op, 2);
        wait(|| io::read32(self.op) & 2 == 0 && io::read32(self.op + 4) & (1 << 11) == 0)?;
        if io::read32(self.op + 8) & 1 == 0 {
            return Err(Error::Unsupported);
        }
        unsafe {
            core::ptr::write_bytes(self.dma as *mut u8, 0, 16384);
        }
        io::write64(self.op + 0x30, self.dma);
        io::write64(self.op + 0x18, self.command.base | 1);
        io::write32(self.op + 0x38, 1);
        io::write64(self.dma + 3072, self.dma + 2560);
        io::write32(self.dma + 3080, 32);
        // ERSTBA publication can immediately fetch the segment table by DMA.
        // The caller has already published the pinned lease; enable mastering
        // before programming ERSTBA, rather than only before Run/Stop.
        fence(Ordering::SeqCst);
        let cmd = io::Pci.read32(self.function.address, 4)? & 0xffff;
        io::Pci.write32(self.function.address, 4, cmd | 6 | (1 << 10))?;
        io::write32(self.intr, 0);
        io::write32(self.intr + 8, 1);
        io::write64(self.intr + 0x18, self.dma + 2560);
        io::write64(self.intr + 0x10, self.dma + 3072);
        fence(Ordering::SeqCst);
        self.stage = Stage::Start;
        io::write32(self.op, 1);
        wait(|| io::read32(self.op + 4) & 1 == 0)?;
        self.active = true;
        self.stage = Stage::Port;
        let ports = io::read32(self.base + 4) >> 24;
        self.port = (1..=ports)
            .find(|p| io::read32(self.op + 0x400 + (p - 1) as u64 * 16) & 1 != 0)
            .ok_or(Error::Absent)? as u8;
        let port = self.op + 0x400 + (self.port - 1) as u64 * 16;
        let status = io::read32(port);
        if status & 2 == 0 {
            io::write32(port, (status & 0xe00) | 16);
            wait(|| io::read32(port) & 16 == 0 && io::read32(port) & 2 != 0)?;
        }
        let status = io::read32(port);
        self.speed = ((status >> 10) & 15) as u8;
        if !(1..=4).contains(&self.speed) {
            return Err(Error::Unsupported);
        }
        self.stage = Stage::EnableSlot;
        self.slot = self.cmd(0, 9, 0)?;
        if self.slot == 0 {
            return Err(Error::Protocol);
        }
        io::write64(self.dma + self.slot as u64 * 8, self.dma + 8192);
        let input = self.dma + 4096;
        io::write32(input + 4, 3);
        io::write32(input + self.ctx, (self.speed as u32) << 20 | (1 << 27));
        io::write32(input + self.ctx + 4, (self.port as u32) << 16);
        let mps = match self.speed {
            3 => 64,
            4 => 512,
            _ => 8,
        };
        let ep = input + self.ctx * 2;
        io::write32(ep + 4, 6 | (4 << 3) | (mps << 16));
        io::write64(ep + 8, self.control.base | 1);
        io::write32(ep + 16, 8);
        self.stage = Stage::Address;
        self.cmd(input, 11, self.slot)?;
        self.stage = Stage::Ready;
        Ok(())
    }
    fn event(&mut self) -> Result<Event, Error> {
        let at = self.dma + 2560 + self.event as u64 * 16;
        wait(|| io::read32(at + 12) & 1 == self.event_cycle as u32)?;
        fence(Ordering::Acquire);
        let event = Event {
            param: io::read32(at) as u64 | (io::read32(at + 4) as u64) << 32,
            status: io::read32(at + 8),
            control: io::read32(at + 12),
        };
        self.event = (self.event + 1) % 32;
        if self.event == 0 {
            self.event_cycle = !self.event_cycle;
        }
        io::write64(
            self.intr + 0x18,
            (self.dma + 2560 + self.event as u64 * 16) | 8,
        );
        Ok(event)
    }
    fn cmd(&mut self, param: u64, kind: u32, slot: u8) -> Result<u8, Error> {
        let pointer = self
            .command
            .push(param, 0, (kind << 10) | (slot as u32) << 24);
        fence(Ordering::SeqCst);
        io::write32(self.doorbell, 0);
        loop {
            let e = self.event()?;
            if (e.control >> 10) & 63 == 34 {
                continue;
            }
            if (e.control >> 10) & 63 != 33 || e.param != pointer {
                return Err(Error::Protocol);
            }
            if e.status >> 24 != 1 {
                return Err(Error::Io);
            }
            return Ok((e.control >> 24) as u8);
        }
    }
    fn transfer_event(&mut self, pointer: u64, dci: u8) -> Result<Event, Error> {
        loop {
            let e = self.event()?;
            if (e.control >> 10) & 63 == 34 {
                continue;
            }
            if (e.control >> 10) & 63 != 32
                || e.param != pointer
                || (e.control >> 24) as u8 != self.slot
                || ((e.control >> 16) & 31) as u8 != dci
            {
                return Err(Error::Protocol);
            }
            if e.status >> 24 != 1 && e.status >> 24 != 13 {
                return Err(Error::Io);
            }
            return Ok(e);
        }
    }
    fn control(&mut self, request: u64, bytes: u16, input: bool) -> Result<(), Error> {
        if !self.active || bytes > 256 {
            return Err(Error::Invalid);
        }
        let setup = request | (bytes as u64) << 48;
        self.control.push(
            setup,
            8,
            (2 << 10)
                | (1 << 6)
                | if bytes != 0 {
                    (if input { 3 } else { 2 }) << 16
                } else {
                    0
                },
        );
        if bytes != 0 {
            self.control.push(
                self.dma + 12288,
                bytes as u32,
                (3 << 10) | if input { 1 << 16 } else { 0 },
            );
        }
        let pointer = self.control.push(
            0,
            0,
            (4 << 10) | (1 << 5) | if !input || bytes == 0 { 1 << 16 } else { 0 },
        );
        fence(Ordering::SeqCst);
        io::write32(self.doorbell + self.slot as u64 * 4, 1);
        self.transfer_event(pointer, 1)?;
        Ok(())
    }
    pub fn keyboard(&mut self) -> Result<(), Error> {
        self.control(0x01000680, 8, true)?;
        let packet = io::read8(self.dma + 12295);
        let packet = if self.speed == 4 {
            1u32.checked_shl(packet as u32).ok_or(Error::Invalid)?
        } else {
            packet as u32
        };
        if ![8, 16, 32, 64, 512].contains(&packet) {
            return Err(Error::Protocol);
        }
        let input = self.dma + 4096;
        let ep = input + self.ctx * 2;
        io::write32(input + 4, 2);
        io::write32(ep + 4, 6 | (4 << 3) | (packet << 16));
        self.cmd(input, 13, self.slot)?;
        self.control(0x01000680, 18, true)?;
        if io::read8(self.dma + 12288) != 18 || io::read8(self.dma + 12289) != 1 {
            return Err(Error::Protocol);
        }
        self.control(0x02000680, 9, true)?;
        let length = io::read16(self.dma + 12290);
        if !(9..=256).contains(&length) {
            return Err(Error::Protocol);
        }
        self.control(0x02000680, length, true)?;
        let b = self.dma + 12288;
        let config = io::read8(b + 5);
        let mut at = 0u64;
        let mut interface = None;
        let mut selected = None;
        while at < length as u64 {
            let len = io::read8(b + at) as u64;
            if len < 2 || at + len > length as u64 {
                return Err(Error::Protocol);
            }
            match io::read8(b + at + 1) {
                4 if len >= 9 => {
                    interface = if io::read8(b + at + 5) == 3
                        && io::read8(b + at + 6) == 1
                        && io::read8(b + at + 7) == 1
                    {
                        Some(io::read8(b + at + 2))
                    } else {
                        None
                    };
                }
                5 if len >= 7 && interface.is_some() => {
                    let address = io::read8(b + at + 2);
                    if address & 0x80 != 0 && io::read8(b + at + 3) & 3 == 3 {
                        selected = Some((
                            interface.unwrap(),
                            address,
                            // USB descriptors are byte packed; endpoint
                            // wMaxPacketSize need not be naturally aligned.
                            u16::from_le_bytes([io::read8(b + at + 4), io::read8(b + at + 5)]),
                            io::read8(b + at + 6),
                        ));
                    }
                }
                _ => {}
            }
            at += len;
        }
        let (interface, endpoint, maxpacket, interval) = selected.ok_or(Error::Unsupported)?;
        if endpoint & 15 == 0 || maxpacket != 8 || interval == 0 {
            return Err(Error::Unsupported);
        }
        self.control((config as u64) << 16 | 0x0900, 0, false)?;
        self.control((interface as u64) << 32 | 0x0b21, 0, false)?;
        self.dci = (endpoint & 15) * 2 + 1;
        if self.dci > 15 {
            return Err(Error::Unsupported);
        }
        unsafe {
            core::ptr::write_bytes(input as *mut u8, 0, 2048);
        }
        io::write32(input + 4, 1 | (1 << self.dci));
        io::write32(
            input + self.ctx,
            (self.speed as u32) << 20 | (self.dci as u32) << 27,
        );
        io::write32(input + self.ctx + 4, (self.port as u32) << 16);
        let ep = input + (self.dci as u64 + 1) * self.ctx;
        let interval = if self.speed <= 2 {
            3 + interval.ilog2()
        } else {
            interval.saturating_sub(1) as u32
        };
        io::write32(ep, interval << 16);
        io::write32(ep + 4, 6 | (7 << 3) | (maxpacket as u32) << 16);
        io::write64(ep + 8, self.keyboard.base | 1);
        io::write32(ep + 16, 8);
        self.cmd(input, 12, self.slot)?;
        Ok(())
    }
    /// Admission precedes ring publication; errors never partially copy output.
    /// The caller retains its existing task and shared I/O shaper.
    pub fn read_key<const N: usize, const R: usize>(
        &mut self,
        registry: &Registry<N, R>,
        shaper: &mut IoShaper,
        context: RequestContext,
        output: &mut [u8; 8],
    ) -> Transfer {
        if let Err(error) = registry.running(self.owner) {
            return Transfer::Denied(error);
        }
        if !self.active || self.dci == 0 {
            return Transfer::Denied(Error::NotRunning);
        }
        let permit = match shaper.admit(context.owner, 8, context.now) {
            IoAdmission::Permit(p) => p,
            IoAdmission::Wait { until } => return Transfer::Wait { until },
            IoAdmission::Denied(_) => return Transfer::Denied(Error::Quota),
        };
        let result = self.key_packet();
        shaper
            .complete(permit, if result.is_ok() { 8 } else { 0 })
            .expect("exclusive supplied shaper");
        match result {
            Ok(packet) => {
                *output = packet;
                Transfer::Complete {
                    bytes: 8,
                    charged: 8,
                }
            }
            Err(error) => {
                self.active = false;
                Transfer::Failed { error, charged: 8 }
            }
        }
    }
    pub fn input_cursor(&self) -> (usize, bool) {
        (self.keyboard.next, self.keyboard.cycle)
    }
    fn key_packet(&mut self) -> Result<[u8; 8], Error> {
        if !self.active || self.dci == 0 {
            return Err(Error::NotRunning);
        }
        let buffer = self.dma + 12800;
        let pointer = self.keyboard.push(buffer, 8, (1 << 10) | (1 << 5) | 4);
        fence(Ordering::SeqCst);
        io::write32(self.doorbell + self.slot as u64 * 4, self.dci as u32);
        let event = self.transfer_event(pointer, self.dci)?;
        if event.status & 0xffffff != 0 {
            return Err(Error::Protocol);
        }
        Ok(core::array::from_fn(|i| io::read8(buffer + i as u64)))
    }
}
impl Control for Xhci {
    fn owner(&self) -> Option<DeviceId> {
        Some(self.owner)
    }
    fn quiesce(&mut self) -> Result<Quiescence, Error> {
        if io::Pci.read32(self.function.address, 0)?
            != self.function.vendor as u32 | (self.function.device as u32) << 16
        {
            return Err(Error::Absent);
        }
        if self.op == 0 {
            super::disable_master(self.function)?;
            return Ok(Quiescence::Complete);
        }
        io::write32(self.op, 0);
        wait(|| io::read32(self.op + 4) & 1 != 0)?;
        io::write32(self.op, 2);
        wait(|| io::read32(self.op) & 2 == 0)?;
        super::disable_master(self.function)?;
        self.active = false;
        Ok(Quiescence::Complete)
    }
}
