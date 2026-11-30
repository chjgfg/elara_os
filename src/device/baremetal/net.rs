//! Modern PCI VirtIO net. No host networking API: these MMIO/DMA operations run
//! only in the independent guest kernel. One owned buffer per RX/TX queue.
use super::{io, irq};
use crate::{
    device::{
        net::{self, Direction, Expiry, InterruptEpoch, Ring, RingState, Ticket},
        pci::{self, BarKind, Config, Function, VirtioCaps},
        CompletionMode, Control, DeviceId, Dma, DmaLease, Driver, Error, Quiescence, Registry,
        Resource, ResourceKind,
    },
    memory::PhysicalMemory,
};
use core::sync::atomic::{fence, Ordering};

const DMA_BYTES: usize = 3 * 4096;
const RX_BUFFER: u64 = 4096;
const TX_BUFFER: u64 = 8192;
type Devices = Registry<4, 16>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transmit {
    Accepted,
    Backpressured,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransmitState {
    Idle,
    InFlight,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Receive {
    Empty,
    Frame(usize),
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub transmitted: u64,
    pub completed: u64,
    pub received: u64,
}
struct Nic {
    function: Function,
    caps: VirtioCaps,
    address: u64,
    owner: DeviceId,
    rx: Ring,
    tx: Ring,
    receive: Option<Ticket>,
    transmit: Option<Ticket>,
    rx_avail: u16,
    tx_avail: u16,
    notify: [u64; 2],
    mac: [u8; 6],
    mtu: usize,
    status_feature: bool,
    mtu_feature: bool,
    active: bool,
    stats: Stats,
    mode: CompletionMode,
    source: usize,
    rx_epoch: InterruptEpoch,
    tx_epoch: InterruptEpoch,
}
impl Nic {
    fn new(
        function: Function,
        caps: VirtioCaps,
        address: u64,
        owner: DeviceId,
        source: usize,
        mode: CompletionMode,
    ) -> Self {
        Self {
            function,
            caps,
            address,
            owner,
            rx: Ring::new(owner, Direction::Receive),
            tx: Ring::new(owner, Direction::Transmit),
            receive: None,
            transmit: None,
            rx_avail: 0,
            tx_avail: 0,
            notify: [0; 2],
            mac: [0; 6],
            mtu: 1500,
            status_feature: false,
            mtu_feature: false,
            active: false,
            stats: Stats::default(),
            mode,
            source,
            rx_epoch: InterruptEpoch::new(0).expect("zero epoch"),
            tx_epoch: InterruptEpoch::new(0).expect("zero epoch"),
        }
    }
    fn reset_device(&self) -> Result<(), Error> {
        let c = self.caps.common.address;
        io::write8(c + 20, 0);
        let start = io::now();
        while io::read8(c + 20) != 0 {
            if io::now().saturating_sub(start) >= 5000 {
                return Err(Error::Timeout);
            }
            core::hint::spin_loop();
        }
        Ok(())
    }
    fn configuration(&self) -> Result<([u8; 6], usize, bool), Error> {
        let c = self.caps.common.address;
        for _ in 0..16 {
            let generation = io::read8(c + 21);
            let mut mac = [0; 6];
            for (i, b) in mac.iter_mut().enumerate() {
                *b = io::read8(self.caps.device.address + i as u64);
            }
            let up = !self.status_feature || io::read16(self.caps.device.address + 6) & 1 != 0;
            let mtu = if self.mtu_feature {
                io::read16(self.caps.device.address + 10) as usize
            } else {
                1500
            };
            fence(Ordering::Acquire);
            if generation == io::read8(c + 21) {
                if mac == [0; 6] || mac[0] & 1 != 0 || mtu < 68 {
                    return Err(Error::Protocol);
                }
                return Ok((mac, mtu.min(1500), up));
            }
        }
        Err(Error::Busy)
    }
    fn configure(&mut self) -> Result<(), Error> {
        self.reset_device()?;
        let c = self.caps.common.address;
        io::write8(c + 20, 1);
        io::write8(c + 20, 3);
        io::write32(c, 1);
        let high = io::read32(c + 4);
        io::write32(c, 0);
        let low = io::read32(c + 4);
        if high & 1 == 0 || low & ((1 << 5) | (1 << 15)) != ((1 << 5) | (1 << 15)) {
            return Err(Error::Unsupported);
        }
        self.status_feature = low & (1 << 16) != 0;
        self.mtu_feature = low & (1 << 3) != 0;
        if self.mtu_feature && self.caps.device.length < 12 {
            return Err(Error::Protocol);
        }
        // Negotiate mergeable RX so num_buffers has the same required meaning
        // on QEMU and the device. One MTU-sized buffer always fits one frame;
        // multiple-buffer/jumbo frames fail closed rather than being truncated.
        // No checksum/GSO, control queue, packed ring or event_idx.
        io::write32(c + 8, 0);
        io::write32(c + 12, low & ((1 << 5) | (1 << 15) | (1 << 16) | (1 << 3)));
        io::write32(c + 8, 1);
        io::write32(c + 12, 1);
        io::write8(c + 20, 11);
        if io::read8(c + 20) != 11 || io::read16(c + 18) < 2 {
            return Err(Error::Unsupported);
        }
        io::write16(c + 16, 0xffff);
        // SAFETY: three exclusively owned, pinned, identity-mapped pool pages.
        // The lease was published before any queue address became visible.
        unsafe {
            core::ptr::write_bytes(self.address as *mut u8, 0, DMA_BYTES);
        }
        for q in 0..2u16 {
            io::write16(c + 22, q);
            if io::read16(c + 24) < 8 || io::read16(c + 28) != 0 {
                return Err(Error::Unsupported);
            }
            io::write16(c + 24, 8);
            io::write16(c + 26, 0xffff);
            let offset = io::read16(c + 30) as u64 * self.caps.notify_multiplier as u64;
            if offset
                .checked_add(2)
                .is_none_or(|v| v > self.caps.notify.length as u64)
            {
                return Err(Error::Invalid);
            }
            self.notify[q as usize] = self.caps.notify.address + offset;
            if !self.notify[q as usize].is_multiple_of(2) {
                return Err(Error::Invalid);
            }
            let base = self.address + q as u64 * 512;
            io::write16(base + 128, u16::from(self.mode == CompletionMode::Polled));
            for (offset, value) in [(32, base), (40, base + 128), (48, base + 256)] {
                io::write32(c + offset, value as u32);
                io::write32(c + offset + 4, (value >> 32) as u32);
            }
            io::write16(c + 28, 1);
        }
        let (mac, mtu, _) = self.configuration()?;
        self.mac = mac;
        self.mtu = mtu;
        let command = io::Pci.read32(self.function.address, 4)? & 0xffff;
        io::Pci.write32(self.function.address, 4, command | 6 | (1 << 10))?;
        if io::Pci.read32(self.function.address, 4)? & 6 != 6 {
            return Err(Error::Io);
        }
        io::write8(c + 20, 15);
        if io::read8(c + 20) != 15 {
            return Err(Error::Protocol);
        }
        self.active = self.mode == CompletionMode::Polled;
        Ok(())
    }
    fn check(&self, registry: &Devices) -> Result<bool, Error> {
        registry.running(self.owner)?;
        if !self.active || io::read8(self.caps.common.address + 20) != 15 {
            return Err(Error::NotRunning);
        }
        let (mac, mtu, up) = self.configuration()?;
        if mac != self.mac || mtu != self.mtu {
            return Err(Error::Protocol);
        }
        Ok(up)
    }
    fn publish(&mut self, q: u16, bytes: usize, notify: bool) {
        let base = self.address + q as u64 * 512;
        let buffer = self.address + if q == 0 { RX_BUFFER } else { TX_BUFFER };
        io::write64(base, buffer);
        io::write32(base + 8, bytes as u32);
        io::write16(base + 12, if q == 0 { 2 } else { 0 });
        io::write16(base + 14, 0);
        let avail = if q == 0 {
            &mut self.rx_avail
        } else {
            &mut self.tx_avail
        };
        io::write16(base + 132 + (*avail as u64 % 8) * 2, 0);
        fence(Ordering::SeqCst);
        *avail = avail.wrapping_add(1);
        io::write16(base + 130, *avail);
        fence(Ordering::SeqCst);
        if notify {
            io::write16(self.notify[q as usize], q);
        }
    }
    fn post_rx(&mut self, registry: &Devices) -> Result<(), Error> {
        if self.mode == CompletionMode::Interrupt {
            self.rx_epoch = InterruptEpoch::new(irq::source_count(self.source)?)?;
        }
        let t = self.rx.post(registry, net::BUFFER_BYTES, io::now(), 5000)?;
        self.receive = Some(t);
        self.publish(0, net::BUFFER_BYTES, true);
        Ok(())
    }
    fn poll_tx(&mut self) -> Result<(), Error> {
        let Some(t) = self.transmit.as_ref() else {
            return Ok(());
        };
        let ready = self.mode == CompletionMode::Polled
            || self.tx_epoch.observe(irq::source_count(self.source)?)?;
        let used = if ready {
            io::read16(self.address + 512 + 258)
        } else {
            self.tx.used_index()
        };
        if used != self.tx.used_index() {
            fence(Ordering::Acquire);
            let at = self.address + 512 + 260 + (self.tx.used_index() as u64 % 8) * 8;
            self.tx
                .complete(t, used, io::read32(at), io::read32(at + 4))
                .inspect_err(|_| {
                    crate::machine::print(core::format_args!(
                        "NIC_BAD_TX used={used} head={} length={}\n",
                        io::read32(at),
                        io::read32(at + 4)
                    ))
                })?;
            self.tx.consume(t)?;
            self.transmit = None;
            self.stats.completed = self.stats.completed.saturating_add(1);
        } else if self.tx.expire(t, io::now())? == Expiry::ResetRequired {
            return Err(Error::Timeout);
        }
        Ok(())
    }
    fn send(&mut self, registry: &Devices, bytes: &[u8]) -> Result<Transmit, Error> {
        if !self.check(registry)? {
            return Err(Error::NotRunning);
        }
        self.poll_tx()?;
        if self.transmit.is_some() {
            return Ok(Transmit::Backpressured);
        }
        let descriptor_bytes = net::transmit_bytes(bytes.len(), self.mtu)?;
        if self.mode == CompletionMode::Interrupt {
            self.tx_epoch = InterruptEpoch::new(irq::source_count(self.source)?)?;
        }
        let t = self.tx.post(registry, descriptor_bytes, io::now(), 5000)?;
        for i in 0..net::HEADER_BYTES {
            io::write8(self.address + TX_BUFFER + i as u64, 0);
        }
        for (i, &b) in bytes.iter().enumerate() {
            io::write8(
                self.address + TX_BUFFER + net::HEADER_BYTES as u64 + i as u64,
                b,
            );
        }
        self.transmit = Some(t);
        self.publish(1, descriptor_bytes, true);
        self.stats.transmitted = self.stats.transmitted.saturating_add(1);
        Ok(Transmit::Accepted)
    }
    fn peek(&mut self, registry: &Devices, output: &mut [u8]) -> Result<Receive, Error> {
        self.check(registry)?;
        self.poll_tx()?;
        let t = self.receive.as_ref().ok_or(Error::NotRunning)?;
        if self.rx.state() == RingState::Published {
            if self.mode == CompletionMode::Interrupt
                && !self.rx_epoch.observe(irq::source_count(self.source)?)?
            {
                return Ok(Receive::Empty);
            }
            let used = io::read16(self.address + 258);
            if used == self.rx.used_index() {
                return Ok(Receive::Empty);
            }
            fence(Ordering::Acquire);
            let at = self.address + 260 + (self.rx.used_index() as u64 % 8) * 8;
            self.rx
                .complete(t, used, io::read32(at), io::read32(at + 4))
                .inspect_err(|_| {
                    crate::machine::print(core::format_args!(
                        "NIC_BAD_RX used={used} head={} length={}\n",
                        io::read32(at),
                        io::read32(at + 4)
                    ))
                })?;
            let mut header = [0; net::HEADER_BYTES];
            for (i, b) in header.iter_mut().enumerate() {
                *b = io::read8(self.address + RX_BUFFER + i as u64);
            }
            if let Err(error) = net::receive_header(&header) {
                crate::machine::print(core::format_args!("NIC_BAD_HEADER {header:?}\n"));
                self.rx.cancel(t)?;
                return Err(error);
            }
        }
        let RingState::Completed(bytes) = self.rx.state() else {
            return Err(Error::NotRunning);
        };
        if output.len() < bytes {
            return Err(Error::Capacity);
        }
        for (i, b) in output[..bytes].iter_mut().enumerate() {
            *b = io::read8(self.address + RX_BUFFER + net::HEADER_BYTES as u64 + i as u64);
        }
        Ok(Receive::Frame(bytes))
    }
    fn consume(&mut self, registry: &Devices) -> Result<(), Error> {
        self.check(registry)?;
        self.rx
            .consume(self.receive.as_ref().ok_or(Error::NotRunning)?)?;
        self.receive = None;
        self.stats.received = self.stats.received.saturating_add(1);
        self.post_rx(registry)
    }
}
fn disable_master(f: Function) -> Result<(), Error> {
    let command = io::Pci.read32(f.address, 4)? & 0xffff;
    io::Pci.write32(f.address, 4, (command & !4) | (1 << 10))?;
    if io::Pci.read32(f.address, 4)? & 4 != 0 {
        crate::machine::print(core::format_args!("NIC_BUSMASTER_STILL_ENABLED\n"));
        return Err(Error::Io);
    }
    fence(Ordering::SeqCst);
    Ok(())
}
impl Control for Nic {
    fn quiesce(&mut self) -> Result<Quiescence, Error> {
        self.reset_device()?;
        disable_master(self.function)?;
        self.active = false;
        Ok(Quiescence::Complete)
    }
}
struct Idle(Function);
impl Control for Idle {
    fn quiesce(&mut self) -> Result<Quiescence, Error> {
        // No queue addresses were published when there is no Nic owner.
        disable_master(self.0)?;
        Ok(Quiescence::Complete)
    }
}
pub struct Stack {
    pub registry: Devices,
    pub dma: Dma<4>,
    ids: [Option<DeviceId>; 2],
    leases: [Option<DmaLease>; 2],
    devices: [Option<Nic>; 2],
    mode: CompletionMode,
}
impl Default for Stack {
    fn default() -> Self {
        Self::new()
    }
}
impl Stack {
    pub fn new() -> Self {
        Self {
            registry: Registry::new(),
            dma: Dma::new(6),
            ids: [None; 2],
            leases: [None, None],
            devices: [None, None],
            mode: CompletionMode::Polled,
        }
    }
    pub fn id(&self, index: usize) -> Result<DeviceId, Error> {
        self.ids.get(index).copied().flatten().ok_or(Error::Absent)
    }
    fn nic(&self, index: usize) -> Result<&Nic, Error> {
        let id = self.id(index)?;
        self.registry.running(id)?;
        self.devices
            .get(index)
            .and_then(Option::as_ref)
            .ok_or(Error::Absent)
    }
    pub fn mac(&self, index: usize) -> Result<[u8; 6], Error> {
        Ok(self.nic(index)?.mac)
    }
    pub fn mtu(&self, index: usize) -> Result<usize, Error> {
        Ok(self.nic(index)?.mtu)
    }
    pub fn link(&self, index: usize) -> Result<bool, Error> {
        self.nic(index)?.check(&self.registry)
    }
    pub fn stats(&self, index: usize) -> Result<Stats, Error> {
        Ok(self.nic(index)?.stats)
    }
    pub fn description(&self, index: usize) -> Result<(Function, VirtioCaps), Error> {
        let nic = self.nic(index)?;
        Ok((nic.function, nic.caps))
    }
    pub fn completion_mode(&self) -> CompletionMode {
        self.mode
    }
    pub fn interrupt_count(&self, index: usize) -> Result<u64, Error> {
        self.nic(index)?;
        if self.mode != CompletionMode::Interrupt {
            return Err(Error::Unsupported);
        }
        irq::source_count(index)
    }
    /// Explicit standalone guest fault injection, never used by normal I/O.
    /// A withheld TX notification forces deadline expiry; a synthetic used
    /// element exercises the same hostile-device completion gate as real DMA.
    pub fn fault_probe(&mut self, index: usize, malformed: bool) -> Result<(), Error> {
        self.registry.running(self.id(index)?)?;
        if malformed && self.mode == CompletionMode::Interrupt {
            let baseline = irq::source_count(index)?;
            let peer = if index == 0 { 1 } else { 0 };
            let mut frame = [0; 60];
            frame[..6].copy_from_slice(&self.mac(index)?);
            frame[6..12].copy_from_slice(&self.mac(peer)?);
            frame[12..14].copy_from_slice(&[0x88, 0xb5]);
            if self.transmit(peer, &frame)? != Transmit::Accepted {
                return Err(Error::Busy);
            }
            let start = io::now();
            while irq::source_count(index)? == baseline {
                if io::now().saturating_sub(start) >= 5000 {
                    return Err(Error::Timeout);
                }
                core::hint::spin_loop();
            }
            crate::machine::print(core::format_args!("NIC_FAULT_USED_AFTER_REAL_IRQ\n"));
        }
        let nic = self.devices[index].as_mut().ok_or(Error::Absent)?;
        let result = if malformed {
            io::write32(nic.address + 260, u32::MAX);
            io::write32(nic.address + 264, net::BUFFER_BYTES as u32);
            fence(Ordering::SeqCst);
            io::write16(nic.address + 258, 1);
            match nic.peek(&self.registry, &mut [0; net::FRAME_BYTES]) {
                Err(Error::Protocol) => Ok(()),
                _ => Err(Error::Protocol),
            }
        } else {
            let t = nic.tx.post(&self.registry, 72, io::now(), 5)?;
            nic.transmit = Some(t);
            for i in 0..72 {
                io::write8(nic.address + TX_BUFFER + i, 0);
            }
            nic.publish(1, 72, false);
            loop {
                match nic.poll_tx() {
                    Err(Error::Timeout) => break Ok(()),
                    Err(e) => break Err(e),
                    Ok(()) => {}
                }
                if nic.transmit.is_none() {
                    break Err(Error::Protocol);
                }
                core::hint::spin_loop();
            }
        };
        nic.active = false;
        result
    }
    pub fn probe<const N: usize>(&mut self, pool: &mut PhysicalMemory<N>) -> Result<usize, Error> {
        self.probe_mode(pool, CompletionMode::Polled)
    }
    pub fn probe_mode<const N: usize>(
        &mut self,
        pool: &mut PhysicalMemory<N>,
        mode: CompletionMode,
    ) -> Result<usize, Error> {
        if self.ids.iter().any(Option::is_some) {
            return Err(Error::Busy);
        }
        self.mode = mode;
        io::calibrate()?;
        let functions = pci::enumerate::<32>(&mut io::Pci)?;
        let count = functions
            .iter()
            .flatten()
            .filter(|f| Driver::VirtioNet.matches(f))
            .count();
        if count == 0 {
            return Err(Error::Absent);
        }
        if count > 2 {
            return Err(Error::Capacity);
        }
        for (index, f) in functions
            .into_iter()
            .flatten()
            .filter(|f| Driver::VirtioNet.matches(f))
            .enumerate()
        {
            let id = self.registry.discover(f)?;
            self.ids[index] = Some(id);
            let command = io::Pci.read32(f.address, 4)? & 0xffff;
            io::Pci.write32(f.address, 4, (command & !7) | (1 << 10))?;
            if io::Pci.read32(f.address, 4)? & 7 != 0 {
                return Err(Error::Io);
            }
            pci::mask_message_interrupts(&mut io::Pci, f)?;
            let bars = pci::probe(&mut io::Pci, f)?;
            let caps = pci::virtio_caps(&mut io::Pci, f, &bars)?;
            let mut resources = [Resource {
                kind: ResourceKind::Mmio,
                start: 0,
                length: 1,
            }; 6];
            let mut n = 0;
            for bar in bars.iter().flatten() {
                if bar.kind != BarKind::Port {
                    resources[n] = Resource {
                        kind: ResourceKind::Mmio,
                        start: bar.base,
                        length: bar.bytes,
                    };
                    n += 1;
                }
            }
            self.registry.bind(id, Driver::VirtioNet, &resources[..n])?;
            for bar in bars.iter().flatten() {
                if bar.kind != BarKind::Port {
                    self.registry
                        .authorize(id, ResourceKind::Mmio, bar.base, bar.bytes)?;
                    io::map_mmio(bar.base, bar.bytes)?;
                }
            }
            io::Pci.write32(f.address, 4, (command | 2) & !4 | (1 << 10))?;
            let lease =
                self.dma
                    .allocate(&mut self.registry, id, pool, DMA_BYTES, u32::MAX as u64)?;
            let address = self.dma.address(&self.registry, id, &lease, 0, DMA_BYTES)?;
            self.leases[index] = Some(lease);
            self.devices[index] = Some(Nic::new(f, caps, address, id, index, mode));
            self.dma.publish(
                &self.registry,
                id,
                self.leases[index].as_ref().expect("owned lease"),
            )?;
            self.devices[index]
                .as_mut()
                .expect("owned NIC")
                .configure()?;
            self.registry.start(id)?;
            if mode == CompletionMode::Polled {
                self.devices[index]
                    .as_mut()
                    .expect("owned NIC")
                    .post_rx(&self.registry)?;
            }
        }
        if mode == CompletionMode::Interrupt {
            let mut sources = [(0, 0); 2];
            for (index, source) in sources[..count].iter_mut().enumerate() {
                let nic = self.devices[index].as_ref().expect("owned NIC");
                *source = (nic.function.irq, nic.caps.isr.address);
            }
            irq::initialize_many(&sources[..count])?;
            for nic in self.devices.iter_mut().flatten() {
                let epoch = irq::source_count(nic.source)?;
                nic.rx_epoch = InterruptEpoch::new(epoch)?;
                nic.tx_epoch = InterruptEpoch::new(epoch)?;
                let command = io::Pci.read32(nic.function.address, 4)? & 0xffff;
                io::Pci.write32(nic.function.address, 4, command & !(1 << 10))?;
                if io::Pci.read32(nic.function.address, 4)? & (1 << 10) != 0 {
                    return Err(Error::Io);
                }
                // No RX descriptor is published until its ISR is registered;
                // clearing firmware status cannot erase a real completion.
                nic.active = true;
                nic.post_rx(&self.registry)?;
            }
        }
        Ok(count)
    }
    pub fn transmit(&mut self, index: usize, bytes: &[u8]) -> Result<Transmit, Error> {
        self.registry.running(self.id(index)?)?;
        let nic = self.devices[index].as_mut().ok_or(Error::Absent)?;
        let result = nic.send(&self.registry, bytes);
        if core::matches!(result, Err(Error::Protocol | Error::Timeout)) {
            nic.active = false;
        }
        result
    }
    pub fn transmit_state(&mut self, index: usize) -> Result<TransmitState, Error> {
        self.registry.running(self.id(index)?)?;
        let nic = self.devices[index].as_mut().ok_or(Error::Absent)?;
        nic.check(&self.registry)?;
        if let Err(error) = nic.poll_tx() {
            nic.active = false;
            return Err(error);
        }
        Ok(if nic.transmit.is_some() {
            TransmitState::InFlight
        } else {
            TransmitState::Idle
        })
    }
    pub fn receive(&mut self, index: usize, output: &mut [u8]) -> Result<Receive, Error> {
        self.registry.running(self.id(index)?)?;
        let nic = self.devices[index].as_mut().ok_or(Error::Absent)?;
        let result = nic.peek(&self.registry, output);
        if core::matches!(result, Err(Error::Protocol | Error::Timeout)) {
            nic.active = false;
        }
        result
    }
    pub fn consume_receive(&mut self, index: usize) -> Result<(), Error> {
        self.registry.running(self.id(index)?)?;
        self.devices[index]
            .as_mut()
            .ok_or(Error::Absent)?
            .consume(&self.registry)
    }
    pub fn cancel_transmit(&mut self, index: usize) -> Result<(), Error> {
        self.registry.running(self.id(index)?)?;
        let nic = self.devices[index].as_mut().ok_or(Error::Absent)?;
        nic.tx.cancel(nic.transmit.as_ref().ok_or(Error::Absent)?)?;
        nic.active = false;
        Ok(())
    }
    pub fn shutdown<const N: usize>(&mut self, pool: &mut PhysicalMemory<N>) -> Result<(), Error> {
        if self.mode == CompletionMode::Interrupt {
            irq::mask();
        }
        for nic in self.devices.iter_mut().flatten() {
            nic.active = false;
        }
        for index in 0..2 {
            let Some(id) = self.ids[index] else { continue };
            let result = if let Some(nic) = self.devices[index].as_mut() {
                self.registry.stop(id, nic)?
            } else {
                self.registry
                    .stop(id, &mut Idle(self.registry.info(id)?.function))?
            };
            if result != Quiescence::Complete {
                return Err(Error::Busy);
            }
            if let Some(nic) = self.devices[index].as_mut() {
                nic.rx.reset(&self.registry)?;
                nic.tx.reset(&self.registry)?;
            }
            if let Some(lease) = self.leases[index].take() {
                if let Err((error, lease)) = self.dma.release(&mut self.registry, pool, lease) {
                    self.leases[index] = Some(lease);
                    return Err(error);
                }
            }
            self.registry.remove(id)?;
            self.devices[index] = None;
            self.ids[index] = None;
        }
        Ok(())
    }
}
