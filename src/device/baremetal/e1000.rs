//! Intel 82540EM legacy descriptors. One synchronous TX and eight bounded RX
//! buffers per endpoint; shared physical pages, registry and caller I/O budget.
use super::{firmware, io, iommu::Iommu, Isolation};
use crate::{
    device::{
        self,
        pci::{self, Config, Function},
        Control, DeviceId, Dma, DmaLease, Driver, Error, Quiescence, Registry, RequestContext,
        Resource, ResourceKind, Transfer,
    },
    memory::PhysicalMemory,
    runtime_policy::{Bandwidth, IoAdmission, IoShaper, Scheduler},
};
use core::{
    format_args, matches,
    sync::atomic::{fence, Ordering},
};
const BYTES: usize = 6 * 4096;
const RX: u64 = 4096;
const TX: u64 = 5 * 4096;
const MAX: usize = 1514;
enum Receive {
    Empty,
    Ready(usize),
}
struct Nic {
    f: Function,
    base: u64,
    dma: u64,
    rx: usize,
    tx: usize,
    active: bool,
    mac: [u8; 6],
}
impl Nic {
    fn read(&self, o: u64) -> u32 {
        io::read32(self.base + o)
    }
    fn write(&self, o: u64, v: u32) {
        io::write32(self.base + o, v);
    }
    fn reset(&mut self) -> Result<(), Error> {
        if io::Pci.read32(self.f.address, 0)? != self.f.vendor as u32 | (self.f.device as u32) << 16
        {
            return Err(Error::Absent);
        }
        self.active = false;
        self.write(0xd8, u32::MAX);
        self.write(0x100, 0);
        self.write(0x400, 0);
        self.write(0, self.read(0) | (1 << 26));
        let start = io::now();
        while self.read(0) & (1 << 26) != 0 {
            if io::now().saturating_sub(start) > 5000 {
                return Err(Error::Timeout);
            }
            core::hint::spin_loop();
        }
        self.write(0xd8, u32::MAX);
        self.read(0xc0);
        Ok(())
    }
    fn configure(&mut self) -> Result<(), Error> {
        self.reset()?;
        self.rx = 0;
        self.tx = 0;
        let low = self.read(0x5400).to_le_bytes();
        let high = self.read(0x5404).to_le_bytes();
        self.mac = [low[0], low[1], low[2], low[3], high[0], high[1]];
        if self.mac == [0; 6] || self.mac[0] & 1 != 0 {
            return Err(Error::Protocol);
        }
        unsafe {
            core::ptr::write_bytes(self.dma as *mut u8, 0, BYTES);
        }
        for i in 0..8 {
            io::write64(self.dma + i * 16, self.dma + RX + i * 2048);
        }
        for i in 0..128 {
            self.write(0x5200 + i * 4, 0);
        }
        for (register, value) in [
            (0x2800, self.dma as u32),
            (0x2804, (self.dma >> 32) as u32),
            (0x2808, 128),
            (0x2810, 0),
            (0x2818, 7),
            (0x3800, (self.dma + 256) as u32),
            (0x3804, ((self.dma + 256) >> 32) as u32),
            (0x3808, 128),
            (0x3810, 0),
            (0x3818, 0),
            (0x410, 0x0060200a),
        ] {
            self.write(register, value);
        }
        self.write(0, self.read(0) | (1 << 6));
        fence(Ordering::Release);
        let cmd = io::Pci.read32(self.f.address, 4)? & 0xffff;
        io::Pci.write32(self.f.address, 4, cmd | 6 | (1 << 10))?;
        if io::Pci.read32(self.f.address, 4)? & 6 != 6 {
            return Err(Error::Io);
        }
        self.write(0x400, 2 | 8 | (15 << 4) | (64 << 12));
        self.write(0x100, 2 | (1 << 15) | (1 << 26));
        let start = io::now();
        while self.read(8) & 2 == 0 {
            if io::now().saturating_sub(start) > 5000 {
                return Err(Error::Timeout);
            }
            core::hint::spin_loop();
        }
        self.active = true;
        Ok(())
    }
    fn check(&mut self) -> Result<(), Error> {
        if !self.active {
            return Err(Error::NotRunning);
        }
        if io::Pci.read32(self.f.address, 0)?
            != self.f.vendor as u32 | ((self.f.device as u32) << 16)
        {
            self.active = false;
            return Err(Error::Absent);
        }
        Ok(())
    }
    fn send(&mut self, bytes: &[u8]) -> Result<usize, Error> {
        self.check()?;
        let descriptor = self.dma + 256 + self.tx as u64 * 16;
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), (self.dma + TX) as *mut u8, bytes.len());
        }
        io::write64(descriptor, self.dma + TX);
        io::write64(descriptor + 8, bytes.len() as u64 | (0x0bu64 << 24));
        fence(Ordering::Release);
        self.write(0x3818, ((self.tx + 1) % 8) as u32);
        let start = io::now();
        loop {
            let status = io::read8(descriptor + 12);
            if status & 1 != 0 {
                fence(Ordering::Acquire);
                if status & 14 != 0 {
                    self.active = false;
                    return Err(Error::Io);
                }
                self.tx = (self.tx + 1) % 8;
                return Ok(bytes.len());
            }
            if io::now().saturating_sub(start) > 5000 {
                self.active = false;
                return Err(Error::Timeout);
            }
            core::hint::spin_loop();
        }
    }
    fn ready(&mut self) -> Result<Receive, Error> {
        self.check()?;
        let descriptor = self.dma + self.rx as u64 * 16;
        let status = io::read8(descriptor + 12);
        if status & 1 == 0 {
            return Ok(Receive::Empty);
        }
        fence(Ordering::Acquire);
        let length = io::read16(descriptor + 8) as usize;
        if status & 2 == 0 || io::read8(descriptor + 13) != 0 || !(14..=MAX).contains(&length) {
            self.active = false;
            return Err(Error::Protocol);
        }
        Ok(Receive::Ready(length))
    }
    fn copy(&mut self, output: &mut [u8], length: usize) {
        let address = self.dma + RX + self.rx as u64 * 2048;
        for (i, b) in output[..length].iter_mut().enumerate() {
            *b = io::read8(address + i as u64);
        }
        io::write64(self.dma + self.rx as u64 * 16 + 8, 0);
        fence(Ordering::Release);
        self.write(0x2818, self.rx as u32);
        self.rx = (self.rx + 1) % 8;
    }
}
impl Control for Nic {
    fn quiesce(&mut self) -> Result<Quiescence, Error> {
        self.reset()?;
        super::disable_master(self.f)?;
        Ok(Quiescence::Complete)
    }
}
pub enum Packet {
    Empty,
    Transfer(Transfer),
}
pub struct Fleet {
    registry: Registry,
    dma: Dma,
    ids: [Option<DeviceId>; 2],
    leases: [Option<DmaLease>; 2],
    nics: [Option<Nic>; 2],
    iommu: Option<Iommu>,
}
impl Default for Fleet {
    fn default() -> Self {
        Self::new()
    }
}
impl Fleet {
    pub fn new() -> Self {
        Self {
            registry: Registry::new(),
            dma: Dma::new(12),
            ids: [None; 2],
            leases: [const { None }; 2],
            nics: [const { None }; 2],
            iommu: None,
        }
    }
    pub fn probe<const N: usize>(
        &mut self,
        pool: &mut PhysicalMemory<N>,
        isolation: Isolation,
    ) -> Result<(), Error> {
        if self.ids.iter().any(Option::is_some) {
            return Err(Error::Busy);
        }
        io::calibrate()?;
        let functions = pci::enumerate::<64>(&mut io::Pci)?;
        let mut selected = functions
            .iter()
            .flatten()
            .filter(|f| Driver::E1000.matches(f));
        let selected = [
            *selected.next().ok_or(Error::Absent)?,
            *selected.next().ok_or(Error::Absent)?,
        ];
        for f in selected {
            super::disable_master(f)?;
            pci::mask_message_interrupts(&mut io::Pci, f)?;
        }
        if isolation == Isolation::RequireVtd {
            let dmar = device::firmware::dmar::<8>(firmware::find(b"DMAR")?)?;
            if dmar.reserved_regions != 0 {
                return Err(Error::Unsupported);
            }
            let unit = dmar.unit_for(&mut io::Pci, 0, selected[0].address)?;
            if dmar
                .unit_for(&mut io::Pci, 0, selected[1].address)?
                .register_base
                != unit.register_base
            {
                return Err(Error::Unsupported);
            }
            for f in selected {
                pci::independent_requester(&mut io::Pci, &functions, f.address)?;
            }
            self.iommu = Some(Iommu::allocate(unit.register_base, pool)?);
        }
        for (i, f) in selected.into_iter().enumerate() {
            let id = self.registry.discover(f)?;
            self.ids[i] = Some(id);
            let bar = pci::probe(&mut io::Pci, f)?[0].ok_or(Error::Absent)?;
            if bar.kind == pci::BarKind::Port || bar.bytes < 0x6000 {
                return Err(Error::Unsupported);
            }
            self.registry.bind(
                id,
                Driver::E1000,
                &[Resource {
                    kind: ResourceKind::Mmio,
                    start: bar.base,
                    length: bar.bytes,
                }],
            )?;
            io::map_mmio(bar.base, bar.bytes)?;
            let cmd = io::Pci.read32(f.address, 4)? & 0xffff;
            io::Pci.write32(f.address, 4, (cmd | 2) & !4)?;
            let lease = self
                .dma
                .allocate(&mut self.registry, id, pool, BYTES, u32::MAX as u64)?;
            let address = self.dma.address(&self.registry, id, &lease, 0, BYTES)?;
            self.leases[i] = Some(lease);
            self.nics[i] = Some(Nic {
                f,
                base: bar.base,
                dma: address,
                rx: 0,
                tx: 0,
                active: false,
                mac: [0; 6],
            });
            self.dma
                .publish(&self.registry, id, self.leases[i].as_ref().unwrap())?;
            if let Some(unit) = &mut self.iommu {
                unit.attach(
                    &self.registry,
                    &self.dma,
                    id,
                    &mut self.leases[i],
                    BYTES,
                    pool,
                )?;
            }
        }
        if let Some(unit) = &mut self.iommu {
            unit.enable()?;
        }
        for i in 0..2 {
            self.nics[i].as_mut().unwrap().configure()?;
            self.registry.start(self.ids[i].unwrap())?;
        }
        Ok(())
    }
    pub fn id(&self, i: usize) -> Result<DeviceId, Error> {
        self.ids.get(i).copied().flatten().ok_or(Error::Stale)
    }
    fn index(&self, id: DeviceId) -> Result<usize, Error> {
        self.registry.running(id)?;
        self.ids
            .iter()
            .position(|v| *v == Some(id))
            .ok_or(Error::Stale)
    }
    pub fn mac(&self, id: DeviceId) -> Result<[u8; 6], Error> {
        Ok(self.nics[self.index(id)?].as_ref().ok_or(Error::Stale)?.mac)
    }
    pub fn transmit(
        &mut self,
        id: DeviceId,
        shaper: &mut IoShaper,
        context: RequestContext,
        bytes: &[u8],
    ) -> Transfer {
        let i = match self.index(id) {
            Ok(i) => i,
            Err(e) => return Transfer::Denied(e),
        };
        if !(60..=MAX).contains(&bytes.len()) {
            return Transfer::Denied(Error::Invalid);
        }
        let permit = match shaper.admit(context.owner, bytes.len() as u64, context.now) {
            IoAdmission::Permit(p) => p,
            IoAdmission::Wait { until } => return Transfer::Wait { until },
            IoAdmission::Denied(_) => return Transfer::Denied(Error::Quota),
        };
        let charged = permit.bytes();
        let result = self.nics[i].as_mut().unwrap().send(bytes);
        let actual = result.as_ref().copied().unwrap_or(0);
        shaper
            .complete(permit, actual as u64)
            .expect("owned I/O permit");
        match result {
            Ok(bytes) => Transfer::Complete { bytes, charged },
            Err(error) => Transfer::Failed { error, charged },
        }
    }
    pub fn receive(
        &mut self,
        id: DeviceId,
        shaper: &mut IoShaper,
        context: RequestContext,
        output: &mut [u8],
    ) -> Result<Packet, Error> {
        let i = self.index(id)?;
        let nic = self.nics[i].as_mut().unwrap();
        let length = match nic.ready()? {
            Receive::Empty => return Ok(Packet::Empty),
            Receive::Ready(n) => n,
        };
        if output.len() < length {
            return Ok(Packet::Transfer(Transfer::Denied(Error::Capacity)));
        }
        let permit = match shaper.admit(context.owner, length as u64, context.now) {
            IoAdmission::Permit(p) => p,
            IoAdmission::Wait { until } => return Ok(Packet::Transfer(Transfer::Wait { until })),
            IoAdmission::Denied(_) => return Ok(Packet::Transfer(Transfer::Denied(Error::Quota))),
        };
        nic.copy(output, length);
        let charged = permit.bytes();
        shaper
            .complete(permit, length as u64)
            .expect("owned RX permit");
        Ok(Packet::Transfer(Transfer::Complete {
            bytes: length,
            charged,
        }))
    }
    pub fn shutdown<const N: usize>(&mut self, pool: &mut PhysicalMemory<N>) -> Result<(), Error> {
        for i in 0..2 {
            if let Some(id) = self.ids[i] {
                if let Some(nic) = &mut self.nics[i] {
                    self.registry.stop(id, nic)?;
                } else {
                    self.registry
                        .stop(id, &mut super::Idle(self.registry.info(id)?.function))?;
                }
            }
        }
        for i in 0..2 {
            if let Some(id) = self.ids[i] {
                if let Some(unit) = &mut self.iommu {
                    if unit.owns(id) {
                        self.leases[i] = Some(unit.detach(&self.registry, id)?);
                    }
                }
                if let Some(lease) = self.leases[i].take() {
                    if let Err((error, lease)) = self.dma.release(&mut self.registry, pool, lease) {
                        self.leases[i] = Some(lease);
                        return Err(error);
                    }
                }
            }
        }
        if let Some(unit) = &mut self.iommu {
            unit.disable()?;
            unit.release(pool)?;
        }
        self.iommu = None;
        for i in 0..2 {
            if let Some(id) = self.ids[i] {
                self.registry.remove(id)?;
                self.ids[i] = None;
                self.nics[i] = None;
            }
        }
        Ok(())
    }
}
pub fn run(pool: &mut PhysicalMemory<32768>) -> ! {
    let before = pool.stats();
    let mut fleet = Fleet::new();
    fleet.probe(pool, Isolation::RequireVtd).unwrap();
    let ids = [fleet.id(0).unwrap(), fleet.id(1).unwrap()];
    assert_ne!(fleet.mac(ids[0]).unwrap(), fleet.mac(ids[1]).unwrap());
    for id in ids {
        assert!(fleet.iommu.as_ref().unwrap().translates(id));
    }
    let mut scheduler = Scheduler::new();
    let owner = scheduler.spawn(1, None, None).unwrap();
    let budget = Bandwidth {
        bytes: 65536,
        period: 1000,
        burst: 65536,
    };
    let mut shaper = IoShaper::new(budget).unwrap();
    shaper.register(owner, budget).unwrap();
    let context = RequestContext { owner, now: 0 };
    let mut total = 0;
    for sequence in 0..20 {
        for direction in 0..2 {
            let length = match sequence % 3 {
                0 => 60,
                1 => 128,
                _ => MAX,
            };
            let mut frame = [0; MAX];
            frame[..6].copy_from_slice(&fleet.mac(ids[1 - direction]).unwrap());
            frame[6..12].copy_from_slice(&fleet.mac(ids[direction]).unwrap());
            frame[12..14].copy_from_slice(&[0x88, 0xb5]);
            for b in &mut frame[14..length] {
                *b = (sequence * 2 + direction) as u8;
            }
            assert_eq!(
                fleet.transmit(ids[direction], &mut shaper, context, &frame[..length]),
                Transfer::Complete {
                    bytes: length,
                    charged: length as u64
                }
            );
            let start = io::now();
            let mut output = [0xa5; MAX];
            if sequence == 0 && direction == 0 {
                while matches!(
                    fleet.nics[1].as_mut().unwrap().ready().unwrap(),
                    Receive::Empty
                ) {
                    assert!(io::now().saturating_sub(start) < 5000);
                }
                let charged = shaper.totals();
                assert!(matches!(
                    fleet
                        .receive(ids[1], &mut shaper, context, &mut output[..length - 1])
                        .unwrap(),
                    Packet::Transfer(Transfer::Denied(Error::Capacity))
                ));
                assert_eq!(output, [0xa5; MAX]);
                assert_eq!(shaper.totals(), charged);
                assert!(matches!(
                    fleet.nics[1].as_mut().unwrap().ready().unwrap(),
                    Receive::Ready(60)
                ));
                crate::machine::print(format_args!(
                    "PASS e1000_short_rx_copy_retains_dma_credit_no_partial_output\n"
                ));
            }
            loop {
                match fleet
                    .receive(ids[1 - direction], &mut shaper, context, &mut output)
                    .unwrap()
                {
                    Packet::Empty => assert!(
                        io::now().saturating_sub(start) < 5000,
                        "E1000 real RX deadline"
                    ),
                    Packet::Transfer(Transfer::Complete { bytes, .. }) => {
                        assert_eq!(bytes, length);
                        assert_eq!(output[..length], frame[..length]);
                        break;
                    }
                    _ => panic!("receive denied"),
                }
            }
            total += length as u64 * 2;
        }
    }
    assert_eq!(shaper.totals(), (total, total));
    assert!(!fleet.iommu.as_ref().unwrap().fault_pending());
    crate::machine::print(format_args!(
        "PASS e1000_two_real_nics_bidirectional_40_frames_ring_wrap_vtd\n"
    ));
    let rest = match shaper.admit(owner, 65536 - total, 0) {
        IoAdmission::Permit(p) => p,
        _ => panic!("remaining shared budget"),
    };
    shaper.complete(rest, 0).unwrap();
    let tail = fleet.nics[0].as_ref().unwrap().read(0x3818);
    assert!(matches!(
        fleet.transmit(ids[0], &mut shaper, context, &[0; 60]),
        Transfer::Wait { .. }
    ));
    assert_eq!(fleet.nics[0].as_ref().unwrap().read(0x3818), tail);
    assert!(matches!(
        fleet.nics[1].as_mut().unwrap().ready().unwrap(),
        Receive::Empty
    ));
    crate::machine::print(format_args!(
        "PASS e1000_shared_io_budget_blocks_before_descriptor_publish\n"
    ));
    fleet.shutdown(pool).unwrap();
    assert_eq!(pool.stats(), before);
    assert_eq!(
        fleet.transmit(ids[0], &mut shaper, context, &[0; 60]),
        Transfer::Denied(Error::Stale)
    );
    fleet.probe(pool, Isolation::RequireVtd).unwrap();
    assert_ne!(fleet.id(0).unwrap(), ids[0]);
    fleet.shutdown(pool).unwrap();
    assert_eq!(pool.stats(), before);
    crate::machine::print(format_args!(
        "PASS e1000_reset_reprobe_old_id_rejected_all_pages_reclaimed\n"
    ));
    crate::machine::exit(true)
}
