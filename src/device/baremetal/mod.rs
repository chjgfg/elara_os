//! Trusted, serialized x86-64 device boundary. Init runs on BSP before AP start.
pub mod io;
pub mod entropy;
pub mod irq;
pub mod net;
pub mod firmware;
pub mod fleet;
pub mod platform;
pub mod iommu;
pub mod edu;
pub mod ahci;
pub mod nvme;
pub mod xhci;
pub mod display;
pub mod peripherals;
pub mod lifecycle;
pub mod i2c;
pub mod suspend;
pub mod e1000;
mod virtio;
use crate::{
    device::{
        pci::{self, BarKind, Config, Function},
        BlockBackend, CompletionMode, Control, DeviceId, Dma, DmaLease, Driver, Error, Operation,
        Quiescence, Registry, Resource, ResourceKind,
    },
    memory::{BackendError, PhysicalMemory, SectorDevice},
};
use core::{
    cell::UnsafeCell,
    matches,
    sync::atomic::{AtomicBool, Ordering},
};
pub use virtio::{AsyncPoll, Submission};
#[derive(Clone, Copy)]
pub enum Selection {
    Ata,
    VirtioBlock(CompletionMode),
    VirtioBlockMsix,
    Ahci,
    Nvme,
}
/// No automatic fallback from a requested hardware DMA protection level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Isolation {
    ExplicitUnisolated,
    RequireVtd,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    NoDma,
    ExplicitUnisolated,
    Vtd,
}
struct Ata {
    disk: crate::disk::Ata,
    function: Function,
    active: bool,
}
impl Control for Ata {
    fn quiesce(&mut self) -> Result<Quiescence, Error> {
        io::out8(0x3f6, 6);
        let began = io::now();
        while io::now().saturating_sub(began) < 1 {
            core::hint::spin_loop();
        }
        io::out8(0x3f6, 2);
        let began = io::now();
        loop {
            let status = io::in8(0x1f7);
            if status & 0x80 == 0 {
                break;
            }
            if io::now().saturating_sub(began) >= 5000 {
                return Err(Error::Timeout);
            }
        }
        disable_master(self.function)?;
        self.active = false;
        Ok(Quiescence::Complete)
    }
}
impl BlockBackend for Ata {
    fn sectors(&self) -> u64 {
        self.disk.sectors()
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
        if !self.active {
            return Err(Error::NotRunning);
        }
        let result = match op {
            Operation::Read => self.disk.read_sector(sector, data),
            Operation::Write => self.disk.write_sector(sector, data),
            Operation::Flush => self.disk.flush(),
        };
        result.map_err(|_| Error::Io)?;
        Ok(if op == Operation::Flush { 0 } else { 512 })
    }
}
// Bootstrap has no allocator: inline variants retain exclusive device ownership.
#[allow(clippy::large_enum_variant)]
pub enum Backend {
    Ata(AtaBackend),
    Virtio(VirtioBackend),
    Ahci(ahci::Ahci),
    Nvme(nvme::Nvme),
}
// Wrapper visibility keeps backend implementation details inside this boundary.
pub struct AtaBackend(Ata);
pub struct VirtioBackend(virtio::Virtio);
impl Control for Backend {
    fn quiesce(&mut self) -> Result<Quiescence, Error> {
        match self {
            Self::Ata(d) => d.0.quiesce(),
            Self::Virtio(d) => d.0.quiesce(),
            Self::Ahci(d) => d.quiesce(),
            Self::Nvme(d) => d.quiesce(),
        }
    }
}
impl BlockBackend for Backend {
    fn sectors(&self) -> u64 {
        match self {
            Self::Ata(d) => d.0.sectors(),
            Self::Virtio(d) => d.0.sectors(),
            Self::Ahci(d) => d.sectors(),
            Self::Nvme(d) => d.sectors(),
        }
    }
    fn read_only(&self) -> bool {
        match self {
            Self::Ata(d) => d.0.read_only(),
            Self::Virtio(d) => d.0.read_only(),
            Self::Ahci(d) => d.read_only(),
            Self::Nvme(d) => d.read_only(),
        }
    }
    fn mode(&self) -> CompletionMode {
        match self {
            Self::Ata(d) => d.0.mode(),
            Self::Virtio(d) => d.0.mode(),
            Self::Ahci(d) => d.mode(),
            Self::Nvme(d) => d.mode(),
        }
    }
    fn transfer(
        &mut self,
        op: Operation,
        sector: u64,
        data: &mut [u8; 512],
    ) -> Result<usize, Error> {
        match self {
            Self::Ata(d) => d.0.transfer(op, sector, data),
            Self::Virtio(d) => d.0.transfer(op, sector, data),
            Self::Ahci(d) => d.transfer(op, sector, data),
            Self::Nvme(d) => d.transfer(op, sector, data),
        }
    }
}
fn disable_master(f: Function) -> Result<(), Error> {
    let command = io::Pci.read32(f.address, 4)? & 0xffff;
    io::Pci.write32(f.address, 4, (command & !4) | (1 << 10))?;
    if io::Pci.read32(f.address, 4)? & 4 != 0 {
        return Err(Error::Io);
    }
    Ok(())
}
struct Idle(Function);
impl Control for Idle {
    fn quiesce(&mut self) -> Result<Quiescence, Error> {
        disable_master(self.0)?;
        Ok(Quiescence::Complete)
    }
}
pub struct Stack {
    pub registry: Registry,
    pub dma: Dma,
    id: Option<DeviceId>,
    lease: Option<DmaLease>,
    pub backend: Option<Backend>,
    iommu: Option<iommu::Iommu>,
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
            dma: Dma::new(8),
            id: None,
            lease: None,
            backend: None,
            iommu: None,
        }
    }
    pub fn id(&self) -> Result<DeviceId, Error> {
        self.id.ok_or(Error::Absent)
    }
    /// Failed initialization leaves owned state here for explicit shutdown.
    /// No fallback to a different disk and no second physical memory pool.
    pub fn probe<const N: usize>(
        &mut self,
        pool: &mut PhysicalMemory<N>,
        selection: Selection,
    ) -> Result<(), Error> {
        self.probe_with_isolation(pool, selection, Isolation::ExplicitUnisolated)
    }
    pub fn probe_with_isolation<const N: usize>(
        &mut self,
        pool: &mut PhysicalMemory<N>,
        selection: Selection,
        isolation: Isolation,
    ) -> Result<(), Error> {
        if self.id.is_some() {
            return Err(Error::Busy);
        }
        io::calibrate()?;
        let functions = pci::enumerate::<64>(&mut io::Pci)?;
        let driver = match selection {
            Selection::Ata => Driver::Ata,
            Selection::VirtioBlock(_) | Selection::VirtioBlockMsix => Driver::VirtioBlock,
            Selection::Ahci => Driver::Ahci,
            Selection::Nvme => Driver::Nvme,
        };
        let f = *functions
            .iter()
            .flatten()
            .find(|f| driver.matches(f))
            .ok_or(Error::Absent)?;
        let id = self.registry.discover(f)?;
        self.id = Some(id);
        // BSP boot handoff owns the firmware device. SeaBIOS can leave bus
        // mastering enabled after boot-disk reads. Stop new transactions before
        // BAR sizing; firmware memory stays reserved by the existing boot pool.
        let command = io::Pci.read32(f.address, 4)? & 0xffff;
        io::Pci.write32(f.address, 4, (command & !7) | (1 << 10))?;
        if io::Pci.read32(f.address, 4)? & 7 != 0 {
            return Err(Error::Io);
        }
        pci::mask_message_interrupts(&mut io::Pci, f)?;
        if isolation == Isolation::RequireVtd && !matches!(selection, Selection::Ata) {
            let dmar = crate::device::firmware::dmar::<8>(firmware::find(b"DMAR")?)?;
            // RMRR/ATS and shared requester IDs need a different protection
            // contract; never silently install an unrestricted identity map.
            if dmar.reserved_regions != 0 {
                return Err(Error::Unsupported);
            }
            pci::independent_requester(&mut io::Pci, &functions, f.address)?;
            let unit = dmar.unit_for(&mut io::Pci, 0, f.address)?;
            self.iommu = Some(iommu::Iommu::allocate(unit.register_base, pool)?);
        }
        match selection {
            Selection::Ata => {
                if f.interface & 5 != 0 {
                    return Err(Error::Unsupported);
                }
                self.registry.bind(
                    id,
                    driver,
                    &[
                        Resource {
                            kind: ResourceKind::Port,
                            start: 0x1f0,
                            length: 8,
                        },
                        Resource {
                            kind: ResourceKind::Port,
                            start: 0x3f6,
                            length: 1,
                        },
                    ],
                )?;
                let command = io::Pci.read32(f.address, 4)? & 0xffff;
                io::Pci.write32(f.address, 4, (command | 1) & !4)?;
                self.backend = Some(Backend::Ata(AtaBackend(Ata {
                    disk: crate::disk::Ata::identify().map_err(|_| Error::Io)?,
                    function: f,
                    active: true,
                })));
            }
            Selection::Ahci | Selection::Nvme => {
                let bars = pci::probe(&mut io::Pci, f)?;
                let bar = bars[if matches!(selection, Selection::Ahci) {
                    5
                } else {
                    0
                }]
                .ok_or(Error::Absent)?;
                if bar.kind == BarKind::Port {
                    return Err(Error::Unsupported);
                }
                self.registry.bind(
                    id,
                    driver,
                    &[Resource {
                        kind: ResourceKind::Mmio,
                        start: bar.base,
                        length: bar.bytes,
                    }],
                )?;
                io::map_mmio(bar.base, bar.bytes)?;
                let command = io::Pci.read32(f.address, 4)? & 0xffff;
                io::Pci.write32(f.address, 4, ((command | 2) & !4) | (1 << 10))?;
                let bytes = if matches!(selection, Selection::Ahci) {
                    8192
                } else {
                    20480
                };
                let lease =
                    self.dma
                        .allocate(&mut self.registry, id, pool, bytes, u32::MAX as u64)?;
                let address = self.dma.address(&self.registry, id, &lease, 0, bytes)?;
                self.lease = Some(lease);
                self.backend = Some(if matches!(selection, Selection::Ahci) {
                    Backend::Ahci(ahci::Ahci::new(f, bar.base, address))
                } else {
                    Backend::Nvme(nvme::Nvme::new(f, bar.base, address))
                });
                self.dma
                    .publish(&self.registry, id, self.lease.as_ref().unwrap())?;
                self.protect_dma(id, bytes, pool)?;
                match self.backend.as_mut().unwrap() {
                    Backend::Ahci(d) => d.configure()?,
                    Backend::Nvme(d) => d.configure()?,
                    _ => unreachable!(),
                }
            }
            Selection::VirtioBlock(_) | Selection::VirtioBlockMsix => {
                let mode = match selection {
                    Selection::VirtioBlock(m) => m,
                    _ => CompletionMode::Interrupt,
                };
                let bars = pci::probe(&mut io::Pci, f)?;
                let caps = pci::virtio_caps(&mut io::Pci, f, &bars)?;
                let mut resources = [Resource {
                    kind: ResourceKind::Mmio,
                    start: 0,
                    length: 1,
                }; 7];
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
                if mode == CompletionMode::Interrupt
                    && !matches!(selection, Selection::VirtioBlockMsix)
                {
                    resources[n] = Resource {
                        kind: ResourceKind::Irq,
                        start: f.irq as u64,
                        length: 1,
                    };
                    n += 1;
                }
                self.registry.bind(id, driver, &resources[..n])?;
                for bar in bars.iter().flatten() {
                    if bar.kind != BarKind::Port {
                        self.registry
                            .authorize(id, ResourceKind::Mmio, bar.base, bar.bytes)?;
                        io::map_mmio(bar.base, bar.bytes)?;
                    }
                }
                let command = io::Pci.read32(f.address, 4)? & 0xffff;
                io::Pci.write32(f.address, 4, (command | 2) & !4 | (1 << 10))?;
                let lease =
                    self.dma
                        .allocate(&mut self.registry, id, pool, 4096, u32::MAX as u64)?;
                let address = self.dma.address(&self.registry, id, &lease, 0, 4096)?;
                self.lease = Some(lease);
                self.backend = Some(Backend::Virtio(VirtioBackend(virtio::Virtio::new(
                    f, caps, address, id, mode,
                )?)));
                self.dma.publish(
                    &self.registry,
                    id,
                    self.lease.as_ref().expect("owned lease"),
                )?;
                self.protect_dma(id, 4096, pool)?;
                if let Some(Backend::Virtio(d)) = &mut self.backend {
                    if matches!(selection, Selection::VirtioBlockMsix) {
                        d.0.configure_messages(crate::device::interrupt::Delivery::Msix, &bars)?;
                    } else {
                        d.0.configure()?;
                    }
                }
            }
        }
        self.registry.start(id)?;
        Ok(())
    }
    fn protect_dma<const N: usize>(
        &mut self,
        id: DeviceId,
        bytes: usize,
        pool: &mut PhysicalMemory<N>,
    ) -> Result<(), Error> {
        if let Some(unit) = &mut self.iommu {
            unit.attach(&self.registry, &self.dma, id, &mut self.lease, bytes, pool)?;
            unit.enable()?;
            if !unit.translates(id) {
                return Err(Error::Io);
            }
        }
        Ok(())
    }
    pub fn protection(&self) -> Result<Protection, Error> {
        let id = self.id()?;
        self.registry.running(id)?;
        if matches!(self.backend, Some(Backend::Ata(_))) {
            return Ok(Protection::NoDma);
        }
        match &self.iommu {
            Some(unit) if unit.translates(id) => Ok(Protection::Vtd),
            Some(_) => Err(Error::Io),
            None => Ok(Protection::ExplicitUnisolated),
        }
    }
    pub fn stop(&mut self) -> Result<(), Error> {
        let id = self.id()?;
        let result = if let Some(d) = &mut self.backend {
            self.registry.stop(id, d)?
        } else {
            self.registry
                .stop(id, &mut Idle(self.registry.info(id)?.function))?
        };
        if result != Quiescence::Complete {
            return Err(Error::Busy);
        }
        Ok(())
    }
    pub fn shutdown<const N: usize>(&mut self, pool: &mut PhysicalMemory<N>) -> Result<(), Error> {
        let Some(id) = self.id else { return Ok(()) };
        self.stop()?;
        if let Some(unit) = &mut self.iommu {
            if unit.owns(id) {
                self.lease = Some(unit.detach(&self.registry, id)?);
            }
        }
        if let Some(lease) = self.lease.take() {
            if let Err((e, lease)) = self.dma.release(&mut self.registry, pool, lease) {
                self.lease = Some(lease);
                return Err(e);
            }
        }
        if let Some(unit) = &mut self.iommu {
            unit.disable()?;
            unit.release(pool)?;
        }
        self.iommu = None;
        self.registry.remove(id)?;
        self.id = None;
        self.backend = None;
        Ok(())
    }
    pub fn sectors(&self) -> u64 {
        self.backend.as_ref().map_or(0, BlockBackend::sectors)
    }
    pub fn mode(&self) -> Result<CompletionMode, Error> {
        self.backend
            .as_ref()
            .map(BlockBackend::mode)
            .ok_or(Error::Absent)
    }
    pub fn read_only(&self) -> Result<bool, Error> {
        self.backend
            .as_ref()
            .map(BlockBackend::read_only)
            .ok_or(Error::Absent)
    }
    pub fn transfer(
        &mut self,
        op: Operation,
        sector: u64,
        data: &mut [u8; 512],
    ) -> Result<usize, Error> {
        self.registry.running(self.id()?)?;
        let d = self.backend.as_mut().ok_or(Error::Absent)?;
        if op != Operation::Flush && sector >= d.sectors() {
            return Err(Error::Capacity);
        }
        if op != Operation::Read && d.read_only() {
            return Err(Error::ReadOnly);
        }
        d.transfer(op, sector, data)
    }
    pub fn fault_probe(&mut self, kind: u8) -> Result<(), Error> {
        match self.backend.as_mut() {
            Some(Backend::Virtio(d)) => match kind {
                0 => d.0.timeout_probe(),
                1 => d.0.cancellation_probe(),
                _ => d.0.malformed_probe(),
            },
            _ => Err(Error::Unsupported),
        }
    }
}
struct Global {
    busy: AtomicBool,
    inner: UnsafeCell<Option<Stack>>,
}
// No ISR acquires this lock; local interrupts are masked for ownership changes.
unsafe impl Sync for Global {}
static GLOBAL: Global = Global {
    busy: AtomicBool::new(false),
    inner: UnsafeCell::new(None),
};
fn with<R>(f: impl FnOnce(&mut Option<Stack>) -> R) -> R {
    let enabled = io::disable();
    while GLOBAL
        .busy
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    let result = unsafe { f(&mut *GLOBAL.inner.get()) };
    GLOBAL.busy.store(false, Ordering::Release);
    io::restore(enabled);
    result
}
/// Explicit trusted SectorDevice below Runtime's existing I/O authorization.
/// It never creates a separate Scheduler, IoShaper or physical memory budget.
pub struct DiskHandle {
    id: DeviceId,
    sectors: u64,
}
pub fn initialize_global<const N: usize>(
    pool: &mut PhysicalMemory<N>,
    selection: Selection,
) -> Result<(), Error> {
    initialize_global_with_isolation(pool, selection, Isolation::ExplicitUnisolated)
}
pub fn initialize_global_with_isolation<const N: usize>(
    pool: &mut PhysicalMemory<N>,
    selection: Selection,
    isolation: Isolation,
) -> Result<(), Error> {
    with(|global| {
        if global.is_some() {
            return Err(Error::Busy);
        }
        *global = Some(Stack::new());
        let s = global.as_mut().expect("owned stack");
        if let Err(e) = s.probe_with_isolation(pool, selection, isolation) {
            // Retain the only owner globally if reset fails. Never lose a
            // published DMA lease by dropping a partially initialized Stack.
            s.shutdown(pool)?;
            *global = None;
            return Err(e);
        }
        Ok(())
    })
}
pub fn protection() -> Result<Protection, Error> {
    with(|global| global.as_ref().ok_or(Error::Absent)?.protection())
}
pub fn open() -> Result<DiskHandle, Error> {
    with(|global| {
        let s = global.as_ref().ok_or(Error::Absent)?;
        s.registry.running(s.id()?)?;
        Ok(DiskHandle {
            id: s.id()?,
            sectors: s.sectors(),
        })
    })
}
pub fn start_async_read(sector: u64) -> Result<Submission, Error> {
    with(|global| {
        let s = global.as_mut().ok_or(Error::Absent)?;
        s.registry.running(s.id()?)?;
        match s.backend.as_mut() {
            Some(Backend::Virtio(d)) => d.0.start_async(Operation::Read, sector, &[0; 512]),
            _ => Err(Error::Unsupported),
        }
    })
}
pub fn poll_async(request: &Submission, data: &mut [u8; 512]) -> Result<AsyncPoll, Error> {
    with(|global| {
        let s = global.as_mut().ok_or(Error::Absent)?;
        s.registry.running(s.id()?)?;
        match s.backend.as_mut() {
            Some(Backend::Virtio(d)) => d.0.poll_async(request, data),
            _ => Err(Error::Unsupported),
        }
    })
}
impl DiskHandle {
    fn call(
        &mut self,
        op: Operation,
        sector: u64,
        data: &mut [u8; 512],
    ) -> Result<(), BackendError> {
        with(|global| {
            let s = global.as_mut().ok_or(BackendError::Stale)?;
            s.registry
                .running(self.id)
                .map_err(|_| BackendError::Stale)?;
            s.transfer(op, sector, data)
                .map(|_| ())
                .map_err(|e| match e {
                    Error::Capacity => BackendError::Capacity,
                    Error::Stale => BackendError::Stale,
                    _ => BackendError::Io,
                })
        })
    }
}
impl SectorDevice for DiskHandle {
    fn sectors(&self) -> u64 {
        self.sectors
    }
    fn read_sector(&mut self, sector: u64, data: &mut [u8; 512]) -> Result<(), BackendError> {
        self.call(Operation::Read, sector, data)
    }
    fn write_sector(&mut self, sector: u64, data: &[u8; 512]) -> Result<(), BackendError> {
        let mut copy = *data;
        self.call(Operation::Write, sector, &mut copy)
    }
    fn flush(&mut self) -> Result<(), BackendError> {
        self.call(Operation::Flush, 0, &mut [0; 512])
    }
}
