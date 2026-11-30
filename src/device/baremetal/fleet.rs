//! Multiple endpoints share one resource registry and the original physical pool.
use super::{
    io,
    virtio::{AsyncPoll, Submission, Virtio},
};
use crate::{
    device::{
        interrupt::Delivery,
        pci::{self, BarKind, Config},
        BlockBackend, CompletionMode, Control, DeviceId, Dma, DmaLease, Driver, Error, Operation,
        Quiescence, Registry, Resource, ResourceKind,
    },
    memory::PhysicalMemory,
};
struct Endpoint {
    id: DeviceId,
    lease: Option<DmaLease>,
    backend: Option<Virtio>,
}
pub struct Fleet {
    pub registry: Registry,
    pub dma: Dma<16>,
    endpoints: [Option<Endpoint>; 4],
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
            dma: Dma::new(16),
            endpoints: [const { None }; 4],
        }
    }
    pub fn ids(&self) -> [Option<DeviceId>; 4] {
        core::array::from_fn(|i| self.endpoints[i].as_ref().map(|e| e.id))
    }
    pub fn probe<const M: usize>(
        &mut self,
        pool: &mut PhysicalMemory<M>,
        delivery: Delivery,
        queues: usize,
    ) -> Result<usize, Error> {
        if self.endpoints.iter().any(Option::is_some) {
            return Err(Error::Busy);
        }
        if !(1..=2).contains(&queues) {
            return Err(Error::Invalid);
        }
        io::calibrate()?;
        let functions = pci::enumerate::<64>(&mut io::Pci)?;
        let mut count = 0;
        for f in functions
            .into_iter()
            .flatten()
            .filter(|f| Driver::VirtioBlock.matches(f))
        {
            if count == self.endpoints.len() {
                return Err(Error::Capacity);
            }
            let id = self.registry.discover(f)?;
            self.endpoints[count] = Some(Endpoint {
                id,
                lease: None,
                backend: None,
            });
            let e = self.endpoints[count].as_mut().unwrap();
            let command = io::Pci.read32(f.address, 4)? & 0xffff;
            io::Pci.write32(f.address, 4, (command & !7) | (1 << 10))?;
            if io::Pci.read32(f.address, 4)? & 7 != 0 {
                return Err(Error::Io);
            }
            pci::mask_message_interrupts(&mut io::Pci, f)?;
            let bars = pci::probe(&mut io::Pci, f)?;
            let caps = pci::virtio_caps(&mut io::Pci, f, &bars)?;
            let mut claims = [Resource {
                kind: ResourceKind::Mmio,
                start: 0,
                length: 1,
            }; 7];
            let mut n = 0;
            for bar in bars.iter().flatten().filter(|b| b.kind != BarKind::Port) {
                claims[n] = Resource {
                    kind: ResourceKind::Mmio,
                    start: bar.base,
                    length: bar.bytes,
                };
                n += 1;
            }
            if delivery == Delivery::Intx {
                claims[n] = Resource {
                    kind: ResourceKind::SharedIrq,
                    start: f.irq as u64,
                    length: 1,
                };
                n += 1;
            }
            self.registry.bind(id, Driver::VirtioBlock, &claims[..n])?;
            for claim in &claims[..n] {
                if claim.kind == ResourceKind::Mmio {
                    io::map_mmio(claim.start, claim.length)?;
                }
            }
            io::Pci.write32(f.address, 4, ((command | 2) & !4) | (1 << 10))?;
            let lease =
                self.dma
                    .allocate(&mut self.registry, id, pool, 4096 * queues, u32::MAX as u64)?;
            let address = self
                .dma
                .address(&self.registry, id, &lease, 0, 4096 * queues)?;
            e.lease = Some(lease);
            let mut backend = Virtio::new(f, caps, address, id, CompletionMode::Interrupt)?;
            backend.request_queues(queues)?;
            e.backend = Some(backend);
            self.dma
                .publish(&self.registry, id, e.lease.as_ref().unwrap())?;
            e.backend
                .as_mut()
                .unwrap()
                .configure_messages(delivery, &bars)?;
            self.registry.start(id)?;
            count += 1;
        }
        if count == 0 {
            return Err(Error::Absent);
        }
        Ok(count)
    }
    fn endpoint(&mut self, id: DeviceId) -> Result<&mut Endpoint, Error> {
        self.endpoints
            .iter_mut()
            .flatten()
            .find(|e| e.id == id)
            .ok_or(Error::Stale)
    }
    /// Trusted hardware boundary: caller must admit the request through Runtime's IoShaper.
    pub fn start(
        &mut self,
        id: DeviceId,
        op: Operation,
        sector: u64,
        data: &[u8; 512],
    ) -> Result<Submission, Error> {
        self.registry.running(id)?;
        self.endpoint(id)?
            .backend
            .as_mut()
            .ok_or(Error::NotRunning)?
            .start_async(op, sector, data)
    }
    pub fn poll(
        &mut self,
        id: DeviceId,
        request: &Submission,
        data: &mut [u8; 512],
    ) -> Result<AsyncPoll, Error> {
        self.registry.running(id)?;
        self.endpoint(id)?
            .backend
            .as_mut()
            .ok_or(Error::NotRunning)?
            .poll_async(request, data)
    }
    pub fn sectors(&mut self, id: DeviceId) -> Result<u64, Error> {
        self.registry.running(id)?;
        Ok(self
            .endpoint(id)?
            .backend
            .as_ref()
            .ok_or(Error::NotRunning)?
            .sectors())
    }
    pub fn stop<const M: usize>(
        &mut self,
        id: DeviceId,
        pool: &mut PhysicalMemory<M>,
    ) -> Result<(), Error> {
        let at = self
            .endpoints
            .iter()
            .position(|e| e.as_ref().is_some_and(|e| e.id == id))
            .ok_or(Error::Stale)?;
        let e = self.endpoints[at].as_mut().unwrap();
        struct Idle(pci::Function);
        impl Control for Idle {
            fn quiesce(&mut self) -> Result<Quiescence, Error> {
                super::disable_master(self.0)?;
                Ok(Quiescence::Complete)
            }
        }
        let result = if let Some(backend) = e.backend.as_mut() {
            self.registry.stop(id, backend)?
        } else {
            self.registry
                .stop(id, &mut Idle(self.registry.info(id)?.function))?
        };
        if result != Quiescence::Complete {
            return Err(Error::Busy);
        }
        if let Some(lease) = e.lease.take() {
            if let Err((error, lease)) = self.dma.release(&mut self.registry, pool, lease) {
                e.lease = Some(lease);
                return Err(error);
            }
        }
        self.registry.remove(id)?;
        self.endpoints[at] = None;
        Ok(())
    }
    pub fn shutdown<const M: usize>(&mut self, pool: &mut PhysicalMemory<M>) -> Result<(), Error> {
        for id in self.ids().into_iter().flatten() {
            self.stop(id, pool)?;
        }
        Ok(())
    }
}
