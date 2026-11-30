//! Intel VT-d legacy remapping, per-endpoint domains and default-deny page maps.
use super::io;
use crate::{
    device::{
        pci::{Config, Function},
        Control, DeviceId, Dma, DmaLease, Error, Quiescence, Registry, State,
    },
    memory::{Page, PagePin, PhysicalMemory},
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
struct Mapping {
    owner: DeviceId,
    function: Function,
    lease: Option<DmaLease>,
    context: u64,
    revoked: bool,
}
/// Produced only after hardware context/IOTLB invalidation and draining.
/// An absent PCI function by itself cannot construct this proof.
pub struct IsolationProof {
    owner: DeviceId,
}
impl Control for IsolationProof {
    fn owner(&self) -> Option<DeviceId> {
        Some(self.owner)
    }
    fn quiesce(&mut self) -> Result<Quiescence, Error> {
        Ok(Quiescence::Complete)
    }
}
pub struct Iommu {
    base: u64,
    iotlb: u64,
    enabled: bool,
    draining: bool,
    pages: [Option<Page>; 64],
    pins: [Option<PagePin>; 64],
    address: [u64; 64],
    used: usize,
    mapping: [Option<Mapping>; 4],
}
impl Iommu {
    pub fn translates(&self, owner: DeviceId) -> bool {
        self.enabled
            && io::read32(self.base + 28) & (1 << 31) != 0
            && self
                .mapping
                .iter()
                .flatten()
                .any(|m| m.owner == owner && m.lease.is_some() && !m.revoked)
    }
    pub fn owns(&self, owner: DeviceId) -> bool {
        self.mapping
            .iter()
            .flatten()
            .any(|m| m.owner == owner && m.lease.is_some())
    }
    pub fn allocate<const N: usize>(
        base: u64,
        pool: &mut PhysicalMemory<N>,
    ) -> Result<Self, Error> {
        io::calibrate()?;
        io::map_mmio(base, 4096)?;
        let cap = read64(base + 8);
        let ecap = read64(base + 16);
        if cap & (1 << 10) == 0 || io::read32(base + 28) & (1 << 31) != 0 {
            return Err(Error::Unsupported);
        }
        let iotlb = base + ((ecap >> 8) & 1023) * 16 + 8;
        if iotlb + 8 > base + 4096 {
            return Err(Error::Unsupported);
        }
        let mut result = Self {
            base,
            iotlb,
            enabled: false,
            draining: cap & (3 << 54) == (3 << 54),
            pages: [const { None }; 64],
            pins: [const { None }; 64],
            address: [0; 64],
            used: 0,
            mapping: [const { None }; 4],
        };
        result.table(pool)?;
        Ok(result)
    }
    fn table<const N: usize>(&mut self, pool: &mut PhysicalMemory<N>) -> Result<u64, Error> {
        if let Some(root) = &self.pages[0] {
            pool.address(root).map_err(|_| Error::Stale)?;
        }
        if self.used == self.pages.len() {
            return Err(Error::Capacity);
        }
        let page = pool.allocate(false).map_err(|_| Error::Capacity)?;
        let address = pool.address(&page).map_err(|_| Error::Stale)?;
        let pin = match pool.pin(&page) {
            Ok(pin) => pin,
            Err(_) => {
                pool.release(page).map_err(|_| Error::Stale)?;
                return Err(Error::Busy);
            }
        };
        unsafe {
            core::ptr::write_bytes(address as *mut u8, 0, 4096);
        }
        let at = self.used;
        self.address[at] = address;
        self.pages[at] = Some(page);
        self.pins[at] = Some(pin);
        self.used += 1;
        Ok(address)
    }
    fn child<const N: usize>(
        &mut self,
        parent: u64,
        index: u64,
        pool: &mut PhysicalMemory<N>,
    ) -> Result<u64, Error> {
        let entry = parent + index * 8;
        let old = read64(entry);
        if old & 3 != 0 {
            let address = old & 0x000f_ffff_ffff_f000;
            if !self.address[..self.used].contains(&address) {
                return Err(Error::Protocol);
            }
            return Ok(address);
        }
        let child = self.table(pool)?;
        fence(Ordering::Release);
        io::write64(entry, child | 3);
        Ok(child)
    }
    /// Move the entire lease into a unique domain. Four-level page walks allocate
    /// only the required tables, including across 2-MiB/1-GiB boundaries.
    /// The endpoint must remain busmaster-disabled throughout attachment.
    pub fn attach<const D: usize, const R: usize, const L: usize, const N: usize>(
        &mut self,
        registry: &Registry<D, R>,
        dma: &Dma<L>,
        owner: DeviceId,
        lease: &mut Option<DmaLease>,
        bytes: usize,
        pool: &mut PhysicalMemory<N>,
    ) -> Result<(), Error> {
        if self.used == 0 {
            return Err(Error::Stale);
        }
        if bytes == 0 || !bytes.is_multiple_of(4096) {
            return Err(Error::Invalid);
        }
        let slot = self
            .mapping
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Capacity)?;
        let function = registry.info(owner)?.function;
        let functions = crate::device::pci::enumerate::<64>(&mut io::Pci)?;
        crate::device::pci::independent_requester(&mut io::Pci, &functions, function.address)?;
        if io::Pci.read32(function.address, 4)? & 4 != 0 {
            return Err(Error::Busy);
        }
        if self
            .mapping
            .iter()
            .flatten()
            .any(|m| m.function.address == function.address && m.lease.is_some())
        {
            return Err(Error::Conflict);
        }
        let address = dma.address(
            registry,
            owner,
            lease.as_ref().ok_or(Error::Stale)?,
            0,
            bytes,
        )?;
        let end = address
            .checked_add(bytes as u64)
            .filter(|end| *end <= 1 << 48)
            .ok_or(Error::Capacity)?;
        let checkpoint = self.used;
        let result = (|| {
            let root = self.table(pool)?;
            for page in (address..end).step_by(4096) {
                let pdpt = self.child(root, (page >> 39) & 511, pool)?;
                let pd = self.child(pdpt, (page >> 30) & 511, pool)?;
                let pt = self.child(pd, (page >> 21) & 511, pool)?;
                io::write64(pt + ((page >> 12) & 511) * 8, page | 3);
            }
            let bus = function.address.bus;
            let root_entry = self.address[0] + bus as u64 * 16;
            let context = if read64(root_entry) & 1 != 0 {
                read64(root_entry) & !4095
            } else {
                self.table(pool)?
            };
            let offset =
                (function.address.device() as u64 * 8 + function.address.function() as u64) * 16;
            if read64(context + offset) & 1 != 0 {
                return Err(Error::Conflict);
            }
            Ok((root, context, root_entry, offset))
        })();
        let (root, context, root_entry, offset) = match result {
            Ok(v) => v,
            Err(e) => {
                self.rollback_tables(pool, checkpoint)?;
                return Err(e);
            }
        };
        // Every fallible allocation/check precedes publication and lease move.
        self.mapping[slot] = Some(Mapping {
            owner,
            function,
            lease: lease.take(),
            context: context + offset,
            revoked: false,
        });
        io::write64(context + offset + 8, ((slot as u64 + 1) << 8) | 2);
        fence(Ordering::Release);
        io::write64(context + offset, root | 1);
        fence(Ordering::Release);
        io::write64(root_entry, context | 1);
        if self.enabled {
            self.invalidate()?;
        }
        Ok(())
    }
    fn invalidate(&self) -> Result<(), Error> {
        fence(Ordering::SeqCst);
        io::write64(self.base + 40, (1 << 63) | (1 << 61));
        wait(|| read64(self.base + 40) & (1 << 63) == 0)?;
        io::write64(
            self.iotlb,
            (1 << 63)
                | (1 << 60)
                | if self.draining {
                    (1 << 49) | (1 << 48)
                } else {
                    0
                },
        );
        wait(|| read64(self.iotlb) & (1 << 63) == 0)?;
        fence(Ordering::SeqCst);
        Ok(())
    }
    pub fn enable(&mut self) -> Result<(), Error> {
        if self.enabled || !self.mapping.iter().flatten().any(|m| m.lease.is_some()) {
            return Err(Error::Invalid);
        }
        io::write32(self.base + 56, 1 << 31);
        io::write64(self.base + 32, self.address[0]);
        fence(Ordering::SeqCst);
        io::write32(self.base + 24, 1 << 30);
        wait(|| io::read32(self.base + 28) & (1 << 30) != 0)?;
        self.invalidate()?;
        self.enabled = true;
        io::write32(self.base + 24, 1 << 31);
        wait(|| io::read32(self.base + 28) & (1 << 31) != 0)
    }
    pub fn fault_pending(&self) -> bool {
        io::read32(self.base + 52) & 2 != 0
    }
    /// Revoke first, invalidate both caches and drain old transactions. This
    /// remains possible after surprise removal when device MMIO is unusable.
    fn revoke(&mut self, owner: DeviceId) -> Result<IsolationProof, Error> {
        if !self.enabled || !self.draining || io::read32(self.base + 28) & (1 << 31) == 0 {
            return Err(Error::Unsupported);
        }
        let index = self
            .mapping
            .iter()
            .position(|m| {
                m.as_ref()
                    .is_some_and(|m| m.owner == owner && m.lease.is_some())
            })
            .ok_or(Error::Stale)?;
        io::write64(self.mapping[index].as_ref().unwrap().context, 0);
        self.invalidate()?;
        self.mapping[index].as_mut().unwrap().revoked = true;
        Ok(IsolationProof { owner })
    }
    pub fn isolate_stop<const D: usize, const R: usize>(
        &mut self,
        registry: &mut Registry<D, R>,
        owner: DeviceId,
    ) -> Result<Quiescence, Error> {
        if registry.info(owner)?.state == State::Suspended {
            return Err(Error::Busy);
        }
        let mut proof = self.revoke(owner)?;
        registry.stop(owner, &mut proof)
    }
    /// A stopped endpoint or owner-bound isolation proof is required before
    /// returning the DMA lease. Table pages stay pinned until unit shutdown.
    pub fn detach<const D: usize, const R: usize>(
        &mut self,
        registry: &Registry<D, R>,
        owner: DeviceId,
    ) -> Result<DmaLease, Error> {
        if registry.info(owner)?.state != State::Stopped {
            return Err(Error::Busy);
        }
        let index = self
            .mapping
            .iter()
            .position(|m| {
                m.as_ref()
                    .is_some_and(|m| m.owner == owner && m.lease.is_some())
            })
            .ok_or(Error::Stale)?;
        let m = self.mapping[index].as_ref().unwrap();
        if !m.revoked {
            io::write64(m.context, 0);
            if self.enabled {
                self.invalidate()?;
            }
        }
        Ok(self.mapping[index].as_mut().unwrap().lease.take().unwrap())
    }
    pub fn disable(&mut self) -> Result<(), Error> {
        if self.mapping.iter().flatten().any(|m| m.lease.is_some()) {
            return Err(Error::Busy);
        }
        if self.enabled {
            io::write32(self.base + 24, 0);
            wait(|| io::read32(self.base + 28) & (1 << 31) == 0)?;
            self.enabled = false;
        }
        fence(Ordering::SeqCst);
        Ok(())
    }
    fn rollback_tables<const N: usize>(
        &mut self,
        pool: &mut PhysicalMemory<N>,
        checkpoint: usize,
    ) -> Result<(), Error> {
        for page in self.pages[checkpoint..self.used].iter().flatten() {
            pool.address(page).map_err(|_| Error::Stale)?;
        }
        while self.used > checkpoint {
            let at = self.used - 1;
            if let Some(pin) = self.pins[at].take() {
                pool.unpin(pin).map_err(|_| Error::Stale)?;
            }
            if let Some(page) = self.pages[at].take() {
                pool.release(page).map_err(|_| Error::Stale)?;
            }
            self.address[at] = 0;
            self.used -= 1;
        }
        Ok(())
    }
    pub fn release<const N: usize>(&mut self, pool: &mut PhysicalMemory<N>) -> Result<(), Error> {
        if self.enabled || self.mapping.iter().flatten().any(|m| m.lease.is_some()) {
            return Err(Error::Busy);
        }
        self.rollback_tables(pool, 0)?;
        self.mapping = [const { None }; 4];
        Ok(())
    }
}
