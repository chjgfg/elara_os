use super::{instance, DeviceId, Error, Registry, State};
use crate::memory::{Page, PagePin, PhysicalMemory, PAGE_SIZE};
const PAGES: usize = 8;
#[derive(Debug, PartialEq, Eq)]
pub struct DmaLease {
    namespace: u64,
    slot: usize,
    generation: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaStats {
    pub pages: usize,
    pub leases: usize,
    pub limit: usize,
}
struct Allocation {
    owner: DeviceId,
    generation: u64,
    address: u64,
    bytes: usize,
    published: bool,
    pages: [Option<Page>; PAGES],
    pins: [Option<PagePin>; PAGES],
    count: usize,
}
pub struct Dma<const N: usize = 8> {
    namespace: u64,
    generation: u64,
    limit: usize,
    entries: [Option<Allocation>; N],
}
impl<const N: usize> Dma<N> {
    pub fn new(limit_pages: usize) -> Self {
        Self {
            namespace: instance(),
            generation: 0,
            limit: limit_pages,
            entries: [const { None }; N],
        }
    }
    pub fn stats(&self) -> DmaStats {
        DmaStats {
            pages: self.entries.iter().flatten().map(|a| a.count).sum(),
            leases: self.entries.iter().flatten().count(),
            limit: self.limit,
        }
    }
    fn entry(&self, l: &DmaLease) -> Result<&Allocation, Error> {
        if l.namespace != self.namespace {
            return Err(Error::Stale);
        }
        self.entries
            .get(l.slot)
            .and_then(Option::as_ref)
            .filter(|a| a.generation == l.generation)
            .ok_or(Error::Stale)
    }
    pub fn allocate<const D: usize, const R: usize, const M: usize>(
        &mut self,
        registry: &mut Registry<D, R>,
        owner: DeviceId,
        pool: &mut PhysicalMemory<M>,
        bytes: usize,
        mask: u64,
    ) -> Result<DmaLease, Error> {
        let count = bytes.div_ceil(PAGE_SIZE as usize);
        if count == 0 || count > PAGES {
            return Err(Error::Invalid);
        }
        if self.stats().pages + count > self.limit {
            return Err(Error::Quota);
        }
        let slot = self
            .entries
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Capacity)?;
        let generation = self.generation.checked_add(1).ok_or(Error::Capacity)?;
        registry.retain_dma(owner)?;
        let run = match pool.allocate_run(count, 1, false) {
            Ok(r) => r,
            Err(_) => {
                registry.release_dma(owner)?;
                return Err(Error::Capacity);
            }
        };
        let address = pool.run_address(&run).expect("new run");
        if address
            .checked_add(count as u64 * PAGE_SIZE - 1)
            .is_none_or(|end| end > mask)
        {
            pool.release_run(run).expect("private run");
            registry.release_dma(owner)?;
            return Err(Error::Unsupported);
        }
        let mut a = Allocation {
            owner,
            generation,
            address,
            bytes,
            published: false,
            pages: [const { None }; PAGES],
            pins: [const { None }; PAGES],
            count,
        };
        for (i, page) in pool.split_run(run).expect("new run").enumerate() {
            a.pins[i] = Some(pool.pin(&page).expect("new exclusive page"));
            a.pages[i] = Some(page);
        }
        self.generation = generation;
        self.entries[slot] = Some(a);
        Ok(DmaLease {
            namespace: self.namespace,
            slot,
            generation,
        })
    }
    pub fn address<const D: usize, const R: usize>(
        &self,
        registry: &Registry<D, R>,
        owner: DeviceId,
        l: &DmaLease,
        offset: usize,
        length: usize,
    ) -> Result<u64, Error> {
        let a = self.entry(l)?;
        if a.owner != owner {
            return Err(Error::Stale);
        }
        if !core::matches!(registry.info(owner)?.state, State::Bound | State::Running) {
            return Err(Error::NotRunning);
        }
        if length == 0 || offset.checked_add(length).is_none_or(|end| end > a.bytes) {
            return Err(Error::Invalid);
        }
        Ok(a.address + offset as u64)
    }
    /// Publication is irreversible until acknowledged device reset.
    pub fn publish<const D: usize, const R: usize>(
        &mut self,
        registry: &Registry<D, R>,
        owner: DeviceId,
        l: &DmaLease,
    ) -> Result<(), Error> {
        self.address(registry, owner, l, 0, 1)?;
        self.entries[l.slot].as_mut().expect("validated").published = true;
        Ok(())
    }
    pub fn release<const D: usize, const R: usize, const M: usize>(
        &mut self,
        registry: &mut Registry<D, R>,
        pool: &mut PhysicalMemory<M>,
        l: DmaLease,
    ) -> Result<(), (Error, DmaLease)> {
        let check = (|| {
            let a = self.entry(&l)?;
            let state = registry.info(a.owner)?.state;
            if a.published && state != State::Stopped {
                return Err(Error::Busy);
            }
            // Validate the pool before consuming any pin or page.
            for page in a.pages.iter().flatten() {
                pool.address(page).map_err(|_| Error::Stale)?;
            }
            Ok(())
        })();
        if let Err(e) = check {
            return Err((e, l));
        }
        let mut a = self.entries[l.slot].take().expect("validated");
        for pin in &mut a.pins {
            if let Some(pin) = pin.take() {
                pool.unpin(pin).expect("owned pin");
            }
        }
        for page in &mut a.pages {
            if let Some(page) = page.take() {
                pool.release(page).expect("owned page");
            }
        }
        registry.release_dma(a.owner).expect("retained owner");
        Ok(())
    }
}
