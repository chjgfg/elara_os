use super::{instance, Placed, Placement, Topology};
pub const PAGE_SIZE: u64 = 4096;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryKind {
    Usable,
    Reserved,
    AcpiReclaimable,
    Bad,
}
#[derive(Clone, Copy, Debug)]
pub struct MemoryRegion {
    pub start: u64,
    pub bytes: u64,
    pub kind: MemoryKind,
}
#[derive(Clone, Copy, Debug)]
pub struct Span {
    pub start: u64,
    pub bytes: u64,
}
impl Span {
    fn end(self) -> Result<u64, PageError> {
        self.start.checked_add(self.bytes).ok_or(PageError::Invalid)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageError {
    Invalid,
    Exhausted,
    Reserved,
    Stale,
    Busy,
    RefOverflow,
    GenerationExhausted,
    NodeExhausted { node: u8 },
}
#[derive(Debug, PartialEq, Eq)]
pub struct Page {
    pool: u64,
    index: usize,
    generation: u64,
}
#[derive(Debug, PartialEq, Eq)]
pub struct PagePin {
    pool: u64,
    index: usize,
    generation: u64,
}
#[derive(Debug, PartialEq, Eq)]
pub struct PageRun {
    pool: u64,
    first: usize,
    pages: usize,
    generation: u64,
}
impl PageRun {
    pub const fn pages(&self) -> usize {
        self.pages
    }
}
#[derive(Clone, Copy)]
struct Entry {
    address: u64,
    node: u8,
    online: bool,
    draining: u64,
    candidate: bool,
    usable: bool,
    bad: bool,
    refs: u16,
    pins: u16,
    generation: u64,
}
impl Entry {
    const EMPTY: Self = Self {
        address: 0,
        node: 0,
        online: true,
        draining: 0,
        candidate: false,
        usable: false,
        bad: false,
        refs: 0,
        pins: 0,
        generation: 0,
    };
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhysicalStats {
    pub tracked: usize,
    pub usable: usize,
    pub reserved: usize,
    pub bad: usize,
    pub free: usize,
    pub resident: usize,
    pub references: usize,
    pub pinned: usize,
    pub reserve: usize,
    pub offline: usize,
    pub draining: usize,
}
/// Non-clone authority for one draining/offline physical range.
#[derive(Debug, PartialEq, Eq)]
pub struct OfflineRegion {
    pool: u64,
    generation: u64,
    start: u64,
    bytes: u64,
    node: u8,
}
impl OfflineRegion {
    pub const fn start(&self) -> u64 {
        self.start
    }
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }
    pub const fn node(&self) -> u8 {
        self.node
    }
}
pub struct RunPages {
    run: PageRun,
    next: usize,
}
impl Iterator for RunPages {
    type Item = Page;
    fn next(&mut self) -> Option<Page> {
        if self.next == self.run.pages {
            return None;
        }
        let index = self.run.first + self.next;
        self.next += 1;
        Some(Page {
            pool: self.run.pool,
            index,
            generation: self.run.generation,
        })
    }
}
pub struct PhysicalMemory<const N: usize> {
    id: u64,
    entries: [Entry; N],
    reserve: usize,
    sequence: u64,
    topology: Topology,
    excluded: [Option<Span>; 128],
}

impl<const N: usize> PhysicalMemory<N> {
    /// Only whole usable pages are admitted. Any intersecting firmware/explicit
    /// reservation overrides usable entries, independent of memory-map order.
    pub fn new(
        base: u64,
        regions: &[MemoryRegion],
        reservations: &[Span],
        reserve: usize,
    ) -> Result<Self, PageError> {
        if N == 0 || !base.is_multiple_of(PAGE_SIZE) || reserve > N {
            return Err(PageError::Invalid);
        }
        base.checked_add(
            (N as u64)
                .checked_mul(PAGE_SIZE)
                .ok_or(PageError::Invalid)?,
        )
        .ok_or(PageError::Invalid)?;
        for r in regions {
            r.start.checked_add(r.bytes).ok_or(PageError::Invalid)?;
        }
        for &r in reservations {
            r.end()?;
        }
        let mut excluded = [None; 128];
        let mut next = 0;
        for span in regions
            .iter()
            .filter(|r| r.kind != MemoryKind::Usable)
            .map(|r| Span {
                start: r.start,
                bytes: r.bytes,
            })
            .chain(reservations.iter().copied())
        {
            if span.bytes == 0 {
                continue;
            }
            if next == excluded.len() {
                return Err(PageError::Exhausted);
            }
            excluded[next] = Some(span);
            next += 1;
        }
        let mut this = Self {
            id: instance(),
            entries: [Entry::EMPTY; N],
            reserve,
            sequence: 0,
            topology: Topology::flat(),
            excluded,
        };
        for (i, entry) in this.entries.iter_mut().enumerate() {
            let start = base + i as u64 * PAGE_SIZE;
            let end = start + PAGE_SIZE;
            let covered = regions.iter().any(|r| {
                r.kind == MemoryKind::Usable && r.start <= start && r.start + r.bytes >= end
            });
            let excluded = regions.iter().any(|r| {
                r.bytes != 0
                    && r.kind != MemoryKind::Usable
                    && r.start < end
                    && r.start + r.bytes > start
            }) || reservations
                .iter()
                .any(|r| r.bytes != 0 && r.start < end && r.start + r.bytes > start);
            entry.usable = covered && !excluded;
            entry.address = start;
            entry.candidate = !covered && !excluded;
            entry.bad = regions.iter().any(|r| {
                r.bytes != 0
                    && r.kind == MemoryKind::Bad
                    && r.start < end
                    && r.start + r.bytes > start
            });
        }
        if this.stats().usable < reserve {
            return Err(PageError::Invalid);
        }
        Ok(this)
    }
    fn live(&self, pool: u64, index: usize, generation: u64) -> Result<&Entry, PageError> {
        let e = self.entries.get(index).ok_or(PageError::Stale)?;
        if pool != self.id || !e.usable || e.generation != generation || e.refs == 0 {
            return Err(PageError::Stale);
        }
        Ok(e)
    }
    pub fn address(&self, page: &Page) -> Result<u64, PageError> {
        self.live(page.pool, page.index, page.generation)?;
        Ok(self.entries[page.index].address)
    }
    pub fn run_address(&self, run: &PageRun) -> Result<u64, PageError> {
        self.validate_run(run)?;
        Ok(self.entries[run.first].address)
    }
    fn validate_run(&self, run: &PageRun) -> Result<(), PageError> {
        if run.pages == 0 || run.first.checked_add(run.pages).is_none_or(|end| end > N) {
            return Err(PageError::Stale);
        }
        for i in run.first..run.first + run.pages {
            self.live(run.pool, i, run.generation)?;
        }
        Ok(())
    }
    pub fn allocate(&mut self, protected: bool) -> Result<Page, PageError> {
        let run = self.allocate_run(1, 1, protected)?;
        Ok(Page {
            pool: run.pool,
            index: run.first,
            generation: run.generation,
        })
    }
    pub fn allocate_run(
        &mut self,
        pages: usize,
        alignment_pages: usize,
        protected: bool,
    ) -> Result<PageRun, PageError> {
        self.allocate_run_on(pages, alignment_pages, protected, Placement::Any, 0)
            .map(|p| p.value)
    }
    pub fn allocate_on(
        &mut self,
        protected: bool,
        placement: Placement,
        cursor: u64,
    ) -> Result<Placed<Page>, PageError> {
        let run = self.allocate_run_on(1, 1, protected, placement, cursor)?;
        Ok(Placed {
            value: Page {
                pool: run.value.pool,
                index: run.value.first,
                generation: run.value.generation,
            },
            cost: run.cost,
        })
    }
    pub fn allocate_run_on(
        &mut self,
        pages: usize,
        alignment_pages: usize,
        protected: bool,
        placement: Placement,
        cursor: u64,
    ) -> Result<Placed<PageRun>, PageError> {
        if pages == 0 || pages > N || !alignment_pages.is_power_of_two() {
            return Err(PageError::Invalid);
        }
        let (order, len, preferred) = self.topology.order(placement, cursor)?;
        let free = self.stats().free;
        if free < pages {
            return Err(PageError::Exhausted);
        }
        if !protected && free - pages < self.reserve {
            return Err(PageError::Reserved);
        }
        let mut selected = None;
        for &node in &order[..len] {
            selected = (0..=N - pages).find(|&i| {
                let start = self.entries[i].address;
                (start / PAGE_SIZE).is_multiple_of(alignment_pages as u64)
                    && self.entries[i..i + pages]
                        .iter()
                        .enumerate()
                        .all(|(offset, e)| {
                            e.usable
                                && e.online
                                && e.draining == 0
                                && e.refs == 0
                                && e.pins == 0
                                && e.node == node
                                && start.checked_add(offset as u64 * PAGE_SIZE) == Some(e.address)
                        })
            });
            if selected.is_some() {
                break;
            }
        }
        let first = selected.ok_or(match placement {
            Placement::Bind(node) => PageError::NodeExhausted { node },
            _ => PageError::Exhausted,
        })?;
        let cost = self
            .topology
            .cost(placement, preferred, self.entries[first].node);
        let generation = self
            .sequence
            .checked_add(1)
            .ok_or(PageError::GenerationExhausted)?;
        self.sequence = generation;
        for e in &mut self.entries[first..first + pages] {
            e.refs = 1;
            e.generation = generation;
        }
        Ok(Placed {
            value: PageRun {
                pool: self.id,
                first,
                pages,
                generation,
            },
            cost,
        })
    }
    pub fn retain(&mut self, page: &Page) -> Result<Page, PageError> {
        let refs = self
            .live(page.pool, page.index, page.generation)?
            .refs
            .checked_add(1)
            .ok_or(PageError::RefOverflow)?;
        self.entries[page.index].refs = refs;
        Ok(Page {
            pool: page.pool,
            index: page.index,
            generation: page.generation,
        })
    }
    pub fn references(&self, page: &Page) -> Result<u16, PageError> {
        Ok(self.live(page.pool, page.index, page.generation)?.refs)
    }
    pub fn is_pinned(&self, page: &Page) -> Result<bool, PageError> {
        Ok(self.live(page.pool, page.index, page.generation)?.pins != 0)
    }
    pub fn release(&mut self, page: Page) -> Result<(), (PageError, Page)> {
        if let Err(e) = self.live(page.pool, page.index, page.generation) {
            return Err((e, page));
        }
        self.entries[page.index].refs -= 1;
        Ok(())
    }
    pub fn release_run(&mut self, run: PageRun) -> Result<(), (PageError, PageRun)> {
        if let Err(e) = self.validate_run(&run) {
            return Err((e, run));
        }
        if self.entries[run.first..run.first + run.pages]
            .iter()
            .any(|e| e.refs != 1 || e.pins != 0)
        {
            return Err((PageError::Busy, run));
        }
        for e in &mut self.entries[run.first..run.first + run.pages] {
            e.refs = 0;
        }
        Ok(())
    }
    pub fn pin(&mut self, page: &Page) -> Result<PagePin, PageError> {
        let pins = self
            .live(page.pool, page.index, page.generation)?
            .pins
            .checked_add(1)
            .ok_or(PageError::RefOverflow)?;
        self.entries[page.index].pins = pins;
        Ok(PagePin {
            pool: page.pool,
            index: page.index,
            generation: page.generation,
        })
    }
    pub fn unpin(&mut self, pin: PagePin) -> Result<(), (PageError, PagePin)> {
        let Some(e) = self.entries.get_mut(pin.index) else {
            return Err((PageError::Stale, pin));
        };
        if pin.pool != self.id || e.generation != pin.generation || e.pins == 0 {
            return Err((PageError::Stale, pin));
        }
        e.pins -= 1;
        Ok(())
    }
    pub fn quarantine(&mut self, address: u64) -> Result<(), PageError> {
        if !address.is_multiple_of(PAGE_SIZE) {
            return Err(PageError::Invalid);
        }
        let e = self
            .entries
            .iter_mut()
            .find(|e| !e.candidate && e.address == address)
            .ok_or(PageError::Invalid)?;
        if e.refs != 0 || e.pins != 0 {
            return Err(PageError::Busy);
        }
        if !e.usable {
            return Err(PageError::Invalid);
        }
        e.usable = false;
        e.bad = true;
        Ok(())
    }
    pub fn stats(&self) -> PhysicalStats {
        let mut s = PhysicalStats {
            tracked: N,
            usable: 0,
            reserved: 0,
            bad: 0,
            free: 0,
            resident: 0,
            references: 0,
            pinned: 0,
            reserve: self.reserve,
            offline: 0,
            draining: 0,
        };
        for e in &self.entries {
            if e.usable && e.online {
                s.usable += 1;
                if e.refs == 0 && e.pins == 0 && e.draining == 0 {
                    s.free += 1;
                } else if e.refs != 0 || e.pins != 0 {
                    s.resident += 1;
                }
            } else {
                s.reserved += 1;
            }
            s.bad += usize::from(e.bad);
            s.references += e.refs as usize;
            s.pinned += usize::from(e.pins != 0);
            s.offline += usize::from(e.usable && !e.online);
            s.draining += usize::from(e.draining != 0 && e.online);
        }
        s
    }
    pub fn configure_topology(&mut self, topology: Topology) -> Result<(), PageError> {
        if self
            .entries
            .iter()
            .any(|e| e.refs != 0 || e.pins != 0 || e.draining != 0)
        {
            return Err(PageError::Busy);
        }
        for e in self.entries.iter().filter(|e| e.usable) {
            topology.node_at(e.address)?;
        }
        for e in self.entries.iter_mut().filter(|e| e.usable) {
            e.node = topology.node_at(e.address)?;
        }
        self.topology = topology;
        Ok(())
    }
    pub fn topology(&self) -> &Topology {
        &self.topology
    }
    pub fn node_of(&self, page: &Page) -> Result<u8, PageError> {
        Ok(self.live(page.pool, page.index, page.generation)?.node)
    }
    pub fn split_run(&self, run: PageRun) -> Result<RunPages, (PageError, PageRun)> {
        if let Err(e) = self.validate_run(&run) {
            return Err((e, run));
        }
        Ok(RunPages { run, next: 0 })
    }
    /// Attach a platform-verified RAM span to unused metadata slots. Existing
    /// firmware/boot reservations, live pages, and prior RAM identities never move.
    pub fn add_region(&mut self, span: Span, node: u8) -> Result<(), PageError> {
        self.topology.validate(Placement::Bind(node))?;
        let end = span.end()?;
        if span.bytes == 0
            || !span.start.is_multiple_of(PAGE_SIZE)
            || !span.bytes.is_multiple_of(PAGE_SIZE)
            || self
                .excluded
                .iter()
                .flatten()
                .any(|r| r.start < end && span.start < r.start + r.bytes)
            || self
                .entries
                .iter()
                .any(|e| !e.candidate && e.address < end && e.address + PAGE_SIZE > span.start)
        {
            return Err(PageError::Invalid);
        }
        let count = usize::try_from(span.bytes / PAGE_SIZE).map_err(|_| PageError::Invalid)?;
        if count > N {
            return Err(PageError::Exhausted);
        }
        let first = (0..=N - count)
            .find(|&i| self.entries[i..i + count].iter().all(|e| e.candidate))
            .ok_or(PageError::Exhausted)?;
        let topology = self.topology.attach_memory(super::Affinity {
            start: span.start,
            bytes: span.bytes,
            node,
            hotpluggable: true,
        })?;
        for (i, e) in self.entries[first..first + count].iter_mut().enumerate() {
            *e = Entry {
                address: span.start + i as u64 * PAGE_SIZE,
                node,
                usable: true,
                online: true,
                candidate: false,
                ..Entry::EMPTY
            };
        }
        self.topology = topology;
        Ok(())
    }
    pub fn begin_offline(&mut self, span: Span) -> Result<OfflineRegion, PageError> {
        let end = span.end()?;
        if span.bytes == 0
            || !span.start.is_multiple_of(PAGE_SIZE)
            || !span.bytes.is_multiple_of(PAGE_SIZE)
        {
            return Err(PageError::Invalid);
        }
        let mut count = 0;
        let mut free = 0;
        let mut node = None;
        for e in self
            .entries
            .iter()
            .filter(|e| !e.candidate && span.start <= e.address && e.address < end)
        {
            if !e.usable || !e.online || e.draining != 0 || node.is_some_and(|n| n != e.node) {
                return Err(PageError::Busy);
            }
            node = Some(e.node);
            count += 1;
            free += usize::from(e.refs == 0 && e.pins == 0);
        }
        if count as u64 != span.bytes / PAGE_SIZE {
            return Err(PageError::Invalid);
        }
        if self.stats().free - free < self.reserve {
            return Err(PageError::Reserved);
        }
        let generation = self
            .sequence
            .checked_add(1)
            .ok_or(PageError::GenerationExhausted)?;
        self.sequence = generation;
        for e in self
            .entries
            .iter_mut()
            .filter(|e| !e.candidate && span.start <= e.address && e.address < end)
        {
            e.draining = generation;
        }
        Ok(OfflineRegion {
            pool: self.id,
            generation,
            start: span.start,
            bytes: span.bytes,
            node: node.ok_or(PageError::Invalid)?,
        })
    }
    fn validate_region(&self, r: &OfflineRegion) -> Result<(), PageError> {
        let mut count = 0;
        for e in self
            .entries
            .iter()
            .filter(|e| !e.candidate && r.start <= e.address && e.address < r.start + r.bytes)
        {
            if r.pool != self.id || e.draining != r.generation || e.node != r.node {
                return Err(PageError::Stale);
            }
            count += 1;
        }
        if count as u64 != r.bytes / PAGE_SIZE {
            return Err(PageError::Stale);
        }
        Ok(())
    }
    pub(crate) fn validate_offline(&self, r: &OfflineRegion) -> Result<(), PageError> {
        self.validate_region(r)
    }
    pub fn finish_offline(&mut self, r: &OfflineRegion) -> Result<(), PageError> {
        self.validate_region(r)?;
        if self.entries.iter().any(|e| {
            !e.candidate
                && r.start <= e.address
                && e.address < r.start + r.bytes
                && (e.refs != 0 || e.pins != 0)
        }) {
            return Err(PageError::Busy);
        }
        for e in self
            .entries
            .iter_mut()
            .filter(|e| !e.candidate && r.start <= e.address && e.address < r.start + r.bytes)
        {
            e.online = false;
        }
        Ok(())
    }
    pub fn online(&mut self, r: OfflineRegion) -> Result<(), (PageError, OfflineRegion)> {
        if let Err(e) = self.validate_region(&r) {
            return Err((e, r));
        }
        for e in self
            .entries
            .iter_mut()
            .filter(|e| !e.candidate && r.start <= e.address && e.address < r.start + r.bytes)
        {
            e.online = true;
            e.draining = 0;
        }
        Ok(())
    }
}

#[cfg(test)]
mod invariant_tests {
    use super::*;
    use core::{assert, assert_eq};
    fn pool() -> PhysicalMemory<2> {
        PhysicalMemory::new(
            0,
            &[MemoryRegion {
                start: 0,
                bytes: 8192,
                kind: MemoryKind::Usable,
            }],
            &[],
            0,
        )
        .unwrap()
    }
    #[test]
    fn stale_generation_cannot_release_reallocated_frame() {
        let mut p = pool();
        let a = p.allocate(false).unwrap();
        let stale = Page {
            pool: a.pool,
            index: a.index,
            generation: a.generation,
        };
        p.release(a).unwrap();
        let b = p.allocate(false).unwrap();
        let before = p.stats();
        assert_eq!(p.release(stale).unwrap_err().0, PageError::Stale);
        assert_eq!(p.stats(), before);
        p.release(b).unwrap();
    }
    #[test]
    fn namespace_and_reference_exhaustion_never_wrap() {
        let mut p = pool();
        p.sequence = u64::MAX;
        let before = p.stats();
        assert_eq!(p.allocate(false), Err(PageError::GenerationExhausted));
        assert_eq!(p.stats(), before);
        p.sequence = 0;
        let a = p.allocate(false).unwrap();
        p.entries[a.index].refs = u16::MAX;
        assert_eq!(p.retain(&a), Err(PageError::RefOverflow));
        assert_eq!(p.references(&a), Ok(u16::MAX));
        p.entries[a.index].pins = u16::MAX;
        assert_eq!(p.pin(&a), Err(PageError::RefOverflow));
        assert!(p.is_pinned(&a).unwrap());
    }
}
