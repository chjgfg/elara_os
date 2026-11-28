use super::instance;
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
    usable: bool,
    bad: bool,
    refs: u16,
    pins: u16,
    generation: u64,
}
impl Entry {
    const EMPTY: Self = Self {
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
}
pub struct PhysicalMemory<const N: usize> {
    id: u64,
    base: u64,
    entries: [Entry; N],
    reserve: usize,
    sequence: u64,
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
        let mut this = Self {
            id: instance(),
            base,
            entries: [Entry::EMPTY; N],
            reserve,
            sequence: 0,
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
        Ok(self.base + page.index as u64 * PAGE_SIZE)
    }
    pub fn run_address(&self, run: &PageRun) -> Result<u64, PageError> {
        self.validate_run(run)?;
        Ok(self.base + run.first as u64 * PAGE_SIZE)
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
        if pages == 0 || pages > N || !alignment_pages.is_power_of_two() {
            return Err(PageError::Invalid);
        }
        let free = self.stats().free;
        if free < pages {
            return Err(PageError::Exhausted);
        }
        if !protected && free - pages < self.reserve {
            return Err(PageError::Reserved);
        }
        let first = (0..=N - pages)
            .find(|&i| {
                ((self.base / PAGE_SIZE) + i as u64).is_multiple_of(alignment_pages as u64)
                    && self.entries[i..i + pages]
                        .iter()
                        .all(|e| e.usable && e.refs == 0 && e.pins == 0)
            })
            .ok_or(PageError::Exhausted)?;
        let generation = self
            .sequence
            .checked_add(1)
            .ok_or(PageError::GenerationExhausted)?;
        self.sequence = generation;
        for e in &mut self.entries[first..first + pages] {
            e.refs = 1;
            e.generation = generation;
        }
        Ok(PageRun {
            pool: self.id,
            first,
            pages,
            generation,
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
        let offset = address.checked_sub(self.base).ok_or(PageError::Invalid)?;
        if !offset.is_multiple_of(PAGE_SIZE) {
            return Err(PageError::Invalid);
        }
        let e = self
            .entries
            .get_mut((offset / PAGE_SIZE) as usize)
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
        };
        for e in &self.entries {
            if e.usable {
                s.usable += 1;
                if e.refs == 0 && e.pins == 0 {
                    s.free += 1;
                } else {
                    s.resident += 1;
                }
            } else {
                s.reserved += 1;
            }
            s.bad += usize::from(e.bad);
            s.references += e.refs as usize;
            s.pinned += usize::from(e.pins != 0);
        }
        s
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
