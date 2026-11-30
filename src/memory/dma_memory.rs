//! Device-owned pages share the VM authority without exposing its live VMA tokens.
use super::{Backend, MemoryManager, Page, PageError, PagePin, PageRun, PhysicalMemory, RunPages};

mod sealed {
    pub trait Sealed {}
}
impl<const N: usize> sealed::Sealed for PhysicalMemory<N> {}
impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize> sealed::Sealed
    for MemoryManager<B, F, V, M, C>
{
}
/// Only the original memory authorities implement this interface. Each release
/// still requires an unforgeable pool/generation-bound page or run token.
/// It grants no access to task/VMA page tokens, mappings, CR3 or the backend.
pub trait DmaMemory: sealed::Sealed {
    fn allocate_run(
        &mut self,
        pages: usize,
        alignment: usize,
        pinned: bool,
    ) -> Result<PageRun, PageError>;
    fn run_address(&self, run: &PageRun) -> Result<u64, PageError>;
    fn release_run(&mut self, run: PageRun) -> Result<(), (PageError, PageRun)>;
    fn split_run(&self, run: PageRun) -> Result<RunPages, (PageError, PageRun)>;
    fn address(&self, page: &Page) -> Result<u64, PageError>;
    fn pin(&mut self, page: &Page) -> Result<PagePin, PageError>;
    fn unpin(&mut self, pin: PagePin) -> Result<(), (PageError, PagePin)>;
    fn release(&mut self, page: Page) -> Result<(), (PageError, Page)>;
}
impl<const N: usize> DmaMemory for PhysicalMemory<N> {
    fn allocate_run(
        &mut self,
        pages: usize,
        alignment: usize,
        pinned: bool,
    ) -> Result<PageRun, PageError> {
        PhysicalMemory::allocate_run(self, pages, alignment, pinned)
    }
    fn run_address(&self, run: &PageRun) -> Result<u64, PageError> {
        PhysicalMemory::run_address(self, run)
    }
    fn release_run(&mut self, run: PageRun) -> Result<(), (PageError, PageRun)> {
        PhysicalMemory::release_run(self, run)
    }
    fn split_run(&self, run: PageRun) -> Result<RunPages, (PageError, PageRun)> {
        PhysicalMemory::split_run(self, run)
    }
    fn address(&self, page: &Page) -> Result<u64, PageError> {
        PhysicalMemory::address(self, page)
    }
    fn pin(&mut self, page: &Page) -> Result<PagePin, PageError> {
        PhysicalMemory::pin(self, page)
    }
    fn unpin(&mut self, pin: PagePin) -> Result<(), (PageError, PagePin)> {
        PhysicalMemory::unpin(self, pin)
    }
    fn release(&mut self, page: Page) -> Result<(), (PageError, Page)> {
        PhysicalMemory::release(self, page)
    }
}
