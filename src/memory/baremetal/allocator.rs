use crate::memory::{Heap, HeapBlock};
use core::{
    alloc::{GlobalAlloc, Layout},
    cell::UnsafeCell,
    ptr::null_mut,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};
struct State {
    heap: Option<Heap<1024>>,
    blocks: [Option<HeapBlock>; 512],
}
pub struct KernelAllocator {
    busy: AtomicBool,
    owner: AtomicUsize,
    state: UnsafeCell<State>,
}
// Cross-CPU lock. Local recursion fails, contention waits while serving IPIs.
unsafe impl Sync for KernelAllocator {}
impl KernelAllocator {
    pub const fn new() -> Self {
        Self {
            busy: AtomicBool::new(false),
            owner: AtomicUsize::new(usize::MAX),
            state: UnsafeCell::new(State {
                heap: None,
                blocks: [const { None }; 512],
            }),
        }
    }
    pub fn initialize(&self, base: usize, bytes: usize) {
        let _guard = self.lock().expect("recursive heap initialization");
        unsafe {
            let state = &mut *self.state.get();
            assert!(state.heap.is_none());
            state.heap = Some(Heap::new(base, bytes).expect("heap arena"));
        }
    }
    pub fn allocated(&self) -> usize {
        let _guard = self.lock().expect("recursive heap statistics");
        let bytes = unsafe {
            (*self.state.get())
                .heap
                .as_ref()
                .expect("heap")
                .stats()
                .allocated
        };
        bytes
    }
}
struct Guard<'a> {
    allocator: &'a KernelAllocator,
    flags: u64,
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.allocator.owner.store(usize::MAX, Ordering::Relaxed);
        self.allocator.busy.store(false, Ordering::Release);
        if self.flags & 512 != 0 {
            unsafe {
                core::arch::asm!("sti", options(nostack));
            }
        }
    }
}
impl KernelAllocator {
    fn lock(&self) -> Option<Guard<'_>> {
        let flags;
        unsafe {
            core::arch::asm!("pushfq","pop {}","cli",out(reg)flags);
        }
        let cpu = crate::smp::cpu();
        if self.owner.load(Ordering::Relaxed) == cpu {
            if flags & 512 != 0 {
                unsafe {
                    core::arch::asm!("sti", options(nostack));
                }
            }
            return None;
        }
        while self
            .busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            crate::smp::service_wait();
        }
        self.owner.store(cpu, Ordering::Relaxed);
        Some(Guard {
            allocator: self,
            flags,
        })
    }
}
unsafe impl GlobalAlloc for KernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let Some(_guard) = self.lock() else {
            return null_mut();
        };
        let state = &mut *self.state.get();
        let Some(at) = state.blocks.iter().position(Option::is_none) else {
            return null_mut();
        };
        let Some(heap) = state.heap.as_mut() else {
            return null_mut();
        };
        match heap.allocate(layout) {
            Ok(block) => {
                let address = heap.address(&block).expect("heap block");
                state.blocks[at] = Some(block);
                address as *mut u8
            }
            Err(_) => null_mut(),
        }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        let _guard = self.lock().expect("recursive allocator deallocation");
        let state = &mut *self.state.get();
        let heap = state.heap.as_mut().expect("heap");
        let at = state
            .blocks
            .iter()
            .position(|b| {
                b.as_ref().is_some_and(|b| {
                    heap.address(b) == Ok(pointer as usize)
                        && b.bytes() == layout.size()
                        && b.alignment() == layout.align()
                })
            })
            .expect("owned allocation");
        heap.deallocate(state.blocks[at].take().expect("allocation"))
            .expect("heap ownership");
    }
}
