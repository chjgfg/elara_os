use super::instance;
use core::alloc::Layout;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeapError {
    Invalid,
    Exhausted,
    MetadataFull,
    Stale,
    GenerationExhausted,
}
#[derive(Debug, PartialEq, Eq)]
pub struct HeapBlock {
    heap: u64,
    id: u64,
    offset: usize,
    bytes: usize,
    alignment: usize,
}
impl HeapBlock {
    pub const fn offset(&self) -> usize {
        self.offset
    }
    pub const fn bytes(&self) -> usize {
        self.bytes
    }
    pub const fn alignment(&self) -> usize {
        self.alignment
    }
}
#[derive(Clone, Copy)]
struct Extent {
    offset: usize,
    bytes: usize,
    id: u64,
    requested: usize,
    alignment: usize,
}
impl Extent {
    const EMPTY: Self = Self {
        offset: 0,
        bytes: 0,
        id: 0,
        requested: 0,
        alignment: 1,
    };
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeapStats {
    pub capacity: usize,
    pub allocated: usize,
    pub free: usize,
    pub blocks: usize,
    pub extents: usize,
    pub high_water: usize,
}
/// First-fit, bounded extent allocator. The caller owns and backs the arena.
/// It never dereferences addresses and cannot fall back to a host allocator.
pub struct Heap<const E: usize> {
    id: u64,
    base: usize,
    bytes: usize,
    extents: [Extent; E],
    count: usize,
    sequence: u64,
    high_water: usize,
}

impl<const E: usize> Heap<E> {
    pub fn new(base: usize, bytes: usize) -> Result<Self, HeapError> {
        if E == 0 || bytes == 0 || base.checked_add(bytes).is_none() {
            return Err(HeapError::Invalid);
        }
        let mut this = Self {
            id: instance(),
            base,
            bytes,
            extents: [Extent::EMPTY; E],
            count: 1,
            sequence: 0,
            high_water: 0,
        };
        this.extents[0].bytes = bytes;
        Ok(this)
    }
    pub fn address(&self, block: &HeapBlock) -> Result<usize, HeapError> {
        self.validate(block)?;
        Ok(self.base + block.offset)
    }
    fn validate(&self, block: &HeapBlock) -> Result<usize, HeapError> {
        if block.heap != self.id {
            return Err(HeapError::Stale);
        }
        self.extents[..self.count]
            .iter()
            .position(|e| {
                e.id != 0
                    && e.id == block.id
                    && e.offset == block.offset
                    && e.requested == block.bytes
                    && e.alignment == block.alignment
            })
            .ok_or(HeapError::Stale)
    }
    pub fn allocate(&mut self, layout: Layout) -> Result<HeapBlock, HeapError> {
        let needed = layout.size().max(1);
        let align = layout.align();
        let mut selected = None;
        let mut metadata_limited = false;
        for (i, e) in self.extents[..self.count].iter().enumerate() {
            if e.id != 0 {
                continue;
            }
            let Some(address) = (self.base + e.offset)
                .checked_add(align - 1)
                .map(|v| v & !(align - 1))
            else {
                continue;
            };
            let start = address - self.base;
            let Some(end) = start.checked_add(needed) else {
                continue;
            };
            if end > e.offset + e.bytes {
                continue;
            }
            let extra = usize::from(start > e.offset) + usize::from(end < e.offset + e.bytes);
            if self.count + extra > E {
                metadata_limited = true;
                continue;
            }
            selected = Some((i, start, end, extra));
            break;
        }
        let Some((i, start, end, extra)) = selected else {
            return Err(if metadata_limited {
                HeapError::MetadataFull
            } else {
                HeapError::Exhausted
            });
        };
        let id = self
            .sequence
            .checked_add(1)
            .ok_or(HeapError::GenerationExhausted)?;
        let old = self.extents[i];
        self.extents.copy_within(i + 1..self.count, i + 1 + extra);
        self.count += extra;
        let mut at = i;
        if start > old.offset {
            self.extents[at] = Extent {
                offset: old.offset,
                bytes: start - old.offset,
                ..Extent::EMPTY
            };
            at += 1;
        }
        self.extents[at] = Extent {
            offset: start,
            bytes: needed,
            id,
            requested: layout.size(),
            alignment: align,
        };
        at += 1;
        if end < old.offset + old.bytes {
            self.extents[at] = Extent {
                offset: end,
                bytes: old.offset + old.bytes - end,
                ..Extent::EMPTY
            };
        }
        self.sequence = id;
        self.high_water = self.high_water.max(self.stats().allocated);
        Ok(HeapBlock {
            heap: self.id,
            id,
            offset: start,
            bytes: layout.size(),
            alignment: align,
        })
    }
    pub fn deallocate(&mut self, block: HeapBlock) -> Result<(), (HeapError, HeapBlock)> {
        let i = match self.validate(&block) {
            Ok(i) => i,
            Err(e) => return Err((e, block)),
        };
        self.extents[i].id = 0;
        self.extents[i].requested = 0;
        self.extents[i].alignment = 1;
        let mut i = 0;
        while i + 1 < self.count {
            if self.extents[i].id == 0 && self.extents[i + 1].id == 0 {
                self.extents[i].bytes += self.extents[i + 1].bytes;
                self.extents.copy_within(i + 2..self.count, i + 1);
                self.count -= 1;
                self.extents[self.count] = Extent::EMPTY;
            } else {
                i += 1;
            }
        }
        Ok(())
    }
    pub fn stats(&self) -> HeapStats {
        let mut s = HeapStats {
            capacity: self.bytes,
            allocated: 0,
            free: 0,
            blocks: 0,
            extents: self.count,
            high_water: self.high_water,
        };
        for e in &self.extents[..self.count] {
            if e.id == 0 {
                s.free += e.bytes;
            } else {
                s.allocated += e.bytes;
                s.blocks += 1;
            }
        }
        s
    }
}

#[cfg(test)]
mod invariant_tests {
    use super::*;
    use std::{assert, assert_eq, vec::Vec};
    #[test]
    fn heap_generation_never_wraps_and_randomized_extents_never_overlap() {
        let mut h = Heap::<256>::new(0x1003, 32768).unwrap();
        h.sequence = u64::MAX;
        let before = h.stats();
        assert_eq!(
            h.allocate(Layout::new::<u64>()),
            Err(HeapError::GenerationExhausted)
        );
        assert_eq!(h.stats(), before);
        h.sequence = 0;
        let mut seed = 7u64;
        let mut blocks: Vec<HeapBlock> = Vec::new();
        for _ in 0..2000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            if !blocks.is_empty() && seed & 3 == 0 {
                let b = blocks.swap_remove(seed as usize % blocks.len());
                h.deallocate(b).unwrap();
            } else {
                let layout =
                    Layout::from_size_align((seed as usize % 256) + 1, 1 << ((seed >> 32) % 9))
                        .unwrap();
                if let Ok(b) = h.allocate(layout) {
                    let start = h.address(&b).unwrap();
                    assert_eq!(start % layout.align(), 0);
                    for old in &blocks {
                        let previous = h.address(old).unwrap();
                        assert!(start + b.bytes() <= previous || previous + old.bytes() <= start);
                    }
                    blocks.push(b);
                }
            }
            let stats = h.stats();
            assert_eq!(stats.allocated + stats.free, stats.capacity);
            assert_eq!(stats.blocks, blocks.len());
        }
        for b in blocks {
            h.deallocate(b).unwrap();
        }
        assert_eq!(h.stats().extents, 1);
        assert_eq!(h.stats().free, 32768);
    }
}
