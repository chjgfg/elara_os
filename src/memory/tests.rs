use super::*;
use core::alloc::Layout;
use std::{assert, assert_eq, matches, vec::Vec};
pub(super) fn pool<const N: usize>(reserve: usize) -> PhysicalMemory<N> {
    PhysicalMemory::new(
        0,
        &[MemoryRegion {
            start: 0,
            bytes: N as u64 * PAGE_SIZE,
            kind: MemoryKind::Usable,
        }],
        &[],
        reserve,
    )
    .unwrap()
}
#[test]
fn firmware_holes_partial_pages_and_explicit_reservations_override_usable() {
    let p = PhysicalMemory::<8>::new(
        0,
        &[
            MemoryRegion {
                start: 1,
                bytes: 8 * PAGE_SIZE - 1,
                kind: MemoryKind::Usable,
            },
            MemoryRegion {
                start: 2 * PAGE_SIZE + 10,
                bytes: 1,
                kind: MemoryKind::Reserved,
            },
        ],
        &[Span {
            start: 4 * PAGE_SIZE,
            bytes: 2 * PAGE_SIZE,
        }],
        0,
    )
    .unwrap();
    assert_eq!(p.stats().free, 4);
    assert_eq!(p.stats().reserved, 4);
}
#[test]
fn allocation_reserve_contiguous_alignment_and_failure_are_atomic() {
    let mut p = pool::<16>(2);
    let a = p.allocate_run(8, 8, false).unwrap();
    assert_eq!(p.run_address(&a), Ok(0));
    let b = p.allocate_run(6, 1, false).unwrap();
    assert_eq!(p.allocate(false), Err(PageError::Reserved));
    let before = p.stats();
    assert_eq!(p.allocate_run(3, 1, true), Err(PageError::Exhausted));
    assert_eq!(p.stats(), before);
    p.release_run(a).unwrap();
    p.release_run(b).unwrap();
    assert_eq!(p.stats().free, 16);
}
#[test]
fn references_and_pin_keep_last_page_resident_until_every_owner_releases() {
    let mut p = pool::<2>(0);
    let a = p.allocate(false).unwrap();
    let b = p.retain(&a).unwrap();
    let pin = p.pin(&a).unwrap();
    assert_eq!(p.references(&a), Ok(2));
    p.release(a).unwrap();
    p.release(b).unwrap();
    assert_eq!(p.stats().free, 1);
    p.unpin(pin).unwrap();
    assert_eq!(p.stats().free, 2);
}
#[test]
fn foreign_pool_tokens_are_rejected_without_destroying_ownership() {
    let mut a = pool::<2>(0);
    let mut b = pool::<2>(0);
    let token = a.allocate(false).unwrap();
    let other = b.allocate(false).unwrap();
    let (error, token) = b.release(token).unwrap_err();
    assert_eq!(error, PageError::Stale);
    assert_eq!(b.stats().resident, 1);
    a.release(token).unwrap();
    b.release(other).unwrap();
}
#[test]
fn bad_pages_and_live_quarantine_are_distinguished() {
    let mut p = pool::<2>(0);
    let a = p.allocate(false).unwrap();
    assert_eq!(p.quarantine(0), Err(PageError::Busy));
    p.release(a).unwrap();
    p.quarantine(0).unwrap();
    assert_eq!(p.stats().bad, 1);
    let b = p.allocate(false).unwrap();
    assert_eq!(p.address(&b), Ok(PAGE_SIZE));
}
#[test]
fn physical_map_overflow_and_invalid_spans_fail_closed() {
    assert!(matches!(
        PhysicalMemory::<2>::new(u64::MAX, &[], &[], 0),
        Err(PageError::Invalid)
    ));
    assert!(matches!(
        PhysicalMemory::<2>::new(
            0,
            &[MemoryRegion {
                start: u64::MAX,
                bytes: 2,
                kind: MemoryKind::Usable
            }],
            &[],
            0
        ),
        Err(PageError::Invalid)
    ));
}
#[test]
fn heap_honors_alignment_and_coalesces_every_free_extent() {
    let mut h = Heap::<64>::new(0x1003, 32768).unwrap();
    let mut blocks = Vec::new();
    for align in [1, 2, 8, 64, 4096] {
        let b = h
            .allocate(Layout::from_size_align(37, align).unwrap())
            .unwrap();
        assert_eq!(h.address(&b).unwrap() % align, 0);
        blocks.push(b);
    }
    while let Some(b) = blocks.pop() {
        h.deallocate(b).unwrap();
    }
    assert_eq!(h.stats().free, 32768);
    assert_eq!(h.stats().extents, 1);
    assert_eq!(h.stats().blocks, 0);
}
#[test]
fn heap_foreign_handles_and_capacity_failure_preserve_state() {
    let mut a = Heap::<8>::new(0, 64).unwrap();
    let mut b = Heap::<8>::new(0, 64).unwrap();
    let x = a.allocate(Layout::from_size_align(32, 1).unwrap()).unwrap();
    let (error, x) = b.deallocate(x).unwrap_err();
    assert_eq!(error, HeapError::Stale);
    a.deallocate(x).unwrap();
    let before = a.stats();
    assert_eq!(
        a.allocate(Layout::from_size_align(65, 1).unwrap()),
        Err(HeapError::Exhausted)
    );
    assert_eq!(a.stats(), before);
}
#[test]
fn heap_metadata_exhaustion_is_not_reported_as_physical_oom() {
    let mut h = Heap::<1>::new(3, 100).unwrap();
    let before = h.stats();
    assert_eq!(
        h.allocate(Layout::from_size_align(1, 8).unwrap()),
        Err(HeapError::MetadataFull)
    );
    assert_eq!(h.stats(), before);
}
