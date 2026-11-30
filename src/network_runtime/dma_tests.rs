use super::*;

fn bound() -> (crate::device::Registry, crate::device::DeviceId) {
    use crate::device::{
        pci::{Address, Function},
        Driver, Registry, Resource, ResourceKind,
    };
    let mut registry = Registry::new();
    let id = registry
        .discover(Function {
            address: Address::new(0, 1, 0).unwrap(),
            vendor: 0x1af4,
            device: 0x1041,
            class: 2,
            subclass: 0,
            interface: 0,
            header: 0,
            irq: 11,
        })
        .unwrap();
    registry
        .bind(
            id,
            Driver::VirtioNet,
            &[Resource {
                kind: ResourceKind::Mmio,
                start: 0xf0000000,
                length: 4096,
            }],
        )
        .unwrap();
    (registry, id)
}
struct Stop(crate::device::Quiescence);
impl crate::device::Control for Stop {
    fn quiesce(&mut self) -> Result<crate::device::Quiescence, crate::device::Error> {
        Ok(self.0)
    }
}

#[test]
fn dma_and_process_pages_share_the_original_runtime_authority() {
    use crate::device::{Dma, Quiescence};
    let mut r = runtime(10000);
    let original = r.stats().physical;
    let (mut registry, id) = bound();
    let mut dma: Dma<4> = Dma::new(6);
    let lease = dma
        .allocate(&mut registry, id, r.dma_memory(), 3 * 4096, u64::MAX)
        .unwrap();
    assert_eq!(r.stats().physical.free, original.free - 3);
    assert_eq!(r.stats().physical.pinned, original.pinned + 3);
    let boot = spawn(&mut r, 10000);
    let mut bytes = [0; 16];
    r.read_user(boot.pid, boot.entry, &mut bytes).unwrap();
    assert_eq!(&bytes, b"ELARA ELF BYTES!");
    assert!(r.stats().physical.free < original.free - 3);
    r.exit(boot.pid, crate::user_runtime::Exit::Code(0))
        .unwrap();
    assert_eq!(r.dispatch().unwrap(), None);
    r.reap_root(boot.pid).unwrap();
    assert_eq!(r.stats().physical.free, original.free - 3);
    assert_eq!(r.stats().physical.pinned, original.pinned + 3);
    registry.stop(id, &mut Stop(Quiescence::Complete)).unwrap();
    dma.release(&mut registry, r.dma_memory(), lease).unwrap();
    assert_eq!(r.stats().physical, original);
}

#[test]
fn foreign_runtime_rejection_preserves_the_exact_lease_and_both_pools() {
    use crate::device::{Dma, Error, Quiescence};
    let mut a = runtime(10000);
    let mut b = runtime(10000);
    let (mut registry, id) = bound();
    let mut dma: Dma<4> = Dma::new(6);
    let lease = dma
        .allocate(&mut registry, id, a.dma_memory(), 3 * 4096, u64::MAX)
        .unwrap();
    let before_a = a.stats().physical;
    let before_b = b.stats().physical;
    registry.stop(id, &mut Stop(Quiescence::Complete)).unwrap();
    let (error, lease) = dma
        .release(&mut registry, b.dma_memory(), lease)
        .unwrap_err();
    assert_eq!(error, Error::Stale);
    assert_eq!(a.stats().physical, before_a);
    assert_eq!(b.stats().physical, before_b);
    assert_eq!(dma.stats().pages, 3);
    dma.release(&mut registry, a.dma_memory(), lease).unwrap();
    assert_eq!(a.stats().physical.free, before_a.free + 3);
    assert_eq!(b.stats().physical, before_b);
}

#[test]
fn publication_and_partial_stop_keep_runtime_dma_until_acknowledged() {
    use crate::device::{Dma, Error, Quiescence};
    let mut r = runtime(10000);
    let original = r.stats().physical;
    let (mut registry, id) = bound();
    let mut dma: Dma<4> = Dma::new(6);
    let lease = dma
        .allocate(&mut registry, id, r.dma_memory(), 3 * 4096, u64::MAX)
        .unwrap();
    dma.publish(&registry, id, &lease).unwrap();
    registry.start(id).unwrap();
    let result = dma.release(&mut registry, r.dma_memory(), lease);
    assert!(result.is_err());
    let (error, lease) = result.unwrap_err();
    assert_eq!(error, Error::Busy);
    assert_eq!(
        registry.stop(id, &mut Stop(Quiescence::Pending)).unwrap(),
        Quiescence::Pending
    );
    let result = dma.release(&mut registry, r.dma_memory(), lease);
    assert!(result.is_err());
    let (error, lease) = result.unwrap_err();
    assert_eq!(error, Error::Busy);
    assert_eq!(r.stats().physical.pinned, original.pinned + 3);
    assert_eq!(r.stats().physical.free, original.free - 3);
    registry.stop(id, &mut Stop(Quiescence::Complete)).unwrap();
    dma.release(&mut registry, r.dma_memory(), lease).unwrap();
    assert_eq!(r.stats().physical, original);
}

#[test]
fn dma_exhaustion_blocks_process_loading_and_release_restores_capacity() {
    use crate::device::Dma;
    let mut r = runtime(10000);
    let original = r.stats().physical;
    let (mut registry, id) = bound();
    let mut dma: Dma<16> = Dma::new(128);
    let mut leases = Vec::new();
    for _ in 0..16 {
        leases.push(
            dma.allocate(&mut registry, id, r.dma_memory(), 8 * 4096, u64::MAX)
                .unwrap(),
        );
    }
    let full = r.stats().physical;
    assert_eq!(full.free, original.free - 128);
    assert!(r
        .spawn(&elf(), crate::user_runtime::Spawn::default())
        .is_err());
    assert_eq!(r.stats().physical, full);
    for lease in leases {
        dma.release(&mut registry, r.dma_memory(), lease).unwrap();
    }
    assert_eq!(r.stats().physical, original);
    let boot = spawn(&mut r, 10000);
    r.exit(boot.pid, crate::user_runtime::Exit::Code(0))
        .unwrap();
    assert_eq!(r.dispatch().unwrap(), None);
    r.reap_root(boot.pid).unwrap();
    assert_eq!(r.stats().physical, original);
}

#[test]
fn facade_retains_failed_pin_and_page_tokens_for_the_original_runtime() {
    use crate::memory::DmaMemory;
    let mut a = runtime(10000);
    let mut b = runtime(10000);
    let before_a = a.stats().physical;
    let before_b = b.stats().physical;
    let run = a.dma_memory().allocate_run(1, 1, false).unwrap();
    assert_eq!(b.dma_memory().run_address(&run), Err(PageError::Stale));
    let result = b.dma_memory().release_run(run);
    assert!(result.is_err());
    let (error, run) = result.unwrap_err();
    assert_eq!(error, PageError::Stale);
    let result = b.dma_memory().split_run(run);
    assert!(result.is_err());
    let (error, run) = result.err().unwrap();
    assert_eq!(error, PageError::Stale);
    let page = a.dma_memory().split_run(run).unwrap().next().unwrap();
    assert_eq!(b.dma_memory().address(&page), Err(PageError::Stale));
    assert_eq!(b.dma_memory().pin(&page), Err(PageError::Stale));
    let pin = a.dma_memory().pin(&page).unwrap();
    let result = b.dma_memory().unpin(pin);
    assert!(result.is_err());
    let (error, pin) = result.unwrap_err();
    assert_eq!(error, crate::memory::PageError::Stale);
    let result = b.dma_memory().release(page);
    assert!(result.is_err());
    let (error, page) = result.unwrap_err();
    assert_eq!(error, crate::memory::PageError::Stale);
    assert_eq!(b.stats().physical, before_b);
    assert_eq!(a.stats().physical.free, before_a.free - 1);
    assert_eq!(a.stats().physical.pinned, before_a.pinned + 1);
    a.dma_memory().unpin(pin).unwrap();
    a.dma_memory().release(page).unwrap();
    assert_eq!(a.stats().physical, before_a);
    assert_eq!(b.stats().physical, before_b);
    let run = a.dma_memory().allocate_run(2, 2, false).unwrap();
    assert_eq!(a.dma_memory().run_address(&run).unwrap() % 8192, 0);
    assert_eq!(run.pages(), 2);
    a.dma_memory().release_run(run).unwrap();
    assert_eq!(a.stats().physical, before_a);
}
