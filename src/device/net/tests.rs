use super::*;
use crate::device::{pci, Control, Driver, Quiescence, Resource, ResourceKind};

#[test]
fn irq_epochs_require_a_fresh_event_and_never_wrap_or_consume_peer_credit() {
    let mut rx = InterruptEpoch::new(0).unwrap();
    let mut tx = InterruptEpoch::new(0).unwrap();
    assert_eq!(rx.observe(0), Ok(false));
    assert_eq!(rx.observe(1), Ok(true));
    assert_eq!(rx.observe(1), Ok(false));
    assert_eq!(tx.observe(1), Ok(true));
    assert_eq!(rx.observe(4), Ok(true));
    assert_eq!(rx.observe(3), Err(Error::Protocol));
    assert_eq!(rx.observe(u64::MAX), Err(Error::Protocol));
    assert_eq!(rx.observe(4), Ok(false));
    assert!(InterruptEpoch::new(u64::MAX).is_err());
}

fn running() -> (Registry, DeviceId) {
    let mut registry = Registry::new();
    let id = registry
        .discover(pci::Function {
            address: pci::Address::new(0, 3, 0).unwrap(),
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
    registry.start(id).unwrap();
    (registry, id)
}
struct Stop(Quiescence);
impl Control for Stop {
    fn quiesce(&mut self) -> Result<Quiescence, Error> {
        Ok(self.0)
    }
}
#[test]
fn receive_completion_retains_credit_until_consumed() {
    let (registry, id) = running();
    let mut ring = Ring::new(id, Direction::Receive);
    let t = ring.post(&registry, BUFFER_BYTES, 10, 5).unwrap();
    assert_eq!(ring.expire(&t, 999), Ok(Expiry::Waiting));
    assert_eq!(ring.complete(&t, 1, 0, 72), Ok(60));
    assert_eq!(ring.state(), RingState::Completed(60));
    assert_eq!(
        ring.post(&registry, BUFFER_BYTES, 1000, 5),
        Err(Error::Busy)
    );
    assert_eq!(ring.consume(&t), Ok(60));
    let next = ring.post(&registry, BUFFER_BYTES, 1000, 5).unwrap();
    assert_eq!(ring.consume(&t), Err(Error::Stale));
    assert_eq!(
        ring.complete(&next, 2, 0, BUFFER_BYTES as u32),
        Ok(FRAME_BYTES)
    );
}
#[test]
fn transmit_deadline_and_cancel_require_confirmed_reset() {
    let (mut registry, id) = running();
    let mut ring = Ring::new(id, Direction::Transmit);
    let t = ring.post(&registry, 72, 10, 5).unwrap();
    assert_eq!(ring.expire(&t, 9), Err(Error::ClockReversed));
    assert_eq!(ring.expire(&t, 14), Ok(Expiry::Waiting));
    assert_eq!(ring.expire(&t, 15), Ok(Expiry::ResetRequired));
    assert_eq!(ring.consume(&t), Err(Error::Busy));
    assert_eq!(ring.post(&registry, 72, 16, 5), Err(Error::NotRunning));
    registry.stop(id, &mut Stop(Quiescence::Pending)).unwrap();
    assert_eq!(ring.reset(&registry), Err(Error::Busy));
    registry.stop(id, &mut Stop(Quiescence::Complete)).unwrap();
    ring.reset(&registry).unwrap();
    assert_eq!(ring.consume(&t), Err(Error::Stale));
    assert_eq!(ring.state(), RingState::Retired);
    let (registry, id) = running();
    let mut ring = Ring::new(id, Direction::Transmit);
    let t = ring.post(&registry, 72, 0, 5).unwrap();
    ring.cancel(&t).unwrap();
    assert_eq!(ring.complete(&t, 1, 0, 0), Err(Error::NotRunning));
    assert_eq!(ring.consume(&t), Err(Error::Busy));
    assert_eq!(ring.post(&registry, 72, 1, 5), Err(Error::NotRunning));
}
#[test]
fn malformed_completions_quarantine_without_recycling() {
    let (registry, id) = running();
    for (index, head, length) in [(0, 0, 72), (2, 0, 72), (1, 1, 72), (1, 0, 25), (1, 0, 1527)] {
        let mut ring = Ring::new(id, Direction::Receive);
        let t = ring.post(&registry, BUFFER_BYTES, 0, 5).unwrap();
        assert_eq!(ring.complete(&t, index, head, length), Err(Error::Protocol));
        assert_eq!(ring.state(), RingState::NeedsReset);
        assert_eq!(ring.consume(&t), Err(Error::Busy));
    }
    let mut ring = Ring::new(id, Direction::Transmit);
    let t = ring.post(&registry, 72, 0, 5).unwrap();
    assert_eq!(ring.complete(&t, 1, 0, 1), Err(Error::Protocol));
}
#[test]
fn owner_namespace_generation_wrap_and_header_gates_hold() {
    assert_eq!(transmit_bytes(1514, 1500), Ok(BUFFER_BYTES));
    assert_eq!(transmit_bytes(83, 68), Err(Error::Invalid));
    assert_eq!(transmit_bytes(82, 68), Ok(94));
    assert_eq!(transmit_bytes(14, usize::MAX), Err(Error::Invalid));
    assert_eq!(transmit_bytes(13, 1500), Err(Error::Invalid));
    let (registry, id) = running();
    let (foreign, _) = running();
    let mut ring = Ring::new(id, Direction::Transmit);
    assert_eq!(ring.post(&foreign, 72, 0, 5), Err(Error::Stale));
    assert_eq!(ring.post(&registry, 25, 0, 5), Err(Error::Invalid));
    assert_eq!(ring.post(&registry, 72, u64::MAX, 5), Err(Error::Invalid));
    assert_eq!(ring.state(), RingState::Idle);
    ring.used = u16::MAX;
    let t = ring.post(&registry, 72, 0, 5).unwrap();
    let mut other = Ring::new(id, Direction::Transmit);
    let _other_ticket = other.post(&registry, 72, 0, 5).unwrap();
    assert_eq!(other.complete(&t, 1, 0, 0), Err(Error::Stale));
    assert_eq!(ring.complete(&t, 0, 0, 0), Ok(60));
    assert_eq!(ring.consume(&t), Ok(60));
    ring.sequence = u64::MAX;
    assert_eq!(ring.post(&registry, 72, 1, 5), Err(Error::Capacity));
    let mut header = [0; HEADER_BYTES];
    header[10] = 1;
    assert_eq!(receive_header(&header), Ok(()));
    for at in [0, 1, 10, 11] {
        let mut bad = header;
        bad[at] ^= 1;
        assert_eq!(receive_header(&bad), Err(Error::Protocol));
    }
}

#[test]
fn net_dma_cancel_and_partial_stop_do_not_release_pins() {
    use crate::device::Dma;
    use crate::memory::{MemoryKind, MemoryRegion, PhysicalMemory};
    let (mut registry, id) = running();
    let mut pool = PhysicalMemory::<32>::new(
        0x100000,
        &[MemoryRegion {
            start: 0x100000,
            bytes: 32 * 4096,
            kind: MemoryKind::Usable,
        }],
        &[],
        2,
    )
    .unwrap();
    let initial = pool.stats();
    let mut dma = Dma::<2>::new(3);
    let lease = dma
        .allocate(&mut registry, id, &mut pool, 3 * 4096, u32::MAX as u64)
        .unwrap();
    dma.publish(&registry, id, &lease).unwrap();
    let mut ring = Ring::new(id, Direction::Transmit);
    let t = ring.post(&registry, 72, 0, 5).unwrap();
    ring.cancel(&t).unwrap();
    let release = dma.release(&mut registry, &mut pool, lease);
    assert_eq!(release.as_ref().err().map(|(e, _)| *e), Some(Error::Busy));
    let (error, lease) = release.unwrap_err();
    assert_eq!(error, Error::Busy);
    assert_eq!(pool.stats().pinned, initial.pinned + 3);
    registry.stop(id, &mut Stop(Quiescence::Pending)).unwrap();
    let (error, lease) = dma.release(&mut registry, &mut pool, lease).unwrap_err();
    assert_eq!(error, Error::Busy);
    assert_eq!(ring.reset(&registry), Err(Error::Busy));
    registry.stop(id, &mut Stop(Quiescence::Complete)).unwrap();
    ring.reset(&registry).unwrap();
    dma.release(&mut registry, &mut pool, lease).unwrap();
    registry.remove(id).unwrap();
    assert_eq!(pool.stats(), initial);
}
