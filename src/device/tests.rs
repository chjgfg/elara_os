use super::pci::{Address, Bar, BarKind, Config, Function};
use super::virtqueue::{Kind, Queue, QueueState};
use super::*;
use crate::memory::{MemoryKind, MemoryRegion, PhysicalMemory, SectorDevice, SwapStore};
use crate::task_runtime::policy::{Bandwidth, IoShaper, Scheduler};
use core::matches;
use std::{vec, vec::Vec};
pub(super) fn function(index: u8) -> Function {
    Function {
        address: Address::new(0, index, 0).unwrap(),
        vendor: 0x1af4,
        device: 0x1042,
        class: 1,
        subclass: 0,
        interface: 0,
        header: 0,
        irq: 11,
    }
}
pub(super) fn resource(start: u64) -> Resource {
    Resource {
        kind: ResourceKind::Mmio,
        start,
        length: 4096,
    }
}
pub(super) fn bound() -> (Registry, DeviceId) {
    let mut r = Registry::new();
    let id = r.discover(function(1)).unwrap();
    r.bind(id, Driver::VirtioBlock, &[resource(0xf0000000)])
        .unwrap();
    (r, id)
}
pub(super) struct Stop(pub(super) Result<Quiescence, Error>);
impl Control for Stop {
    fn quiesce(&mut self) -> Result<Quiescence, Error> {
        self.0
    }
}
#[test]
fn pci_addresses_reject_aliases() {
    assert_eq!(Address::new(0, 32, 0), Err(Error::Invalid));
    assert_eq!(Address::new(0, 1, 8), Err(Error::Invalid));
    let a = Address::new(3, 5, 7).unwrap();
    assert_eq!(a.config_address(16), Ok(0x80032f10));
    assert_eq!(a.config_address(255), Err(Error::Invalid));
    assert_eq!(a.config_address(256), Err(Error::Invalid));
}
#[test]
fn driver_match_is_specific() {
    let f = function(1);
    assert!(Driver::VirtioBlock.matches(&f));
    assert!(!Driver::Ata.matches(&f));
    let mut wrong = f;
    wrong.device = 0x1001;
    assert!(!Driver::VirtioBlock.matches(&wrong));
    wrong = f;
    wrong.vendor = 0x8086;
    assert!(!Driver::VirtioBlock.matches(&wrong));
}
#[test]
fn lifecycle_requires_binding_and_running() {
    let mut r: Registry = Registry::new();
    let id = r.discover(function(1)).unwrap();
    assert_eq!(r.start(id), Err(Error::Busy));
    r.bind(id, Driver::VirtioBlock, &[resource(0xf0000000)])
        .unwrap();
    assert_eq!(r.running(id), Err(Error::NotRunning));
    r.start(id).unwrap();
    r.running(id).unwrap();
    assert_eq!(
        r.bind(id, Driver::VirtioBlock, &[resource(0xe0000000)]),
        Err(Error::Busy)
    );
    assert_eq!(r.remove(id), Err(Error::Busy));
}
#[test]
fn foreign_registry_and_old_generation_rejected() {
    let (mut r, id) = bound();
    let (other, _) = bound();
    assert!(matches!(other.info(id), Err(Error::Stale)));
    r.stop(id, &mut Stop(Ok(Quiescence::Complete))).unwrap();
    r.remove(id).unwrap();
    let new = r.discover(function(1)).unwrap();
    assert_eq!(new.slot(), id.slot());
    assert_ne!(new, id);
    assert!(matches!(r.info(id), Err(Error::Stale)));
}
#[test]
fn duplicate_pci_function_rejected() {
    let (mut r, _) = bound();
    assert_eq!(r.discover(function(1)), Err(Error::Conflict));
}
#[test]
fn resource_claims_are_atomic_and_exclusive() {
    let (mut r, _) = bound();
    let id = r.discover(function(2)).unwrap();
    assert_eq!(
        r.bind(
            id,
            Driver::VirtioBlock,
            &[resource(0xe0000000), resource(0xf0000800)]
        ),
        Err(Error::Conflict)
    );
    assert_eq!(r.claims(), 1);
    r.bind(id, Driver::VirtioBlock, &[resource(0xe0000000)])
        .unwrap();
    assert_eq!(r.claims(), 2);
}
#[test]
fn resource_arithmetic_is_checked() {
    let (mut r, id) = bound();
    r.stop(id, &mut Stop(Ok(Quiescence::Complete))).unwrap();
    r.remove(id).unwrap();
    let id = r.discover(function(1)).unwrap();
    for v in [
        Resource {
            start: u64::MAX,
            length: 2,
            kind: ResourceKind::Mmio,
        },
        Resource {
            start: 65535,
            length: 2,
            kind: ResourceKind::Port,
        },
        Resource {
            start: 9,
            length: 2,
            kind: ResourceKind::Irq,
        },
        Resource {
            start: 0,
            length: 0,
            kind: ResourceKind::Mmio,
        },
    ] {
        assert_eq!(r.bind(id, Driver::VirtioBlock, &[v]), Err(Error::Invalid));
    }
    assert_eq!(r.claims(), 0);
}
#[test]
fn mmio_authority_checks_length_and_owner() {
    let (r, id) = bound();
    assert_eq!(r.authorize(id, ResourceKind::Mmio, 0xf0000fff, 1), Ok(()));
    assert_eq!(
        r.authorize(id, ResourceKind::Mmio, 0xf0000fff, 2),
        Err(Error::Invalid)
    );
    assert_eq!(
        r.authorize(id, ResourceKind::Port, 0xf0000000, 1),
        Err(Error::Invalid)
    );
}
#[test]
fn stop_pending_or_error_preserves_claims() {
    let (mut r, id) = bound();
    r.start(id).unwrap();
    assert_eq!(
        r.stop(id, &mut Stop(Ok(Quiescence::Pending))),
        Ok(Quiescence::Pending)
    );
    assert_eq!(r.remove(id), Err(Error::Busy));
    assert_eq!(
        r.stop(id, &mut Stop(Err(Error::Timeout))),
        Err(Error::Timeout)
    );
    assert_eq!(r.running(id), Err(Error::NotRunning));
    assert_eq!(r.claims(), 1);
    r.stop(id, &mut Stop(Ok(Quiescence::Complete))).unwrap();
    r.remove(id).unwrap();
    assert_eq!(r.claims(), 0);
}
fn pool() -> PhysicalMemory<32> {
    PhysicalMemory::new(
        0x100000,
        &[MemoryRegion {
            start: 0x100000,
            bytes: 32 * 4096,
            kind: MemoryKind::Usable,
        }],
        &[],
        2,
    )
    .unwrap()
}
#[test]
fn dma_reuses_physical_budget_and_pins() {
    let (mut r, id) = bound();
    let mut p = pool();
    let before = p.stats();
    let mut d: Dma = Dma::new(2);
    let lease = d
        .allocate(&mut r, id, &mut p, 4096, u32::MAX as u64)
        .unwrap();
    assert_eq!(p.stats().free, before.free - 1);
    assert_eq!(p.stats().pinned, 1);
    assert_eq!(d.address(&r, id, &lease, 4095, 2), Err(Error::Invalid));
    d.release(&mut r, &mut p, lease).unwrap();
    assert_eq!(p.stats(), before);
}
#[test]
fn published_dma_cannot_reclaim_until_reset_ack() {
    let (mut r, id) = bound();
    let mut p = pool();
    let mut d: Dma = Dma::new(2);
    let l = d
        .allocate(&mut r, id, &mut p, 4096, u32::MAX as u64)
        .unwrap();
    d.publish(&r, id, &l).unwrap();
    let (e, l) = d.release(&mut r, &mut p, l).unwrap_err();
    assert_eq!(e, Error::Busy);
    r.stop(id, &mut Stop(Ok(Quiescence::Pending))).unwrap();
    let (e, l) = d.release(&mut r, &mut p, l).unwrap_err();
    assert_eq!(e, Error::Busy);
    r.stop(id, &mut Stop(Ok(Quiescence::Complete))).unwrap();
    assert_eq!(r.remove(id), Err(Error::Busy));
    d.release(&mut r, &mut p, l).unwrap();
    r.remove(id).unwrap();
    assert_eq!(p.stats().resident, 0);
    assert_eq!(p.stats().pinned, 0);
}
#[test]
fn dma_quota_and_mask_roll_back() {
    let (mut r, id) = bound();
    let mut p = pool();
    let before = p.stats();
    let mut d: Dma = Dma::new(1);
    assert_eq!(
        d.allocate(&mut r, id, &mut p, 8192, u64::MAX),
        Err(Error::Quota)
    );
    assert_eq!(
        d.allocate(&mut r, id, &mut p, 4096, 65535),
        Err(Error::Unsupported)
    );
    assert_eq!(p.stats(), before);
    assert_eq!(d.stats().leases, 0);
}
#[test]
fn dma_foreign_pool_release_retains_lease() {
    let (mut r, id) = bound();
    let mut p = pool();
    let mut other = pool();
    let mut d: Dma = Dma::new(1);
    let l = d.allocate(&mut r, id, &mut p, 4096, u64::MAX).unwrap();
    let (e, l) = d.release(&mut r, &mut other, l).unwrap_err();
    assert_eq!(e, Error::Stale);
    assert_eq!(p.stats().pinned, 1);
    d.release(&mut r, &mut p, l).unwrap();
}
#[test]
fn unpublished_dma_foreign_registry_is_atomic() {
    let (mut r, id) = bound();
    let (mut other, _) = bound();
    let mut p = pool();
    let mut d: Dma = Dma::new(1);
    let l = d.allocate(&mut r, id, &mut p, 512, u64::MAX).unwrap();
    let before = p.stats();
    let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        d.release(&mut other, &mut p, l)
    }));
    assert!(attempt.is_ok(), "foreign registry consumed DMA state");
    let (error, l) = attempt.unwrap().unwrap_err();
    assert_eq!(error, Error::Stale);
    assert_eq!(p.stats(), before);
    assert_eq!(d.stats().leases, 1);
    d.release(&mut r, &mut p, l).unwrap();
    assert_eq!(p.stats().pinned, 0);
}
#[test]
fn dma_foreign_owner_and_arena_are_rejected() {
    let (mut r, id) = bound();
    let mut p = pool();
    let mut d: Dma = Dma::new(1);
    let l = d.allocate(&mut r, id, &mut p, 512, u64::MAX).unwrap();
    let mut other: Dma = Dma::new(1);
    assert_eq!(other.address(&r, id, &l, 0, 1), Err(Error::Stale));
    let id2 = r.discover(function(2)).unwrap();
    r.bind(id2, Driver::VirtioBlock, &[resource(0xe0000000)])
        .unwrap();
    assert_eq!(d.address(&r, id2, &l, 0, 1), Err(Error::Stale));
    let (e, l) = other.release(&mut r, &mut p, l).unwrap_err();
    assert_eq!(e, Error::Stale);
    d.release(&mut r, &mut p, l).unwrap();
}
#[test]
fn queue_completion_rejects_wrong_head_without_reuse() {
    let (_, id) = bound();
    let mut q: Queue<8> = Queue::new(id).unwrap();
    let c = q.submit(Kind::Read, 512, 0, 100).unwrap();
    assert_eq!(q.complete(&c.ticket, 1, 7, 513, 0), Err(Error::Protocol));
    assert_eq!(q.outstanding(), 1);
    assert_eq!(q.state(), QueueState::NeedsReset);
    assert!(matches!(
        q.submit(Kind::Read, 512, 1, 10),
        Err(Error::NotRunning)
    ));
}
#[test]
fn queue_length_and_index_are_validated() {
    for (index, len, status) in [
        (0, 513, 0),
        (2, 513, 0),
        (1, 512, 0),
        (1, 514, 0),
        (1, 513, 3),
    ] {
        let (_, id) = bound();
        let mut q: Queue<8> = Queue::new(id).unwrap();
        let c = q.submit(Kind::Read, 512, 0, 100).unwrap();
        assert_eq!(
            q.complete(&c.ticket, index, c.ticket.head() as u32, len, status),
            Err(Error::Protocol)
        );
        assert_eq!(q.outstanding(), 1);
    }
}
#[test]
fn failed_io_completion_does_not_require_full_read_length() {
    let (_, id) = bound();
    let mut q: Queue<8> = Queue::new(id).unwrap();
    let c = q.submit(Kind::Read, 512, 0, 100).unwrap();
    assert_eq!(
        q.complete(&c.ticket, 1, c.ticket.head() as u32, 1, 1),
        Err(Error::Io)
    );
    assert_eq!(q.outstanding(), 0);
    assert_eq!(q.state(), QueueState::Ready);
}
#[test]
fn queue_cancel_requires_stop_before_reset() {
    let (mut r, id) = bound();
    r.start(id).unwrap();
    let mut q: Queue<8> = Queue::new(id).unwrap();
    let c = q.submit(Kind::Write, 512, 5, 10).unwrap();
    q.cancel(&c.ticket).unwrap();
    assert_eq!(q.reset(&r), Err(Error::Busy));
    assert_eq!(q.outstanding(), 1);
    r.stop(id, &mut Stop(Ok(Quiescence::Complete))).unwrap();
    q.reset(&r).unwrap();
    assert_eq!(q.outstanding(), 0);
    assert_eq!(q.cancel(&c.ticket), Err(Error::Stale));
}
#[test]
fn queue_timeout_uses_monotonic_deadline() {
    let (_, id) = bound();
    let mut q: Queue<8> = Queue::new(id).unwrap();
    let c = q.submit(Kind::Read, 512, 100, 10).unwrap();
    assert_eq!(q.expire(&c.ticket, 99), Err(Error::ClockReversed));
    assert_eq!(q.expire(&c.ticket, 109), Ok(false));
    assert_eq!(q.expire(&c.ticket, 110), Ok(true));
    assert_eq!(q.outstanding(), 1);
}
#[test]
fn queue_capacity_and_stale_ticket() {
    let (_, id) = bound();
    let mut q: Queue<4> = Queue::new(id).unwrap();
    let c = q.submit(Kind::Read, 512, 0, 10).unwrap();
    assert!(matches!(
        q.submit(Kind::Write, 512, 0, 10),
        Err(Error::Busy)
    ));
    assert_eq!(
        q.complete(&c.ticket, 1, c.ticket.head() as u32, 513, 0),
        Ok(512)
    );
    let next = q.submit(Kind::Read, 512, 0, 10).unwrap();
    assert_eq!(
        q.complete(&c.ticket, 2, c.ticket.head() as u32, 513, 0),
        Err(Error::Stale)
    );
    assert_eq!(
        q.complete(&next.ticket, 2, next.ticket.head() as u32, 513, 0),
        Ok(512)
    );
}
#[test]
fn queue_indices_wrap_without_aliasing() {
    let (_, id) = bound();
    let mut q: Queue<4> = Queue::new(id).unwrap();
    for n in 1u32..=65538 {
        let c = q.submit(Kind::Flush, 0, n as u64, 10).unwrap();
        q.complete(&c.ticket, n as u16, c.ticket.head() as u32, 1, 0)
            .unwrap();
    }
    assert_eq!(q.used_index(), 2);
}
struct MemoryDisk {
    data: Vec<[u8; 512]>,
    calls: usize,
    fail: bool,
    readonly: bool,
    partial: bool,
}
impl MemoryDisk {
    fn new() -> Self {
        Self {
            data: vec![[0; 512]; 128],
            calls: 0,
            fail: false,
            readonly: false,
            partial: false,
        }
    }
}
impl Control for MemoryDisk {
    fn quiesce(&mut self) -> Result<Quiescence, Error> {
        Ok(Quiescence::Complete)
    }
}
impl BlockBackend for MemoryDisk {
    fn sectors(&self) -> u64 {
        self.data.len() as u64
    }
    fn read_only(&self) -> bool {
        self.readonly
    }
    fn mode(&self) -> CompletionMode {
        CompletionMode::Polled
    }
    fn transfer(
        &mut self,
        op: Operation,
        sector: u64,
        data: &mut [u8; 512],
    ) -> Result<usize, Error> {
        self.calls += 1;
        if self.partial {
            data[0] = 99;
            return Ok(64);
        }
        if self.fail {
            data[0] = 99;
            return Err(Error::Timeout);
        }
        match op {
            Operation::Read => *data = self.data[sector as usize],
            Operation::Write => self.data[sector as usize] = *data,
            Operation::Flush => return Ok(0),
        }
        Ok(512)
    }
}
fn shaper(burst: u64) -> (IoShaper, crate::task_runtime::policy::TaskKey) {
    let mut s = Scheduler::new();
    let t = s.spawn(1, None, None).unwrap();
    let b = Bandwidth {
        bytes: 512,
        period: 10,
        burst,
    };
    let mut io = IoShaper::new(b).unwrap();
    io.register(t, b).unwrap();
    (io, t)
}
#[test]
fn block_wait_does_not_touch_backend() {
    let (mut r, id) = bound();
    r.start(id).unwrap();
    let mut b = ManagedBlock::new(&r, id, MemoryDisk::new()).unwrap();
    let (mut io, t) = shaper(512);
    assert!(matches!(
        b.execute(
            &r,
            &mut io,
            RequestContext { owner: t, now: 0 },
            Operation::Write,
            0,
            &mut [1; 512]
        ),
        Transfer::Complete { .. }
    ));
    assert_eq!(
        b.execute(
            &r,
            &mut io,
            RequestContext { owner: t, now: 0 },
            Operation::Read,
            0,
            &mut [0; 512]
        ),
        Transfer::Wait { until: 10 }
    );
    assert_eq!(b.cost().requests, 1);
    assert_eq!(io.totals(), (512, 512));
}
#[test]
fn block_failure_charged_no_retry_no_partial_copyout() {
    let (mut r, id) = bound();
    r.start(id).unwrap();
    let mut disk = MemoryDisk::new();
    disk.fail = true;
    let mut b = ManagedBlock::new(&r, id, disk).unwrap();
    let (mut io, t) = shaper(512);
    let mut bytes = [7; 512];
    assert_eq!(
        b.execute(
            &r,
            &mut io,
            RequestContext { owner: t, now: 0 },
            Operation::Read,
            0,
            &mut bytes
        ),
        Transfer::Failed {
            error: Error::Timeout,
            charged: 512
        }
    );
    assert_eq!(bytes, [7; 512]);
    assert_eq!(io.totals(), (512, 0));
    assert_eq!(b.cost().requests, 1);
}
#[test]
fn block_range_and_readonly_reject_before_charge() {
    let (mut r, id) = bound();
    r.start(id).unwrap();
    let mut disk = MemoryDisk::new();
    disk.readonly = true;
    let mut b = ManagedBlock::new(&r, id, disk).unwrap();
    let (mut io, t) = shaper(512);
    for (op, lba, err) in [
        (Operation::Read, u64::MAX, Error::Capacity),
        (Operation::Write, 0, Error::ReadOnly),
        (Operation::Flush, 0, Error::ReadOnly),
    ] {
        assert_eq!(
            b.execute(
                &r,
                &mut io,
                RequestContext { owner: t, now: 0 },
                op,
                lba,
                &mut [0; 512]
            ),
            Transfer::Denied(err)
        );
    }
    assert_eq!(b.cost().requests, 0);
    assert_eq!(io.totals(), (0, 0));
}
#[test]
fn block_stop_denies_new_io() {
    let (mut r, id) = bound();
    r.start(id).unwrap();
    let mut b = ManagedBlock::new(&r, id, MemoryDisk::new()).unwrap();
    b.stop(&mut r).unwrap();
    let (mut io, t) = shaper(512);
    assert_eq!(
        b.execute(
            &r,
            &mut io,
            RequestContext { owner: t, now: 0 },
            Operation::Read,
            0,
            &mut [0; 512]
        ),
        Transfer::Denied(Error::NotRunning)
    );
    assert_eq!(io.totals(), (0, 0));
}
#[test]
fn shared_sector_adapter_drives_real_swap_protocol() {
    let (mut r, id) = bound();
    r.start(id).unwrap();
    let mut b = ManagedBlock::new(&r, id, MemoryDisk::new()).unwrap();
    let (mut io, t) = shaper(512 * 100);
    let session = BlockSession {
        block: &mut b,
        registry: &r,
        shaper: &mut io,
        owner: t,
        now: 0,
    };
    let mut swap: SwapStore<_, 2> = SwapStore::new(session, 16).unwrap();
    let page = swap.store(&[0x6a; 4096]).unwrap();
    let mut out = [0; 4096];
    swap.load(&page.page, &mut out).unwrap();
    assert_eq!(out, [0x6a; 4096]);
    assert!(io.totals().0 > 4096);
}
#[test]
fn flush_has_explicit_budget_cost() {
    let (mut r, id) = bound();
    r.start(id).unwrap();
    let mut b = ManagedBlock::new(&r, id, MemoryDisk::new()).unwrap();
    let (mut io, t) = shaper(512);
    let mut s = BlockSession {
        block: &mut b,
        registry: &r,
        shaper: &mut io,
        owner: t,
        now: 0,
    };
    s.flush().unwrap();
    assert_eq!(b.cost().flushes, 1);
    assert_eq!(io.totals(), (512, 0));
}
struct FakeConfig {
    words: [u32; 64],
    masks: [u32; 6],
    writes: Vec<(u16, u32)>,
    address: Address,
    fail_sizing_read: bool,
    fail_restore: bool,
}
impl FakeConfig {
    fn new() -> Self {
        let mut s = Self {
            words: [0; 64],
            masks: [0; 6],
            writes: Vec::new(),
            address: Address::new(0, 1, 0).unwrap(),
            fail_sizing_read: false,
            fail_restore: false,
        };
        s.words[0] = 0x10421af4;
        s.words[1] = 0x00100007;
        s.words[4] = 0xf0000004;
        s.words[5] = 0;
        s.masks[0] = 0xffffc004;
        s.masks[1] = u32::MAX;
        s
    }
}
impl Config for FakeConfig {
    fn read32(&mut self, a: Address, o: u16) -> Result<u32, Error> {
        a.config_address(o)?;
        if a != self.address {
            return Ok(u32::MAX);
        }
        let i = o as usize / 4;
        if (4..10).contains(&i) && self.words[i] == u32::MAX {
            if self.fail_sizing_read {
                self.fail_sizing_read = false;
                return Err(Error::Io);
            }
            return Ok(self.masks[i - 4]);
        }
        Ok(self.words[i])
    }
    fn write32(&mut self, a: Address, o: u16, v: u32) -> Result<(), Error> {
        a.config_address(o)?;
        assert_eq!(a, self.address);
        self.writes.push((o, v));
        if self.fail_restore && o == 16 && v != u32::MAX {
            return Err(Error::Io);
        }
        if o == 4 {
            self.words[1] = (self.words[1] & 0xffff0000) | (v & 65535);
        } else {
            self.words[o as usize / 4] = v;
        }
        Ok(())
    }
}
#[test]
fn pci_probe_sizes_64bit_and_restores_config() {
    let mut c = FakeConfig::new();
    let before = c.words;
    let bars = pci::probe(&mut c, function(1)).unwrap();
    assert_eq!(
        bars[0],
        Some(Bar {
            index: 0,
            kind: BarKind::Memory64,
            base: 0xf0000000,
            bytes: 16384
        })
    );
    assert!(bars[1].is_none());
    assert_eq!(c.words, before);
    assert_eq!(c.writes[0], (4, 0));
    assert_eq!(c.writes.last(), Some(&(4, 7)));
}
#[test]
fn pci_enumeration_and_capacity() {
    let mut c = FakeConfig::new();
    let f = pci::enumerate::<2>(&mut c).unwrap();
    assert_eq!(f.iter().flatten().count(), 1);
    assert_eq!(f[0].unwrap().address, c.address);
    assert_eq!(pci::enumerate::<0>(&mut c), Err(Error::Capacity));
}
fn capabilities(c: &mut FakeConfig) {
    c.words[13] = 0x40;
    for (i, kind) in [1, 2, 3, 4].into_iter().enumerate() {
        let at = 16 + i * 5;
        c.words[at] =
            9 | if i == 3 {
                0
            } else {
                (((at + 5) * 4) as u32) << 8
            } | (20 << 16)
                | (kind << 24);
        c.words[at + 1] = 0;
        c.words[at + 2] = i as u32 * 4096;
        c.words[at + 3] = if i == 0 {
            56
        } else if i == 1 {
            4
        } else {
            8
        };
        c.words[at + 4] = 4;
    }
}
#[test]
fn pci_capabilities_are_bar_bounded() {
    let mut c = FakeConfig::new();
    capabilities(&mut c);
    let bars = [
        Some(Bar {
            index: 0,
            kind: BarKind::Memory64,
            base: 0xf0000000,
            bytes: 16384,
        }),
        None,
        None,
        None,
        None,
        None,
    ];
    let caps = pci::virtio_caps(&mut c, function(1), &bars).unwrap();
    assert_eq!(caps.notify_multiplier, 4);
    assert_eq!(caps.device.address, 0xf0003000);
    c.words[18] = 16380;
    assert_eq!(
        pci::virtio_caps(&mut c, function(1), &bars),
        Err(Error::Invalid)
    );
}
#[test]
fn pci_capability_cycles_are_rejected() {
    let mut c = FakeConfig::new();
    c.words[13] = 64;
    c.words[16] = 1 | (64 << 8);
    assert_eq!(
        pci::virtio_caps(&mut c, function(1), &[None; 6]),
        Err(Error::Protocol)
    );
}
#[test]
fn pci_sizing_failure_restores_bars_and_command() {
    let mut c = FakeConfig::new();
    let before = c.words;
    c.fail_sizing_read = true;
    assert_eq!(pci::probe(&mut c, function(1)), Err(Error::Io));
    assert_eq!(c.words, before);
    assert_eq!(c.writes.last(), Some(&(4, 7)));
}
#[test]
fn pci_restore_failure_never_reenables_decoding() {
    let mut c = FakeConfig::new();
    c.fail_restore = true;
    assert_eq!(pci::probe(&mut c, function(1)), Err(Error::Io));
    assert_eq!(c.words[1] & 7, 0);
    assert!(!c.writes[1..].contains(&(4, 7)));
}
fn cap_bars() -> [Option<Bar>; 6] {
    [
        Some(Bar {
            index: 0,
            kind: BarKind::Memory64,
            base: 0xf0000000,
            bytes: 16384,
        }),
        None,
        None,
        None,
        None,
        None,
    ]
}
#[test]
fn pci_common_allows_four_byte_alignment_device_rejects_unaligned() {
    let mut c = FakeConfig::new();
    capabilities(&mut c);
    c.words[18] = 4;
    assert_eq!(
        pci::virtio_caps(&mut c, function(1), &cap_bars())
            .unwrap()
            .common
            .address,
        0xf0000004
    );
    c.words[33] = 12290;
    assert_eq!(
        pci::virtio_caps(&mut c, function(1), &cap_bars()),
        Err(Error::Invalid)
    );
}
#[test]
fn pci_notification_multiplier_is_zero_or_even_power_of_two() {
    for value in [0, 2, 4, 65536] {
        let mut c = FakeConfig::new();
        capabilities(&mut c);
        c.words[25] = value;
        assert_eq!(
            pci::virtio_caps(&mut c, function(1), &cap_bars())
                .unwrap()
                .notify_multiplier,
            value
        );
    }
    for value in [1, 3, 6, u32::MAX] {
        let mut c = FakeConfig::new();
        capabilities(&mut c);
        c.words[25] = value;
        assert_eq!(
            pci::virtio_caps(&mut c, function(1), &cap_bars()),
            Err(Error::Invalid)
        );
    }
}
#[test]
fn pci_capability_length_duplicates_and_pointer_alignment_are_checked() {
    for (word, value) in [
        (13, 65),
        (16, 9 | (84 << 8) | (15 << 16) | (1 << 24)),
        (21, 9 | (104 << 8) | (20 << 16) | (1 << 24)),
        (13, 252),
    ] {
        let mut c = FakeConfig::new();
        capabilities(&mut c);
        c.words[word] = value;
        assert!(
            pci::virtio_caps(&mut c, function(1), &cap_bars()).is_err(),
            "cap word {word}"
        );
    }
}
#[test]
fn pci_firmware_msi_and_msix_are_masked_preserving_other_bits() {
    let mut c = FakeConfig::new();
    c.words[13] = 64;
    c.words[16] = 5 | (80 << 8) | (0x81 << 16);
    c.words[20] = 17 | (0x8007 << 16);
    pci::mask_message_interrupts(&mut c, function(1)).unwrap();
    assert_eq!(c.words[16], 5 | (80 << 8) | (0x80 << 16));
    assert_eq!(c.words[20], 17 | (0x4007 << 16));
}
#[test]
fn pci_firmware_interrupt_chain_cycle_is_rejected() {
    let mut c = FakeConfig::new();
    c.words[13] = 64;
    c.words[16] = 1 | (64 << 8);
    assert_eq!(
        pci::mask_message_interrupts(&mut c, function(1)),
        Err(Error::Protocol)
    );
}
#[test]
fn queue_foreign_ticket_and_cancelled_completion_keep_ownership() {
    let (_, id) = bound();
    let mut first: Queue<8> = Queue::new(id).unwrap();
    let mut second: Queue<8> = Queue::new(id).unwrap();
    let c = first.submit(Kind::Read, 512, 0, 10).unwrap();
    let other = second.submit(Kind::Read, 512, 0, 10).unwrap();
    assert_eq!(second.cancel(&c.ticket), Err(Error::Stale));
    assert_eq!(second.outstanding(), 1);
    first.cancel(&c.ticket).unwrap();
    assert_eq!(
        first.complete(&c.ticket, 1, c.ticket.head() as u32, 513, 0),
        Err(Error::NotRunning)
    );
    assert_eq!(first.outstanding(), 1);
    second
        .complete(&other.ticket, 1, other.ticket.head() as u32, 513, 0)
        .unwrap();
}
#[test]
fn dma_stale_owner_has_no_physical_effect() {
    let (mut r, id) = bound();
    let (other, foreign) = bound();
    let mut p = pool();
    let before = p.stats();
    let mut d: Dma = Dma::new(4);
    assert_eq!(
        d.allocate(&mut r, foreign, &mut p, 4096, u64::MAX),
        Err(Error::Stale)
    );
    r.stop(id, &mut Stop(Ok(Quiescence::Complete))).unwrap();
    assert_eq!(
        d.allocate(&mut r, id, &mut p, 4096, u64::MAX),
        Err(Error::NotRunning)
    );
    assert_eq!(d.stats().pages, 0);
    assert_eq!(p.stats(), before);
    assert_eq!(other.claims(), 1);
}
#[test]
fn resource_duplicate_and_wrong_driver_leave_discovered_state() {
    let mut r: Registry = Registry::new();
    let id = r.discover(function(1)).unwrap();
    assert_eq!(
        r.bind(id, Driver::Ata, &[resource(0xf0000000)]),
        Err(Error::Unsupported)
    );
    assert_eq!(
        r.bind(id, Driver::VirtioBlock, &[resource(0xf0000000); 2]),
        Err(Error::Conflict)
    );
    assert_eq!(r.claims(), 0);
    assert_eq!(r.info(id).unwrap().state, State::Discovered);
}
#[test]
fn block_partial_success_is_protocol_failure_without_copyout() {
    let (mut r, id) = bound();
    r.start(id).unwrap();
    let mut disk = MemoryDisk::new();
    disk.partial = true;
    let mut b = ManagedBlock::new(&r, id, disk).unwrap();
    let (mut io, t) = shaper(512);
    let mut bytes = [7; 512];
    assert_eq!(
        b.execute(
            &r,
            &mut io,
            RequestContext { owner: t, now: 0 },
            Operation::Read,
            0,
            &mut bytes
        ),
        Transfer::Failed {
            error: Error::Protocol,
            charged: 512
        }
    );
    assert_eq!(bytes, [7; 512]);
    assert_eq!(io.totals(), (512, 0));
    assert_eq!(b.cost().failures, 1);
}
#[test]
fn block_foreign_registry_and_task_cannot_bypass_budget() {
    let (mut r, id) = bound();
    r.start(id).unwrap();
    let (other, _) = bound();
    let mut b = ManagedBlock::new(&r, id, MemoryDisk::new()).unwrap();
    let (mut io, t) = shaper(512);
    let (_, foreign) = shaper(512);
    assert_eq!(
        b.execute(
            &other,
            &mut io,
            RequestContext { owner: t, now: 0 },
            Operation::Read,
            0,
            &mut [0; 512]
        ),
        Transfer::Denied(Error::Stale)
    );
    assert_eq!(
        b.execute(
            &r,
            &mut io,
            RequestContext {
                owner: foreign,
                now: 0
            },
            Operation::Read,
            0,
            &mut [0; 512]
        ),
        Transfer::Denied(Error::Quota)
    );
    assert_eq!(b.cost().requests, 0);
    assert_eq!(io.totals(), (0, 0));
}
#[test]
fn block_global_budget_is_shared_across_tasks() {
    let (mut r, id) = bound();
    r.start(id).unwrap();
    let mut b = ManagedBlock::new(&r, id, MemoryDisk::new()).unwrap();
    let mut scheduler = Scheduler::new();
    let first = scheduler.spawn(1, None, None).unwrap();
    let second = scheduler.spawn(1, None, None).unwrap();
    let budget = Bandwidth {
        bytes: 512,
        period: 10,
        burst: 512,
    };
    let mut io = IoShaper::new(budget).unwrap();
    io.register(first, budget).unwrap();
    io.register(second, budget).unwrap();
    assert!(matches!(
        b.execute(
            &r,
            &mut io,
            RequestContext {
                owner: first,
                now: 0
            },
            Operation::Read,
            0,
            &mut [0; 512]
        ),
        Transfer::Complete { .. }
    ));
    assert_eq!(
        b.execute(
            &r,
            &mut io,
            RequestContext {
                owner: second,
                now: 0
            },
            Operation::Read,
            0,
            &mut [0; 512]
        ),
        Transfer::Wait { until: 10 }
    );
    assert_eq!(b.cost().requests, 1);
    assert_eq!(io.totals(), (512, 512));
}
#[test]
fn block_task_budget_is_shared_across_devices() {
    let (mut r, id) = bound();
    r.start(id).unwrap();
    let other = r.discover(function(2)).unwrap();
    r.bind(other, Driver::VirtioBlock, &[resource(0xe0000000)])
        .unwrap();
    r.start(other).unwrap();
    let mut first = ManagedBlock::new(&r, id, MemoryDisk::new()).unwrap();
    let mut second = ManagedBlock::new(&r, other, MemoryDisk::new()).unwrap();
    let mut scheduler = Scheduler::new();
    let task = scheduler.spawn(1, None, None).unwrap();
    let mut io = IoShaper::new(Bandwidth {
        bytes: 1024,
        period: 10,
        burst: 1024,
    })
    .unwrap();
    io.register(
        task,
        Bandwidth {
            bytes: 512,
            period: 10,
            burst: 512,
        },
    )
    .unwrap();
    assert!(matches!(
        first.execute(
            &r,
            &mut io,
            RequestContext {
                owner: task,
                now: 0
            },
            Operation::Read,
            0,
            &mut [0; 512]
        ),
        Transfer::Complete { .. }
    ));
    assert_eq!(
        second.execute(
            &r,
            &mut io,
            RequestContext {
                owner: task,
                now: 0
            },
            Operation::Read,
            0,
            &mut [0; 512]
        ),
        Transfer::Wait { until: 10 }
    );
    assert_eq!(second.cost().requests, 0);
    assert_eq!(io.totals(), (512, 512));
}
#[test]
fn pci_enumerates_nonzero_bus_and_multifunction() {
    struct Multi;
    impl Config for Multi {
        fn read32(&mut self, a: Address, o: u16) -> Result<u32, Error> {
            if a.bus != 7 || a.device() != 6 || ![0, 3].contains(&a.function()) {
                return Ok(u32::MAX);
            }
            Ok(match o {
                0 => 0x10421af4,
                12 => {
                    if a.function() == 0 {
                        0x00800000
                    } else {
                        0
                    }
                }
                _ => 0,
            })
        }
        fn write32(&mut self, _: Address, _: u16, _: u32) -> Result<(), Error> {
            panic!("discovery wrote config")
        }
    }
    let found = pci::enumerate::<2>(&mut Multi).unwrap();
    assert_eq!(found[0].unwrap().address, Address::new(7, 6, 0).unwrap());
    assert_eq!(found[1].unwrap().address, Address::new(7, 6, 3).unwrap());
}
