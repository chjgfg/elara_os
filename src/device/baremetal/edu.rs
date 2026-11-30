//! QEMU EDU endpoint used to exercise real MSI and translated DMA faults.
use super::{firmware, io, iommu::Iommu, irq};
use crate::{
    device::{
        self,
        interrupt::{self, Delivery},
        pci::{self, Config},
        Control, Dma, Driver, Error, Quiescence, Registry, Resource, ResourceKind,
    },
    memory::PhysicalMemory,
};
use core::format_args;
pub struct Edu {
    function: pci::Function,
    base: u64,
    route: Option<irq::RouteId>,
}
impl Edu {
    fn dma(&self, src: u64, dst: u64, bytes: u32, read: bool) -> Result<(), Error> {
        io::write64(self.base + 0x80, src);
        io::write64(self.base + 0x88, dst);
        io::write64(self.base + 0x90, bytes as u64);
        io::write64(self.base + 0x98, if read { 3 } else { 1 });
        let start = io::now();
        while io::read32(self.base + 0x98) & 1 != 0 {
            if io::now().saturating_sub(start) > 5000 {
                return Err(Error::Timeout);
            }
        }
        Ok(())
    }
}
/// Independent requester IDs must not share translations or stale IOTLB entries.
pub fn multi(pool: &mut PhysicalMemory<32768>, unplug: bool) -> ! {
    io::calibrate().unwrap();
    let before = pool.stats();
    let functions = pci::enumerate::<64>(&mut io::Pci).unwrap();
    let mut selected = functions
        .into_iter()
        .flatten()
        .filter(|f| Driver::Edu.matches(f));
    let functions = [selected.next().unwrap(), selected.next().unwrap()];
    assert!(selected.next().is_none());
    let dmar = device::firmware::dmar::<4>(firmware::find(b"DMAR").unwrap()).unwrap();
    assert_eq!(dmar.reserved_regions, 0);
    let unit = dmar
        .unit_for(&mut io::Pci, 0, functions[0].address)
        .unwrap();
    assert_eq!(
        dmar.unit_for(&mut io::Pci, 0, functions[1].address)
            .unwrap()
            .register_base,
        unit.register_base
    );
    let mut iommu = Iommu::allocate(unit.register_base, pool).unwrap();
    let mut registry: Registry = Registry::new();
    let mut dma: Dma = Dma::new(8);
    let mut ids = [None; 2];
    let mut address = [0; 2];
    let mut hosts = [const { None }; 2];
    let mut bars = [None; 2];
    for i in 0..2 {
        let f = functions[i];
        super::disable_master(f).unwrap();
        pci::mask_message_interrupts(&mut io::Pci, f).unwrap();
        let bar = pci::probe(&mut io::Pci, f).unwrap()[0].unwrap();
        bars[i] = Some(bar);
        io::map_mmio(bar.base, bar.bytes).unwrap();
        let id = registry.discover(f).unwrap();
        ids[i] = Some(id);
        registry
            .bind(
                id,
                Driver::Edu,
                &[Resource {
                    kind: ResourceKind::Mmio,
                    start: bar.base,
                    length: bar.bytes,
                }],
            )
            .unwrap();
        let mut lease = Some(
            dma.allocate(&mut registry, id, pool, 4096, 0x0fffffff)
                .unwrap(),
        );
        address[i] = dma
            .address(&registry, id, lease.as_ref().unwrap(), 0, 4096)
            .unwrap();
        for at in 0..4096 {
            io::write8(address[i] + at, 0x31 + i as u8);
        }
        dma.publish(&registry, id, lease.as_ref().unwrap()).unwrap();
        iommu
            .attach(&registry, &dma, id, &mut lease, 4096, pool)
            .unwrap();
        assert!(lease.is_none());
        hosts[i] = Some(Edu {
            function: f,
            base: bar.base,
            route: None,
        });
    }
    iommu.enable().unwrap();
    for i in 0..2 {
        let f = functions[i];
        let command = io::Pci.read32(f.address, 4).unwrap() & 0xffff;
        io::Pci.write32(f.address, 4, command | 6).unwrap();
        registry.start(ids[i].unwrap()).unwrap();
        let host = hosts[i].as_ref().unwrap();
        host.dma(address[i], 0x40000, 128, false).unwrap();
        host.dma(0x40000, address[i] + 128, 128, true).unwrap();
        for at in 0..256 {
            assert_eq!(io::read8(address[i] + at), 0x31 + i as u8);
        }
    }
    assert!(!iommu.fault_pending());
    hosts[0]
        .as_ref()
        .unwrap()
        .dma(0x40000, address[1], 128, true)
        .unwrap();
    assert!(iommu.fault_pending());
    for at in 0..4096 {
        assert_eq!(io::read8(address[1] + at), 0x32);
    }
    crate::machine::print(format_args!(
        "PASS vtd_two_requester_ids_separate_domains_cross_dma_denied\n"
    ));
    let old = ids[0].unwrap();
    if unplug {
        crate::machine::print(format_args!("HOT_REMOVE_READY\n"));
        uart_ack();
        assert!(pci::Function::read(&mut io::Pci, functions[0].address)
            .unwrap()
            .is_none());
        assert_eq!(registry.info(old).unwrap().state, device::State::Running);
        assert_eq!(iommu.detach(&registry, old), Err(Error::Busy));
    }
    assert_eq!(
        iommu.isolate_stop(&mut registry, old),
        Ok(Quiescence::Complete)
    );
    if !unplug {
        for at in 0..128 {
            io::write8(address[0] + at, 0xa5);
        }
        hosts[0]
            .as_ref()
            .unwrap()
            .dma(0x40000, address[0], 128, true)
            .unwrap();
        for at in 0..128 {
            assert_eq!(io::read8(address[0] + at), 0xa5);
        }
        crate::machine::print(format_args!(
            "PASS vtd_revocation_invalidates_previously_cached_translation\n"
        ));
    }
    let lease = iommu.detach(&registry, old).unwrap();
    dma.release(&mut registry, pool, lease).unwrap();
    registry.remove(old).unwrap();
    assert_eq!(registry.running(old), Err(Error::Stale));
    assert_eq!(iommu.disable(), Err(Error::Busy));
    hosts[1]
        .as_ref()
        .unwrap()
        .dma(0x40000, address[1] + 256, 128, true)
        .unwrap();
    for at in 256..384 {
        assert_eq!(io::read8(address[1] + at), 0x32);
    }
    crate::machine::print(format_args!(
        "PASS vtd_revoke_one_domain_preserves_other_device\n"
    ));
    if unplug {
        crate::machine::print(format_args!("HOT_READD_READY\n"));
        uart_ack();
        let f = pci::Function::read(&mut io::Pci, functions[0].address)
            .unwrap()
            .unwrap();
        assert_eq!(
            (f.vendor, f.device),
            (functions[0].vendor, functions[0].device)
        );
        super::disable_master(f).unwrap();
        let bar = bars[0].unwrap();
        io::Pci.write32(f.address, 4, 0).unwrap();
        io::Pci.write32(f.address, 16, bar.base as u32).unwrap();
        assert_eq!(
            pci::probe(&mut io::Pci, f).unwrap()[0].unwrap().base,
            bar.base
        );
        let id = registry.discover(f).unwrap();
        assert_ne!(id, old);
        registry
            .bind(
                id,
                Driver::Edu,
                &[Resource {
                    kind: ResourceKind::Mmio,
                    start: bar.base,
                    length: bar.bytes,
                }],
            )
            .unwrap();
        let mut lease = Some(
            dma.allocate(&mut registry, id, pool, 4096, 0x0fffffff)
                .unwrap(),
        );
        let at = dma
            .address(&registry, id, lease.as_ref().unwrap(), 0, 4096)
            .unwrap();
        for offset in 0..4096 {
            io::write8(at + offset, 0x7c);
        }
        dma.publish(&registry, id, lease.as_ref().unwrap()).unwrap();
        iommu
            .attach(&registry, &dma, id, &mut lease, 4096, pool)
            .unwrap();
        io::Pci.write32(f.address, 4, 6 | (1 << 10)).unwrap();
        registry.start(id).unwrap();
        let mut host = Edu {
            function: f,
            base: bar.base,
            route: None,
        };
        host.dma(at, 0x40000, 128, false).unwrap();
        host.dma(0x40000, at + 128, 128, true).unwrap();
        for offset in 0..256 {
            assert_eq!(io::read8(at + offset), 0x7c);
        }
        registry.stop(id, &mut host).unwrap();
        let lease = iommu.detach(&registry, id).unwrap();
        dma.release(&mut registry, pool, lease).unwrap();
        registry.remove(id).unwrap();
        crate::machine::print(format_args!(
            "PASS surprise_unplug_isolate_before_dma_release_readd_new_domain\n"
        ));
    } else {
        hosts[0].as_mut().unwrap().quiesce().unwrap();
    }
    let id = ids[1].unwrap();
    registry.stop(id, hosts[1].as_mut().unwrap()).unwrap();
    let lease = iommu.detach(&registry, id).unwrap();
    dma.release(&mut registry, pool, lease).unwrap();
    registry.remove(id).unwrap();
    iommu.disable().unwrap();
    iommu.release(pool).unwrap();
    assert_eq!(pool.stats(), before);
    crate::machine::print(format_args!(
        "PASS multiple_domains_all_original_pool_pages_reclaimed\n"
    ));
    crate::machine::exit(true)
}
fn uart_ack() {
    let start = io::now();
    while io::in8(0x3fd) & 1 == 0 {
        assert!(io::now().saturating_sub(start) < 10000);
    }
    assert_eq!(io::in8(0x3f8), b'X');
}
impl Control for Edu {
    fn quiesce(&mut self) -> Result<Quiescence, Error> {
        if io::read32(self.base + 0x98) & 1 != 0 {
            return Ok(Quiescence::Pending);
        }
        pci::mask_message_interrupts(&mut io::Pci, self.function)?;
        super::disable_master(self.function)?;
        io::write32(self.base + 0x64, u32::MAX);
        if let Some(route) = self.route.take() {
            irq::release(route)?;
        }
        Ok(Quiescence::Complete)
    }
}
pub fn run(pool: &mut PhysicalMemory<32768>) -> ! {
    io::calibrate().unwrap();
    let before = pool.stats();
    let f = pci::enumerate::<64>(&mut io::Pci)
        .unwrap()
        .into_iter()
        .flatten()
        .find(|f| Driver::Edu.matches(f))
        .unwrap();
    super::disable_master(f).unwrap();
    pci::mask_message_interrupts(&mut io::Pci, f).unwrap();
    let bars = pci::probe(&mut io::Pci, f).unwrap();
    let bar = bars[0].unwrap();
    io::map_mmio(bar.base, bar.bytes).unwrap();
    let mut registry: Registry = Registry::new();
    let id = registry.discover(f).unwrap();
    registry
        .bind(
            id,
            Driver::Edu,
            &[Resource {
                kind: ResourceKind::Mmio,
                start: bar.base,
                length: bar.bytes,
            }],
        )
        .unwrap();
    // Reserve ordinary pool pages only until the next 2-MiB boundary. The DMA
    // lease then spans two distinct leaf tables of the real VT-d page walk.
    let mut held: [Option<crate::memory::Page>; 512] = [const { None }; 512];
    let mut aligned = false;
    for slot in &mut held {
        let page = pool.allocate(false).unwrap();
        let address = pool.address(&page).unwrap();
        if address & 0x1fffff == 0x1ff000 {
            pool.release(page).unwrap();
            aligned = true;
            break;
        }
        *slot = Some(page);
    }
    assert!(
        aligned,
        "bounded pool must reach a 2-MiB leaf-table boundary"
    );
    let mut dma: Dma = Dma::new(4);
    let mut lease = Some(
        dma.allocate(&mut registry, id, pool, 8192, 0x0fffffff)
            .unwrap(),
    );
    let address = dma
        .address(&registry, id, lease.as_ref().unwrap(), 0, 8192)
        .unwrap();
    assert_eq!(address & 0x1fffff, 0x1ff000);
    let sentinel = pool.allocate(false).unwrap();
    let forbidden = pool.address(&sentinel).unwrap();
    for i in 0..4096 {
        io::write8(address + i, if i < 128 { i as u8 } else { 0 });
        io::write8(forbidden + i, 0xa7);
    }
    let dmar = device::firmware::dmar::<4>(firmware::find(b"DMAR").unwrap()).unwrap();
    assert_eq!(dmar.reserved_regions, 0);
    let unit = dmar
        .unit_for(&mut io::Pci, 0, f.address)
        .expect("DMAR must cover this endpoint");
    let mut iommu = Iommu::allocate(unit.register_base, pool).unwrap();
    dma.publish(&registry, id, lease.as_ref().unwrap()).unwrap();
    iommu
        .attach(&registry, &dma, id, &mut lease, 8192, pool)
        .unwrap();
    assert!(lease.is_none());
    iommu.enable().unwrap();
    let caps = interrupt::capabilities(&mut io::Pci, f, &bars).unwrap();
    let route = irq::register(f.irq, bar.base + 0x24, Delivery::Msi).unwrap();
    interrupt::enable_msi(
        &mut io::Pci,
        f,
        caps.msi.unwrap(),
        0,
        irq::vector(route).unwrap(),
    )
    .unwrap();
    let mut edu = Edu {
        function: f,
        base: bar.base,
        route: Some(route),
    };
    let command = io::Pci.read32(f.address, 4).unwrap() & 0xffff;
    io::Pci.write32(f.address, 4, command | 6).unwrap();
    registry.start(id).unwrap();
    let count = irq::epoch(route).unwrap();
    io::restore(true);
    io::write32(bar.base + 0x60, 1);
    let start = io::now();
    while irq::epoch(route).unwrap() == count {
        assert!(io::now().saturating_sub(start) < 1000);
    }
    assert_eq!(io::read32(bar.base + 0x24), 1);
    io::write32(bar.base + 0x64, 1);
    crate::machine::print(format_args!("PASS real_msi_edu_owned_vector\n"));
    edu.dma(address, 0x40000, 128, false).unwrap();
    edu.dma(0x40000, address + 128, 128, true).unwrap();
    for i in 0..128 {
        assert_eq!(io::read8(address + 128 + i), i as u8);
    }
    assert!(!iommu.fault_pending());
    crate::machine::print(format_args!("PASS vtd_authorized_bidirectional_dma\n"));
    for i in 0..128 {
        io::write8(address + 4032 + i, (i as u8) ^ 0x93);
    }
    edu.dma(address + 4032, 0x40000, 128, false).unwrap();
    edu.dma(0x40000, address + 4352, 128, true).unwrap();
    for i in 0..128 {
        assert_eq!(io::read8(address + 4352 + i), (i as u8) ^ 0x93);
    }
    assert!(!iommu.fault_pending());
    crate::machine::print(format_args!(
        "PASS vtd_hardware_dma_crosses_2m_leaf_tables\n"
    ));
    assert_eq!(iommu.detach(&registry, id), Err(Error::Busy));
    edu.dma(0x40000, forbidden, 128, true).unwrap();
    assert!(iommu.fault_pending());
    for i in 0..4096 {
        assert_eq!(io::read8(forbidden + i), 0xa7);
    }
    crate::machine::print(format_args!(
        "PASS vtd_unmapped_dma_fault_preserves_victim_page\n"
    ));
    registry.stop(id, &mut edu).unwrap();
    let lease = iommu.detach(&registry, id).unwrap();
    iommu.disable().unwrap();
    dma.release(&mut registry, pool, lease).unwrap();
    registry.remove(id).unwrap();
    iommu.release(pool).unwrap();
    pool.release(sentinel).unwrap();
    for slot in &mut held {
        if let Some(page) = slot.take() {
            pool.release(page).unwrap();
        }
    }
    assert_eq!(pool.stats(), before);
    crate::machine::print(format_args!(
        "PASS vtd_stop_invalidate_disable_before_pool_reclaim\n"
    ));
    crate::machine::exit(true)
}
