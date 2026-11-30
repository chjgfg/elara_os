//! Physical peripheral acceptance; all resource and DMA claims remain explicit.
use super::{display::Display, firmware, io, iommu::Iommu, xhci::Xhci};
use crate::{
    device::{
        pci::{self, Config},
        Dma, Driver, Error, Registry, RequestContext, Resource, ResourceKind, Transfer,
    },
    memory::PhysicalMemory,
    runtime_policy::{Bandwidth, IoShaper, Scheduler},
};
use core::{format_args, matches};
pub fn run(pool: &mut PhysicalMemory<32768>, usb: bool) -> ! {
    let driver = if usb { Driver::Xhci } else { Driver::BochsVga };
    io::calibrate().unwrap();
    let before = pool.stats();
    let f = pci::enumerate::<64>(&mut io::Pci)
        .unwrap()
        .into_iter()
        .flatten()
        .find(|f| driver.matches(f))
        .unwrap();
    super::disable_master(f).unwrap();
    pci::mask_message_interrupts(&mut io::Pci, f).unwrap();
    let bars = pci::probe(&mut io::Pci, f).unwrap();
    let bar = bars[0].unwrap();
    io::map_mmio(bar.base, bar.bytes).unwrap();
    let mut registry: Registry = Registry::new();
    let id = registry.discover(f).unwrap();
    let mut resources = [
        Resource {
            kind: ResourceKind::Mmio,
            start: bar.base,
            length: bar.bytes,
        },
        Resource {
            kind: ResourceKind::Port,
            start: 0x1ce,
            length: 2,
        },
    ];
    if usb {
        resources[1] = resources[0];
    }
    registry
        .bind(id, driver, &resources[..if usb { 1 } else { 2 }])
        .unwrap();
    let cmd = io::Pci.read32(f.address, 4).unwrap() & 0xffff;
    io::Pci.write32(f.address, 4, (cmd | 2) & !4).unwrap();
    if usb {
        let mut dma: Dma = Dma::new(4);
        let mut lease = Some(
            dma.allocate(&mut registry, id, pool, 16384, u32::MAX as u64)
                .unwrap(),
        );
        let address = dma
            .address(&registry, id, lease.as_ref().unwrap(), 0, 16384)
            .unwrap();
        let dmar = crate::device::firmware::dmar::<4>(firmware::find(b"DMAR").unwrap()).unwrap();
        assert_eq!(dmar.reserved_regions, 0);
        let unit = dmar.unit_for(&mut io::Pci, 0, f.address).unwrap();
        let mut iommu = Iommu::allocate(unit.register_base, pool).unwrap();
        let mut host = Xhci::new(id, f, bar.base, address);
        dma.publish(&registry, id, lease.as_ref().unwrap()).unwrap();
        iommu
            .attach(&registry, &dma, id, &mut lease, 16384, pool)
            .unwrap();
        assert!(lease.is_none());
        iommu.enable().unwrap();
        assert!(iommu.translates(id));
        if let Err(e) = host.configure() {
            panic!("xhci {e:?} {:?}", host.diagnostic());
        }
        registry.start(id).unwrap();
        host.keyboard().unwrap();
        crate::machine::print(format_args!(
            "PASS xhci_enable_slot_address_get_descriptor_configure_endpoint\nUSB_READY\n"
        ));
        let mut scheduler = Scheduler::new();
        let owner = scheduler.spawn(1, None, None).unwrap();
        let budget = Bandwidth {
            bytes: 8,
            period: 1000,
            burst: 8,
        };
        let mut shaper = IoShaper::new(budget).unwrap();
        shaper.register(owner, budget).unwrap();
        let context = RequestContext { owner, now: 0 };
        let mut packet = [0xa5; 8];
        assert_eq!(
            host.read_key(&registry, &mut shaper, context, &mut packet),
            Transfer::Complete {
                bytes: 8,
                charged: 8
            }
        );
        assert_eq!(packet[2], 4);
        assert_eq!(shaper.totals(), (8, 8));
        let cursor = host.input_cursor();
        packet.fill(0xa5);
        assert!(matches!(
            host.read_key(&registry, &mut shaper, context, &mut packet),
            Transfer::Wait { .. }
        ));
        assert_eq!(host.input_cursor(), cursor);
        assert_eq!(packet, [0xa5; 8]);
        assert_eq!(shaper.totals(), (8, 8));
        assert!(!iommu.fault_pending());
        crate::machine::print(format_args!("PASS usb_hid_real_qmp_key_report\n"));
        crate::machine::print(format_args!(
            "PASS usb_hid_vtd_shared_budget_before_ring_publish\n"
        ));
        registry.stop(id, &mut host).unwrap();
        assert_eq!(
            host.read_key(&registry, &mut shaper, context, &mut packet),
            Transfer::Denied(Error::NotRunning)
        );
        let lease = iommu.detach(&registry, id).unwrap();
        dma.release(&mut registry, pool, lease).unwrap();
        iommu.disable().unwrap();
        iommu.release(pool).unwrap();
    } else {
        let mut display = Display::new(f, bar.base, bar.bytes);
        display.mode(640, 480).unwrap();
        registry.start(id).unwrap();
        for y in 0..480 {
            for x in 0..640 {
                let color = match (x < 320, y < 240) {
                    (true, true) => 0xcc3333,
                    (false, true) => 0x339966,
                    (true, false) => 0x3366cc,
                    _ => 0xdddddd,
                };
                display.pixel(x, y, color).unwrap();
            }
        }
        assert!(display.pixel(640, 0, 0).is_err());
        crate::machine::print(format_args!("DISPLAY_READY\n"));
        let start = io::now();
        while io::in8(0x3fd) & 1 == 0 {
            assert!(io::now().saturating_sub(start) < 10000);
        }
        assert_eq!(io::in8(0x3f8), b'X');
        crate::machine::print(format_args!(
            "PASS bochs_vga_lfb_mode_bounds_and_screenshot\n"
        ));
        registry.stop(id, &mut display).unwrap();
    }
    registry.remove(id).unwrap();
    assert_eq!(pool.stats(), before);
    crate::machine::print(format_args!("PASS peripheral_stop_before_dma_reclaim\n"));
    crate::machine::exit(true)
}
