//! Real concurrent device/queue acceptance, using one pool and one I/O budget.
use super::{firmware, fleet::Fleet, io, irq, AsyncPoll};
use crate::{
    device::{
        self,
        interrupt::Delivery,
        pci::{Address, Config},
        Operation,
    },
    memory::PhysicalMemory,
    runtime_policy::{Bandwidth, IoAdmission, IoShaper, Scheduler},
};
use core::format_args;
fn pass(name: &str) {
    crate::machine::print(format_args!("PASS {name}\n"));
}
pub fn run(pool: &mut PhysicalMemory<32768>, mode: u8) -> ! {
    if mode == b'e' {
        let regions = device::firmware::mcfg::<8>(firmware::find(b"MCFG").unwrap()).unwrap();
        let mut ecam = firmware::Ecam::new(regions[0].unwrap()).unwrap();
        for slot in 0..32 {
            let address = Address::new(0, slot, 0).unwrap();
            assert_eq!(ecam.read32(address, 0), io::Pci.read32(address, 0));
        }
        assert_eq!(
            ecam.read32(Address::new(0, 0, 0).unwrap(), 4096),
            Err(device::Error::Invalid)
        );
        pass("acpi_mcfg_real_ecam_legacy_parity");
        let dmar = device::firmware::dmar::<4>(firmware::find(b"DMAR").unwrap()).unwrap();
        crate::machine::print(format_args!("DMAR {:?}\n", dmar));
        pass("acpi_dmar_real_remapping_unit_discovery");
        crate::machine::exit(true);
    }
    let initial = pool.stats();
    let delivery = if mode == b'x' {
        Delivery::Msix
    } else {
        Delivery::Intx
    };
    let mut fleet = Fleet::new();
    assert_eq!(fleet.probe(pool, delivery, 2).unwrap(), 2);
    let ids = fleet.ids();
    let ids = [ids[0].unwrap(), ids[1].unwrap()];
    assert_eq!(pool.stats().pinned, initial.pinned + 4);
    if delivery == Delivery::Intx {
        assert_eq!(
            fleet.registry.info(ids[0]).unwrap().function.irq,
            fleet.registry.info(ids[1]).unwrap().function.irq
        );
        pass("two_devices_claim_shared_intx");
    }
    let mut scheduler = Scheduler::new();
    let task = scheduler.spawn(1, None, None).unwrap();
    let budget = Bandwidth {
        bytes: 512 * 100,
        period: 1000,
        burst: 512 * 100,
    };
    let mut shaper = IoShaper::new(budget).unwrap();
    shaper.register(task, budget).unwrap();
    for op in [Operation::Write, Operation::Flush, Operation::Read] {
        let mut requests: [Option<_>; 8] = [const { None }; 8];
        let mut permits: [Option<_>; 8] = [const { None }; 8];
        let before = irq::count();
        io::disable();
        for i in 0..8 {
            permits[i] = Some(match shaper.admit(task, 512, 0) {
                IoAdmission::Permit(p) => p,
                _ => panic!("shared budget denied"),
            });
            requests[i] = Some(
                fleet
                    .start(ids[i / 4], op, 16 + (i % 4) as u64, &[0x31 + i as u8; 512])
                    .unwrap(),
            );
        }
        for i in 0..8 {
            assert_eq!(
                fleet.poll(ids[i / 4], requests[i].as_ref().unwrap(), &mut [0; 512]),
                Ok(AsyncPoll::Pending)
            );
        }
        assert_eq!(irq::count(), before);
        assert_eq!(
            fleet.poll(ids[1], requests[0].as_ref().unwrap(), &mut [0; 512]),
            Err(device::Error::Stale)
        );
        io::restore(true);
        let start = io::now();
        let mut completed = 0;
        while completed < 8 {
            assert!(
                io::now().saturating_sub(start) < 5000,
                "concurrent completion deadline"
            );
            for i in (0..8).rev() {
                let Some(request) = requests[i].as_ref() else {
                    continue;
                };
                let mut data = [0; 512];
                if let AsyncPoll::Complete(bytes) =
                    fleet.poll(ids[i / 4], request, &mut data).unwrap()
                {
                    assert_eq!(bytes, if op == Operation::Flush { 0 } else { 512 });
                    if op == Operation::Read {
                        assert_eq!(data, [0x31 + i as u8; 512]);
                    }
                    requests[i] = None;
                    shaper
                        .complete(permits[i].take().unwrap(), bytes as u64)
                        .unwrap();
                    completed += 1;
                }
            }
        }
        assert!(irq::count() > before);
    }
    pass(if delivery == Delivery::Msix {
        "real_msix_two_devices_two_queues_eight_concurrent"
    } else {
        "real_shared_intx_two_devices_two_queues_eight_concurrent"
    });
    assert_eq!(shaper.totals(), (512 * 24, 512 * 16));
    pass("concurrent_devices_share_one_io_budget");
    io::disable();
    let old = fleet.start(ids[0], Operation::Read, 16, &[0; 512]).unwrap();
    fleet.shutdown(pool).unwrap();
    assert_eq!(pool.stats(), initial);
    assert_eq!(
        fleet.poll(ids[0], &old, &mut [0; 512]),
        Err(device::Error::Stale)
    );
    assert_eq!(fleet.probe(pool, delivery, 2).unwrap(), 2);
    for new in fleet.ids().into_iter().flatten() {
        assert!(!ids.contains(&new));
    }
    fleet.shutdown(pool).unwrap();
    assert_eq!(pool.stats(), initial);
    pass("multi_device_reset_reprobe_no_dma_leak_or_old_ticket");
    crate::machine::print(format_args!("DEVICE_PLATFORM_ACCEPTANCE_OK\n"));
    crate::machine::exit(true)
}
