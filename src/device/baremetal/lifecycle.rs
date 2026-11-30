//! Real PCI device suspend/resume and stopped BAR relocation acceptance.
use super::{io, nvme::Nvme};
use crate::{
    device::{
        pci::{self, Config},
        power::{Power, PowerState},
        BlockBackend, Control, Dma, Driver, Error, Operation, PowerControl, Quiescence, Registry,
        Resource, ResourceKind,
    },
    memory::PhysicalMemory,
    runtime_policy::{Bandwidth, IoAdmission, IoShaper, Scheduler, TaskKey},
};
use core::format_args;
fn delay(ms: u64) {
    let start = io::now();
    while io::now().saturating_sub(start) < ms {
        core::hint::spin_loop();
    }
}
pub fn resize(pool: &mut PhysicalMemory<32768>) -> ! {
    io::calibrate().unwrap();
    let initial = pool.stats();
    let mut stack = super::Stack::new();
    stack
        .probe(pool, super::Selection::VirtioBlockMsix)
        .unwrap();
    let old = stack.id().unwrap();
    assert_eq!(stack.sectors(), 32768);
    let mut scheduler = Scheduler::new();
    let task = scheduler.spawn(1, None, None).unwrap();
    let budget = Bandwidth {
        bytes: 4096,
        period: 1000,
        burst: 4096,
    };
    let mut shaper = IoShaper::new(budget).unwrap();
    shaper.register(task, budget).unwrap();
    let permit = match shaper.admit(task, 512, 0) {
        IoAdmission::Permit(p) => p,
        _ => panic!("resize original I/O permit"),
    };
    let request = match stack.backend.as_mut().unwrap() {
        super::Backend::Virtio(d) => d.0.start_async(Operation::Read, 0, &[0; 512]).unwrap(),
        _ => unreachable!(),
    };
    crate::machine::print(format_args!("RESIZE_READY\n"));
    let start = io::now();
    while io::in8(0x3fd) & 1 == 0 {
        assert!(io::now().saturating_sub(start) < 10000);
    }
    assert_eq!(io::in8(0x3f8), b'X');
    let mut output = [0xa5; 512];
    match stack.backend.as_mut().unwrap() {
        super::Backend::Virtio(d) => {
            assert_eq!(
                d.0.poll_async(&request, &mut output),
                Err(Error::NotRunning)
            );
            assert!(d.0.start_async(Operation::Read, 1, &[0; 512]).is_err());
        }
        _ => unreachable!(),
    }
    assert_eq!(output, [0xa5; 512]);
    shaper.complete(permit, 0).unwrap();
    crate::machine::print(format_args!(
        "PASS msix_config_generation_rejects_old_capacity_and_pending_copyout\n"
    ));
    stack.shutdown(pool).unwrap();
    assert_eq!(pool.stats(), initial);
    stack
        .probe(pool, super::Selection::VirtioBlockMsix)
        .unwrap();
    assert_ne!(stack.id().unwrap(), old);
    assert_eq!(stack.sectors(), 65536);
    let permit = match shaper.admit(task, 512, 0) {
        IoAdmission::Permit(p) => p,
        _ => panic!("same original I/O permit"),
    };
    assert_eq!(stack.transfer(Operation::Read, 65535, &mut output), Ok(512));
    assert_eq!(output, [0; 512]);
    shaper.complete(permit, 512).unwrap();
    stack.shutdown(pool).unwrap();
    assert_eq!(pool.stats(), initial);
    assert_eq!(shaper.totals(), (1024, 512));
    crate::machine::print(format_args!(
        "PASS resize_reprobe_new_capacity_and_all_dma_reclaimed\n"
    ));
    crate::machine::exit(true)
}
struct Powered {
    disk: Nvme,
    function: pci::Function,
    power: Power,
    saved: crate::device::power::SavedConfig,
}
impl Control for Powered {
    fn quiesce(&mut self) -> Result<Quiescence, Error> {
        self.disk.quiesce()
    }
}
impl PowerControl for Powered {
    fn suspend(&mut self) -> Result<(), Error> {
        self.power
            .transition(&mut io::Pci, self.function, PowerState::D3hot, delay)
    }
    fn resume(&mut self) -> Result<(), Error> {
        self.power
            .transition(&mut io::Pci, self.function, PowerState::D0, delay)?;
        self.saved.restore(&mut io::Pci)?;
        self.disk.configure()
    }
}
fn transfer(
    disk: &mut Nvme,
    shaper: &mut IoShaper,
    task: TaskKey,
    op: Operation,
    data: &mut [u8; 512],
) {
    let permit = match shaper.admit(task, 512, 0) {
        IoAdmission::Permit(p) => p,
        _ => panic!("same I/O budget"),
    };
    let n = disk.transfer(op, 8, data).unwrap();
    assert_eq!(n, if op == Operation::Flush { 0 } else { 512 });
    shaper.complete(permit, n as u64).unwrap();
}
pub fn nvme(pool: &mut PhysicalMemory<32768>, system_sleep: bool) -> ! {
    io::calibrate().unwrap();
    let before = pool.stats();
    let f = pci::enumerate::<64>(&mut io::Pci)
        .unwrap()
        .into_iter()
        .flatten()
        .find(|f| Driver::Nvme.matches(f))
        .unwrap();
    super::disable_master(f).unwrap();
    pci::mask_message_interrupts(&mut io::Pci, f).unwrap();
    let bars = pci::probe(&mut io::Pci, f).unwrap();
    let bar = bars[0].unwrap();
    io::map_mmio(bar.base, bar.bytes).unwrap();
    let mut registry: Registry = Registry::new();
    let id = registry.discover(f).unwrap();
    let resource = Resource {
        kind: ResourceKind::Mmio,
        start: bar.base,
        length: bar.bytes,
    };
    registry.bind(id, Driver::Nvme, &[resource]).unwrap();
    let mut dma: Dma = Dma::new(8);
    let lease = dma
        .allocate(&mut registry, id, pool, 20480, u32::MAX as u64)
        .unwrap();
    let address = dma.address(&registry, id, &lease, 0, 20480).unwrap();
    let mut host = Powered {
        disk: Nvme::new(f, bar.base, address),
        function: f,
        power: Power::find(&mut io::Pci, f).unwrap(),
        saved: crate::device::power::SavedConfig::save(&mut io::Pci, f).unwrap(),
    };
    dma.publish(&registry, id, &lease).unwrap();
    host.disk.configure().unwrap();
    registry.start(id).unwrap();
    let mut scheduler = Scheduler::new();
    let task = scheduler.spawn(1, None, None).unwrap();
    let budget = Bandwidth {
        bytes: 51200,
        period: 1000,
        burst: 51200,
    };
    let mut shaper = IoShaper::new(budget).unwrap();
    shaper.register(task, budget).unwrap();
    let mut data = [0x5a; 512];
    transfer(
        &mut host.disk,
        &mut shaper,
        task,
        Operation::Write,
        &mut data,
    );
    transfer(
        &mut host.disk,
        &mut shaper,
        task,
        Operation::Flush,
        &mut data,
    );
    let pinned = pool.stats();
    assert_eq!(registry.suspend(id, &mut host), Ok(Quiescence::Complete));
    assert_eq!(host.power.state(&mut io::Pci, f), Ok(PowerState::D3hot));
    assert_eq!(registry.running(id), Err(Error::NotRunning));
    assert_eq!(registry.remove(id), Err(Error::Busy));
    assert_eq!(pool.stats(), pinned);
    if system_sleep {
        let sentinel = pool.allocate(false).unwrap();
        let address = pool.address(&sentinel).unwrap();
        for i in 0..4096 {
            io::write8(address + i, (i as u8).wrapping_mul(29));
        }
        crate::machine::print(format_args!("S3_READY\n"));
        super::suspend::enter().unwrap();
        for i in 0..4096 {
            assert_eq!(io::read8(address + i), (i as u8).wrapping_mul(29));
        }
        pool.release(sentinel).unwrap();
        assert_eq!(pool.stats(), pinned);
        crate::machine::print(format_args!(
            "PASS acpi_s3_firmware_waking_vector_restores_bsp_context\n"
        ));
        crate::machine::print(format_args!("PASS s3_preserves_original_pool_owned_ram\n"));
    }
    registry.resume(id, &mut host).unwrap();
    assert_eq!(host.power.state(&mut io::Pci, f), Ok(PowerState::D0));
    registry.running(id).unwrap();
    data.fill(0);
    transfer(
        &mut host.disk,
        &mut shaper,
        task,
        Operation::Read,
        &mut data,
    );
    assert_eq!(data, [0x5a; 512]);
    crate::machine::print(format_args!(
        "PASS nvme_real_d3hot_d0_reinitialize_read_shared_budget\n"
    ));
    registry.stop(id, &mut host).unwrap();
    dma.release(&mut registry, pool, lease).unwrap();
    assert_eq!(pool.stats(), before);
    // Acceptance's PC platform reserves this otherwise unused root-bus window.
    // Generic bridge-window allocation is a separate authority, not guessed here.
    let relocated = 0xd0000000;
    assert!(bar.bytes <= 0x1000000 && bar.base != relocated);
    let new_id = registry
        .rebalance(
            id,
            &[Resource {
                start: relocated,
                ..resource
            }],
        )
        .unwrap();
    let command = io::Pci.read32(f.address, 4).unwrap() & 0xffff;
    io::Pci.write32(f.address, 4, command & !7).unwrap();
    assert_eq!(io::Pci.read32(f.address, 4).unwrap() & 7, 0);
    io::Pci
        .write32(
            f.address,
            16,
            relocated as u32
                | if bar.kind == pci::BarKind::Memory64 {
                    4
                } else {
                    0
                },
        )
        .unwrap();
    if bar.kind == pci::BarKind::Memory64 {
        io::Pci.write32(f.address, 20, 0).unwrap();
    }
    let moved = pci::probe(&mut io::Pci, f).unwrap()[0].unwrap();
    assert_eq!((moved.base, moved.bytes), (relocated, bar.bytes));
    io::map_mmio(moved.base, moved.bytes).unwrap();
    io::Pci.write32(f.address, 4, (command | 2) & !4).unwrap();
    let lease = dma
        .allocate(&mut registry, new_id, pool, 20480, u32::MAX as u64)
        .unwrap();
    let address = dma.address(&registry, new_id, &lease, 0, 20480).unwrap();
    let mut disk = Nvme::new(f, moved.base, address);
    dma.publish(&registry, new_id, &lease).unwrap();
    disk.configure().unwrap();
    registry.start(new_id).unwrap();
    assert_eq!(registry.running(id), Err(Error::Stale));
    data.fill(0);
    transfer(&mut disk, &mut shaper, task, Operation::Read, &mut data);
    assert_eq!(data, [0x5a; 512]);
    assert_eq!(shaper.totals(), (2048, 1536));
    crate::machine::print(format_args!(
        "PASS nvme_live_stop_rebalance_bar_read_old_identity_stale\n"
    ));
    registry.stop(new_id, &mut disk).unwrap();
    dma.release(&mut registry, pool, lease).unwrap();
    registry.remove(new_id).unwrap();
    assert_eq!(pool.stats(), before);
    crate::machine::print(format_args!(
        "PASS device_power_rebalance_dma_pool_fully_reclaimed\n"
    ));
    crate::machine::exit(true)
}
