#![no_std]
#![no_main]
#[path = "../../task_runtime/policy/mod.rs"]
pub mod runtime_policy;
pub mod task_runtime {
    pub use crate::runtime_policy as policy;
}
#[path = "../mod.rs"]
pub mod device;
#[path = "../../timekeeping/mod.rs"]
pub mod timekeeping;
#[path = "../../memory/baremetal/disk.rs"]
mod disk;
#[allow(dead_code)]
#[path = "mod.rs"]
mod hardware;
#[allow(dead_code)]
#[path = "../../memory/baremetal/machine.rs"]
mod machine;
#[path = "../../memory/mod.rs"]
pub mod memory;
use core::{format_args, matches};
use device::{BlockSession, CompletionMode, ManagedBlock, Operation};
use memory::{SectorDevice, SwapStore};
use runtime_policy::{Bandwidth, IoShaper, Scheduler};
fn pass(name: &str) {
    machine::print(format_args!("PASS {name}\n"));
}
fn reprobe(
    stack: &mut hardware::Stack,
    pool: &mut memory::PhysicalMemory<32768>,
    selection: hardware::Selection,
    old: device::DeviceId,
    isolated: bool,
) {
    let before = pool.stats();
    stack
        .probe_with_isolation(
            pool,
            selection,
            if isolated {
                hardware::Isolation::RequireVtd
            } else {
                hardware::Isolation::ExplicitUnisolated
            },
        )
        .unwrap();
    if isolated {
        assert_eq!(stack.protection().unwrap(), hardware::Protection::Vtd);
    }
    assert_ne!(stack.id().unwrap(), old);
    assert!(matches!(
        stack.registry.info(old),
        Err(device::Error::Stale)
    ));
    let mut bytes = [0; 512];
    stack.transfer(Operation::Read, 8, &mut bytes).unwrap();
    stack.shutdown(pool).unwrap();
    assert_eq!(pool.stats(), before);
    pass("reset_reprobe_old_generation_rejected");
}
fn mode(info: u32) -> u8 {
    // Multiboot command line is read-only, bounded and within boot identity RAM.
    let info = info as usize;
    unsafe {
        let flags = (info as *const u32).read_unaligned();
        if flags & 4 == 0 {
            return 0;
        }
        let at = ((info + 16) as *const u32).read_unaligned() as usize;
        if at == 0 || at > 0x3fffff00 {
            return 0;
        }
        let mut first = 0;
        for i in 0..256 {
            let b = ((at + i) as *const u8).read();
            if b == 0 {
                break;
            }
            if first == 0 && b == b'=' {
                first = i + 1;
            } else if first != 0 {
                return b;
            }
        }
    }
    0
}
#[no_mangle]
extern "C" fn kernel_main(magic: u32, information: u32) -> ! {
    machine::serial_init();
    machine::initialize();
    machine::print(format_args!("ELARA_DEVICE_BOOT\n"));
    let mut pool = machine::physical::<32768>(magic, information);
    let initial = pool.stats();
    let mode = mode(information);
    let isolated = [b'Q', b'A', b'N', b'K'].contains(&mode);
    if mode == b'E' {
        hardware::e1000::run(&mut pool);
    }
    if mode == b'f' {
        hardware::firmware::fdt_probe(information);
    }
    if mode == b'R' {
        hardware::lifecycle::resize(&mut pool);
    }
    if [b'd', b'j'].contains(&mode) {
        hardware::edu::multi(&mut pool, mode == b'j');
    }
    if mode == b'b' {
        hardware::i2c::run(&mut pool);
    }
    if [b'p', b'y'].contains(&mode) {
        hardware::lifecycle::nvme(&mut pool, mode == b'y');
    }
    if [b'u', b'g'].contains(&mode) {
        hardware::peripherals::run(&mut pool, mode == b'u');
    }
    if mode == b'i' {
        hardware::edu::run(&mut pool);
    }
    if [b'h', b'x', b'e'].contains(&mode) {
        hardware::platform::run(&mut pool, mode);
    }
    let selection = if mode == b'a' {
        hardware::Selection::Ata
    } else if [b's', b'A'].contains(&mode) {
        hardware::Selection::Ahci
    } else if [b'z', b'N'].contains(&mode) {
        hardware::Selection::Nvme
    } else {
        hardware::Selection::VirtioBlock(CompletionMode::Interrupt)
    };
    let mut stack = hardware::Stack::new();
    if let Err(e) = stack.probe_with_isolation(
        &mut pool,
        selection,
        if isolated {
            hardware::Isolation::RequireVtd
        } else {
            hardware::Isolation::ExplicitUnisolated
        },
    ) {
        machine::print(format_args!("PROBE_ERROR {e:?}\n"));
        stack
            .shutdown(&mut pool)
            .expect("failed probe retains DMA until reset");
        assert_eq!(pool.stats(), initial);
        if mode == b'K' {
            assert_eq!(e, device::Error::Absent);
            pass("required_vtd_missing_fails_without_dma_or_fallback");
            machine::exit(true);
        }
        if mode == b'n' {
            pass("missing_device_no_fallback");
            machine::exit(true);
        }
        panic!("device probe {e:?}");
    }
    pass("pci_discovery_driver_match");
    assert_ne!(mode, b'K', "required VT-d must not silently downgrade");
    if isolated {
        assert_eq!(stack.protection().unwrap(), hardware::Protection::Vtd);
        pass("common_block_backend_hardware_vtd_translation");
    }
    let id = stack.id().unwrap();
    let info = stack.registry.info(id).unwrap();
    machine::print(format_args!(
        "DEVICE {:?} {:?} irq={} sectors={} mode={:?}\n",
        info.driver,
        info.function.address,
        info.function.irq,
        stack.sectors(),
        stack.mode().unwrap()
    ));
    assert!(stack.registry.claims() > 0);
    pass("resource_claims");
    if mode != b'a' {
        let pages = if [b's', b'A'].contains(&mode) {
            2
        } else if [b'z', b'N'].contains(&mode) {
            5
        } else {
            1
        };
        if isolated {
            assert!(pool.stats().pinned > initial.pinned + pages);
            assert_eq!(
                pool.stats().free + pool.stats().pinned,
                initial.free + initial.pinned
            );
        } else {
            assert_eq!(pool.stats().pinned, initial.pinned + pages);
            assert_eq!(pool.stats().free, initial.free - pages);
        }
    } else {
        assert_eq!(pool.stats(), initial);
    }
    pass("shared_physical_dma_budget");
    if [b't', b'c', b'm'].contains(&mode) {
        let kind = match mode {
            b't' => 0,
            b'c' => 1,
            _ => 2,
        };
        stack
            .fault_probe(kind)
            .expect("device fault must retain quarantined ownership");
        assert_eq!(stack.dma.stats().pages, 1);
        pass(match mode {
            b't' => "deadline_timeout_retains_dma",
            b'c' => "cancel_retains_dma",
            _ => "malformed_completion_quarantined",
        });
        stack.shutdown(&mut pool).unwrap();
        assert_eq!(pool.stats(), initial);
        assert_eq!(stack.registry.claims(), 0);
        pass("reset_ack_before_dma_reclaim");
        reprobe(&mut stack, &mut pool, selection, id, isolated);
        machine::print(format_args!("DEVICE_ACCEPTANCE_OK\n"));
        machine::exit(true);
    }
    let mut scheduler = Scheduler::new();
    let owner = scheduler.spawn(1, None, None).unwrap();
    let budget = Bandwidth {
        bytes: 512 * 100000,
        period: 1000,
        burst: 512 * 100000,
    };
    let mut shaper = IoShaper::new(budget).unwrap();
    shaper.register(owner, budget).unwrap();
    let backend = stack.backend.take().unwrap();
    let mut block = ManagedBlock::new(&stack.registry, id, backend).unwrap();
    let mut session = BlockSession {
        block: &mut block,
        registry: &stack.registry,
        shaper: &mut shaper,
        owner,
        now: 0,
    };
    let mut data = [0; 512];
    session.read_sector(8, &mut data).unwrap();
    if mode == b'r' {
        assert_eq!(&data[..8], b"ELDEVP01");
        assert!(session.write_sector(8, &data).is_err());
        assert_eq!(session.block.cost().authorized, 512);
        pass("readonly_negotiated_no_write");
    } else {
        if &data[..8] == b"ELDEVP01" {
            machine::print(format_args!("DEVICE_DATA_RETAINED\n"));
        } else {
            assert!(data.iter().all(|b| *b == 0));
            data[..8].copy_from_slice(b"ELDEVP01");
            session.write_sector(8, &data).unwrap();
            session.flush().unwrap();
            machine::print(format_args!("DEVICE_DATA_CREATED\n"));
        }
        let mut verify = [0; 512];
        session.read_sector(8, &mut verify).unwrap();
        assert_eq!(verify, data);
        pass("block_write_flush_read");
        let last = session.sectors() - 1;
        session.write_sector(last, &[0x5c; 512]).unwrap();
        session.flush().unwrap();
        session.read_sector(last, &mut data).unwrap();
        assert_eq!(data, [0x5c; 512]);
        assert_eq!(
            session.read_sector(last + 1, &mut data),
            Err(memory::BackendError::Capacity)
        );
        pass("sector_range_and_tail");
        {
            let mut swap: SwapStore<_, 2> = SwapStore::new(session, 16).unwrap();
            let p = swap.store(&[0x6a; 4096]).unwrap();
            let mut out = [0; 4096];
            swap.load(&p.page, &mut out).unwrap();
            assert_eq!(out, [0x6a; 4096]);
        }
        pass("existing_swap_protocol");
    }
    assert!(shaper.totals().0 >= 512);
    pass("shared_io_shaper_charge");
    if ![b'a', b's', b'z', b'A', b'N'].contains(&mode) {
        assert!(hardware::irq::count() > 0);
        machine::print(format_args!("DEVICE_INTX {}\n", hardware::irq::count()));
        pass("real_intx_acknowledgement");
    }
    block.stop(&mut stack.registry).unwrap();
    assert!(matches!(
        block.execute(
            &stack.registry,
            &mut shaper,
            device::RequestContext { owner, now: 0 },
            Operation::Read,
            0,
            &mut data
        ),
        device::Transfer::Denied(device::Error::NotRunning)
    ));
    pass("stopped_io_rejected");
    // Registry is already stopped; no second backend reset or duplicate I/O.
    stack.shutdown(&mut pool).unwrap();
    assert_eq!(pool.stats(), initial);
    assert_eq!(stack.registry.claims(), 0);
    pass("reset_ack_before_dma_reclaim");
    reprobe(&mut stack, &mut pool, selection, id, isolated);
    machine::print(format_args!("DEVICE_ACCEPTANCE_OK\n"));
    machine::exit(true)
}
#[no_mangle]
extern "C" fn kernel_page_fault(_: *mut u64) {
    let address: u64;
    unsafe {
        core::arch::asm!("mov {}, cr2",out(reg)address,options(nostack));
    }
    panic!("device page fault {address:#x}");
}
#[no_mangle]
extern "C" fn kernel_fatal() -> ! {
    panic!("unexpected device exception");
}
#[no_mangle]
extern "C" fn ap_main(_: u32) -> ! {
    panic!("standalone device probe does not start APs");
}
#[no_mangle]
extern "C" fn kernel_ipi() {
    panic!("unexpected IPI during standalone device probe");
}
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    machine::print(format_args!("FAIL {info}\n"));
    machine::exit(false)
}
