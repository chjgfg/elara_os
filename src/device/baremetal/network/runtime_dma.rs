//! Supervisor-only integration probe. This does not execute a network Ring3 ABI.
use super::{endpoint, io, machine, nic, pass, reset_observed, trace};
use crate::{
    device::CompletionMode,
    memory::{MemoryManager, PhysicalMemory},
    network::{
        Budget, InterfaceConfig, InterfaceId, Ipv4, Mac, Network, SendOutcome, TransmitStatus,
    },
    network_runtime::{Ingest, Session, Transmit},
    task_runtime::policy::Bandwidth,
    user_runtime::{Exit, IoOwner, Runtime, ServiceIo, Spawn, USER_BASE},
};
use core::{format_args, matches};
type Processes = Runtime<crate::paging::Paging, 32768, 128, 256, 8>;
fn bandwidth(bytes: u64) -> Bandwidth {
    Bandwidth {
        bytes,
        burst: bytes,
        period: 1,
    }
}
fn elf() -> [u8; 8192] {
    let mut bytes = [0; 8192];
    bytes[..7].copy_from_slice(&[127, 69, 76, 70, 2, 1, 1]);
    for (at, value, len) in [
        (16, 2u64, 2),
        (18, 62, 2),
        (20, 1, 4),
        (24, USER_BASE + 4096, 8),
        (32, 64, 8),
        (52, 64, 2),
        (54, 56, 2),
        (56, 1, 2),
        (64, 1, 4),
        (68, 5, 4),
        (72, 4096, 8),
        (80, USER_BASE + 4096, 8),
        (96, 16, 8),
        (104, 4096, 8),
        (112, 4096, 8),
    ] {
        bytes[at..at + len].copy_from_slice(&value.to_le_bytes()[..len]);
    }
    bytes[4096..4112].copy_from_slice(b"ELARA ELF BYTES!");
    bytes
}
fn pump(
    runtime: &mut Processes,
    owner: IoOwner,
    stack: &mut nic::Stack,
    port: usize,
    network: &mut Network,
    interface: InterfaceId,
    now: u64,
) -> (u64, u64) {
    let mut attempted = 0;
    let mut received = 0;
    let mut budget = Budget::new(65536, 65536, 64);
    for _ in 0..4 {
        match Session::open(runtime, network, owner, interface)
            .unwrap()
            .transmit(&mut budget, now, |bytes| {
                attempted += bytes.len() as u64;
                match stack.transmit(port, bytes) {
                    Ok(nic::Transmit::Accepted) => {
                        trace(port, bytes);
                        TransmitStatus::Accepted
                    }
                    Ok(nic::Transmit::Backpressured) => TransmitStatus::Backpressured,
                    Err(error) => TransmitStatus::Rejected(error),
                }
            }) {
            Ok(Transmit::Accepted { .. }) => {}
            Ok(Transmit::Wait { .. } | Transmit::Backpressured { .. })
            | Err(crate::network::Error::WouldBlock) => break,
            other => panic!("RUNTIME_NIC_TX {other:?}"),
        }
    }
    let mut bytes = [0; crate::network::FRAME_BYTES];
    for _ in 0..4 {
        let len = match stack.receive(port, &mut bytes).unwrap() {
            nic::Receive::Empty => break,
            nic::Receive::Frame(len) => len,
        };
        match Session::open(runtime, network, owner, interface)
            .unwrap()
            .ingest(&bytes[..len], &mut budget, now)
            .unwrap()
        {
            Ingest::Processed { result, .. } => {
                received += len as u64;
                stack.consume_receive(port).unwrap();
                result.unwrap();
            }
            Ingest::Wait { .. } => break,
            other => panic!("RUNTIME_NIC_RX {other:?}"),
        }
    }
    (attempted, received)
}
pub fn run(pool: PhysicalMemory<32768>, completion: CompletionMode) -> ! {
    let backend = crate::paging::Paging::new(64 * 1024 * 1024);
    crate::smp::initialize_bsp();
    let mut runtime =
        Processes::with_bandwidth(MemoryManager::new(pool, backend), bandwidth(1024)).unwrap();
    let baseline = runtime.stats().physical;
    let mut stack = nic::Stack::new();
    assert_eq!(
        stack.probe_mode(runtime.dma_memory(), completion).unwrap(),
        2
    );
    assert_eq!(
        runtime.stats().physical.pinned,
        baseline.pinned + 6,
        "RUNTIME_NIC_DMA_ORIGINAL_POOL"
    );
    assert_eq!(
        runtime.stats().physical.free,
        baseline.free - 6,
        "RUNTIME_NIC_DMA_ORIGINAL_POOL"
    );
    pass("nic_dma_uses_original_runtime_memory_manager");
    if completion == CompletionMode::Interrupt {
        // BSP ExtINT route, matching the unified userspace kernel's trap setup.
        unsafe {
            (0xfee0_0350 as *mut u32).write_volatile(0x700);
        }
        io::restore(true);
    }
    let descriptions = [stack.description(0).unwrap(), stack.description(1).unwrap()];
    let old = stack.id(0).unwrap();
    let worker_a = runtime
        .spawn(
            &elf(),
            Spawn {
                bandwidth: bandwidth(120),
                ..Spawn::default()
            },
        )
        .unwrap();
    let worker_b = runtime
        .spawn(
            &elf(),
            Spawn {
                bandwidth: bandwidth(120),
                ..Spawn::default()
            },
        )
        .unwrap();
    let owner_a = runtime.io_owner(worker_a.pid).unwrap();
    let owner_b = runtime.io_owner(worker_b.pid).unwrap();
    let mut a = Network::new().unwrap();
    let mut b = Network::new().unwrap();
    let ai = a
        .add_interface(
            InterfaceConfig::ethernet(Mac(stack.mac(0).unwrap()), Ipv4([10, 0, 0, 1]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    let bi = b
        .add_interface(
            InterfaceConfig::ethernet(Mac(stack.mac(1).unwrap()), Ipv4([10, 0, 0, 2]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    let sa = a.bind_udp(ai, 1000).unwrap();
    let sb = b.bind_udp(bi, 2000).unwrap();
    let start = io::now();
    assert!(matches!(
        a.send_udp(sa, endpoint(2, 2000), b"runtime-nic", start),
        Ok(SendOutcome::Resolving { .. })
    ));
    assert!(matches!(
        runtime.service_io(owner_a, 120, || ((), 0)),
        ServiceIo::Complete { charged: 120, .. }
    ));
    let mut invoked = false;
    let mut budget = Budget::new(65536, 65536, 64);
    assert!(matches!(
        Session::open(&mut runtime, &mut a, owner_a, ai)
            .unwrap()
            .transmit::<()>(&mut budget, start, |_| {
                invoked = true;
                TransmitStatus::Accepted
            }),
        Ok(Transmit::Wait { .. })
    ));
    assert!(!invoked);
    assert_eq!(stack.stats(0).unwrap().transmitted, 0);
    pass("runtime_original_task_budget_prevents_real_nic_publication");
    runtime.tick().unwrap();
    let mut sent = false;
    let mut replied = false;
    let mut done = false;
    let mut attempted = 0;
    let mut received = 0;
    while io::now() - start < 5000 {
        let now = io::now();
        if !sent {
            sent = matches!(
                a.send_udp(sa, endpoint(2, 2000), b"runtime-nic", now)
                    .unwrap_or_else(|error| panic!("RUNTIME_NIC_ROUNDTRIP {error:?}")),
                SendOutcome::Queued { .. }
            );
        }
        for (owner, port, network, interface) in
            [(owner_a, 0, &mut a, ai), (owner_b, 1, &mut b, bi)]
        {
            let cost = pump(
                &mut runtime,
                owner,
                &mut stack,
                port,
                network,
                interface,
                now,
            );
            attempted += cost.0;
            received += cost.1;
        }
        let mut bytes = [0; 32];
        if !replied {
            match b.receive_udp(sb, &mut bytes) {
                Ok(info) => {
                    assert_eq!(&bytes[..info.bytes], b"runtime-nic");
                    b.send_udp(sb, info.source, b"runtime-reply", now).unwrap();
                    replied = true;
                }
                Err(crate::network::Error::WouldBlock) => {}
                other => panic!("RUNTIME_NIC_DATAGRAM {other:?}"),
            }
        }
        if let Ok(info) = a.receive_udp(sa, &mut bytes) {
            assert_eq!(&bytes[..info.bytes], b"runtime-reply");
            done = true;
            break;
        }
        runtime.tick().unwrap();
    }
    assert!(done, "RUNTIME_NIC_ROUNDTRIP");
    let (charged, completed) = runtime.io_totals();
    assert_eq!(completed, 480, "RUNTIME_NIC_SHARED_COST");
    assert_eq!(received, 240, "RUNTIME_NIC_SHARED_COST");
    assert_eq!(
        charged,
        attempted + received + 120,
        "RUNTIME_NIC_SHARED_COST"
    );
    pass("runtime_original_shaper_real_arp_udp_roundtrip");
    if completion == CompletionMode::Interrupt {
        for index in 0..2 {
            assert!(
                stack.interrupt_count(index).unwrap() > 0,
                "RUNTIME_NIC_REAL_IRQ"
            );
        }
        pass("runtime_nic_consumes_original_irq_epochs");
    }
    let began = io::now();
    while stack.transmit_state(0).unwrap() != nic::TransmitState::Idle {
        assert!(io::now() - began < 5000);
    }
    runtime.tick().unwrap();
    a.send_udp(sa, endpoint(2, 2000), b"retire", io::now())
        .unwrap();
    let mut budget = Budget::new(65536, 65536, 64);
    assert!(matches!(
        Session::open(&mut runtime, &mut a, owner_a, ai)
            .unwrap()
            .transmit(&mut budget, io::now(), |bytes| {
                attempted += bytes.len() as u64;
                match stack.transmit(0, bytes) {
                    Ok(nic::Transmit::Accepted) => {
                        trace(0, bytes);
                        TransmitStatus::Accepted
                    }
                    Ok(nic::Transmit::Backpressured) => TransmitStatus::Backpressured,
                    Err(error) => TransmitStatus::Rejected(error),
                }
            }),
        Ok(Transmit::Accepted { .. })
    ));
    stack.cancel_transmit(0).unwrap();
    runtime.exit(worker_a.pid, Exit::Code(0)).unwrap();
    assert!(Session::open(&mut runtime, &mut a, owner_a, ai).is_err());
    runtime.exit(worker_b.pid, Exit::Code(0)).unwrap();
    assert_eq!(runtime.dispatch().unwrap(), None);
    runtime.reap_root(worker_a.pid).unwrap();
    runtime.reap_root(worker_b.pid).unwrap();
    assert_eq!(runtime.stats().physical.free, baseline.free - 6);
    assert_eq!(runtime.stats().physical.pinned, baseline.pinned + 6);
    pass("runtime_owner_exit_and_cancel_keep_published_dma");
    stack.shutdown(runtime.dma_memory()).unwrap();
    reset_observed(&descriptions, completion);
    assert_eq!(runtime.stats().physical, baseline);
    assert_eq!(stack.dma.stats().pages, 0);
    assert_eq!(stack.registry.claims(), 0);
    pass("runtime_reset_before_returning_dma_to_original_pool");
    assert_eq!(
        stack.probe_mode(runtime.dma_memory(), completion).unwrap(),
        2
    );
    assert_ne!(stack.id(0).unwrap(), old);
    stack.shutdown(runtime.dma_memory()).unwrap();
    assert_eq!(runtime.stats().physical, baseline);
    let (final_charged, final_completed) = runtime.io_totals();
    assert_eq!(
        (final_charged, final_completed),
        (charged + 60, completed + 60)
    );
    machine::print(format_args!(
        "NETWORK_RUNTIME_DMA_COST tx_attempted={attempted} rx={received} reserved=120\n"
    ));
    machine::print(format_args!(
        "NETWORK_RUNTIME_DMA_OK charged={final_charged} completed={final_completed} ring3=false\n"
    ));
    machine::exit(true)
}
