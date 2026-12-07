//! Raw Ethernet IRQ coexistence probe, not a user Socket service.
#[cfg(feature = "network-socket-probe")]
use super::socket_probe::SocketProbe;
use super::{device_hardware, machine, pass, Processes};
use crate::device::{interrupt::routes::Routing, CompletionMode};
use core::{format_args, matches};
use device_hardware::net::{Receive, Stack, Transmit, TransmitState};
pub const DMA_PAGES: usize = 6;
pub struct Probe {
    stack: Stack,
    previous_routes: Routing,
    sent: [bool; 2],
    received: [bool; 2],
    complete: bool,
    #[cfg(feature = "network-socket-probe")]
    sockets: Option<SocketProbe>,
}
#[cfg(feature = "network-socket-probe")]
impl Probe {
    pub fn sockets(&mut self) -> Option<&mut dyn crate::user_runtime::SocketServices> {
        self.sockets
            .as_mut()
            .map(|s| &mut *s.service as &mut dyn crate::user_runtime::SocketServices)
    }
    pub fn socket_start(&mut self, runtime: &mut Processes, pids: [crate::user_runtime::Pid; 2]) {
        assert!(self.complete);
        self.sockets
            .as_mut()
            .expect("boot socket core")
            .start(runtime, pids);
    }
    pub fn service(&mut self, runtime: &mut Processes) {
        if let Some(sockets) = &mut self.sockets {
            sockets.poll(runtime, &mut self.stack);
        }
    }
    pub fn socket_done(&mut self) {
        self.sockets.as_mut().expect("socket phase").done();
    }
}
fn frame(source: usize) -> [u8; 60] {
    let mut bytes = [0; 60];
    bytes[..6].copy_from_slice(&[2, 0, 0, 0, 0, (2 - source) as u8]);
    bytes[6..12].copy_from_slice(&[2, 0, 0, 0, 0, (1 + source) as u8]);
    bytes[12..14].copy_from_slice(&[0x88, 0xb5]);
    bytes[14..22].copy_from_slice(b"ELARAIRQ");
    bytes[22] = source as u8;
    bytes
}
impl Probe {
    #[inline(never)]
    pub fn open(runtime: &mut Processes) -> Self {
        let original = runtime.stats().physical;
        let previous_routes = device_hardware::irq::routing();
        let mut stack = Stack::new();
        assert_eq!(
            stack
                .probe_mode(runtime.dma_memory(), CompletionMode::Interrupt)
                .unwrap(),
            2
        );
        assert_eq!(runtime.stats().physical.free, original.free - 6);
        assert_eq!(runtime.stats().physical.pinned, original.pinned + 6);
        for index in 0..2 {
            assert_eq!(
                stack.mac(index).unwrap(),
                [2, 0, 0, 0, 0, (index + 1) as u8]
            );
            let (function, _) = stack.description(index).unwrap();
            machine::print(format_args!(
                "UNIFIED_NIC_IRQ_SOURCE index={} line={}\n",
                index, function.irq
            ));
        }
        machine::print(format_args!(
            "UNIFIED_IRQ_ROUTING {:?}\n",
            device_hardware::irq::routing()
        ));
        // Construct the large fixed-capacity core on the reserved boot stack,
        // never on a 64-KiB per-CPU trap/idle stack.
        #[cfg(feature = "network-socket-probe")]
        let sockets = Some(SocketProbe::new(&stack));
        Self {
            stack,
            previous_routes,
            sent: [false; 2],
            received: [false; 2],
            complete: false,
            #[cfg(feature = "network-socket-probe")]
            sockets,
        }
    }
    pub fn poll(&mut self, runtime: &Processes) {
        if self.complete {
            return;
        }
        // PIT runs at 100 Hz: fail before the original five-second ring timeout.
        assert!(runtime.now() < 300, "UNIFIED_NIC_IRQ_ROUNDTRIP");
        let mut idle = [false; 2];
        for (index, idle) in idle.iter_mut().enumerate() {
            if !self.sent[index]
                && matches!(
                    self.stack.transmit(index, &frame(index)).unwrap(),
                    Transmit::Accepted
                )
            {
                self.sent[index] = true;
                machine::print(format_args!("UNIFIED_NIC_TX index={} hex=", index));
                for byte in frame(index) {
                    machine::print(format_args!("{:02x}", byte));
                }
                machine::print(format_args!("\n"));
            }
            let mut bytes = [0; 1514];
            match self.stack.receive(index, &mut bytes).unwrap() {
                Receive::Empty => {}
                Receive::Frame(n) => {
                    assert!(!self.received[index]);
                    assert_eq!(&bytes[..n], &frame(1 - index));
                    self.stack.consume_receive(index).unwrap();
                    self.received[index] = true;
                }
            }
            *idle = self.stack.transmit_state(index).unwrap() == TransmitState::Idle;
        }
        if self.sent == [true; 2] && self.received == [true; 2] && idle == [true; 2] {
            for index in 0..2 {
                let count = self.stack.interrupt_count(index).unwrap();
                assert!(count > 0, "UNIFIED_NIC_IRQ_ORIGINAL_EPOCH");
                machine::print(format_args!(
                    "UNIFIED_NIC_IRQ_EVENTS index={} count={}\n",
                    index, count
                ));
            }
            machine::print(format_args!(
                "UNIFIED_NIC_IRQ_COMPLETE ticks={}\n",
                runtime.now()
            ));
            self.complete = true;
            pass("unified_raw_nic_irq_coexists_with_ring3_and_block");
        }
    }
    pub fn stop(&mut self, runtime: &mut Processes) {
        assert!(self.complete, "UNIFIED_NIC_IRQ_ROUNDTRIP");
        let before = runtime.stats().physical;
        self.stack.shutdown(runtime.dma_memory()).unwrap();
        assert_eq!(runtime.stats().physical.free, before.free + 6);
        assert_eq!(runtime.stats().physical.pinned, before.pinned - 6);
        assert_eq!(
            device_hardware::irq::routing(),
            self.previous_routes,
            "UNIFIED_NIC_STOP_PRESERVES_BLOCK_ROUTE"
        );
        pass("unified_nic_reset_reclaims_original_pool_preserves_block_irq");
    }
}
