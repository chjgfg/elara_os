//! Two real Ring3 endpoints use the existing Runtime and VirtIO DMA owner.
use super::device_hardware::net::{Receive, Stack};
use super::{machine, Processes};
use crate::{
    network::{Budget, InterfaceConfig, InterfaceId, Ipv4, Mac, Network, TransmitStatus},
    network_runtime::{
        sockets::{Policy, Service},
        Ingest, Transmit,
    },
    user_runtime::{IoOwner, Pid},
};
use alloc::boxed::Box;
use core::format_args;

pub(super) struct SocketProbe {
    pub service: Box<Service>,
    ids: [InterfaceId; 2],
    owners: Option<[IoOwner; 2]>,
    started: u64,
    tx: u64,
    rx: u64,
}
impl SocketProbe {
    #[inline(never)]
    pub fn new(stack: &Stack) -> Self {
        let mut n = Network::new().unwrap();
        let ids = core::array::from_fn(|i| {
            n.add_interface(
                InterfaceConfig::ethernet(
                    Mac(stack.mac(i).unwrap()),
                    Ipv4([10, 0, 0, (i + 1) as u8]),
                    24,
                    1500,
                )
                .unwrap(),
            )
            .unwrap()
        });
        let service = Box::new(Service::new(n).unwrap());
        Self {
            service,
            ids,
            owners: None,
            started: 0,
            tx: 0,
            rx: 0,
        }
    }
    pub fn start(&mut self, runtime: &mut Processes, pids: [Pid; 2]) {
        assert!(self.owners.is_none());
        for (i, pid) in pids.into_iter().enumerate() {
            self.service
                .authorize(
                    runtime,
                    pid,
                    Policy::udp(
                        self.ids[i],
                        [20000 + i as u16; 2],
                        Ipv4([10, 0, 0, (2 - i) as u8]),
                        32,
                        [20001 - i as u16; 2],
                        [true, true],
                    )
                    .unwrap(),
                )
                .unwrap();
        }
        self.owners = Some(pids.map(|p| runtime.io_owner(p).unwrap()));
        self.started = runtime.now();
    }
    pub fn poll(&mut self, runtime: &mut Processes, stack: &mut Stack) {
        let Some(owners) = self.owners else {
            return;
        };
        assert!(runtime.now() - self.started < 3000, "RING3_SOCKET_DEADLINE");
        self.service
            .advance(runtime.now().checked_mul(10).unwrap())
            .unwrap();
        for (i, owner) in owners.into_iter().enumerate() {
            if runtime.validate_io_owner(owner).is_err() {
                continue;
            }
            let mut budget = Budget::new(65536, 65536, 64);
            for _ in 0..4 {
                let tx = &mut self.tx;
                match self
                    .service
                    .transmit(runtime, owner, self.ids[i], &mut budget, |b| {
                        match stack.transmit(i, b) {
                            Ok(super::device_hardware::net::Transmit::Accepted) => {
                                *tx += b.len() as u64;
                                machine::print(format_args!("SOCKET_NIC_TX index={} hex=", i));
                                for byte in b {
                                    machine::print(format_args!("{:02x}", byte));
                                }
                                machine::print(format_args!("\n"));
                                TransmitStatus::Accepted
                            }
                            Ok(super::device_hardware::net::Transmit::Backpressured) => {
                                TransmitStatus::Backpressured
                            }
                            Err(e) => TransmitStatus::Rejected(e),
                        }
                    }) {
                    Ok(Transmit::Accepted { .. }) => {}
                    Ok(Transmit::Wait { .. } | Transmit::Backpressured { .. })
                    | Err(crate::network_runtime::OpenError::Network(
                        crate::network::Error::WouldBlock,
                    )) => break,
                    other => panic!("RING3_SOCKET_TX {other:?}"),
                }
            }
            let mut bytes = [0; 1514];
            for _ in 0..4 {
                let len = match stack.receive(i, &mut bytes).unwrap() {
                    Receive::Empty => break,
                    Receive::Frame(n) => n,
                };
                match self
                    .service
                    .ingest(runtime, owner, self.ids[i], &bytes[..len], &mut budget)
                    .unwrap()
                {
                    Ingest::Processed { result, .. } => {
                        result.unwrap();
                        stack.consume_receive(i).unwrap();
                        self.rx += len as u64;
                    }
                    Ingest::Wait { .. } => break,
                    other => panic!("RING3_SOCKET_RX {other:?}"),
                }
            }
        }
    }
    pub fn done(&mut self) {
        let stats = self.service.stats();
        assert_eq!(
            (stats.actors, stats.sockets, stats.references),
            (0, 0, 0),
            "RING3_SOCKET_REFERENCES"
        );
        assert!(self.tx > 240 && self.rx > 240, "RING3_SOCKET_REAL_WIRE");
        machine::print(format_args!(
            "RING3_SOCKET_LIFECYCLE actors=0 sockets=0 references=0 tx={} rx={}\n",
            self.tx, self.rx
        ));
        self.owners = None;
    }
}
