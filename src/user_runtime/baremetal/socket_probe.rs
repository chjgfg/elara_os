//! Two real Ring3 endpoints use the existing Runtime and VirtIO DMA owner.
use super::device_hardware::net::{Receive, Stack};
use super::{machine, Processes};
use crate::network::tcp::{
    channels::{Buffers, Pool},
    SocketStorage,
};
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
    pub service: Box<Service<'static>>,
    ids: [InterfaceId; 2],
    owners: Option<[IoOwner; 2]>,
    started: u64,
    tx: u64,
    rx: u64,
}
impl SocketProbe {
    fn tcp_pool(network: &mut Network, interface: InterfaceId, seed: u64) -> Pool<'static> {
        let storage: &'static mut [SocketStorage<'static>; 1] =
            Box::leak(Box::new([SocketStorage::EMPTY]));
        let rx: &'static mut [u8; 4096] = Box::leak(Box::new([0; 4096]));
        let tx: &'static mut [u8; 4096] = Box::leak(Box::new([0; 4096]));
        let buffers: &'static mut [Option<Buffers<'static>>; 1] = Box::leak(Box::new([Some(
            Buffers::new(rx.as_mut_slice(), tx.as_mut_slice()).unwrap(),
        )]));
        Pool::open(
            network,
            interface,
            storage.as_mut_slice(),
            buffers.as_mut_slice(),
            0,
            seed,
            5000,
        )
        .unwrap()
    }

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
        let first = Self::tcp_pool(&mut n, ids[0], 0x454c_4152_415f_0001);
        let second = Self::tcp_pool(&mut n, ids[1], 0x454c_4152_415f_0002);
        let service =
            Box::new(Service::with_tcp_pools(n, [(ids[0], first), (ids[1], second)]).unwrap());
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
            let policy = if cfg!(feature = "network-tcp-probe") {
                Policy::tcp
            } else {
                Policy::udp
            };
            self.service
                .authorize(
                    runtime,
                    pid,
                    policy(
                        self.ids[i],
                        [20000 + i as u16, 21000 + i as u16],
                        Ipv4([10, 0, 0, (2 - i) as u8]),
                        32,
                        [20001 - i as u16, 21001 - i as u16],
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
        self.service.poll_tcp(4).unwrap();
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
