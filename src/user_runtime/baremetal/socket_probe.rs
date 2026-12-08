//! Two real Ring3 endpoints use the existing Runtime and VirtIO DMA owner.
use super::device_hardware::net::{Receive, Stack};
use super::{machine, Processes};
use crate::network::tcp::{
    channels::{Buffers, Pool},
    SocketStorage,
};
#[cfg(not(any(
    feature = "network-udp6-probe",
    feature = "network-tcp6-probe",
    feature = "network-user-dns-probe"
)))]
use crate::network_runtime::sockets::Policy;
#[cfg(any(feature = "network-rx-owner-probe", feature = "network-tcp-rx-probe"))]
use crate::network_runtime::sockets::RxAttribution;
use crate::{
    network::{Budget, InterfaceConfig, InterfaceId, Ipv4, Mac, Network, TransmitStatus},
    network_runtime::{
        sockets::{
            FairAttempt, FairBlock, FairIdle, FairStateUpdate, OwnedTransmit, Service, WireCharge,
        },
        Ingest, Transmit,
    },
    user_runtime::{IoOwner, Pid},
};
use alloc::boxed::Box;
use core::format_args;
#[cfg(feature = "network-rx-owner-probe")]
use core::matches;
#[cfg(feature = "network-user-dns-probe")]
mod dns;
#[cfg(feature = "network-fair-probe")]
mod fair;
#[cfg(feature = "network-tcp6-probe")]
mod tcp6;
#[cfg(feature = "network-tcp6-rx-probe")]
mod tcp6_rx;
#[cfg(feature = "network-tcp-rx-probe")]
mod tcp_rx;
#[cfg(any(feature = "network-udp6-probe", feature = "network-tcp6-probe"))]
mod udp6;
#[cfg(feature = "network-udp6-rx-owner-probe")]
mod udp6_rx;

pub(super) struct SocketProbe {
    pub service: Box<Service<'static>>,
    ids: [InterfaceId; 2],
    owners: Option<[IoOwner; 2]>,
    started: u64,
    tx: u64,
    rx: u64,
    #[cfg(feature = "network-udp6-rx-owner-probe")]
    udp6_rx: udp6_rx::Probe,
    #[cfg(feature = "network-fair-probe")]
    fair: fair::Probe,
    #[cfg(feature = "network-rx-owner-probe")]
    rx_creator_bytes: u64,
    #[cfg(feature = "network-rx-owner-probe")]
    rx_inherited_bytes: u64,
    #[cfg(feature = "network-rx-owner-probe")]
    rx_foreign_fallback_bytes: u64,
    #[cfg(feature = "network-rx-owner-probe")]
    rx_wait_injected: bool,
    #[cfg(feature = "network-rx-owner-probe")]
    rx_wait_observed: bool,
    #[cfg(feature = "network-rx-owner-probe")]
    rx_wait_frame: Option<(usize, usize, u64)>,
    #[cfg(feature = "network-rx-owner-probe")]
    rx_wait_retried: bool,
    #[cfg(feature = "network-tcp-rx-probe")]
    tcp_rx: tcp_rx::Probe,
    #[cfg(feature = "network-tcp6-rx-probe")]
    tcp6_rx: tcp6_rx::Probe,
}
impl SocketProbe {
    fn tcp_pool(network: &mut Network, interface: InterfaceId, seed: u64) -> Pool<'static> {
        const COUNT: usize = if cfg!(feature = "network-listener-probe") {
            4
        } else {
            1
        };
        const BYTES: usize = if cfg!(any(
            feature = "network-listener-probe",
            feature = "network-tcp6-probe"
        )) {
            128
        } else {
            4096
        };
        let storage: &'static mut [SocketStorage<'static>; COUNT] =
            Box::leak(Box::new([SocketStorage::EMPTY; COUNT]));
        let buffers: &'static mut [Option<Buffers<'static>>; COUNT] =
            Box::leak(Box::new(core::array::from_fn(|_| {
                let rx = Box::leak(Box::new([0; BYTES]));
                let tx = Box::leak(Box::new([0; BYTES]));
                Some(Buffers::new(rx.as_mut_slice(), tx.as_mut_slice()).unwrap())
            })));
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
        #[cfg(any(feature = "network-udp6-probe", feature = "network-tcp6-probe"))]
        udp6::configure(&mut n, ids);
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
            #[cfg(feature = "network-udp6-rx-owner-probe")]
            udp6_rx: udp6_rx::Probe::new(),
            #[cfg(feature = "network-fair-probe")]
            fair: fair::Probe::new(),
            #[cfg(feature = "network-rx-owner-probe")]
            rx_creator_bytes: 0,
            #[cfg(feature = "network-rx-owner-probe")]
            rx_inherited_bytes: 0,
            #[cfg(feature = "network-rx-owner-probe")]
            rx_foreign_fallback_bytes: 0,
            #[cfg(feature = "network-rx-owner-probe")]
            rx_wait_injected: false,
            #[cfg(feature = "network-rx-owner-probe")]
            rx_wait_observed: false,
            #[cfg(feature = "network-rx-owner-probe")]
            rx_wait_frame: None,
            #[cfg(feature = "network-rx-owner-probe")]
            rx_wait_retried: false,
            #[cfg(feature = "network-tcp-rx-probe")]
            tcp_rx: tcp_rx::Probe::new(),
            #[cfg(feature = "network-tcp6-rx-probe")]
            tcp6_rx: tcp6_rx::Probe::new(),
        }
    }
    #[cfg(not(feature = "network-user-dns-probe"))]
    pub fn start(&mut self, runtime: &mut Processes, pids: [Pid; 2]) {
        assert!(self.owners.is_none());
        for (i, pid) in pids.into_iter().enumerate() {
            #[cfg(feature = "network-tcp6-probe")]
            let grant = tcp6::policy(self.ids[i], i);
            #[cfg(all(feature = "network-udp6-probe", not(feature = "network-tcp6-probe")))]
            let grant = udp6::policy(self.ids[i], i);
            #[cfg(not(any(feature = "network-udp6-probe", feature = "network-tcp6-probe")))]
            let grant = {
                let tcp = cfg!(feature = "network-tcp-probe");
                let policy = if tcp { Policy::tcp } else { Policy::udp };
                let base = if tcp { 21000 } else { 20000 };
                let mut local = [base + i as u16; 2];
                let mut remote = [base + 1 - i as u16; 2];
                if cfg!(feature = "network-listener-probe") {
                    if i == 0 {
                        local[0] -= 2;
                    } else {
                        remote[0] -= 2;
                    }
                }
                if cfg!(feature = "network-fair-probe") {
                    local = if i == 0 {
                        [22000, 22001]
                    } else {
                        [23000, 23001]
                    };
                    remote = if i == 0 {
                        [23000, 23001]
                    } else {
                        [22000, 22001]
                    };
                }
                if cfg!(feature = "network-rx-owner-probe") && i == 0 {
                    local = [20000, 20002];
                }
                policy(
                    self.ids[i],
                    local,
                    Ipv4([10, 0, 0, (2 - i) as u8]),
                    32,
                    remote,
                    [true, true],
                )
                .unwrap()
            };
            self.service.authorize(runtime, pid, grant).unwrap();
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
        #[cfg(not(feature = "network-tcp6-rx-probe"))]
        self.service.poll_tcp(4).unwrap();
        #[cfg(feature = "network-tcp6-rx-probe")]
        {
            let ids = self.ids;
            let probe = &mut self.tcp6_rx;
            self.service
                .poll_tcp_observed(4, |interface, report| {
                    let index = ids
                        .iter()
                        .position(|id| *id == interface)
                        .expect("TCP6 RX fixture interface");
                    probe.polled(index, report);
                })
                .unwrap();
            self.tcp6_rx.after_poll(&self.service);
        }
        #[cfg(any(feature = "network-udp6-probe", feature = "network-tcp6-probe"))]
        for (index, id) in self.ids.into_iter().enumerate() {
            udp6::poll(
                &mut self.service,
                id,
                index,
                runtime.now() * 10,
                Self::tag6(),
            );
        }
        for (i, owner) in owners.into_iter().enumerate() {
            if runtime.validate_io_owner(owner).is_err() {
                continue;
            }
            let mut budget = Budget::new(65536, 65536, 64);
            for _ in 0..4 {
                // Measure the queue policy at actual idle-device opportunities;
                // production retry accounting is unchanged and tested separately.
                #[cfg(feature = "network-fair-probe")]
                if stack.transmit_state(i).unwrap()
                    != super::device_hardware::net::TransmitState::Idle
                {
                    break;
                }
                #[cfg(feature = "network-fair-probe")]
                if i == 0 && !self.fair.ready(&self.service, self.ids[i]) {
                    break;
                }
                let tx = &mut self.tx;
                #[cfg(feature = "network-fair-probe")]
                let mut fair_packet = None;
                #[cfg(feature = "network-tcp6-rx-probe")]
                let mut tcp6_packet = None;
                let submit = |b: &[u8]| match stack.transmit(i, b) {
                    Ok(super::device_hardware::net::Transmit::Accepted) => {
                        #[cfg(feature = "network-fair-probe")]
                        {
                            fair_packet = fair::Probe::packet(i, b);
                        }
                        #[cfg(feature = "network-tcp6-rx-probe")]
                        {
                            tcp6_packet = tcp6_rx::Probe::packet(i, b);
                        }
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
                };
                #[cfg(not(feature = "network-fifo-control"))]
                let report = self
                    .service
                    .transmit_fair(runtime, owner, self.ids[i], &mut budget, submit)
                    .unwrap_or_else(|error| panic!("RING3_SOCKET_FAIR_TX {error:?}"));
                #[cfg(feature = "network-fifo-control")]
                let report = crate::network_runtime::sockets::FairTransmit {
                    result: match self.service.transmit_owned(
                        runtime,
                        owner,
                        self.ids[i],
                        &mut budget,
                        submit,
                    ) {
                        Ok(packet) => Ok(FairAttempt {
                            packet,
                            state: FairStateUpdate::Reconciled,
                        }),
                        Err(crate::network_runtime::sockets::WireError::Network(
                            crate::network::Error::WouldBlock,
                        )) => Err(FairIdle::Empty),
                        Err(error) => panic!("RING3_SOCKET_FIFO_CONTROL {error:?}"),
                    },
                    blocked: [None; crate::network::QUEUE_DEPTH],
                };
                for blocked in report.blocked.into_iter().flatten() {
                    match blocked.reason {
                        FairBlock::Wait { until } => machine::print(format_args!(
                            "SOCKET_FAIR_WAIT index={} until={} detail={:?}\n",
                            i, until, blocked.attribution
                        )),
                        FairBlock::EarlierFlowPacket => {}
                        FairBlock::Network(
                            error @ (crate::network::Error::SentHistoryFull
                            | crate::network::Error::BudgetExhausted
                            | crate::network::Error::WouldBlock),
                        ) => machine::print(format_args!(
                            "SOCKET_FAIR_NETWORK_WAIT index={} reason={:?}\n",
                            i, error
                        )),
                        other => panic!("RING3_SOCKET_FAIR_BLOCK {other:?}"),
                    }
                }
                let FairAttempt { packet, state } = match report.result {
                    Ok(attempt) => attempt,
                    Err(FairIdle::Empty | FairIdle::Blocked) => break,
                };
                match packet {
                    OwnedTransmit {
                        egress,
                        attribution,
                        outcome: Transmit::Accepted { charged, tracking },
                        ..
                    } => {
                        #[cfg(feature = "network-fair-probe")]
                        self.fair.accepted(egress, tracking, fair_packet);
                        #[cfg(feature = "network-tcp6-rx-probe")]
                        self.tcp6_rx.transmitted(i, tcp6_packet, attribution);
                        #[cfg(not(feature = "network-fair-probe"))]
                        let _ = (egress, tracking);
                        let class = match attribution {
                            WireCharge::Creator { .. } => "creator",
                            WireCharge::Inherited { .. } => "inherited",
                            WireCharge::Control { .. } => "control",
                        };
                        machine::print(format_args!(
                            "SOCKET_WIRE_CHARGE index={} class={} task={} charged={} detail={:?}\n",
                            i,
                            class,
                            attribution.owner().task().slot(),
                            charged,
                            attribution
                        ));
                    }
                    OwnedTransmit {
                        outcome: Transmit::Backpressured { .. },
                        ..
                    } => {
                        assert_eq!(
                            state,
                            FairStateUpdate::Reconciled,
                            "RING3_SOCKET_FAIR_STATE"
                        );
                        break;
                    }
                    other => panic!("RING3_SOCKET_TX {other:?}"),
                }
                assert_eq!(
                    state,
                    FairStateUpdate::Reconciled,
                    "RING3_SOCKET_FAIR_STATE"
                );
            }
            let mut bytes = [0; 1514];
            for _ in 0..4 {
                let len = match stack.receive(i, &mut bytes).unwrap() {
                    Receive::Empty => break,
                    Receive::Frame(n) => n,
                };
                #[cfg(feature = "network-rx-owner-probe")]
                let (control_owner, attribution) = {
                    let control = owners[1 - i];
                    let attribution =
                        self.service
                            .rx_attribution(runtime, self.ids[i], &bytes[..len], control);
                    if let Some((_, waited_len, waited_hash)) =
                        self.rx_wait_frame.filter(|(index, _, _)| *index == i)
                    {
                        assert_eq!(len, waited_len, "RING3_RX_OWNER_WAIT_LENGTH");
                        assert_eq!(
                            frame_hash(&bytes[..len]),
                            waited_hash,
                            "RING3_RX_OWNER_WAIT_FRAME"
                        );
                    }
                    match attribution {
                        RxAttribution::Creator {
                            local, peer, owner, ..
                        } if i == 1 => {
                            assert_eq!(owner.task(), owners[1].task(), "RING3_RX_OWNER_CREATOR");
                            assert_eq!(
                                (local.port, peer.port),
                                (20001, 20000),
                                "RING3_RX_OWNER_EXACT_PEER"
                            );
                        }
                        RxAttribution::Inherited {
                            local, peer, owner, ..
                        } if i == 0 => {
                            assert_ne!(
                                owner.task(),
                                owners[0].task(),
                                "RING3_RX_OWNER_INHERITED_TASK"
                            );
                            runtime.validate_io_owner(owner).unwrap();
                            assert_eq!(
                                (local.port, peer.port),
                                (20000, 20001),
                                "RING3_RX_OWNER_INHERITED_PEER"
                            );
                        }
                        RxAttribution::Control {
                            owner,
                            candidate: Some((_, local, peer)),
                        } if i == 1 && peer.port == 20002 => {
                            assert_eq!(
                                owner.task(),
                                control.task(),
                                "RING3_RX_OWNER_FOREIGN_FALLBACK"
                            );
                            assert_eq!(local.port, 20001, "RING3_RX_OWNER_FOREIGN_LOCAL");
                        }
                        RxAttribution::Control {
                            candidate: None, ..
                        } => {}
                        other => panic!("RING3_RX_OWNER_UNEXPECTED {i} {other:?}"),
                    }
                    if i == 1
                        && matches!(attribution, RxAttribution::Creator { .. })
                        && !self.rx_wait_injected
                    {
                        self.rx_wait_injected = true;
                        let mut reservation =
                            (crate::user_runtime::EXEC_SET_BYTES as u64).next_power_of_two() / 2;
                        while reservation != 0 {
                            match runtime.service_io(owners[1], reservation, || ((), 0)) {
                                crate::user_runtime::ServiceIo::Complete { .. }
                                | crate::user_runtime::ServiceIo::Wait { .. } => {}
                                denied => panic!("RING3_RX_OWNER_DRAIN {denied:?}"),
                            }
                            reservation /= 2;
                        }
                        self.rx_wait_frame = Some((i, len, frame_hash(&bytes[..len])));
                    }
                    (control, attribution)
                };
                #[cfg(feature = "network-tcp-rx-probe")]
                let (control_owner, tcp_attribution) = {
                    let control = owners[1 - i];
                    let attribution = self.tcp_rx.before(
                        &self.service,
                        runtime,
                        self.ids[i],
                        i,
                        &bytes[..len],
                        (control, owners[i]),
                    );
                    (control, attribution)
                };
                #[cfg(feature = "network-udp6-rx-owner-probe")]
                let (control_owner, attribution6) = self.udp6_rx.prepare(
                    &self.service,
                    runtime,
                    self.ids[i],
                    i,
                    owners,
                    &bytes[..len],
                );
                #[cfg(feature = "network-tcp6-rx-probe")]
                let (control_owner, tcp6_attribution) = self.tcp6_rx.prepare(
                    &self.service,
                    runtime,
                    self.ids[i],
                    i,
                    owners,
                    &bytes[..len],
                );
                #[cfg(not(any(
                    feature = "network-rx-owner-probe",
                    feature = "network-tcp-rx-probe",
                    feature = "network-udp6-rx-owner-probe",
                    feature = "network-tcp6-rx-probe"
                )))]
                let control_owner = owner;
                #[cfg(feature = "network-udp6-rx-owner-probe")]
                let before6 = (budget.remaining(), runtime.io_totals());
                #[cfg(feature = "network-tcp6-rx-probe")]
                let before_tcp6 = (budget.remaining(), runtime.io_totals());
                #[cfg(any(feature = "network-rx-owner-probe", feature = "network-tcp-rx-probe"))]
                let before_budget = budget.remaining();
                #[cfg(any(feature = "network-rx-owner-probe", feature = "network-tcp-rx-probe"))]
                let before_io_totals = runtime.io_totals();
                #[cfg(feature = "network-tcp6-rx-probe")]
                let mut tcp6_charge = None;
                #[cfg(feature = "network-tcp6-rx-probe")]
                let ingress = self.service.ingest_observed(
                    runtime,
                    control_owner,
                    self.ids[i],
                    &bytes[..len],
                    &mut budget,
                    |owner, charged| {
                        assert!(
                            tcp6_charge.replace((owner, charged)).is_none(),
                            "TCP6_FIN_RX_ONE_COMPLETE"
                        );
                    },
                );
                #[cfg(not(feature = "network-tcp6-rx-probe"))]
                let ingress = self.service.ingest(
                    runtime,
                    control_owner,
                    self.ids[i],
                    &bytes[..len],
                    &mut budget,
                );
                match ingress.unwrap() {
                    Ingest::Processed { result, charged } => {
                        #[cfg(feature = "network-tcp6-rx-probe")]
                        self.tcp6_rx.processed(
                            &self.service,
                            i,
                            owners,
                            tcp6_attribution,
                            &bytes[..len],
                            tcp6_rx::Admission {
                                charged,
                                actual: tcp6_charge,
                                totals: (before_tcp6.1, runtime.io_totals()),
                            },
                        );
                        #[cfg(feature = "network-udp6-rx-owner-probe")]
                        self.udp6_rx
                            .processed(i, owners, attribution6, &bytes[..len], charged);
                        #[cfg(not(any(
                            feature = "network-rx-owner-probe",
                            feature = "network-tcp-rx-probe",
                            feature = "network-udp6-rx-owner-probe",
                            feature = "network-tcp6-rx-probe"
                        )))]
                        let _ = charged;
                        #[cfg(feature = "network-tcp-rx-probe")]
                        self.tcp_rx.processed(
                            i,
                            &bytes[..len],
                            tcp_attribution,
                            charged,
                            owners[i],
                        );
                        #[cfg(feature = "network-rx-owner-probe")]
                        {
                            assert_eq!(charged, len as u64, "RING3_RX_OWNER_WIRE_CHARGE");
                            match attribution {
                                RxAttribution::Creator { .. } => self.rx_creator_bytes += charged,
                                RxAttribution::Inherited { .. } => {
                                    self.rx_inherited_bytes += charged
                                }
                                RxAttribution::Control {
                                    candidate: Some((_, _, peer)),
                                    ..
                                } if peer.port == 20002 => {
                                    self.rx_foreign_fallback_bytes += charged
                                }
                                _ => {}
                            }
                            if let Some((waited_index, waited_len, waited_hash)) =
                                self.rx_wait_frame.filter(|(index, _, _)| *index == i)
                            {
                                assert!(self.rx_wait_observed, "RING3_RX_OWNER_WAIT_NOT_OBSERVED");
                                assert_eq!(
                                    (i, len, frame_hash(&bytes[..len])),
                                    (waited_index, waited_len, waited_hash)
                                );
                                self.rx_wait_frame = None;
                                self.rx_wait_retried = true;
                                machine::print(format_args!(
                                    "RING3_RX_OWNER_RETRY index={} bytes={} preserved=1\n",
                                    i, len
                                ));
                            }
                            let class = match attribution {
                                RxAttribution::Creator { .. } => "creator",
                                RxAttribution::Inherited { .. } => "inherited",
                                RxAttribution::Control { .. } => "control",
                                RxAttribution::Stream {
                                    inherited: false, ..
                                } => "creator",
                                RxAttribution::Stream {
                                    inherited: true, ..
                                } => "inherited",
                                RxAttribution::StreamControl { .. } => "control",
                                RxAttribution::Datagram6 { .. }
                                | RxAttribution::Control6 { .. }
                                | RxAttribution::Stream6 { .. }
                                | RxAttribution::StreamControl6 { .. } => {
                                    panic!("RING3_RX_OWNER_UNEXPECTED_IPV6")
                                }
                            };
                            machine::print(format_args!("RING3_RX_OWNER_WIRE index={} hex=", i));
                            for byte in &bytes[..len] {
                                machine::print(format_args!("{:02x}", byte));
                            }
                            machine::print(format_args!("\n"));
                            machine::print(format_args!(
                                "RING3_RX_OWNER_FRAME index={} bytes={} charged={} class={} task={} creator={}\n",
                                i, len, charged, class, attribution.owner().task().slot(),
                                owners[i].task().slot()
                            ));
                        }
                        let result = result.unwrap();
                        #[cfg(feature = "network-tcp6-rx-probe")]
                        self.tcp6_rx.queued(i, &bytes[..len], result);
                        #[cfg(feature = "network-fair-probe")]
                        if i == 0 && result == crate::network::Receive::Udp {
                            self.fair.acknowledged(&mut self.service, &bytes[..len]);
                        }
                        #[cfg(not(feature = "network-fair-probe"))]
                        let _ = result;
                        stack.consume_receive(i).unwrap();
                        self.rx += len as u64;
                    }
                    Ingest::Wait { .. } => {
                        #[cfg(feature = "network-tcp6-rx-probe")]
                        assert!(tcp6_charge.is_none(), "TCP6_FIN_RX_WAIT_NO_COMPLETE");
                        #[cfg(feature = "network-tcp6-rx-probe")]
                        self.tcp6_rx.wait(
                            &self.service,
                            i,
                            &bytes[..len],
                            before_tcp6,
                            (budget.remaining(), runtime.io_totals()),
                        );
                        #[cfg(feature = "network-tcp-rx-probe")]
                        {
                            assert_eq!(budget.remaining(), before_budget, "TCP4_RX_WAIT_BUDGET");
                            assert_eq!(
                                runtime.io_totals(),
                                before_io_totals,
                                "TCP4_RX_WAIT_CREDIT"
                            );
                            self.tcp_rx.waiting(i, &bytes[..len]);
                        }
                        #[cfg(feature = "network-udp6-rx-owner-probe")]
                        self.udp6_rx.wait(
                            i,
                            &bytes[..len],
                            before6,
                            (budget.remaining(), runtime.io_totals()),
                        );
                        #[cfg(feature = "network-rx-owner-probe")]
                        {
                            assert_eq!(
                                budget.remaining(),
                                before_budget,
                                "RING3_RX_OWNER_WAIT_BUDGET"
                            );
                            assert_eq!(
                                runtime.io_totals(),
                                before_io_totals,
                                "RING3_RX_OWNER_WAIT_RUNTIME_CREDIT"
                            );
                            if self.rx_wait_frame.is_some_and(|(index, _, _)| index == i) {
                                self.rx_wait_observed = true;
                                machine::print(format_args!(
                                    "RING3_RX_OWNER_WAIT index={} bytes={} preserved=1\n",
                                    i, len
                                ));
                            }
                        }
                        break;
                    }
                    other => panic!("RING3_SOCKET_RX {other:?}"),
                }
            }
        }
    }
    pub fn done(&mut self) {
        #[cfg(feature = "network-tcp-rx-probe")]
        self.tcp_rx.done(self.rx);
        #[cfg(feature = "network-tcp6-rx-probe")]
        self.tcp6_rx.done(self.rx);
        #[cfg(feature = "network-udp6-rx-owner-probe")]
        self.udp6_rx.done(&self.service);
        #[cfg(feature = "network-fair-probe")]
        self.fair.done();
        #[cfg(any(feature = "network-udp6-probe", feature = "network-tcp6-probe"))]
        udp6::done(&self.service, self.ids, Self::tag6());
        let stats = self.service.stats();
        assert_eq!(
            (stats.actors, stats.sockets, stats.references),
            (0, 0, 0),
            "RING3_SOCKET_REFERENCES"
        );
        if cfg!(feature = "network-user-edns-deny-control") {
            assert_eq!((self.tx, self.rx), (0, 0), "RING3_EDNS_DENIED_WIRE");
        } else {
            assert!(self.tx > 240 && self.rx > 240, "RING3_SOCKET_REAL_WIRE");
        }
        let wire = self.service.wire_stats();
        if cfg!(feature = "network-user-edns-deny-control") {
            assert_eq!(wire.socket_completed, 0, "RING3_EDNS_DENIED_CHARGE");
        } else {
            assert!(wire.socket_completed > 0, "RING3_SOCKET_OWNER_WIRE");
        }
        assert_eq!(
            wire.socket_completed + wire.control_completed,
            self.tx,
            "RING3_SOCKET_OWNER_TOTAL"
        );
        machine::print(format_args!("RING3_SOCKET_WIRE_ACCOUNT socket_charged={} socket_completed={} control_charged={} control_completed={}\n", wire.socket_charged, wire.socket_completed, wire.control_charged, wire.control_completed));
        #[cfg(feature = "network-rx-owner-probe")]
        {
            assert!(self.rx_creator_bytes > 0, "RING3_RX_OWNER_CREATOR_MISSING");
            assert!(
                self.rx_inherited_bytes > 0,
                "RING3_RX_OWNER_INHERITED_MISSING"
            );
            assert!(
                self.rx_foreign_fallback_bytes > 0,
                "RING3_RX_OWNER_FOREIGN_MISSING"
            );
            assert!(
                self.rx_wait_injected && self.rx_wait_retried,
                "RING3_RX_OWNER_WAIT_RETRY"
            );
            assert!(
                self.service.stats().filtered_datagrams > 0,
                "RING3_RX_OWNER_FOREIGN_FILTERED"
            );
            assert!(
                self.rx_wait_frame.is_none(),
                "RING3_RX_OWNER_FRAME_RETAINED"
            );
            machine::print(format_args!(
                "RING3_RX_OWNER_RESULT creator={} inherited={} foreign_fallback={} wait_retry=1\n",
                self.rx_creator_bytes, self.rx_inherited_bytes, self.rx_foreign_fallback_bytes
            ));
        }
        machine::print(format_args!(
            "RING3_SOCKET_LIFECYCLE actors=0 sockets=0 references=0 tx={} rx={}\n",
            self.tx, self.rx
        ));
        self.owners = None;
    }
    #[cfg(any(feature = "network-udp6-probe", feature = "network-tcp6-probe"))]
    fn tag6() -> &'static str {
        if cfg!(feature = "network-tcp6-probe") {
            "TCP6"
        } else {
            "UDP6"
        }
    }
}
#[cfg(feature = "network-rx-owner-probe")]
fn frame_hash(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3)
    })
}
