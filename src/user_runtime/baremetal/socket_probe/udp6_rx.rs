//! Real receive owner and original-frame retry assertions on two private NICs.
use super::{machine, Processes};
use crate::{
    network::{BudgetRemaining, InterfaceId},
    network_runtime::sockets::{RxAttribution, Service},
    user_runtime::{IoOwner, ServiceIo},
};
use core::{format_args, matches};

pub(super) struct Probe {
    creator: u64,
    inherited: u64,
    foreign: u64,
    injected: bool,
    observed: bool,
    retried: bool,
    waiting: Option<(usize, usize, u64)>,
}
fn hash(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, byte| {
        (h ^ *byte as u64).wrapping_mul(0x100_0000_01b3)
    })
}
impl Probe {
    pub(super) fn new() -> Self {
        Self {
            creator: 0,
            inherited: 0,
            foreign: 0,
            injected: false,
            observed: false,
            retried: false,
            waiting: None,
        }
    }
    pub(super) fn prepare(
        &mut self,
        service: &Service<'_>,
        runtime: &mut Processes,
        interface: InterfaceId,
        index: usize,
        owners: [IoOwner; 2],
        bytes: &[u8],
    ) -> (IoOwner, RxAttribution) {
        let control = owners[1 - index];
        let attribution = service.rx_attribution(runtime, interface, bytes, control);
        if let Some((_, length, expected)) = self.waiting.filter(|(i, _, _)| *i == index) {
            assert_eq!(
                (bytes.len(), hash(bytes)),
                (length, expected),
                "RING3_UDP6_RX_OWNER_WAIT_FRAME"
            );
        }
        match attribution {
            RxAttribution::Datagram6 {
                local,
                peer,
                owner,
                inherited: false,
                ..
            } if index == 1 => {
                assert_eq!(
                    owner.task(),
                    owners[1].task(),
                    "RING3_UDP6_RX_OWNER_CREATOR"
                );
                assert_eq!(
                    (local.port, peer.port),
                    (22001, 22000),
                    "RING3_UDP6_RX_OWNER_EXACT_PEER"
                );
            }
            RxAttribution::Datagram6 {
                local,
                peer,
                owner,
                inherited: true,
                ..
            } if index == 0 => {
                assert_ne!(
                    owner.task(),
                    owners[0].task(),
                    "RING3_UDP6_RX_OWNER_INHERITED_TASK"
                );
                runtime.validate_io_owner(owner).unwrap();
                assert_eq!(
                    (local.port, peer.port),
                    (22000, 22001),
                    "RING3_UDP6_RX_OWNER_INHERITED_PEER"
                );
            }
            RxAttribution::Control6 {
                owner,
                candidate: (_, local, peer),
                ..
            } if index == 1 && peer.port == 22002 => {
                assert_eq!(
                    owner.task(),
                    control.task(),
                    "RING3_UDP6_RX_OWNER_FOREIGN_FALLBACK"
                );
                assert_eq!(local.port, 22001, "RING3_UDP6_RX_OWNER_FOREIGN_LOCAL");
            }
            RxAttribution::Control {
                candidate: None, ..
            } => {}
            other => panic!("RING3_UDP6_RX_OWNER_UNEXPECTED {index} {other:?}"),
        }
        if index == 1
            && matches!(
                attribution,
                RxAttribution::Datagram6 {
                    inherited: false,
                    ..
                }
            )
            && !self.injected
        {
            self.injected = true;
            let mut reservation =
                (crate::user_runtime::EXEC_SET_BYTES as u64).next_power_of_two() / 2;
            while reservation != 0 {
                match runtime.service_io(owners[1], reservation, || ((), 0)) {
                    ServiceIo::Complete { .. } | ServiceIo::Wait { .. } => {}
                    denied => panic!("RING3_UDP6_RX_OWNER_DRAIN {denied:?}"),
                }
                reservation /= 2;
            }
            self.waiting = Some((index, bytes.len(), hash(bytes)));
        }
        (control, attribution)
    }
    pub(super) fn processed(
        &mut self,
        index: usize,
        owners: [IoOwner; 2],
        attribution: RxAttribution,
        bytes: &[u8],
        charged: u64,
    ) {
        assert_eq!(
            charged,
            bytes.len() as u64,
            "RING3_UDP6_RX_OWNER_WIRE_CHARGE"
        );
        let class = match attribution {
            RxAttribution::Datagram6 {
                inherited: false, ..
            } => {
                self.creator += charged;
                "creator"
            }
            RxAttribution::Datagram6 {
                inherited: true, ..
            } => {
                self.inherited += charged;
                "inherited"
            }
            RxAttribution::Control6 {
                candidate: (_, _, peer),
                ..
            } if peer.port == 22002 => {
                self.foreign += charged;
                "control"
            }
            RxAttribution::Control {
                candidate: None, ..
            } => "control",
            other => panic!("RING3_UDP6_RX_OWNER_CLASS {other:?}"),
        };
        if let Some(expected) = self.waiting.filter(|(i, _, _)| *i == index) {
            assert!(self.observed, "RING3_UDP6_RX_OWNER_WAIT_NOT_OBSERVED");
            assert_eq!((index, bytes.len(), hash(bytes)), expected);
            self.waiting = None;
            self.retried = true;
            machine::print(format_args!(
                "RING3_UDP6_RX_OWNER_RETRY index={} bytes={} preserved=1\n",
                index,
                bytes.len()
            ));
        }
        machine::print(format_args!(
            "RING3_UDP6_RX_OWNER_WIRE index={} hex=",
            index
        ));
        for byte in bytes {
            machine::print(format_args!("{:02x}", byte));
        }
        machine::print(format_args!("\n"));
        machine::print(format_args!(
            "RING3_UDP6_RX_OWNER_FRAME index={} bytes={} charged={} class={} task={} creator={}\n",
            index,
            bytes.len(),
            charged,
            class,
            attribution.owner().task().slot(),
            owners[index].task().slot()
        ));
    }
    pub(super) fn wait(
        &mut self,
        index: usize,
        bytes: &[u8],
        before: (BudgetRemaining, (u64, u64)),
        after: (BudgetRemaining, (u64, u64)),
    ) {
        assert_eq!(before, after, "RING3_UDP6_RX_OWNER_WAIT_BUDGET_RUNTIME");
        if self.waiting.is_some_and(|(i, _, _)| i == index) {
            self.observed = true;
            machine::print(format_args!(
                "RING3_UDP6_RX_OWNER_WAIT index={} bytes={} preserved=1\n",
                index,
                bytes.len()
            ));
        }
    }
    pub(super) fn done(&self, service: &Service<'_>) {
        assert!(
            self.creator > 0 && self.inherited > 0 && self.foreign > 0,
            "RING3_UDP6_RX_OWNER_CLASSES"
        );
        assert!(
            self.injected && self.observed && self.retried && self.waiting.is_none(),
            "RING3_UDP6_RX_OWNER_WAIT_RETRY"
        );
        assert_eq!(
            service.stats().filtered_datagrams,
            1,
            "RING3_UDP6_RX_OWNER_FOREIGN_FILTERED"
        );
        machine::print(format_args!(
            "RING3_UDP6_RX_OWNER_RESULT creator={} inherited={} foreign_fallback={} wait_retry=1\n",
            self.creator, self.inherited, self.foreign
        ));
    }
}
