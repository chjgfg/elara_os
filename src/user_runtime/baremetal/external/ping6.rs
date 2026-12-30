//! Bounded assertions for the real Shell ping6 command on the original NIC.
use super::{machine, Processes};
use crate::{
    network::{AddressState6, Budget, InterfaceId, Ipv6, Ipv6Config, Network},
    network_runtime::{
        sockets::{Policy, PolicySet, RxAttribution, Service, WireCharge},
        Ingest, OpenError,
    },
    user_runtime::{sockets::SocketIoKind, IoOwner},
};
use core::{assert, assert_eq, assert_ne, format_args, matches, panic};

pub(super) fn address(last: u8) -> Ipv6 {
    Ipv6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}

pub(super) fn configure(network: &mut Network, interface: InterfaceId) {
    // The learning profile has no static route to the authorized Echo peer.
    let discovery = cfg!(feature = "network-ipv6-nd-learning-probe");
    let (control, prefix) = if cfg!(feature = "network-ipv6-slaac-probe") {
        (
            Ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            64,
        )
    } else {
        (address(1), if discovery { 128 } else { 64 })
    };
    network
        .configure_ipv6(
            interface,
            Ipv6Config::new(control, prefix, None).unwrap(),
            0,
            0,
        )
        .unwrap();
    if discovery && !cfg!(feature = "network-ipv6-rs-probe") {
        network
            .set_ipv6_router_discovery(interface, true, 0)
            .unwrap();
    }
}

pub(super) fn initial_policies(udp: Policy, tcp: Policy, interface: InterfaceId) -> PolicySet {
    if cfg!(feature = "network-ping6-denied-control") {
        PolicySet::pair(udp, tcp).unwrap()
    } else {
        let echo = Policy::echo6(interface, address(2), 128, [true; 2]).unwrap();
        PolicySet::triple(udp, tcp, echo).unwrap()
    }
}

pub(super) fn grant_marker() {
    if cfg!(feature = "network-ping6-denied-control") {
        machine::print(format_args!("PING6_GRANT echo6=denied inherited=true\n"));
    } else {
        machine::print(format_args!(
            "PING6_GRANT peer=2001:db8::2 prefix=128 read=true write=true initial=true inherited=true\n"
        ));
    }
}

pub(super) fn poll_dad(service: &mut Service<'_>, interface: InterfaceId, now_ms: u64) {
    let previous = service.ipv6_address(interface).unwrap().state;
    let progress = service.poll_ipv6_dad(interface).unwrap();
    assert!(
        !matches!(
            progress.state,
            AddressState6::Duplicate | AddressState6::ClockExhausted
        ),
        "PING6_DAD_FAILED"
    );
    if previous != progress.state {
        machine::print(format_args!(
            "PING6_DAD state={:?} now_ms={}\n",
            progress.state, now_ms
        ));
    }
}

pub(super) struct Probe {
    sent: u32,
    received: u32,
    pending: Option<(u64, IoOwner)>,
}

impl Probe {
    pub(super) fn new() -> Self {
        Self {
            sent: 0,
            received: 0,
            pending: None,
        }
    }

    pub(super) fn transmitted(&mut self, charge: WireCharge, bytes: usize, worker: IoOwner) {
        let (object, owner) = match charge {
            WireCharge::Creator {
                object,
                owner,
                kind: SocketIoKind::Echo,
            }
            | WireCharge::Inherited {
                object,
                owner,
                kind: SocketIoKind::Echo,
            } => (object, owner),
            other => panic!("PING6_TX_EXPECTED_SOCKET {other:?}"),
        };
        assert_eq!(bytes, 80, "PING6_TX_FULL_WIRE");
        assert_ne!(owner, worker, "PING6_TX_ACTUAL_CHILD_OWNER");
        self.pending = Some((object, owner));
        self.sent += 1;
        machine::print(format_args!(
            "PING6_TX bytes={} object={} owner={:?} worker={:?}\n",
            bytes, object, owner, worker
        ));
    }

    pub(super) fn ingest(
        &mut self,
        service: &mut Service<'_>,
        runtime: &mut Processes,
        worker: IoOwner,
        interface: InterfaceId,
        bytes: &[u8],
        budget: &mut Budget,
    ) -> Result<Ingest, OpenError> {
        let echo = bytes.len() == 80
            && bytes[12..14] == [0x86, 0xdd]
            && bytes[20] == 58
            && bytes[54] == 129;
        let attr = service.rx_attribution(runtime, interface, bytes, worker);
        let expected = if echo {
            match attr {
                RxAttribution::Echo6 {
                    object,
                    peer,
                    identifier,
                    sequence,
                    owner,
                    ..
                } => {
                    assert_eq!(
                        Some((object, owner)),
                        self.pending,
                        "PING6_RX_ORIGINAL_OBJECT_OWNER"
                    );
                    assert_eq!(peer, address(2), "PING6_RX_EXACT_PEER");
                    assert_ne!(identifier, 0, "PING6_RX_KERNEL_IDENTIFIER");
                    assert_eq!(sequence, 1, "PING6_RX_EXACT_SEQUENCE");
                    assert_ne!(owner, worker, "PING6_RX_ACTUAL_READER");
                    runtime.validate_io_owner(owner).unwrap();
                    owner
                }
                other => panic!("PING6_RX_EXPECTED_READER {other:?}"),
            }
        } else {
            worker
        };
        let before = (budget.remaining(), runtime.io_totals());
        let mut charged = None;
        let result = service.ingest_observed(
            runtime,
            worker,
            interface,
            bytes,
            budget,
            |owner, count| {
                assert!(
                    charged.replace((owner, count)).is_none(),
                    "PING6_RX_CALLBACK_ONCE"
                );
            },
        )?;
        match &result {
            Ingest::Wait { .. } => {
                assert!(charged.is_none(), "PING6_RX_WAIT_NO_CALLBACK");
                assert_eq!(
                    before,
                    (budget.remaining(), runtime.io_totals()),
                    "PING6_RX_WAIT_NO_CHARGE"
                );
            }
            Ingest::Processed { .. } if echo => {
                assert_eq!(
                    charged,
                    Some((expected, bytes.len() as u64)),
                    "PING6_RX_FULL_FRAME_READER_CHARGE"
                );
                self.pending = None;
                self.received += 1;
                machine::print(format_args!(
                    "PING6_RX bytes={} owner={:?} worker={:?} attr={:?} result={:?}\n",
                    bytes.len(),
                    expected,
                    worker,
                    attr,
                    result
                ));
            }
            #[cfg(feature = "network-ipv6-rs-probe")]
            Ingest::Processed {
                result: Ok(crate::network::Receive::RouterAdvertisement),
                charged: cost,
            } => {
                assert_eq!(charged, Some((worker, bytes.len() as u64)), "RS_RA_WORKER");
                assert_eq!(*cost, bytes.len() as u64, "RS_RA_WIRE_COST");
                machine::print(format_args!(
                    "RS_RA now_ms={} charged={} worker={:?}\n",
                    runtime.now().checked_mul(10).unwrap(),
                    cost,
                    worker
                ));
            }
            #[cfg(feature = "network-ipv6-slaac-probe")]
            Ingest::Processed {
                result: Ok(crate::network::Receive::DuplicateAddress),
                charged: cost,
            } => {
                assert_eq!(
                    charged,
                    Some((worker, bytes.len() as u64)),
                    "SLAAC_CONFLICT_WORKER"
                );
                assert_eq!(*cost, bytes.len() as u64, "SLAAC_CONFLICT_COST");
                machine::print(format_args!(
                    "SLAAC_CONFLICT now_ms={} charged={} worker={:?}\n",
                    runtime.now().checked_mul(10).unwrap(),
                    cost,
                    worker
                ));
            }
            Ingest::Processed { .. } => {}
            other => panic!("PING6_INGEST {other:?}"),
        }
        Ok(result)
    }

    pub(super) fn done(&self, service: &Service<'_>, interface: InterfaceId) {
        assert_eq!(
            service.ipv6_address(interface).unwrap().state,
            AddressState6::Preferred,
            "PING6_DAD_COMPLETE"
        );
        if cfg!(feature = "network-ping6-denied-control") {
            assert_eq!((self.sent, self.received), (0, 0), "PING6_DENIED_NO_ECHO");
        } else {
            assert!(
                self.sent > 0 && self.sent <= 4 && self.received <= self.sent,
                "PING6_BOUNDED_COMMAND_WIRE"
            );
        }
        machine::print(format_args!(
            "PING6_PROBE_DONE requests={} replies={} original_runtime=true\n",
            self.sent, self.received
        ));
    }
}
