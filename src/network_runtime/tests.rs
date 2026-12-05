use super::*;
use crate::{
    memory::*,
    network::{Endpoint, InterfaceConfig, Ipv4, Mac, PacketError, SendOutcome, TrackingExemption},
    task_runtime::policy::Bandwidth,
    user_runtime::{Boot, Call, DeviceIo, Exit, IoResult, Spawn, SysResult, USER_BASE},
};
use std::{collections::BTreeMap, vec, vec::Vec};

struct Ram {
    data: Vec<[u8; 4096]>,
    active: Option<SpaceId>,
    maps: BTreeMap<(usize, u64), u64>,
}
impl Backend for Ram {
    fn create(&mut self, _: SpaceId) -> Result<(), BackendError> {
        Ok(())
    }
    fn destroy(&mut self, s: SpaceId) {
        self.maps.retain(|(slot, _), _| *slot != s.slot());
    }
    fn activate(&mut self, s: Option<SpaceId>) {
        self.active = s;
    }
    fn is_active(&self, s: SpaceId) -> bool {
        self.active == Some(s)
    }
    fn prepare(&mut self, _: SpaceId, _: u64) -> Result<(), BackendError> {
        Ok(())
    }
    fn install(&mut self, s: SpaceId, v: u64, p: u64, _: Permissions) {
        self.maps.insert((s.slot(), v), p);
    }
    fn remove(&mut self, s: SpaceId, v: u64) {
        self.maps.remove(&(s.slot(), v));
    }
    fn read(&self, p: u64, out: &mut [u8; 4096]) {
        out.copy_from_slice(&self.data[p as usize / 4096]);
    }
    fn write(&mut self, p: u64, data: &[u8; 4096]) {
        self.data[p as usize / 4096].copy_from_slice(data);
    }
}
type TestRuntime = Runtime<Ram, 128, 64, 128, 2>;
fn bandwidth(burst: u64) -> Bandwidth {
    Bandwidth {
        bytes: burst,
        period: 1,
        burst,
    }
}
fn runtime(burst: u64) -> TestRuntime {
    let pool = PhysicalMemory::new(
        0,
        &[MemoryRegion {
            start: 0,
            bytes: 128 * 4096,
            kind: MemoryKind::Usable,
        }],
        &[],
        0,
    )
    .unwrap();
    Runtime::with_bandwidth(
        MemoryManager::new(
            pool,
            Ram {
                data: vec![[0; 4096]; 128],
                active: None,
                maps: BTreeMap::new(),
            },
        ),
        bandwidth(burst),
    )
    .unwrap()
}
fn elf() -> Vec<u8> {
    let mut b = vec![0; 8192];
    b[..7].copy_from_slice(&[127, 69, 76, 70, 2, 1, 1]);
    for (at, value, n) in [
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
        b[at..at + n].copy_from_slice(&value.to_le_bytes()[..n]);
    }
    b[4096..4112].copy_from_slice(b"ELARA ELF BYTES!");
    b
}
fn spawn(r: &mut TestRuntime, burst: u64) -> Boot {
    r.spawn(
        &elf(),
        Spawn {
            bandwidth: bandwidth(burst),
            ..Spawn::default()
        },
    )
    .unwrap()
}
fn network() -> (Network, InterfaceId, crate::network::SocketId) {
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let s = n.bind_udp(i, 1000).unwrap();
    (n, i, s)
}
fn queue(n: &mut Network, s: crate::network::SocketId) {
    assert!(matches!(
        n.send_udp(
            s,
            Endpoint {
                address: Ipv4::LOOPBACK,
                port: 1000
            },
            b"hello",
            0
        ),
        Ok(SendOutcome::Queued { .. })
    ));
}
fn budget() -> Budget {
    Budget::new(10000, 10000, 100)
}
struct Disk {
    writes: usize,
}
impl DeviceIo for Disk {
    fn read(&mut self, _: u64, _: &mut [u8]) -> IoResult {
        unreachable!()
    }
    fn write(&mut self, _: u64, b: &[u8]) -> IoResult {
        self.writes += 1;
        IoResult::Complete(b.len())
    }
}

#[test]
fn original_task_and_syscall_share_one_bucket_both_directions() {
    let mut r = runtime(1000);
    let boot = spawn(&mut r, 40);
    let owner = r.io_owner(boot.pid).unwrap();
    assert_eq!(owner.task(), boot.task);
    let fd = r.grant(boot.pid, 7, false, true).unwrap();
    r.dispatch().unwrap();
    let mut disk = Disk { writes: 0 };
    assert_eq!(
        r.syscall(
            Call {
                number: 1,
                args: [fd, boot.entry, 8]
            },
            &mut disk
        ),
        SysResult::Return(8)
    );
    let (mut n, i, s) = network();
    queue(&mut n, s);
    let mut b = budget();
    let before = b.remaining();
    assert_eq!(
        Session::open(&mut r, &mut n, owner, i)
            .unwrap()
            .transmit::<()>(&mut b, 0, |_| panic!("wait reached backend")),
        Ok(Transmit::Wait { until: 1 })
    );
    assert_eq!(b.remaining(), before);
    assert_eq!(r.io_totals(), (8, 8));
    r.tick().unwrap();
    let mut frame = Vec::new();
    assert!(matches!(
        Session::open(&mut r, &mut n, owner, i)
            .unwrap()
            .transmit::<()>(&mut b, 0, |bytes| {
                frame.extend_from_slice(bytes);
                TransmitStatus::Accepted
            }),
        Ok(Transmit::Accepted { charged: 33, .. })
    ));
    assert_eq!(frame.len(), 33);
    assert_eq!(r.io_totals(), (41, 41));
    assert_eq!(
        r.syscall(
            Call {
                number: 1,
                args: [fd, boot.entry, 8]
            },
            &mut disk
        )
        .abi(),
        -11
    );
    assert_eq!(disk.writes, 1);
    assert_eq!(n.sent_stats().recorded, 1);
}
#[test]
fn rejected_and_backpressured_attempts_retain_full_charge_and_original_frame() {
    let mut r = runtime(1000);
    let p = spawn(&mut r, 1000);
    let owner = r.io_owner(p.pid).unwrap();
    let (mut n, i, s) = network();
    queue(&mut n, s);
    let mut b = budget();
    let before = b.remaining();
    let mut seen = Vec::new();
    assert_eq!(
        Session::open(&mut r, &mut n, owner, i)
            .unwrap()
            .transmit(&mut b, 0, |bytes| {
                seen.extend_from_slice(bytes);
                TransmitStatus::Rejected(7)
            }),
        Ok(Transmit::Rejected {
            error: 7,
            charged: 33
        })
    );
    assert_eq!(b.remaining(), before);
    assert_eq!(n.sent_stats().recorded, 0);
    assert_eq!(r.io_totals(), (33, 0));
    assert_eq!(
        Session::open(&mut r, &mut n, owner, i)
            .unwrap()
            .transmit::<()>(&mut b, 0, |bytes| {
                assert_eq!(bytes, seen);
                TransmitStatus::Backpressured
            }),
        Ok(Transmit::Backpressured { charged: 33 })
    );
    assert_eq!(b.remaining(), before);
    assert_eq!(r.io_totals(), (66, 0));
    assert!(matches!(
        Session::open(&mut r, &mut n, owner, i)
            .unwrap()
            .transmit::<()>(&mut b, 0, |bytes| {
                assert_eq!(bytes, seen);
                TransmitStatus::Accepted
            }),
        Ok(Transmit::Accepted { charged: 33, .. })
    ));
    assert_eq!(r.io_totals(), (99, 33));
    assert_eq!(n.sent_stats().recorded, 1);
    assert_eq!(n.stats(i).unwrap().tx_frames, 1);
}
#[test]
fn global_limit_is_shared_by_distinct_owners_and_interfaces() {
    let mut r = runtime(60);
    let a = spawn(&mut r, 1000);
    let b = spawn(&mut r, 1000);
    let oa = r.io_owner(a.pid).unwrap();
    let ob = r.io_owner(b.pid).unwrap();
    let (mut n, i, s) = network();
    let (mut other, j, t) = network();
    queue(&mut n, s);
    queue(&mut other, t);
    let mut credit = budget();
    assert!(matches!(
        Session::open(&mut r, &mut n, oa, i)
            .unwrap()
            .transmit::<()>(&mut credit, 0, |_| TransmitStatus::Accepted),
        Ok(Transmit::Accepted { charged: 33, .. })
    ));
    assert_eq!(
        Session::open(&mut r, &mut other, ob, j)
            .unwrap()
            .transmit::<()>(&mut credit, 0, |_| panic!(
                "new owner bypassed global limit"
            )),
        Ok(Transmit::Wait { until: 1 })
    );
    assert_eq!(r.io_totals(), (33, 33));
    assert_eq!(other.sent_stats().recorded, 0);
}
#[test]
fn foreign_and_exited_owners_never_enter_another_runtime_or_reused_slot() {
    let mut a = runtime(1000);
    let p = spawn(&mut a, 1000);
    let owner = a.io_owner(p.pid).unwrap();
    let mut b = runtime(1000);
    let _ = spawn(&mut b, 1000);
    let (mut n, i, _) = network();
    assert_eq!(
        Session::open(&mut b, &mut n, owner, i).err(),
        Some(OpenError::Owner(ServiceIoError::StaleOwner))
    );
    assert_eq!(
        b.service_io(owner, 1, || panic!("foreign owner called")),
        ServiceIo::<()>::Denied(ServiceIoError::StaleOwner)
    );
    a.exit(p.pid, Exit::Code(0)).unwrap();
    assert!(a.io_owner(p.pid).is_err());
    a.dispatch().unwrap();
    let q = spawn(&mut a, 1000);
    assert!(a.io_owner(p.pid).is_err());
    assert_ne!(q.task, owner.task());
    assert_eq!(
        a.service_io(owner, 1, || panic!("retired owner called")),
        ServiceIo::<()>::Denied(ServiceIoError::StaleOwner)
    );
    assert_eq!(a.io_totals(), (0, 0));
    assert_eq!(b.io_totals(), (0, 0));
}
#[test]
fn short_core_budget_history_full_and_empty_queue_have_no_shared_charge() {
    let mut r = runtime(100000);
    let p = spawn(&mut r, 100000);
    let o = r.io_owner(p.pid).unwrap();
    let (mut n, i, s) = network();
    let mut b = budget();
    assert_eq!(
        Session::open(&mut r, &mut n, o, i)
            .unwrap()
            .transmit::<()>(&mut b, 0, |_| panic!("empty backend")),
        Err(Error::WouldBlock)
    );
    queue(&mut n, s);
    assert_eq!(
        Session::open(&mut r, &mut n, o, i).unwrap().transmit::<()>(
            &mut Budget::new(0, 32, 1),
            0,
            |_| TransmitStatus::Backpressured
        ),
        Err(Error::BudgetExhausted)
    );
    assert_eq!(r.io_totals(), (0, 0));
    for index in 0..crate::network::SENT_PACKETS {
        if index > 0 {
            queue(&mut n, s);
        }
        assert!(matches!(
            Session::open(&mut r, &mut n, o, i)
                .unwrap()
                .transmit::<()>(&mut b, 0, |_| TransmitStatus::Accepted),
            Ok(Transmit::Accepted { .. })
        ));
    }
    queue(&mut n, s);
    let before = r.io_totals();
    let credit = b.remaining();
    let mut expected = Vec::new();
    assert_eq!(
        n.transmit_with::<()>(i, &mut b, |frame| {
            expected.extend_from_slice(frame);
            TransmitStatus::Backpressured
        }),
        Ok(TransmitStatus::Backpressured)
    );
    for now in [0, crate::network::SENT_PACKET_MS - 1] {
        assert_eq!(
            Session::open(&mut r, &mut n, o, i)
                .unwrap()
                .transmit::<()>(&mut b, now, |_| panic!("history full backend")),
            Err(Error::SentHistoryFull)
        );
        assert_eq!(r.io_totals(), before);
        assert_eq!(b.remaining(), credit);
        assert_eq!(n.stats(i).unwrap().tx_frames, 32);
        assert_eq!(n.sent_stats().expired, 0);
    }
    let mut calls = 0;
    assert_eq!(
        Session::open(&mut r, &mut n, o, i)
            .unwrap()
            .transmit::<()>(&mut b, crate::network::SENT_PACKET_MS, |frame| {
                calls += 1;
                assert_eq!(frame, expected.as_slice());
                TransmitStatus::Accepted
            })
            .map(|result| match result {
                Transmit::Accepted { charged, .. } => charged,
                other => panic!("unexpected retry: {other:?}"),
            }),
        Ok(expected.len() as u64)
    );
    assert_eq!(calls, 1);
    assert_eq!(
        r.io_totals(),
        (
            before.0 + expected.len() as u64,
            before.1 + expected.len() as u64
        )
    );
    assert_eq!(
        b.remaining().transmit_bytes,
        credit.transmit_bytes - expected.len()
    );
    assert_eq!(b.remaining().packets, credit.packets - 1);
    assert_eq!(n.stats(i).unwrap().tx_frames, 33);
    assert_eq!(n.sent_stats().expired, 32);
    assert_eq!(
        Session::open(&mut r, &mut n, o, i).unwrap().transmit::<()>(
            &mut b,
            crate::network::SENT_PACKET_MS,
            |_| panic!("duplicate retry backend")
        ),
        Err(Error::WouldBlock)
    );
}
#[test]
fn valid_and_malformed_ingress_charge_received_bytes_before_parse() {
    let mut r = runtime(1000);
    let p = spawn(&mut r, 1000);
    let o = r.io_owner(p.pid).unwrap();
    let (mut n, i, s) = network();
    queue(&mut n, s);
    let frame = n.take_transmit(i, &mut budget()).unwrap();
    let mut b = budget();
    assert_eq!(
        Session::open(&mut r, &mut n, o, i)
            .unwrap()
            .ingest(frame.as_bytes(), &mut b, 0),
        Ok(Ingest::Processed {
            result: Ok(Receive::Udp),
            charged: 33
        })
    );
    let mut out = [0; 5];
    assert_eq!(n.receive_udp(s, &mut out).unwrap().bytes, 5);
    assert_eq!(&out, b"hello");
    assert_eq!(
        Session::open(&mut r, &mut n, o, i)
            .unwrap()
            .ingest(&[0; 18], &mut b, 0),
        Ok(Ingest::Processed {
            result: Err(Error::Packet(PacketError::Truncated)),
            charged: 18
        })
    );
    assert_eq!(r.io_totals(), (51, 51));
    assert_eq!(n.stats(i).unwrap().rx_frames, 2);
    assert_eq!(n.receive_udp(s, &mut out), Err(Error::WouldBlock));
}
#[test]
fn ingress_wait_preserves_frame_core_budget_and_queue_until_retry() {
    let mut r = runtime(1000);
    let p = spawn(&mut r, 33);
    let o = r.io_owner(p.pid).unwrap();
    let (mut n, i, s) = network();
    queue(&mut n, s);
    let frame = n.take_transmit(i, &mut budget()).unwrap();
    assert!(matches!(
        r.service_io(o, 1, || ((), 0)),
        ServiceIo::Complete {
            charged: 1,
            completed: 0,
            ..
        }
    ));
    let mut b = budget();
    let before = b.remaining();
    assert_eq!(
        Session::open(&mut r, &mut n, o, i)
            .unwrap()
            .ingest(frame.as_bytes(), &mut b, 0),
        Ok(Ingest::Wait { until: 1 })
    );
    assert_eq!(b.remaining(), before);
    assert_eq!(n.stats(i).unwrap().rx_frames, 0);
    assert_eq!(n.receive_udp(s, &mut [0; 5]), Err(Error::WouldBlock));
    r.tick().unwrap();
    assert_eq!(
        Session::open(&mut r, &mut n, o, i)
            .unwrap()
            .ingest(frame.as_bytes(), &mut b, 0),
        Ok(Ingest::Processed {
            result: Ok(Receive::Udp),
            charged: 33
        })
    );
    assert_eq!(n.receive_udp(s, &mut [0; 5]).unwrap().bytes, 5);
    assert_eq!(r.io_totals(), (34, 33));
}
#[test]
fn ingress_preflight_and_foreign_interface_do_not_consume_shared_tokens() {
    let mut r = runtime(1000);
    let p = spawn(&mut r, 1000);
    let o = r.io_owner(p.pid).unwrap();
    let (mut n, i, _) = network();
    let (_, j, _) = network();
    assert_eq!(
        Session::open(&mut r, &mut n, o, j).err(),
        Some(OpenError::Network(Error::StaleInterface))
    );
    assert_eq!(
        Session::open(&mut r, &mut n, o, i).unwrap().ingest(
            &[0; 18],
            &mut Budget::new(17, 0, 1),
            7
        ),
        Err(Error::BudgetExhausted)
    );
    assert_eq!(n.expire_fragments(6), Err(Error::ClockReversed));
    n.expire_fragments(10).unwrap();
    assert_eq!(
        Session::open(&mut r, &mut n, o, i)
            .unwrap()
            .ingest(&[0; 18], &mut budget(), 9),
        Err(Error::ClockReversed)
    );
    n.set_link(i, false).unwrap();
    assert_eq!(
        Session::open(&mut r, &mut n, o, i)
            .unwrap()
            .ingest(&[0; 18], &mut budget(), 10),
        Err(Error::LinkDown)
    );
    assert_eq!(r.io_totals(), (0, 0));
    assert_eq!(n.stats(i).unwrap().rx_frames, 0);
}
#[test]
fn empty_input_has_typed_nonzero_failure_cost_and_admission_denial_is_free() {
    let mut r = runtime(1000);
    let p = spawn(&mut r, 10);
    let o = r.io_owner(p.pid).unwrap();
    let (mut n, i, _) = network();
    let mut b = budget();
    assert_eq!(
        Session::open(&mut r, &mut n, o, i)
            .unwrap()
            .ingest(&[], &mut b, 0),
        Ok(Ingest::Processed {
            result: Err(Error::Packet(PacketError::Truncated)),
            charged: 1
        })
    );
    assert_eq!(r.io_totals(), (1, 0));
    let before = b.remaining();
    assert!(matches!(
        Session::open(&mut r, &mut n, o, i)
            .unwrap()
            .ingest(&[0; 18], &mut b, 0),
        Ok(Ingest::Denied(ServiceIoError::Admission(
            crate::task_runtime::policy::IoError::TooLarge
        )))
    ));
    assert_eq!(b.remaining(), before);
    assert_eq!(r.io_totals(), (1, 0));
    assert_eq!(
        r.service_io(o, 0, || panic!("zero reservation")),
        ServiceIo::<()>::Denied(ServiceIoError::Admission(
            crate::task_runtime::policy::IoError::Invalid
        ))
    );
}
#[test]
fn every_fragment_charges_real_ethernet_bytes_including_final_padding() {
    let mut r = runtime(1000);
    let p = spawn(&mut r, 1000);
    let o = r.io_owner(p.pid).unwrap();
    let (mut n, mut peer) = (Network::new().unwrap(), Network::new().unwrap());
    let i = n
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, 1]), Ipv4([10, 0, 0, 1]), 24, 68)
                .unwrap(),
        )
        .unwrap();
    let j = peer
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, 2]), Ipv4([10, 0, 0, 2]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    let s = n.bind_udp(i, 1000).unwrap();
    let destination = Endpoint {
        address: Ipv4([10, 0, 0, 2]),
        port: 2000,
    };
    let mut b = budget();
    assert!(matches!(
        n.send_udp(s, destination, b"arp", 0),
        Ok(SendOutcome::Resolving { .. })
    ));
    let arp = n.take_transmit(i, &mut b).unwrap();
    peer.ingest(j, arp.as_bytes(), 0, &mut b).unwrap();
    let arp = peer.take_transmit(j, &mut b).unwrap();
    n.ingest(i, arp.as_bytes(), 0, &mut b).unwrap();
    assert!(matches!(
        n.send_udp_fragmented(s, destination, &[7; 100], 0),
        Ok(SendOutcome::Queued { .. })
    ));
    for (index, expected) in [82, 82, 60].into_iter().enumerate() {
        let result = Session::open(&mut r, &mut n, o, i)
            .unwrap()
            .transmit::<()>(&mut b, 0, |bytes| {
                assert_eq!(bytes.len(), expected);
                if index == 2 {
                    assert!(bytes[46..].iter().all(|x| *x == 0));
                }
                TransmitStatus::Accepted
            })
            .unwrap();
        if index == 0 {
            assert!(matches!(
                result,
                Transmit::Accepted {
                    tracking: TransmitTracking::Recorded(_),
                    charged: 82
                }
            ));
        } else {
            assert_eq!(
                result,
                Transmit::Accepted {
                    tracking: TransmitTracking::Exempt(TrackingExemption::NonInitialFragment),
                    charged: expected as u64
                }
            );
        }
    }
    assert_eq!(r.io_totals(), (224, 224));
    assert_eq!(n.sent_stats().recorded, 1);
}

#[test]
fn network_milliseconds_cannot_refill_runtime_ticks_and_wait_keeps_its_clock_effect() {
    let mut r = runtime(1000);
    let p = spawn(&mut r, 33);
    let owner = r.io_owner(p.pid).unwrap();
    let (mut n, i, s) = network();
    queue(&mut n, s);
    let mut b = budget();
    assert!(matches!(
        Session::open(&mut r, &mut n, owner, i)
            .unwrap()
            .transmit::<()>(&mut b, 0, |_| TransmitStatus::Accepted),
        Ok(Transmit::Accepted { charged: 33, .. })
    ));
    queue(&mut n, s);
    let before = b.remaining();
    assert_eq!(
        Session::open(&mut r, &mut n, owner, i)
            .unwrap()
            .transmit::<()>(&mut b, 60000, |_| panic!(
                "network milliseconds refilled the Runtime"
            )),
        Ok(Transmit::Wait { until: 1 })
    );
    assert_eq!(b.remaining(), before);
    assert_eq!(n.sent_stats().expired, 1);
    assert_eq!(r.io_totals(), (33, 33));
    assert_eq!(
        Session::open(&mut r, &mut n, owner, i)
            .unwrap()
            .ingest(&[0; 18], &mut b, 59999),
        Err(Error::ClockReversed)
    );
    assert_eq!(b.remaining(), before);
    r.tick().unwrap();
    assert!(matches!(
        Session::open(&mut r, &mut n, owner, i)
            .unwrap()
            .transmit::<()>(&mut b, 60000, |_| TransmitStatus::Accepted),
        Ok(Transmit::Accepted { charged: 33, .. })
    ));
    assert_eq!(r.io_totals(), (66, 66));
    assert_eq!(n.stats(i).unwrap().tx_frames, 2);
}

#[test]
fn tracking_exempt_arp_is_still_charged_to_the_original_worker() {
    let mut r = runtime(1000);
    let p = spawn(&mut r, 60);
    let owner = r.io_owner(p.pid).unwrap();
    let mut n = Network::new().unwrap();
    let i = n
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, 1]), Ipv4([10, 0, 0, 1]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    let s = n.bind_udp(i, 1000).unwrap();
    assert!(matches!(
        n.send_udp(
            s,
            Endpoint {
                address: Ipv4([10, 0, 0, 2]),
                port: 2000
            },
            b"arp",
            0
        ),
        Ok(SendOutcome::Resolving { .. })
    ));
    let mut b = budget();
    let result = Session::open(&mut r, &mut n, owner, i)
        .unwrap()
        .transmit::<()>(&mut b, 0, |bytes| {
            assert_eq!(bytes.len(), 60);
            TransmitStatus::Accepted
        })
        .unwrap();
    assert!(matches!(
        result,
        Transmit::Accepted {
            tracking: TransmitTracking::Exempt(_),
            charged: 60
        }
    ));
    assert_eq!(n.sent_stats().recorded, 0);
    assert_eq!(r.io_totals(), (60, 60));
    let before = b.remaining();
    assert_eq!(
        Session::open(&mut r, &mut n, owner, i)
            .unwrap()
            .ingest(&[0; 18], &mut b, 0),
        Ok(Ingest::Wait { until: 1 })
    );
    assert_eq!(b.remaining(), before);
    r.tick().unwrap();
    assert!(matches!(
        Session::open(&mut r, &mut n, owner, i)
            .unwrap()
            .ingest(&[0; 18], &mut b, 0),
        Ok(Ingest::Processed { charged: 18, .. })
    ));
    assert_eq!(r.io_totals(), (78, 78));
}

#[path = "dma_tests.rs"]
mod dma_tests;

#[path = "sockets/tests.rs"]
mod socket_tests;

#[test]
fn ingress_observer_reports_actual_admission_owner_once_even_for_parse_failure() {
    let mut r = runtime(1000);
    let a = spawn(&mut r, 1000);
    let b = spawn(&mut r, 1000);
    let session_owner = r.io_owner(a.pid).unwrap();
    let charged_owner = r.io_owner(b.pid).unwrap();
    assert_ne!(session_owner, charged_owner);
    let (mut n, i, s) = network();
    queue(&mut n, s);
    let frame = n.take_transmit(i, &mut budget()).unwrap();
    let mut witnesses = Vec::new();
    let mut credit = budget();
    assert_eq!(
        Session::open(&mut r, &mut n, session_owner, i)
            .unwrap()
            .ingest_attributed_observed(
                charged_owner,
                frame.as_bytes(),
                &mut credit,
                0,
                |owner, charged| witnesses.push((owner, charged)),
            ),
        Ok(Ingest::Processed {
            result: Ok(Receive::Udp),
            charged: 33,
        })
    );
    for (bytes, charged) in [(&[0u8; 18][..], 18), (&[][..], 1)] {
        assert_eq!(
            Session::open(&mut r, &mut n, session_owner, i)
                .unwrap()
                .ingest_attributed_observed(
                    charged_owner,
                    bytes,
                    &mut credit,
                    0,
                    |owner, charged| witnesses.push((owner, charged)),
                ),
            Ok(Ingest::Processed {
                result: Err(Error::Packet(PacketError::Truncated)),
                charged,
            })
        );
    }
    assert_eq!(
        witnesses,
        [(charged_owner, 33), (charged_owner, 18), (charged_owner, 1)]
    );
    assert_eq!(r.io_totals(), (52, 51));
    assert_eq!(n.stats(i).unwrap().rx_frames, 3);
    let mut out = [0; 5];
    assert_eq!(n.receive_udp(s, &mut out).unwrap().bytes, 5);
    assert_eq!(&out, b"hello");
}

#[test]
fn ingress_observer_wait_is_silent_and_same_frame_retry_has_one_witness() {
    let mut r = runtime(1000);
    let boot = spawn(&mut r, 33);
    let owner = r.io_owner(boot.pid).unwrap();
    let (mut n, i, s) = network();
    queue(&mut n, s);
    let frame = n.take_transmit(i, &mut budget()).unwrap();
    assert!(matches!(
        r.service_io(owner, 1, || ((), 0)),
        ServiceIo::Complete { .. }
    ));
    let mut credit = budget();
    let before = credit.remaining();
    let mut witnesses = Vec::new();
    assert_eq!(
        Session::open(&mut r, &mut n, owner, i)
            .unwrap()
            .ingest_attributed_observed(
                owner,
                frame.as_bytes(),
                &mut credit,
                0,
                |owner, charged| witnesses.push((owner, charged))
            ),
        Ok(Ingest::Wait { until: 1 })
    );
    assert!(witnesses.is_empty());
    assert_eq!(credit.remaining(), before);
    assert_eq!(r.io_totals(), (1, 0));
    assert_eq!(n.stats(i).unwrap().rx_frames, 0);
    assert_eq!(n.receive_udp(s, &mut [0; 5]), Err(Error::WouldBlock));
    r.tick().unwrap();
    assert_eq!(
        Session::open(&mut r, &mut n, owner, i)
            .unwrap()
            .ingest_attributed_observed(
                owner,
                frame.as_bytes(),
                &mut credit,
                0,
                |owner, charged| witnesses.push((owner, charged))
            ),
        Ok(Ingest::Processed {
            result: Ok(Receive::Udp),
            charged: 33
        })
    );
    assert_eq!(witnesses, [(owner, 33)]);
    assert_eq!(r.io_totals(), (34, 33));
    assert_eq!(n.receive_udp(s, &mut [0; 5]).unwrap().bytes, 5);
}

#[test]
fn ingress_observer_denied_is_silent_and_preserves_credit() {
    let mut r = runtime(1000);
    let boot = spawn(&mut r, 10);
    let owner = r.io_owner(boot.pid).unwrap();
    let (mut n, i, _) = network();
    let mut credit = budget();
    let before = credit.remaining();
    let mut witnesses = Vec::new();
    assert_eq!(
        Session::open(&mut r, &mut n, owner, i)
            .unwrap()
            .ingest_attributed_observed(owner, &[0; 18], &mut credit, 0, |owner, charged| {
                witnesses.push((owner, charged))
            }),
        Ok(Ingest::Denied(ServiceIoError::Admission(
            crate::task_runtime::policy::IoError::TooLarge
        )))
    );
    assert!(witnesses.is_empty());
    assert_eq!(credit.remaining(), before);
    assert_eq!(r.io_totals(), (0, 0));
    assert_eq!(n.stats(i).unwrap().rx_frames, 0);
}

#[test]
fn ingress_observer_preflight_failure_is_silent_before_admission() {
    let mut r = runtime(1000);
    let boot = spawn(&mut r, 1000);
    let owner = r.io_owner(boot.pid).unwrap();
    let (mut n, i, _) = network();
    let mut witnesses = Vec::new();
    assert_eq!(
        Session::open(&mut r, &mut n, owner, i)
            .unwrap()
            .ingest_attributed_observed(
                owner,
                &[0; 18],
                &mut Budget::new(17, 0, 1),
                7,
                |owner, charged| witnesses.push((owner, charged))
            ),
        Err(Error::BudgetExhausted)
    );
    assert_eq!(n.expire_fragments(6), Err(Error::ClockReversed));
    n.expire_fragments(10).unwrap();
    assert_eq!(
        Session::open(&mut r, &mut n, owner, i)
            .unwrap()
            .ingest_attributed_observed(owner, &[0; 18], &mut budget(), 9, |owner, charged| {
                witnesses.push((owner, charged))
            }),
        Err(Error::ClockReversed)
    );
    n.set_link(i, false).unwrap();
    assert_eq!(
        Session::open(&mut r, &mut n, owner, i)
            .unwrap()
            .ingest_attributed_observed(owner, &[0; 18], &mut budget(), 10, |owner, charged| {
                witnesses.push((owner, charged))
            }),
        Err(Error::LinkDown)
    );
    assert!(witnesses.is_empty());
    assert_eq!(r.io_totals(), (0, 0));
    assert_eq!(n.stats(i).unwrap().rx_frames, 0);
}
