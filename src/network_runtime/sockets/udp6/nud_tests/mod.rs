//! Actual Service, original FIFO and Runtime wire attribution; fixed timer fixture.
use super::*;
use crate::network::{
    egress::ControlOrigin,
    ipv6::{
        nd,
        nud::{Mode, Timers},
        wire as wire6,
    },
    AddressState6, Ipv6, Ipv6Config, Receive,
};
use crate::network_runtime::sockets::{OwnedTransmit, WireCharge, WireControl, WireError};
use crate::user_runtime::{ServiceIo, SocketAddress6, Udp6Open};
use core::matches;

fn address(last: u8) -> Ipv6 {
    Ipv6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
fn mac(last: u8) -> Mac {
    Mac([2, 0, 0, 0, 0, last])
}
fn credit() -> Budget {
    Budget::new(100_000, 100_000, 100)
}
#[inline(never)]
fn boxed(n: Network) -> Box<Service<'static>> {
    Box::new(Service::new(n).unwrap())
}
fn fixture() -> (
    Box<Service<'static>>,
    TestRuntime,
    IoOwner,
    InterfaceId,
    u64,
) {
    let mut r = runtime(100_000);
    let caller = spawn(&mut r, 100_000).pid;
    let worker = spawn(&mut r, 1000).pid;
    let owner = r.io_owner(worker).unwrap();
    let mut n = Network::new().unwrap();
    let i = n
        .add_interface(InterfaceConfig::ethernet(mac(1), Ipv4([10, 0, 0, 1]), 24, 1500).unwrap())
        .unwrap();
    n.configure_ipv6(i, Ipv6Config::new(address(1), 64, None).unwrap(), 0, 0)
        .unwrap();
    n.set_ipv6_neighbor_detection(i, Mode::Detect(Timers::new(30_000, 1000).unwrap()), 0)
        .unwrap();
    // Fixture-only DAD bootstrap; NUD below goes through Service and Runtime.
    n.poll_ipv6_dad(i, 0).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_dad(i, 0).unwrap();
    assert_eq!(
        n.poll_ipv6_dad(i, 1000).unwrap().state,
        AddressState6::Preferred
    );
    let mut s = boxed(n);
    s.advance(1000).unwrap();
    s.authorize(
        &mut r,
        caller,
        Policy::udp6(i, [5000; 2], address(2), 128, [6000; 2], [true; 2]).unwrap(),
    )
    .unwrap();
    let id = s
        .open_udp6(
            caller,
            Udp6Open {
                local_port: 5000,
                peer: SocketAddress6 {
                    ipv6: address(2).0,
                    port: 6000,
                },
                read: true,
                write: true,
            },
        )
        .unwrap();
    (s, r, owner, i, id)
}
fn tx(
    s: &mut Service<'_>,
    r: &mut TestRuntime,
    o: IoOwner,
    i: InterfaceId,
) -> (OwnedTransmit<()>, Vec<u8>) {
    let mut frame = Vec::new();
    let result = s
        .transmit_owned(r, o, i, &mut credit(), |bytes| {
            frame.extend_from_slice(bytes);
            TransmitStatus::Accepted
        })
        .unwrap();
    assert!(matches!(result.outcome, Transmit::Accepted { .. }));
    (result, frame)
}
fn ns(frame: &[u8], unicast: bool) {
    assert_eq!(&frame[12..14], &[0x86, 0xdd]);
    assert_eq!(
        &frame[..6],
        &(if unicast {
            mac(2)
        } else {
            address(2).solicited_node().multicast_mac()
        })
        .0
    );
    let ip = wire6::packet(&frame[14..]).unwrap();
    assert_eq!(
        ip.destination,
        if unicast {
            address(2)
        } else {
            address(2).solicited_node()
        }
    );
    assert!(
        matches!(nd::parse(&ip, mac(1)).unwrap(), nd::Message::Solicitation { target, .. } if target == address(2))
    );
}
fn resolve(s: &mut Service<'_>, r: &mut TestRuntime, o: IoOwner, i: InterfaceId, id: u64) {
    assert_eq!(s.send(id, b"resolve"), Err(Errno::Again));
    let (_, frame) = tx(s, r, o, i);
    ns(&frame, false);
    let packet = nd::advertisement(address(2), address(1), mac(2), true);
    let mut frame = Vec::new();
    frame.extend_from_slice(&mac(1).0);
    frame.extend_from_slice(&mac(2).0);
    frame.extend_from_slice(&[0x86, 0xdd]);
    frame.extend_from_slice(packet.as_bytes());
    assert!(matches!(
        s.ingest(r, o, i, &frame, &mut credit()),
        Ok(Ingest::Processed {
            result: Ok(Receive::NeighborLearned),
            ..
        })
    ));
}
fn no_output(s: &mut Service<'_>, r: &mut TestRuntime, o: IoOwner, i: InterfaceId) {
    assert_eq!(
        s.transmit_owned(r, o, i, &mut credit(), |_| -> TransmitStatus<()> {
            panic!("no frame may reach backend")
        })
        .unwrap_err(),
        WireError::Network(Error::WouldBlock)
    );
}

#[test]
fn service_advance_alone_drives_three_unicast_probes_last_wait_and_fresh_resolution() {
    let (mut s, mut r, owner, i, id) = fixture();
    resolve(&mut s, &mut r, owner, i, id);
    s.advance(31_000).unwrap();
    no_output(&mut s, &mut r, owner, i);
    assert_eq!(s.send(id, b"data-in-delay"), Ok(13));
    let (_, data) = tx(&mut s, &mut r, owner, i);
    assert_eq!(data[20], 17);
    for round in 0..3 {
        let now = 36_000 + round * 1000;
        s.advance(now).unwrap();
        let (result, frame) = tx(&mut s, &mut r, owner, i);
        ns(&frame, true);
        assert_eq!(
            result.attribution,
            WireCharge::Control {
                reason: WireControl::Protocol(ControlOrigin::Icmp6 { kind: 135 }),
                owner
            }
        );
        s.advance(now).unwrap();
        s.advance(now + 999).unwrap();
        no_output(&mut s, &mut r, owner, i);
    }
    s.advance(39_000).unwrap();
    no_output(&mut s, &mut r, owner, i);
    assert_eq!(s.send(id, b"new-resolution"), Err(Errno::Again));
    ns(&tx(&mut s, &mut r, owner, i).1, false);
}

#[test]
fn service_probe_budget_wait_backpressure_and_rejection_never_count_as_acceptance() {
    let (mut s, mut r, owner, i, id) = fixture();
    resolve(&mut s, &mut r, owner, i, id);
    s.advance(31_000).unwrap();
    s.send(id, b"trigger").unwrap();
    tx(&mut s, &mut r, owner, i);
    s.advance(36_000).unwrap();
    assert_eq!(
        s.transmit_owned(
            &mut r,
            owner,
            i,
            &mut Budget::new(0, 0, 0),
            |_| -> TransmitStatus<()> { panic!("network credit required") }
        )
        .unwrap_err(),
        WireError::Network(Error::BudgetExhausted)
    );
    while matches!(
        r.service_io(owner, 1, || ((), 0)),
        ServiceIo::Complete { .. }
    ) {}
    let before = r.io_totals();
    let waited = s
        .transmit_owned(&mut r, owner, i, &mut credit(), |_| -> TransmitStatus<()> {
            panic!("runtime credit required")
        })
        .unwrap();
    assert!(matches!(waited.outcome, Transmit::Wait { .. }));
    assert_eq!(r.io_totals(), before);
    s.advance(90_000).unwrap();
    r.tick().unwrap();
    let back = s
        .transmit_owned(&mut r, owner, i, &mut credit(), |_| {
            TransmitStatus::<()>::Backpressured
        })
        .unwrap();
    assert!(matches!(
        back.outcome,
        Transmit::Backpressured { charged: 86 }
    ));
    let rejected = s
        .transmit_owned(&mut r, owner, i, &mut credit(), |_| {
            TransmitStatus::Rejected(17)
        })
        .unwrap();
    assert_eq!(
        rejected.outcome,
        Transmit::Rejected {
            error: 17,
            charged: 86
        }
    );
    ns(&tx(&mut s, &mut r, owner, i).1, true);
    // These must still be the second and third accepted probes, not retries of
    // a new multicast resolution after counting a failed admission/attempt.
    s.advance(90_000).unwrap();
    for now in [91_000, 92_000] {
        s.advance(now).unwrap();
        ns(&tx(&mut s, &mut r, owner, i).1, true);
        s.advance(now).unwrap();
    }
    s.advance(92_999).unwrap();
    no_output(&mut s, &mut r, owner, i);
    s.advance(93_000).unwrap();
    assert_eq!(s.send(id, b"again"), Err(Errno::Again));
    ns(&tx(&mut s, &mut r, owner, i).1, false);
}
