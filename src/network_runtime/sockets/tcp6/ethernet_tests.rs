use super::*;
use crate::network::{AddressState6, Ipv6Config};

fn address(last: u8) -> Ipv6 {
    Ipv6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}
#[inline(never)]
fn empty_service<'a>(network: Network) -> Box<Service<'a>> {
    Box::new(Service::new(network).unwrap())
}

#[inline(never)]
fn service<'a>(
    ac: &'a mut [SocketStorage<'a>],
    bc: &'a mut [SocketStorage<'a>],
    ab: &mut [Option<Buffers<'a>>],
    bb: &mut [Option<Buffers<'a>>],
) -> (Box<Service<'a>>, [InterfaceId; 2]) {
    let mut n = Network::new().unwrap();
    let interfaces = core::array::from_fn(|at| {
        let last = at as u8 + 1;
        let i = n
            .add_interface(
                InterfaceConfig::ethernet(
                    Mac([2, 0, 0, 0, 0, last]),
                    Ipv4([10, 0, 0, last]),
                    24,
                    1500,
                )
                .unwrap(),
            )
            .unwrap();
        n.configure_ipv6(i, Ipv6Config::new(address(last), 64, None).unwrap(), 0, 0)
            .unwrap();
        i
    });
    let a = Pool::open(&mut n, interfaces[0], ac, ab, 0, 17, 5000).unwrap();
    let b = Pool::open(&mut n, interfaces[1], bc, bb, 0, 18, 5000).unwrap();
    let mut service = empty_service(n);
    service.attach_tcp_pool(interfaces[0], a).unwrap();
    service.attach_tcp_pool(interfaces[1], b).unwrap();
    (service, interfaces)
}
fn relay(
    s: &mut Service<'_>,
    r: &mut TestRuntime,
    owner: IoOwner,
    interfaces: [InterfaceId; 2],
    now: u64,
) -> [usize; 3] {
    s.advance(now).unwrap();
    s.poll_tcp(4).unwrap();
    let mut counts = [0; 3];
    let mut budget = Budget::new(65536, 65536, 64);
    for side in 0..2 {
        for _ in 0..4 {
            let mut bytes = Vec::new();
            match s.transmit(r, owner, interfaces[side], &mut budget, |frame| {
                bytes.extend_from_slice(frame);
                TransmitStatus::<()>::Accepted
            }) {
                Ok(Transmit::Accepted { .. }) => {}
                Err(OpenError::Network(Error::WouldBlock)) => break,
                other => panic!("TCP6 Ethernet output {other:?}"),
            }
            assert_eq!(&bytes[12..14], b"\x86\xdd");
            let category = if bytes[20] == 6 {
                2
            } else {
                assert_eq!(bytes[20], 58);
                if bytes[22..38] == [0; 16] {
                    0
                } else {
                    1
                }
            };
            counts[category] += 1;
            assert!(matches!(
                s.ingest(r, owner, interfaces[1 - side], &bytes, &mut budget),
                Ok(Ingest::Processed { result: Ok(_), .. })
            ));
        }
    }
    counts
}
#[test]
fn tcp6_ethernet_original_runtime_dad_nd_and_read_only_policy_share_same_network() {
    let mut r = runtime(100000);
    let client = spawn(&mut r, 100000).pid;
    let server = spawn(&mut r, 100000).pid;
    let owner = r.io_owner(client).unwrap();
    let (mut ac, mut bc) = ([SocketStorage::EMPTY; 2], [SocketStorage::EMPTY; 2]);
    let (mut ar, mut at, mut br, mut bt) =
        ([[0; 128]; 2], [[0; 128]; 2], [[0; 128]; 2], [[0; 128]; 2]);
    let mut ab = [const { None }; 2];
    let mut bb = [const { None }; 2];
    for (slot, (rx, tx)) in ab.iter_mut().zip(ar.iter_mut().zip(at.iter_mut())) {
        *slot = Some(Buffers::new(rx, tx).unwrap());
    }
    for (slot, (rx, tx)) in bb.iter_mut().zip(br.iter_mut().zip(bt.iter_mut())) {
        *slot = Some(Buffers::new(rx, tx).unwrap());
    }
    let (mut s, interfaces) = service(&mut ac, &mut bc, &mut ab, &mut bb);
    s.authorize(
        &mut r,
        client,
        Policy::tcp6(
            interfaces[0],
            [53000; 2],
            address(2),
            128,
            [80; 2],
            [true; 2],
        )
        .unwrap(),
    )
    .unwrap();
    s.authorize(
        &mut r,
        server,
        Policy::tcp6(
            interfaces[1],
            [80; 2],
            address(1),
            128,
            [53000; 2],
            [true, false],
        )
        .unwrap(),
    )
    .unwrap();
    let mut passive = request(80, None);
    passive.write = false;
    let passive = s.open_tcp6(server, passive).unwrap();
    let mut active = request(53000, Some(80));
    active.peer.as_mut().unwrap().ipv6 = address(2).0;
    assert_eq!(s.open_tcp6(client, active), Err(Errno::Again));
    assert_eq!(s.stats().sockets, 1);
    for i in interfaces {
        assert_eq!(
            s.poll_ipv6_dad(i).unwrap().state,
            AddressState6::ProbeQueued
        );
    }
    let dad = relay(&mut s, &mut r, owner, interfaces, 0);
    assert_eq!(dad, [2, 0, 0]);
    for i in interfaces {
        assert_eq!(
            s.poll_ipv6_dad(i).unwrap().state,
            AddressState6::Waiting { until: 1000 }
        );
    }
    s.advance(1000).unwrap();
    for i in interfaces {
        assert_eq!(s.poll_ipv6_dad(i).unwrap().state, AddressState6::Preferred);
    }
    let active = s.open_tcp6(client, active).unwrap();
    let mut wire = [0; 3];
    for now in (1000..1100).step_by(10) {
        let counts = relay(&mut s, &mut r, owner, interfaces, now);
        for (total, count) in wire.iter_mut().zip(counts) {
            *total += count;
        }
    }
    assert!(wire[1] >= 4 && wire[2] >= 3);
    assert_eq!(s.send(passive, b"forbidden"), Err(Errno::Permission));
    assert_eq!(s.close_write(passive), Err(Errno::Permission));
    assert_eq!(s.quiescence(passive), Err(Errno::Permission));
    assert_eq!(s.send(active, b"actual Ethernet TCP6"), Ok(20));
    for now in (1100..1200).step_by(10) {
        relay(&mut s, &mut r, owner, interfaces, now);
    }
    let mut bytes = [0; 20];
    assert_eq!(s.receive(passive, &mut bytes), Ok(20));
    assert_eq!(&bytes, b"actual Ethernet TCP6");
    assert_eq!(s.retire(active), Ok(Retirement::Closed));
    assert_eq!(s.retire(passive), Ok(Retirement::Closed));
    assert_eq!((s.stats().sockets, s.stats().references), (0, 0));
    assert_eq!(r.stats().physical.pinned, 0);
}
