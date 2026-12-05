use super::super::{Buffers, SocketStorage};
use super::*;
use crate::network::{
    ipv6::{addressing::AddressSlot6, wire as wire6},
    tcp::Read,
    Action, Budget, Endpoint, Endpoint6, Frame, InterfaceConfig, InterfaceId, Ipv4, Ipv6,
    PacketError, Policy, Receive,
};
use core::{assert, assert_eq, assert_ne};

mod addresses;
mod fin;
mod finwait;

fn credit() -> Budget {
    Budget::new(1_000_000, 1_000_000, 1000)
}
fn buffers<'a, const N: usize>(
    rx: &'a mut [[u8; 128]; N],
    tx: &'a mut [[u8; 128]; N],
) -> [Option<Buffers<'a>>; N] {
    let mut buffers = core::array::from_fn(|_| None);
    for (slot, (rx, tx)) in buffers.iter_mut().zip(rx.iter_mut().zip(tx.iter_mut())) {
        *slot = Some(Buffers::new(rx, tx).unwrap());
    }
    buffers
}
fn connected(
    run: impl FnOnce(&mut Network, &mut Pool<'_>, InterfaceId, Channel, Channel, Frame) + Send + 'static,
) {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let mut n = Network::new().unwrap();
            let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
            let mut storage = [SocketStorage::EMPTY; 4];
            let (mut rx, mut tx) = ([[0; 128]; 4], [[0; 128]; 4]);
            let mut buffers = buffers(&mut rx, &mut tx);
            let mut pool =
                Pool::open(&mut n, i, &mut storage, &mut buffers, 0, 17, 60_000).unwrap();
            let server = pool.listen6(&n, 80).unwrap();
            let client = pool
                .connect6(
                    &n,
                    53000,
                    Endpoint6 {
                        address: Ipv6::LOOPBACK,
                        port: 80,
                    },
                )
                .unwrap();
            for now in (0..100).step_by(10) {
                pool.poll(&mut n, now, 4).unwrap();
                while let Ok(f) = n.take_transmit(i, &mut credit()) {
                    n.ingest(i, f.as_bytes(), now, &mut credit()).unwrap();
                }
            }
            assert_eq!(pool.state(&n, server), Ok(State::Established));
            assert_eq!(pool.state(&n, client), Ok(State::Established));
            assert_eq!(pool.send(&n, client, b"hello"), Ok(5));
            pool.poll(&mut n, 100, 4).unwrap();
            let frame = n.take_transmit(i, &mut credit()).unwrap();
            assert_eq!(frame.bytes[0] >> 4, 6);
            run(&mut n, &mut pool, i, server, client, frame);
        })
        .unwrap()
        .join()
        .unwrap();
}
fn fix_checksum(frame: &mut Frame) {
    let source = Ipv6(frame.bytes[8..24].try_into().unwrap());
    let destination = Ipv6(frame.bytes[24..40].try_into().unwrap());
    frame.bytes[56..58].fill(0);
    let checksum = wire6::transport_checksum(source, destination, 6, &frame.bytes[40..frame.len]);
    frame.bytes[56..58].copy_from_slice(&checksum.to_be_bytes());
}
fn observed(n: &Network, i: InterfaceId, frame: &Frame) -> crate::network::ingress::Tcp6Ingress {
    n.preview_tcp6_ingress(i, frame.as_bytes())
        .unwrap()
        .unwrap()
}

#[test]
fn tcp6_ingress_read_only_data_and_ack_bind_exact_established_channel() {
    connected(|n, pool, i, server, client, frame| {
        let stats = n.stats(i).unwrap();
        let filters = n.filter_stats(i).unwrap();
        let addresses = n.ipv6_address_table(i).unwrap();
        let pool_stats = pool.stats();
        let server_before = pool.ingress_debug_for_test(n, server).unwrap();
        let client_before = pool.ingress_debug_for_test(n, client).unwrap();
        let mut ack = frame.clone();
        ack.len = 40 + usize::from(ack.bytes[52] >> 4) * 4;
        ack.bytes[4..6].copy_from_slice(&((ack.len - 40) as u16).to_be_bytes());
        fix_checksum(&mut ack);
        for packet in [&frame, &ack] {
            for _ in 0..3 {
                let candidate = observed(n, i, packet);
                assert_eq!(candidate.interface(), i);
                assert_eq!(candidate.address().slot(), AddressSlot6::Static);
                assert_eq!(candidate.local().port, 80);
                assert_eq!(candidate.peer().port, 53000);
                assert_eq!(
                    pool.ingress_binding6(n, candidate),
                    Ok(IngressBinding::Established(server))
                );
            }
        }
        assert_eq!(
            n.stats(i).unwrap(),
            stats,
            "TCP6 preview does not charge RX"
        );
        assert_eq!(
            n.filter_stats(i).unwrap(),
            filters,
            "TCP6 preview does not record filters"
        );
        assert_eq!(n.ipv6_address_table(i).unwrap(), addresses);
        assert_eq!(pool.stats(), pool_stats);
        assert_eq!(
            pool.ingress_debug_for_test(n, server).unwrap(),
            server_before,
            "TCP6 preview never polls or ACKs"
        );
        assert_eq!(
            pool.ingress_debug_for_test(n, client).unwrap(),
            client_before
        );
        assert_eq!(pool.receive(n, server, &mut [0; 8]), Ok(Read::WouldBlock));
        assert_eq!(
            n.ingest(i, frame.as_bytes(), 100, &mut credit()),
            Ok(Receive::Tcp)
        );
        pool.poll(n, 100, 4).unwrap();
        let mut out = [0; 8];
        assert_eq!(pool.receive(n, server, &mut out), Ok(Read::Bytes(5)));
        assert_eq!(&out[..5], b"hello");
    });
}

#[test]
fn tcp6_ingress_rejects_identity_epoch_and_address_generation() {
    connected(|n, pool, i, _, _, frame| {
        let candidate = observed(n, i, &frame);
        let mut wrong = candidate;
        wrong.epoch += 1;
        assert_eq!(
            pool.ingress_binding6(n, wrong),
            Err(Failure::StaleSocket),
            "TCP6 RX transport epoch"
        );
        let mut wrong = candidate;
        wrong.address.generation += 1;
        assert_eq!(
            pool.ingress_binding6(n, wrong),
            Err(Failure::StaleSocket),
            "TCP6 RX exact address generation"
        );
        let foreign = Network::new().unwrap();
        assert!(pool.ingress_binding6(&foreign, candidate).is_err());
        let another = n
            .add_interface(
                InterfaceConfig::ethernet(
                    crate::network::Mac([2, 0, 0, 0, 0, 9]),
                    Ipv4([10, 0, 0, 9]),
                    24,
                    1500,
                )
                .unwrap(),
            )
            .unwrap();
        let mut wrong = candidate;
        wrong.interface = another;
        assert_eq!(pool.ingress_binding6(n, wrong), Err(Failure::StaleSocket));
        let mut wrong = candidate;
        wrong.address.interface = another;
        assert_eq!(pool.ingress_binding6(n, wrong), Err(Failure::StaleSocket));
        n.remove_interface(i).unwrap();
        assert!(pool.ingress_binding6(n, candidate).is_err());
        let fresh = n.add_interface(InterfaceConfig::loopback()).unwrap();
        assert_ne!(fresh, i);
        assert!(n.preview_tcp6_ingress(i, frame.as_bytes()).is_err());
        assert_eq!(n.preview_tcp6_ingress(fresh, frame.as_bytes()), Ok(None));
    });
}

#[test]
fn tcp6_ingress_full_tuple_and_cross_family_do_not_alias() {
    connected(|n, pool, i, server, _, frame| {
        let candidate = observed(n, i, &frame);
        for local in [false, true] {
            let mut wrong = candidate;
            if local {
                wrong.local.port += 1;
            } else {
                wrong.peer.port += 1;
            }
            assert_eq!(
                pool.ingress_binding6(n, wrong),
                Ok(IngressBinding::TransportControl),
                "TCP6 RX complete port tuple"
            );
        }
        let mut wrong = candidate;
        wrong.peer.address.0[15] = 2;
        assert_eq!(
            pool.ingress_binding6(n, wrong),
            Ok(IngressBinding::TransportControl),
            "TCP6 RX peer four-tuple"
        );
        let mut wrong = candidate;
        wrong.local.address.0[15] = 2;
        assert_eq!(pool.ingress_binding6(n, wrong), Err(Failure::StaleSocket));
        let v4 = pool.listen(n, 81).unwrap();
        pool.connect(
            n,
            53001,
            Endpoint {
                address: Ipv4::LOOPBACK,
                port: 81,
            },
        )
        .unwrap();
        for now in (110..210).step_by(10) {
            pool.poll(n, now, 4).unwrap();
            while let Ok(frame) = n.take_transmit(i, &mut credit()) {
                n.ingest(i, frame.as_bytes(), now, &mut credit()).unwrap();
            }
        }
        assert_eq!(pool.state(n, v4), Ok(State::Established));
        let mut v4_ports = candidate;
        v4_ports.local.port = 81;
        v4_ports.peer.port = 53001;
        assert_eq!(
            pool.ingress_binding6(n, v4_ports),
            Ok(IngressBinding::TransportControl),
            "TCP6 never aliases IPv4 ports"
        );
        assert_eq!(
            pool.ingress_binding6(n, candidate),
            Ok(IngressBinding::Established(server))
        );
    });
}

#[test]
fn tcp6_ingress_duplicate_pending_and_closing_stay_control() {
    connected(|n, pool, i, server, _, frame| {
        let candidate = observed(n, i, &frame);
        let original = pool.slots;
        pool.slots = [Slot::Unused; crate::network::tcp::CONNECTIONS];
        pool.slots[0] = Slot::Active(server.0);
        pool.slots[1] = Slot::Active(server.0);
        assert_eq!(
            pool.ingress_binding6(n, candidate),
            Ok(IngressBinding::Ambiguous),
            "TCP6 RX duplicate metadata cannot select first match"
        );
        pool.slots = original;
        let owner = pool.bind_listener6(n, 82, 1).unwrap();
        let slot = pool.active(server).unwrap();
        pool.slots[slot] = Slot::Pending {
            id: server.0,
            owner,
            queued: true,
        };
        assert_eq!(
            pool.ingress_binding6(n, candidate),
            Ok(IngressBinding::TransportControl),
            "TCP6 RX unaccepted pending socket retains worker"
        );
        pool.slots[slot] = Slot::Active(server.0);
        pool.close_write(n, server).unwrap();
        assert_ne!(pool.state(n, server), Ok(State::Established));
        assert_eq!(
            pool.ingress_binding6(n, candidate),
            Ok(IngressBinding::TransportControl),
            "TCP6 RX closing state retains worker"
        );
    });
}

#[test]
fn tcp6_ingress_checksum_options_and_control_flags_keep_worker_fallback() {
    connected(|n, _, i, _, _, frame| {
        let mut bad = frame.clone();
        bad.bytes[56] ^= 1;
        assert_eq!(
            n.preview_tcp6_ingress(i, bad.as_bytes()),
            Err(PacketError::Checksum.into()),
            "TCP6 RX checksum must validate"
        );
        let mut bad = frame.clone();
        bad.len = 64;
        bad.bytes[4..6].copy_from_slice(&24u16.to_be_bytes());
        bad.bytes[52] = 0x60;
        bad.bytes[60..64].copy_from_slice(&[2, 1, 0, 0]);
        fix_checksum(&mut bad);
        assert_eq!(
            n.preview_tcp6_ingress(i, bad.as_bytes()),
            Err(PacketError::Tcp.into()),
            "TCP6 RX complete options parser"
        );
        for flags in [0x12, 0x11, 0x14, 0] {
            let mut control = frame.clone();
            control.bytes[53] = flags;
            fix_checksum(&mut control);
            assert_eq!(
                n.preview_tcp6_ingress(i, control.as_bytes()),
                Ok(None),
                "TCP6 RX control flags retain worker"
            );
        }
        for extension in [0, 43, 44, 60] {
            let mut extended = frame.clone();
            extended.bytes[6] = extension;
            assert_eq!(
                n.preview_tcp6_ingress(i, extended.as_bytes()),
                Ok(None),
                "TCP6 RX extension or fragment retains worker"
            );
        }
        assert!(n
            .preview_tcp6_ingress(i, &frame.as_bytes()[..frame.len - 1])
            .is_err());
        assert!(n.preview_tcp6_ingress(i, &[0x60; 39]).is_err());
        assert_eq!(n.preview_tcp6_ingress(i, &[0x45; 60]), Ok(None));
        let mut zero_port = frame.clone();
        zero_port.bytes[40..42].fill(0);
        fix_checksum(&mut zero_port);
        assert_eq!(
            n.preview_tcp6_ingress(i, zero_port.as_bytes()),
            Err(PacketError::Tcp.into())
        );
    });
}

#[test]
fn tcp6_ingress_filter_link_and_nonlocal_destination_keep_worker_fallback() {
    connected(|n, _, i, _, _, frame| {
        let mut foreign = frame.clone();
        foreign.bytes[39] = 2;
        fix_checksum(&mut foreign);
        assert_eq!(
            n.preview_tcp6_ingress(i, foreign.as_bytes()),
            Ok(None),
            "TCP6 RX exact local IPv6 destination"
        );
        let mut foreign = frame.clone();
        foreign.bytes[23] = 2;
        fix_checksum(&mut foreign);
        assert_eq!(n.preview_tcp6_ingress(i, foreign.as_bytes()), Ok(None));
        n.set_filter(i, Policy::new(Action::Drop, Action::Allow))
            .unwrap();
        let before = n.filter_stats(i).unwrap();
        assert_eq!(
            n.preview_tcp6_ingress(i, frame.as_bytes()),
            Ok(None),
            "TCP6 RX original filter gate"
        );
        assert_eq!(n.filter_stats(i).unwrap(), before);
        n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
            .unwrap();
        n.set_link(i, false).unwrap();
        assert_eq!(
            n.preview_tcp6_ingress(i, frame.as_bytes()),
            Ok(None),
            "TCP6 RX original link gate"
        );
    });
}
