use super::super::{Buffers, SocketStorage};
use super::*;
use crate::network::{Budget, Endpoint, InterfaceConfig, Ipv4};

fn connected(
    run: impl FnOnce(
        &mut Network,
        &mut Pool<'_>,
        crate::network::InterfaceId,
        Channel,
        crate::network::Frame,
    ),
) {
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut storage = [SocketStorage::EMPTY; 2];
    let (mut rx, mut tx) = ([[0; 128]; 2], [[0; 128]; 2]);
    let mut buffers = core::array::from_fn::<_, 2, _>(|_| None);
    for (slot, (rx, tx)) in buffers.iter_mut().zip(rx.iter_mut().zip(tx.iter_mut())) {
        *slot = Some(Buffers::new(rx, tx).unwrap());
    }
    let mut pool = Pool::open(&mut n, i, &mut storage, &mut buffers, 0, 17, 5000).unwrap();
    let server = pool.listen(&n, 80).unwrap();
    let client = pool
        .connect(
            &n,
            53000,
            Endpoint {
                address: Ipv4::LOOPBACK,
                port: 80,
            },
        )
        .unwrap();
    for now in (0..100).step_by(10) {
        pool.poll(&mut n, now, 4).unwrap();
        while let Ok(f) = n.take_transmit(i, &mut Budget::new(65536, 65536, 64)) {
            n.ingest(i, f.as_bytes(), now, &mut Budget::new(65536, 65536, 64))
                .unwrap();
        }
    }
    assert_eq!(pool.state(&n, server), Ok(State::Established));
    pool.send(&n, client, b"hello").unwrap();
    pool.poll(&mut n, 100, 4).unwrap();
    let frame = n
        .take_transmit(i, &mut Budget::new(65536, 65536, 64))
        .unwrap();
    run(&mut n, &mut pool, i, server, frame);
}
#[test]
fn tcp4_ingress_candidate_rejects_foreign_instance_epoch_and_stale_transport() {
    connected(|n, pool, i, server, frame| {
        let observed = n
            .preview_tcp4_ingress(i, frame.as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(
            pool.ingress_binding(n, observed),
            Ok(IngressBinding::Established(server))
        );
        let mut wrong = observed;
        wrong.peer.port += 1;
        assert_eq!(
            pool.ingress_binding(n, wrong),
            Ok(IngressBinding::TransportControl),
            "TCP RX peer four-tuple"
        );
        let mut bad = observed;
        bad.epoch += 1;
        assert_eq!(pool.ingress_binding(n, bad), Err(Failure::StaleSocket));
        let mut other = Network::new().unwrap();
        let foreign = other.add_interface(InterfaceConfig::loopback()).unwrap();
        let mut bad = observed;
        bad.interface = foreign;
        assert_eq!(pool.ingress_binding(n, bad), Err(Failure::StaleSocket));
        n.remove_interface(i).unwrap();
        assert!(pool.ingress_binding(n, observed).is_err());
        let fresh = n.add_interface(InterfaceConfig::loopback()).unwrap();
        assert!(pool.ingress_binding(n, observed).is_err());
        assert!(n.preview_tcp4_ingress(i, frame.as_bytes()).is_err());
        assert_eq!(n.preview_tcp4_ingress(fresh, frame.as_bytes()), Ok(None));
    });
}
#[test]
fn tcp4_ingress_duplicate_metadata_is_explicit_ambiguous_not_first_match() {
    connected(|n, pool, i, server, frame| {
        let observed = n
            .preview_tcp4_ingress(i, frame.as_bytes())
            .unwrap()
            .unwrap();
        let original = pool.slots;
        pool.slots = [Slot::Unused; crate::network::tcp::CONNECTIONS];
        pool.slots[0] = Slot::Active(server.0);
        pool.slots[1] = Slot::Active(server.0);
        assert_eq!(
            pool.ingress_binding(n, observed),
            Ok(IngressBinding::Ambiguous)
        );
        pool.slots = original;
        assert_eq!(
            pool.ingress_binding(n, observed),
            Ok(IngressBinding::Established(server))
        );
    });
}
#[test]
fn tcp4_ingress_filter_fragment_link_and_ipv6_stay_worker_observations() {
    connected(|n, _, i, _, frame| {
        let mut fragment = frame.clone();
        fragment.len = 44;
        fragment.bytes[2..4].copy_from_slice(&44u16.to_be_bytes());
        fragment.bytes[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        crate::network::wire::fix_ip_checksum(&mut fragment.bytes[..20]);
        assert_eq!(n.preview_tcp4_ingress(i, fragment.as_bytes()), Ok(None));
        assert_eq!(n.preview_tcp4_ingress(i, &[0x60; 60]), Ok(None));
        n.set_filter(
            i,
            crate::network::Policy::new(
                crate::network::Action::Drop,
                crate::network::Action::Allow,
            ),
        )
        .unwrap();
        assert_eq!(n.preview_tcp4_ingress(i, frame.as_bytes()), Ok(None));
        n.set_link(i, false).unwrap();
        assert_eq!(n.preview_tcp4_ingress(i, frame.as_bytes()), Ok(None));
    });
}
