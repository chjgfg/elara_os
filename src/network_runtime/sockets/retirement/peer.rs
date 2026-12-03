//! A second in-process Ethernet/TCP stack, never a host network socket.
use super::*;
use crate::network::tcp::channels::{Channel, Pool};
use crate::network_runtime::{Ingest, OpenError, Transmit, TransmitStatus};
use core::{assert, matches, panic};
use std::vec::Vec;

pub(super) struct Peer<'a> {
    pub network: Network,
    pub interface: InterfaceId,
    pub pool: Pool<'a>,
}
#[inline(never)]
fn configured(address: Ipv6) -> (Network, InterfaceId) {
    let mut n = Network::new().unwrap();
    let i = n
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, 18]), Ipv4([10, 0, 0, 18]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    n.configure_ipv6(i, Ipv6Config::new(address, 64, None).unwrap(), 0, 0)
        .unwrap();
    n.poll_ipv6_dad(i, 0).unwrap();
    n.take_transmit(i, &mut credit()).unwrap();
    n.poll_ipv6_dad(i, 0).unwrap();
    n.poll_ipv6_dad(i, 1000).unwrap();
    (n, i)
}
pub(super) fn with_peer(run: impl FnOnce(&mut Peer<'_>)) {
    with_peer_address(global(18), run);
}
pub(super) fn with_peer_address(address: Ipv6, run: impl FnOnce(&mut Peer<'_>)) {
    let (mut network, interface) = configured(address);
    let mut storage = [SocketStorage::EMPTY; 4];
    let (mut rx, mut tx) = ([[0; 128]; 4], [[0; 128]; 4]);
    let mut buffers = core::array::from_fn::<_, 4, _>(|_| None);
    for (slot, (rx, tx)) in buffers.iter_mut().zip(rx.iter_mut().zip(tx.iter_mut())) {
        *slot = Some(Buffers::new(rx, tx).unwrap());
    }
    let pool = Pool::open(
        &mut network,
        interface,
        &mut storage,
        &mut buffers,
        2000,
        18,
        5000,
    )
    .unwrap();
    run(&mut Peer {
        network,
        interface,
        pool,
    });
}
pub(super) fn tick(
    s: &mut Service<'_>,
    r: &mut TestRuntime,
    pid: Pid,
    i: InterfaceId,
    peer: &mut Peer<'_>,
    now: u64,
) {
    s.advance(now).unwrap();
    s.poll_tcp(4).unwrap();
    let owner = r.io_owner(pid).unwrap();
    for _ in 0..8 {
        let mut frame = Vec::new();
        match s.transmit(r, owner, i, &mut credit(), |bytes| {
            frame.extend_from_slice(bytes);
            TransmitStatus::<()>::Accepted
        }) {
            Ok(Transmit::Accepted { .. }) => {
                peer.network
                    .ingest(peer.interface, &frame, now, &mut credit())
                    .unwrap();
            }
            Err(OpenError::Network(Error::WouldBlock)) => break,
            other => panic!("actual retirement Service egress: {other:?}"),
        }
    }
    peer.pool.poll(&mut peer.network, now, 4).unwrap();
    for _ in 0..8 {
        let frame = match peer.network.take_transmit(peer.interface, &mut credit()) {
            Ok(frame) => frame,
            Err(Error::WouldBlock) => break,
            Err(error) => panic!("retirement peer egress: {error:?}"),
        };
        assert!(
            matches!(
                s.ingest(r, owner, i, frame.as_bytes(), &mut credit()),
                Ok(Ingest::Processed { result: Ok(_), .. })
            ),
            "actual ingress uses the original Runtime authority"
        );
    }
}
pub(super) fn finish(peer: &mut Peer<'_>, channels: &[Channel]) {
    for channel in channels {
        peer.pool
            .release(&mut peer.network, *channel, TcpRemove::AbortUnconfirmed)
            .unwrap();
    }
}
