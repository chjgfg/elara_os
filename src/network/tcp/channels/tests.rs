use super::*;
#[path = "../quiescence/tests.rs"]
mod close_tests;
#[path = "ports/tests.rs"]
mod port_tests;
#[path = "wire/tests.rs"]
mod wire_tests;
use crate::network::{Budget, Error, InterfaceConfig, Ipv4, Mac};

struct Node<'a> {
    network: Network,
    interface: InterfaceId,
    pool: Pool<'a>,
}
fn node<'a>(
    n: u8,
    storage: &'a mut [SocketStorage<'a>],
    buffers: &mut [Option<Buffers<'a>>],
) -> Node<'a> {
    let mut network = Network::new().unwrap();
    let interface = network
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, n]), Ipv4([10, 0, 0, n]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    let pool = Pool::open(
        &mut network,
        interface,
        storage,
        buffers,
        0,
        42 + n as u64,
        5000,
    )
    .unwrap();
    Node {
        network,
        interface,
        pool,
    }
}
fn peer() -> Endpoint {
    Endpoint {
        address: Ipv4([10, 0, 0, 2]),
        port: 80,
    }
}
fn buffers<'a, const N: usize>(
    rx: &'a mut [[u8; 128]; N],
    tx: &'a mut [[u8; 128]; N],
) -> [Option<Buffers<'a>>; N] {
    let mut result = core::array::from_fn(|_| None);
    for (slot, (rx, tx)) in result.iter_mut().zip(rx.iter_mut().zip(tx.iter_mut())) {
        *slot = Some(Buffers::new(rx, tx).unwrap());
    }
    result
}
fn shared_pair(run: impl FnOnce(&mut Node<'_>, &mut Node<'_>)) {
    let mut ac = [SocketStorage::EMPTY; 4];
    let mut bc = [SocketStorage::EMPTY; 4];
    let (mut ar, mut at, mut br, mut bt) =
        ([[0; 128]; 4], [[0; 128]; 4], [[0; 128]; 4], [[0; 128]; 4]);
    let mut ab = buffers(&mut ar, &mut at);
    let mut bb = buffers(&mut br, &mut bt);
    let mut a = node(1, &mut ac, &mut ab);
    let mut b = node(2, &mut bc, &mut bb);
    run(&mut a, &mut b);
}
fn two_handshakes(
    a: &mut Node<'_>,
    b: &mut Node<'_>,
) -> (ListenerId, [Channel; 2], [crate::network::Frame; 2], u64) {
    use crate::network::{wire, Frame};
    let listener = b.pool.bind_listener(&mut b.network, 80, 2).unwrap();
    let clients = [
        a.pool.connect(&a.network, 53000, peer()).unwrap(),
        a.pool.connect(&a.network, 53001, peer()).unwrap(),
    ];
    let mut syns = core::array::from_fn(|_| Frame::empty());
    for now in (0..1000).step_by(10) {
        a.pool.poll(&mut a.network, now, 4).unwrap();
        while let Ok(frame) = a
            .network
            .take_transmit(a.interface, &mut Budget::new(65536, 65536, 64))
        {
            if let Ok(ip) = wire::ip(&frame.as_bytes()[14..]) {
                if ip.protocol == 6 && ip.data[13] == 2 {
                    let at = (wire::word(ip.data, 0) - 53000) as usize;
                    syns[at] = frame.clone();
                }
            }
            b.network
                .ingest(
                    b.interface,
                    frame.as_bytes(),
                    now,
                    &mut Budget::new(65536, 65536, 64),
                )
                .unwrap();
        }
        b.pool.poll(&mut b.network, now, 4).unwrap();
        relay(b, a, now);
        if b.pool.listener_stats(&b.network, listener).unwrap().ready == 2 {
            assert!(syns.iter().all(|f| !f.as_bytes().is_empty()));
            return (listener, clients, syns, now + 10);
        }
    }
    panic!("two real handshakes required");
}
fn reset_from(frame: &crate::network::Frame) -> crate::network::Frame {
    use crate::network::wire;
    let mut reset = frame.clone();
    let seq = u32::from_be_bytes(reset.bytes[38..42].try_into().unwrap())
        .wrapping_add(u32::from(reset.bytes[47] & 2 != 0));
    reset.bytes[38..42].copy_from_slice(&seq.to_be_bytes());
    reset.len = 60;
    reset.bytes[16..18].copy_from_slice(&40u16.to_be_bytes());
    reset.bytes[46] = 0x50;
    reset.bytes[47] = 4;
    wire::fix_ip_checksum(&mut reset.bytes[14..34]);
    reset.bytes[50..52].fill(0);
    let mut pseudo = [0; 32];
    pseudo[..8].copy_from_slice(&reset.bytes[26..34]);
    pseudo[9] = 6;
    pseudo[11] = 20;
    pseudo[12..].copy_from_slice(&reset.bytes[34..54]);
    reset.bytes[50..52].copy_from_slice(&wire::checksum(&pseudo).to_be_bytes());
    reset
}
fn invalid_ack_from(frame: &crate::network::Frame) -> crate::network::Frame {
    use crate::network::wire;
    let mut ack = reset_from(frame);
    ack.bytes[47] = 16;
    ack.bytes[50..52].fill(0);
    let mut pseudo = [0; 32];
    pseudo[..8].copy_from_slice(&ack.bytes[26..34]);
    pseudo[9] = 6;
    pseudo[11] = 20;
    pseudo[12..].copy_from_slice(&ack.bytes[34..54]);
    ack.bytes[50..52].copy_from_slice(&wire::checksum(&pseudo).to_be_bytes());
    ack
}

#[test]
fn tcp_quiescence_requires_fin_confirmation_and_drained_flow_queues_without_blocking_siblings() {
    use crate::network::{tcp::Quiescence, wire, Frame};
    shared_pair(|a, b| {
        let (listener, clients, syns, mut now) = two_handshakes(a, b);
        let accepted = [
            b.pool.accept(&b.network, listener).unwrap(),
            b.pool.accept(&b.network, listener).unwrap(),
        ];
        for _ in 0..10 {
            tick(a, b, now);
            now += 10;
        }
        assert_eq!(
            a.pool.quiescence(&a.network, clients[0]),
            Err(Failure::InvalidState)
        );
        a.pool.close_write(&a.network, clients[0]).unwrap();
        assert_eq!(
            a.pool.quiescence(&a.network, clients[0]),
            Ok(Quiescence::Pending)
        );
        for _ in 0..10 {
            tick(a, b, now);
            now += 10;
        }
        assert_eq!(
            a.pool.quiescence(&a.network, clients[0]),
            Ok(Quiescence::FinAcknowledged)
        );
        assert_eq!(
            b.pool.send(&b.network, accepted[0].channel, b"final"),
            Ok(5)
        );
        b.pool.close_write(&b.network, accepted[0].channel).unwrap();
        a.pool.poll(&mut a.network, now, 0).unwrap();
        let handle = a
            .pool
            .transport
            .entry(&a.network, clients[0].0)
            .unwrap()
            .handle()
            .unwrap();
        let ack_delay = a
            .pool
            .transport
            .sockets
            .get::<super::super::protocol::Socket>(handle)
            .ack_delay()
            .unwrap()
            .total_millis();
        assert!(ack_delay > 0, "retain the original delayed ACK policy");
        b.pool.poll(&mut b.network, now, 4).unwrap();
        relay(b, a, now);
        {
            let transport = &mut a.pool.transport;
            let mut device = super::super::device::Device::new(
                &mut a.network,
                transport.lease,
                &mut transport.outgoing,
                1,
            );
            transport.interface.poll_ingress_single(
                super::super::instant(now).unwrap(),
                &mut device,
                &mut transport.sockets,
            );
            assert_eq!(device.received, 1);
            assert_eq!(
                device.generated, 0,
                "final ACK is still protocol-owned before egress"
            );
        }
        assert_eq!(a.pool.state(&a.network, clients[0]), Ok(State::TimeWait));
        assert_eq!(a.pool.transport.outgoing.len(), 0);
        assert!(!a
            .network
            .tcp_flow_pending(a.pool.transport.lease, 53000, peer())
            .unwrap());
        assert_eq!(
            a.pool.quiescence(&a.network, clients[0]),
            Ok(Quiescence::Pending),
            "protocol-owned final ACK must block close even with empty outer queues"
        );
        a.pool.poll(&mut a.network, now, 4).unwrap();
        assert_eq!(a.pool.state(&a.network, clients[0]), Ok(State::TimeWait));
        assert_eq!(
            a.pool.quiescence(&a.network, clients[0]),
            Ok(Quiescence::Pending),
            "final data+FIN ACK must become an owned frame before close is observable"
        );
        now += ack_delay;
        a.pool.poll(&mut a.network, now, 4).unwrap();
        let ack = a
            .network
            .take_transmit(a.interface, &mut Budget::new(65536, 65536, 64))
            .unwrap();
        let ip = wire::ip(&ack.as_bytes()[14..]).unwrap();
        assert_eq!(wire::tcp(&ip).unwrap(), (53000, 80));
        assert_eq!(ip.data[13], 0x10, "the actual final ACK, not a timer delay");
        assert_eq!(
            a.pool.quiescence(&a.network, clients[0]),
            Ok(Quiescence::FinAcknowledged)
        );
        b.network
            .ingest(
                b.interface,
                ack.as_bytes(),
                now,
                &mut Budget::new(65536, 65536, 64),
            )
            .unwrap();
        b.pool.poll(&mut b.network, now, 4).unwrap();
        assert_eq!(
            b.pool.quiescence(&b.network, accepted[0].channel),
            Ok(Quiescence::FinAcknowledged)
        );
        assert_eq!(a.pool.send(&a.network, clients[1], b"sibling"), Ok(7));
        assert_eq!(
            a.pool.quiescence(&a.network, clients[0]),
            Ok(Quiescence::FinAcknowledged),
            "sibling protocol egress must not block this flow"
        );
        // Requeue actual saved wire bytes without polling: every owned layer
        // remains observable after FIN acknowledgement; no protocol state faked.
        let ip_frame = |frame: &Frame| {
            let mut ip = Frame::empty();
            let length = wire::word(frame.as_bytes(), 16) as usize;
            ip.bytes[..length].copy_from_slice(&frame.as_bytes()[14..14 + length]);
            ip.len = length;
            ip
        };
        assert!(a.pool.transport.outgoing.push(ip_frame(&syns[0])).is_ok());
        assert_eq!(
            a.pool.quiescence(&a.network, clients[0]),
            Ok(Quiescence::Pending),
            "own staged frame must drain"
        );
        a.pool.transport.outgoing.pop().unwrap();
        assert!(a.pool.transport.outgoing.push(ip_frame(&syns[1])).is_ok());
        assert_eq!(
            a.pool.quiescence(&a.network, clients[0]),
            Ok(Quiescence::FinAcknowledged),
            "sibling staged flow cannot block close progress"
        );
        a.pool.transport.outgoing.pop().unwrap();
        a.network
            .tcp_send(a.pool.transport.lease, ip_frame(&syns[0]), now)
            .unwrap();
        assert_eq!(
            a.pool.quiescence(&a.network, clients[0]),
            Ok(Quiescence::Pending),
            "own core TX must drain"
        );
        a.network
            .take_transmit(a.interface, &mut Budget::new(65536, 65536, 64))
            .unwrap();
        a.network
            .tcp_send(a.pool.transport.lease, ip_frame(&syns[1]), now)
            .unwrap();
        assert_eq!(
            a.pool.quiescence(&a.network, clients[0]),
            Ok(Quiescence::FinAcknowledged),
            "sibling core TX cannot block close progress"
        );
        a.network
            .take_transmit(a.interface, &mut Budget::new(65536, 65536, 64))
            .unwrap();
        b.network
            .ingest(
                b.interface,
                syns[0].as_bytes(),
                now,
                &mut Budget::new(65536, 65536, 64),
            )
            .unwrap();
        assert_eq!(
            b.pool.quiescence(&b.network, accepted[0].channel),
            Ok(Quiescence::Pending),
            "own core RX must drain even in Closed"
        );
        b.network.tcp_take(b.pool.transport.lease).unwrap();
        b.network
            .ingest(
                b.interface,
                syns[1].as_bytes(),
                now,
                &mut Budget::new(65536, 65536, 64),
            )
            .unwrap();
        assert_eq!(
            b.pool.quiescence(&b.network, accepted[0].channel),
            Ok(Quiescence::FinAcknowledged),
            "sibling core RX cannot block the original acknowledged FIN"
        );
        b.network.tcp_take(b.pool.transport.lease).unwrap();
        assert_eq!(
            a.pool.quiescence(&b.network, clients[0]),
            Err(Failure::Core(Error::StaleInterface))
        );
        assert_eq!(
            b.pool.quiescence(&b.network, clients[0]),
            Err(Failure::StaleSocket)
        );
        a.pool
            .release(&mut a.network, clients[0], Remove::AbortUnconfirmed)
            .unwrap();
        assert_eq!(
            a.pool.quiescence(&a.network, clients[0]),
            Err(Failure::StaleSocket)
        );
    });
}

#[test]
fn shared_listener_exact_connection_precedes_rearmed_wildcard_for_retransmitted_syn() {
    shared_pair(|a, b| {
        let (listener, _, syns, now) = two_handshakes(a, b);
        let first = b.pool.accept(&b.network, listener).unwrap();
        let second = b.pool.accept(&b.network, listener).unwrap();
        b.pool
            .release(&mut b.network, first.channel, Remove::AbortUnconfirmed)
            .unwrap();
        b.pool.poll(&mut b.network, now, 4).unwrap();
        b.network
            .ingest(
                b.interface,
                syns[1].as_bytes(),
                now,
                &mut Budget::new(65536, 65536, 64),
            )
            .unwrap();
        b.pool.poll(&mut b.network, now, 4).unwrap();
        let half_open = b
            .pool
            .transport
            .entries
            .iter()
            .flatten()
            .filter(|entry| {
                entry.handle().is_ok_and(|handle| {
                    b.pool
                        .transport
                        .sockets
                        .get::<super::super::protocol::Socket>(handle)
                        .state()
                        == State::SynReceived
                })
            })
            .count();
        assert_eq!(
            half_open, 0,
            "duplicate SYN belongs to the existing tuple, never a wildcard listener"
        );
        assert_eq!(
            b.pool.state(&b.network, second.channel),
            Ok(State::Established)
        );
    });
}

#[test]
fn shared_listener_queued_reset_discards_only_aborted_peer_and_replenishes_backlog() {
    shared_pair(|a, b| {
        let (listener, clients, _, now) = two_handshakes(a, b);
        a.pool
            .send(&a.network, clients[0], b"next sequence")
            .unwrap();
        a.pool.poll(&mut a.network, now, 4).unwrap();
        let data = a
            .network
            .take_transmit(a.interface, &mut Budget::new(65536, 65536, 64))
            .unwrap();
        let reset = reset_from(&data);
        b.network
            .ingest(
                b.interface,
                reset.as_bytes(),
                now,
                &mut Budget::new(65536, 65536, 64),
            )
            .unwrap();
        b.pool.poll(&mut b.network, now, 4).unwrap();
        assert_eq!(
            b.pool.listener_stats(&b.network, listener).unwrap().ready,
            1
        );
        assert_eq!(
            b.pool.listener_stats(&b.network, listener).unwrap().pending,
            2
        );
        assert_eq!(
            b.pool.accept(&b.network, listener).unwrap().peer.port,
            53001
        );
        assert_eq!(
            b.pool.accept(&b.network, listener),
            Err(Failure::WouldBlock)
        );
    });
}

#[test]
fn shared_listener_half_open_reset_revokes_old_peer_before_same_poll_rebind() {
    use crate::network::{RecordedTransmit, TransmitStatus, TransmitTracking};
    shared_pair(|a, b| {
        let listener = b.pool.bind_listener(&mut b.network, 80, 1).unwrap();
        a.pool.connect(&a.network, 53000, peer()).unwrap();
        tick(a, b, 0); // ARP only.
        a.pool.poll(&mut a.network, 10, 4).unwrap();
        let syn = a
            .network
            .take_transmit(a.interface, &mut Budget::new(65536, 65536, 64))
            .unwrap();
        b.network
            .ingest(
                b.interface,
                syn.as_bytes(),
                10,
                &mut Budget::new(65536, 65536, 64),
            )
            .unwrap();
        b.pool.poll(&mut b.network, 10, 4).unwrap();
        let RecordedTransmit::Accepted(TransmitTracking::Recorded(old)) = b
            .network
            .transmit_recorded_with::<()>(
                b.interface,
                &mut Budget::new(65536, 65536, 64),
                10,
                |_| TransmitStatus::Accepted,
            )
            .unwrap()
        else {
            panic!("recorded SYN-ACK");
        };
        a.pool.connect(&a.network, 53001, peer()).unwrap();
        a.pool.poll(&mut a.network, 20, 4).unwrap();
        let next = a
            .network
            .take_transmit(a.interface, &mut Budget::new(65536, 65536, 64))
            .unwrap();
        for frame in [reset_from(&syn), next] {
            b.network
                .ingest(
                    b.interface,
                    frame.as_bytes(),
                    20,
                    &mut Budget::new(65536, 65536, 64),
                )
                .unwrap();
        }
        b.pool.poll(&mut b.network, 20, 4).unwrap();
        assert_eq!(
            b.network.sent_packet(old.id, 20),
            Err(Error::StaleSentPacket),
            "reset tuple must not leave old peer history behind"
        );
        assert_eq!(
            b.pool.listener_stats(&b.network, listener).unwrap().ready,
            0
        );
        assert!(b
            .pool
            .transport
            .entries
            .iter()
            .flatten()
            .any(|entry| entry.peer.is_some_and(|p| p.port == 53001)));
    });
    for staged_reply in [false, true] {
        shared_pair(|a, b| {
            b.pool.bind_listener(&mut b.network, 80, 1).unwrap();
            a.pool.connect(&a.network, 53000, peer()).unwrap();
            tick(a, b, 0);
            a.pool.poll(&mut a.network, 10, 4).unwrap();
            let syn = a
                .network
                .take_transmit(a.interface, &mut Budget::new(65536, 65536, 64))
                .unwrap();
            a.pool.connect(&a.network, 53001, peer()).unwrap();
            a.pool.poll(&mut a.network, 20, 4).unwrap();
            let next = a
                .network
                .take_transmit(a.interface, &mut Budget::new(65536, 65536, 64))
                .unwrap();
            for frame in [
                Some(syn.clone()),
                staged_reply.then(|| invalid_ack_from(&syn)),
                Some(reset_from(&syn)),
                Some(next),
            ]
            .into_iter()
            .flatten()
            {
                b.network
                    .ingest(
                        b.interface,
                        frame.as_bytes(),
                        20,
                        &mut Budget::new(65536, 65536, 64),
                    )
                    .unwrap();
            }
            b.pool.poll(&mut b.network, 20, 4).unwrap();
            let mut count = 0;
            while let Ok(frame) = b
                .network
                .take_transmit(b.interface, &mut Budget::new(65536, 65536, 64))
            {
                let ip = crate::network::wire::ip(&frame.as_bytes()[14..]).unwrap();
                assert_eq!(
                    crate::network::wire::word(ip.data, 2),
                    53001,
                    "reset peer's staged response must be purged before the next SYN"
                );
                count += 1;
            }
            assert_eq!(count, 1);
        });
    }
}

#[test]
fn shared_listener_fin_before_accept_preserves_payload_then_eof_and_other_ready_peer() {
    shared_pair(|a, b| {
        let (listener, clients, _, mut now) = two_handshakes(a, b);
        a.pool
            .send(&a.network, clients[0], b"before accept")
            .unwrap();
        a.pool.close_write(&a.network, clients[0]).unwrap();
        for _ in 0..10 {
            tick(a, b, now);
            now += 10;
        }
        let first = b.pool.accept(&b.network, listener).unwrap();
        assert_eq!(first.peer.port, 53000);
        assert_eq!(
            b.pool.state(&b.network, first.channel),
            Ok(State::CloseWait)
        );
        let mut bytes = [0; 32];
        assert_eq!(
            b.pool.receive(&b.network, first.channel, &mut bytes),
            Ok(Read::Bytes(13))
        );
        assert_eq!(&bytes[..13], b"before accept");
        assert_eq!(
            b.pool.receive(&b.network, first.channel, &mut bytes),
            Ok(Read::EndOfStream)
        );
        assert_eq!(
            b.pool.accept(&b.network, listener).unwrap().peer.port,
            53001
        );
    });
}

#[test]
fn shared_listener_timeout_prunes_ready_tokens_and_rearms_original_buffers() {
    shared_pair(|a, b| {
        let (listener, _, _, now) = two_handshakes(a, b);
        let old = b
            .pool
            .slots
            .iter()
            .find_map(|slot| match *slot {
                Slot::Pending {
                    id, queued: true, ..
                } => Some(Channel(id)),
                _ => None,
            })
            .expect("queued transport identity");
        b.pool.poll(&mut b.network, now + 5001, 4).unwrap();
        assert_eq!(
            b.pool.accept(&b.network, listener),
            Err(Failure::WouldBlock)
        );
        assert_eq!(
            b.pool.listener_stats(&b.network, listener).unwrap(),
            ListenerStats {
                backlog: 2,
                pending: 2,
                ready: 0,
                buffer_wait: 0,
                identity_exhausted: 0,
            }
        );
        assert!(b
            .pool
            .transport
            .entries
            .iter()
            .flatten()
            .all(|entry| entry.peer.is_none()));
        assert_eq!(
            b.pool.send(&b.network, old, b"stale"),
            Err(Failure::StaleSocket)
        );
        assert_eq!(b.pool.stats().buffer_bytes, 1024);
    });
}

#[test]
fn shared_channel_retirement_isolates_sibling_staged_core_receive_and_sent_history() {
    use crate::network::{wire, Frame, RecordedTransmit, TransmitStatus, TransmitTracking};
    shared_pair(|a, b| {
        let (listener, clients, _, now) = two_handshakes(a, b);
        let server = [
            b.pool.accept(&b.network, listener).unwrap(),
            b.pool.accept(&b.network, listener).unwrap(),
        ];
        for accepted in server {
            b.pool
                .send(&b.network, accepted.channel, b"server bytes")
                .unwrap();
        }
        b.pool.poll(&mut b.network, now, 4).unwrap();
        let mut packets = [None; 2];
        let mut frames: [Frame; 2] = core::array::from_fn(|_| Frame::empty());
        for _ in 0..2 {
            let mut frame = Frame::empty();
            let RecordedTransmit::Accepted(TransmitTracking::Recorded(packet)) = b
                .network
                .transmit_recorded_with::<()>(
                    b.interface,
                    &mut Budget::new(65536, 65536, 64),
                    now,
                    |bytes| {
                        frame = Frame::from_bytes(bytes).unwrap();
                        TransmitStatus::Accepted
                    },
                )
                .unwrap()
            else {
                panic!("actual TCP record");
            };
            let at = (wire::word(frame.as_bytes(), 36) - 53000) as usize;
            frames[at] = frame;
            packets[at] = Some(packet);
        }
        let lease = b.pool.transport.lease;
        for frame in &frames {
            let ip = Frame::from_bytes(&frame.as_bytes()[14..]).unwrap();
            b.network.tcp_send(lease, ip.clone(), now).unwrap();
            assert!(b.pool.transport.outgoing.push(ip).is_ok());
        }
        for (client, data) in clients.into_iter().zip([b"peer-one", b"peer-two"]) {
            a.pool.send(&a.network, client, data).unwrap();
        }
        a.pool.poll(&mut a.network, now, 4).unwrap();
        relay(a, b, now);
        b.pool
            .release(&mut b.network, server[0].channel, Remove::AbortUnconfirmed)
            .unwrap();
        assert_eq!(
            b.network.sent_packet(packets[0].unwrap().id, now),
            Err(Error::StaleSentPacket)
        );
        assert_eq!(
            b.network.sent_packet(packets[1].unwrap().id, now),
            Ok(packets[1].unwrap())
        );
        assert_eq!(b.pool.transport.outgoing.len(), 1);
        assert_eq!(
            wire::word(b.pool.transport.outgoing.front().unwrap().as_bytes(), 22),
            53001
        );
        let remaining = b
            .network
            .take_transmit(b.interface, &mut Budget::new(65536, 65536, 64))
            .unwrap();
        assert_eq!(wire::word(remaining.as_bytes(), 36), 53001);
        assert_eq!(
            b.network
                .take_transmit(b.interface, &mut Budget::new(65536, 65536, 64))
                .map(|_| ()),
            Err(Error::WouldBlock)
        );
        b.pool.poll(&mut b.network, now + 10, 4).unwrap();
        let mut bytes = [0; 16];
        assert_eq!(
            b.pool.receive(&b.network, server[1].channel, &mut bytes),
            Ok(Read::Bytes(8))
        );
        assert_eq!(&bytes[..8], b"peer-two");
    });
}

#[test]
fn shared_reservation_cannot_bypass_listener_port_ownership_through_legacy_listen() {
    let mut storage = [SocketStorage::EMPTY; 2];
    let (mut rx, mut tx) = ([[0; 128]; 2], [[0; 128]; 2]);
    let mut bufs = buffers(&mut rx, &mut tx);
    let mut server = node(2, &mut storage, &mut bufs);
    let listener = server
        .pool
        .bind_listener(&mut server.network, 80, 2)
        .unwrap();
    server
        .pool
        .close_listener(&mut server.network, listener)
        .unwrap();
    assert_eq!(
        server.pool.listen(&server.network, 80),
        Err(Failure::PortUsed),
        "a retired shared reservation is not an exclusive port owner"
    );
    assert_eq!(server.pool.stats().free, 2);
}

#[test]
fn shared_listener_fifo_follows_handshake_completion_instead_of_socket_slot() {
    let mut ac = [SocketStorage::EMPTY; 2];
    let mut bc = [SocketStorage::EMPTY; 2];
    let (mut ar, mut at, mut br, mut bt) =
        ([[0; 128]; 2], [[0; 128]; 2], [[0; 128]; 2], [[0; 128]; 2]);
    let mut ab = buffers(&mut ar, &mut at);
    let mut bb = buffers(&mut br, &mut bt);
    let mut a = node(1, &mut ac, &mut ab);
    let mut b = node(2, &mut bc, &mut bb);
    let listener = b.pool.bind_listener(&mut b.network, 80, 2).unwrap();
    a.pool.connect(&a.network, 53000, peer()).unwrap();
    a.pool.connect(&a.network, 53001, peer()).unwrap();
    let mut now = 0;
    while b
        .pool
        .transport
        .entries
        .iter()
        .flatten()
        .filter(|entry| {
            b.pool
                .transport
                .sockets
                .get::<super::super::protocol::Socket>(entry.handle().unwrap())
                .state()
                == State::SynReceived
        })
        .count()
        != 2
    {
        assert!(
            now < 1000,
            "both real SYNs must reach distinct passive sockets"
        );
        tick(&mut a, &mut b, now);
        now += 10;
    }
    a.pool.poll(&mut a.network, now, 4).unwrap();
    let mut acknowledgements: [Option<crate::network::Frame>; 4] = core::array::from_fn(|_| None);
    let mut count = 0;
    while let Ok(frame) = a
        .network
        .take_transmit(a.interface, &mut Budget::new(65536, 65536, 64))
    {
        acknowledgements[count] = Some(frame);
        count += 1;
    }
    assert_eq!(count, 2, "exact two actual handshake ACKs");
    for frame in acknowledgements[..count].iter().rev() {
        b.network
            .ingest(
                b.interface,
                frame.as_ref().unwrap().as_bytes(),
                now,
                &mut Budget::new(65536, 65536, 64),
            )
            .unwrap();
    }
    b.pool.poll(&mut b.network, now, 4).unwrap();
    assert_eq!(
        b.pool.accept(&b.network, listener).unwrap().peer.port,
        53001,
        "first completed handshake must be accepted first"
    );
    assert_eq!(
        b.pool.accept(&b.network, listener).unwrap().peer.port,
        53000
    );
}

#[test]
fn listener_preflight_is_atomic_and_foreign_tokens_cannot_consume_backlog() {
    let mut storage = [SocketStorage::EMPTY, SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([[0; 128]; 2], [[0; 128]; 2]);
    let mut bufs = buffers(&mut rx, &mut tx);
    let mut a = node(2, &mut storage, &mut bufs);
    let original = a.pool.stats();
    assert_eq!(
        a.pool.bind_listener(&mut a.network, 80, 0),
        Err(Failure::InvalidConfig)
    );
    assert_eq!(
        a.pool.bind_listener(&mut a.network, 80, 3),
        Err(Failure::Capacity)
    );
    assert_eq!(a.pool.stats(), original);
    let listener = a.pool.bind_listener(&mut a.network, 80, 2).unwrap();
    assert_eq!(
        a.pool.listener_stats(&a.network, listener).unwrap(),
        ListenerStats {
            backlog: 2,
            pending: 2,
            ready: 0,
            buffer_wait: 0,
            identity_exhausted: 0,
        }
    );
    assert_eq!(
        a.pool.bind_listener(&mut a.network, 80, 1),
        Err(Failure::PortUsed)
    );
    let mut other_storage = [SocketStorage::EMPTY];
    let (mut other_rx, mut other_tx) = ([[0; 128]], [[0; 128]]);
    let mut other_bufs = buffers(&mut other_rx, &mut other_tx);
    let mut other = node(1, &mut other_storage, &mut other_bufs);
    assert_eq!(
        other.pool.accept(&other.network, listener),
        Err(Failure::StaleSocket)
    );
    assert_eq!(
        a.pool.accept(&other.network, listener),
        Err(Failure::Core(Error::StaleInterface))
    );
    assert_eq!(
        a.pool.close_listener(&mut other.network, listener),
        Err(Failure::StaleSocket)
    );
    assert_eq!(
        a.pool.accept(&a.network, listener),
        Err(Failure::WouldBlock)
    );
    assert_eq!(
        a.pool.close_listener(&mut a.network, listener),
        Ok(Release::Reusable)
    );
    assert_eq!(a.pool.stats(), original);
    assert_eq!(
        a.pool.accept(&a.network, listener),
        Err(Failure::StaleSocket)
    );
    let next = a.pool.bind_listener(&mut a.network, 81, 2).unwrap();
    assert_ne!(listener, next);
    assert_eq!(
        a.pool.close_listener(&mut a.network, listener),
        Err(Failure::StaleSocket)
    );
    a.network.remove_interface(a.interface).unwrap();
    assert_eq!(
        a.pool.close_listener(&mut a.network, next),
        Ok(Release::Revoked)
    );
    assert_eq!(a.pool.stats().revoked, 2);
}

#[test]
fn shared_listener_accepts_distinct_streams_and_close_preserves_accepted_data_and_history() {
    use crate::network::{RecordedTransmit, TransmitStatus, TransmitTracking};
    let mut ac = [SocketStorage::EMPTY; 4];
    let mut bc = [SocketStorage::EMPTY; 4];
    let (mut ar, mut at, mut br, mut bt) =
        ([[0; 128]; 4], [[0; 128]; 4], [[0; 128]; 4], [[0; 128]; 4]);
    let mut ab = buffers(&mut ar, &mut at);
    let mut bb = buffers(&mut br, &mut bt);
    let mut a = node(1, &mut ac, &mut ab);
    let mut b = node(2, &mut bc, &mut bb);
    let listener = b.pool.bind_listener(&mut b.network, 80, 2).unwrap();
    let first = a.pool.connect(&a.network, 53000, peer()).unwrap();
    let second = a.pool.connect(&a.network, 53001, peer()).unwrap();
    let mut now = 0;
    for _ in 0..100 {
        tick(&mut a, &mut b, now);
        now += 10;
        if b.pool.listener_stats(&b.network, listener).unwrap().ready == 2 {
            break;
        }
    }
    assert_eq!(
        b.pool.listener_stats(&b.network, listener).unwrap().ready,
        2,
        "two actual handshakes on port 80"
    );
    let one = b.pool.accept(&b.network, listener).unwrap();
    let two = b.pool.accept(&b.network, listener).unwrap();
    assert_ne!(one.channel, two.channel);
    assert_eq!([one.peer.port, two.peer.port], [53000, 53001]);
    assert_eq!(
        b.pool.accept(&b.network, listener),
        Err(Failure::WouldBlock)
    );
    assert_eq!(a.pool.send(&a.network, first, b"one"), Ok(3));
    assert_eq!(a.pool.send(&a.network, second, b"two"), Ok(3));
    for _ in 0..10 {
        tick(&mut a, &mut b, now);
        now += 10;
    }
    let mut out = [0; 3];
    assert_eq!(
        b.pool.receive(&b.network, one.channel, &mut out),
        Ok(Read::Bytes(3))
    );
    assert_eq!(&out, b"one");
    assert_eq!(
        b.pool.receive(&b.network, two.channel, &mut out),
        Ok(Read::Bytes(3))
    );
    assert_eq!(&out, b"two");
    // Retiring the listener must not revoke an accepted connection's TX record.
    assert_eq!(b.pool.send(&b.network, two.channel, b"retained"), Ok(8));
    b.pool.poll(&mut b.network, now, 4).unwrap();
    let recorded = b
        .network
        .transmit_recorded_with::<()>(b.interface, &mut Budget::new(65536, 65536, 64), now, |_| {
            TransmitStatus::Accepted
        })
        .unwrap();
    let RecordedTransmit::Accepted(TransmitTracking::Recorded(packet)) = recorded else {
        panic!("accepted TCP history required");
    };
    assert_eq!(
        b.pool.close_listener(&mut b.network, listener),
        Ok(Release::Reusable)
    );
    assert_eq!(b.network.sent_packet(packet.id, now), Ok(packet));
    assert_eq!(
        b.pool.state(&b.network, two.channel),
        Ok(State::Established)
    );
    assert_eq!(
        b.pool.send(&b.network, two.channel, b"still usable"),
        Ok(12)
    );
    assert_eq!(b.pool.stats().active, 2);
}

#[test]
fn shared_listener_buffer_exhaustion_is_explicit_and_release_rearms_with_fresh_identity() {
    let mut ac = [SocketStorage::EMPTY; 3];
    let mut bc = [SocketStorage::EMPTY];
    let (mut ar, mut at, mut br, mut bt) = ([[0; 128]; 3], [[0; 128]; 3], [[0; 128]], [[0; 128]]);
    let mut ab = buffers(&mut ar, &mut at);
    let mut bb = buffers(&mut br, &mut bt);
    let mut a = node(1, &mut ac, &mut ab);
    let mut b = node(2, &mut bc, &mut bb);
    let listener = b.pool.bind_listener(&mut b.network, 80, 1).unwrap();
    let client = a.pool.connect(&a.network, 53000, peer()).unwrap();
    let mut now = 0;
    for _ in 0..100 {
        tick(&mut a, &mut b, now);
        now += 10;
        if b.pool.listener_stats(&b.network, listener).unwrap().ready == 1 {
            break;
        }
    }
    assert_eq!(a.pool.state(&a.network, client), Ok(State::Established));
    let accepted = b.pool.accept(&b.network, listener).unwrap();
    tick(&mut a, &mut b, now);
    now += 10;
    assert_eq!(
        b.pool.listener_stats(&b.network, listener).unwrap(),
        ListenerStats {
            backlog: 1,
            pending: 0,
            ready: 0,
            buffer_wait: 1,
            identity_exhausted: 0,
        }
    );
    let overflow = a.pool.connect(&a.network, 53001, peer()).unwrap();
    for _ in 0..20 {
        tick(&mut a, &mut b, now);
        now += 10;
    }
    assert_eq!(
        b.pool.listener_stats(&b.network, listener).unwrap().ready,
        0
    );
    assert_eq!(
        a.pool.state(&a.network, overflow),
        Ok(State::Closed),
        "capacity exhaustion refuses the new connection"
    );
    b.pool
        .release(&mut b.network, accepted.channel, Remove::AbortUnconfirmed)
        .unwrap();
    tick(&mut a, &mut b, now);
    now += 10;
    assert_eq!(
        b.pool.listener_stats(&b.network, listener).unwrap().pending,
        1
    );
    a.pool.connect(&a.network, 53002, peer()).unwrap();
    for _ in 0..100 {
        tick(&mut a, &mut b, now);
        now += 10;
        if b.pool.listener_stats(&b.network, listener).unwrap().ready == 1 {
            break;
        }
    }
    let next = b.pool.accept(&b.network, listener).unwrap();
    assert_ne!(next.channel, accepted.channel);
    assert_eq!(next.peer.port, 53002);
    assert_eq!(
        b.pool.send(&b.network, accepted.channel, b"old"),
        Err(Failure::StaleSocket)
    );
    // A valid last-generation channel can retire, but can never be rearmed.
    // Its unusable reservation must not turn every subsequent poll into an error.
    let mut last = next.channel.0;
    last.generation = u64::MAX;
    b.pool.transport.generations[last.slot] = u64::MAX;
    b.pool.transport.entries[last.slot]
        .as_mut()
        .unwrap()
        .generation = u64::MAX;
    b.pool.slots[last.slot] = Slot::Active(last);
    assert_eq!(
        b.pool
            .release(&mut b.network, Channel(last), Remove::AbortUnconfirmed),
        Ok(Release::IdentityExhausted)
    );
    assert_eq!(b.pool.poll(&mut b.network, now, 4).map(|_| ()), Ok(()));
    let stats = b.pool.listener_stats(&b.network, listener).unwrap();
    assert_eq!(
        (stats.pending, stats.buffer_wait, stats.identity_exhausted),
        (0, 1, 1)
    );
    assert_eq!(b.pool.stats().free, 0);
    assert_eq!(b.pool.stats().identity_exhausted, 1);
}
#[test]
fn passive_port_rearm_chooses_original_slot_after_unrelated_earlier_slot_is_free() {
    let mut storage = [SocketStorage::EMPTY, SocketStorage::EMPTY];
    let (mut ar, mut at, mut br, mut bt) = ([0; 64], [0; 64], [0; 64], [0; 64]);
    let mut buffers = [
        Some(Buffers::new(&mut ar, &mut at).unwrap()),
        Some(Buffers::new(&mut br, &mut bt).unwrap()),
    ];
    let mut a = node(1, &mut storage, &mut buffers);
    let first = a.pool.listen(&a.network, 80).unwrap();
    let second = a.pool.listen(&a.network, 81).unwrap();
    a.pool
        .release(&mut a.network, first, Remove::AbortUnconfirmed)
        .unwrap();
    a.pool
        .release(&mut a.network, second, Remove::AbortUnconfirmed)
        .unwrap();
    let rearmed = a.pool.listen(&a.network, 81);
    assert_eq!(
        rearmed.as_ref().map(|_| ()),
        Ok(()),
        "original passive slot must remain usable: {rearmed:?}"
    );
    let rearmed = rearmed.unwrap();
    assert_eq!(rearmed.0.slot, second.0.slot);
    assert_ne!(rearmed, second);
    assert_eq!(a.pool.stats().free, 1);
    assert_eq!(a.pool.state(&a.network, rearmed), Ok(State::Listen));
}
fn relay(a: &mut Node<'_>, b: &mut Node<'_>, now: u64) -> usize {
    let mut budget = Budget::new(65536, 65536, 64);
    let mut count = 0;
    loop {
        match a.network.take_transmit(a.interface, &mut budget) {
            Ok(frame) => {
                b.network
                    .ingest(b.interface, frame.as_bytes(), now, &mut budget)
                    .unwrap();
                count += 1;
            }
            Err(Error::WouldBlock) => return count,
            Err(error) => panic!("unexpected frame error {error:?}"),
        }
    }
}
fn tick(a: &mut Node<'_>, b: &mut Node<'_>, now: u64) -> usize {
    a.pool.poll(&mut a.network, now, 4).unwrap();
    let count = relay(a, b, now);
    b.pool.poll(&mut b.network, now, 4).unwrap();
    count + relay(b, a, now)
}

#[test]
fn failed_pool_open_keeps_all_external_buffers_and_original_transport_available() {
    let mut network = Network::new().unwrap();
    let interface = network
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, 1]), Ipv4([10, 0, 0, 1]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    let mut storage = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 64], [0; 64]);
    let mut buffers = [Some(Buffers::new(&mut rx, &mut tx).unwrap())];
    let mut wrong_capacity = [SocketStorage::EMPTY, SocketStorage::EMPTY];
    assert!(core::matches!(
        Pool::open(
            &mut network,
            interface,
            &mut wrong_capacity,
            &mut buffers,
            0,
            17,
            5000
        ),
        Err(Failure::InvalidConfig)
    ));
    assert!(buffers[0].is_some());
    assert!(core::matches!(
        Pool::open(
            &mut network,
            interface,
            &mut storage,
            &mut buffers,
            0,
            0,
            5000
        ),
        Err(Failure::InvalidConfig)
    ));
    assert!(buffers[0].is_some());
    let mut fresh = [SocketStorage::EMPTY];
    let mut valid = Pool::open(
        &mut network,
        interface,
        &mut fresh,
        &mut buffers,
        0,
        17,
        5000,
    )
    .unwrap();
    assert!(buffers[0].is_none());
    assert_eq!(
        valid.stats(),
        Stats {
            free: 1,
            active: 0,
            revoked: 0,
            identity_exhausted: 0,
            buffer_bytes: 128
        }
    );
    valid.shutdown(&mut network).unwrap();
}

#[test]
fn release_requires_active_identity_and_reuses_registered_buffers_without_reusing_tokens() {
    let mut storage = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 64], [0; 64]);
    let mut buffers = [Some(Buffers::new(&mut rx, &mut tx).unwrap())];
    let mut a = node(1, &mut storage, &mut buffers);
    assert_eq!(a.pool.listen(&a.network, 0), Err(Failure::InvalidConfig));
    assert_eq!(a.pool.stats().free, 1);
    let first = a.pool.listen(&a.network, 80).unwrap();
    assert_eq!(a.pool.listen(&a.network, 81), Err(Failure::Capacity));
    assert_eq!(
        a.pool.release(&mut a.network, first, Remove::OnlyClosed),
        Err(Failure::InvalidState)
    );
    assert_eq!(a.pool.stats().active, 1);
    assert_eq!(
        a.pool
            .release(&mut a.network, first, Remove::AbortUnconfirmed),
        Ok(Release::Reusable)
    );
    assert_eq!(
        a.pool.send(&a.network, first, b"stale"),
        Err(Failure::StaleSocket)
    );
    let second = a.pool.listen(&a.network, 80).unwrap();
    assert_ne!(first, second);
    assert_eq!(
        a.pool.close_write(&a.network, first),
        Err(Failure::StaleSocket)
    );
    assert_eq!(a.pool.stats().buffer_bytes, 128);
    assert_eq!(
        a.pool
            .release(&mut a.network, second, Remove::AbortUnconfirmed),
        Ok(Release::Reusable)
    );
    a.pool.shutdown(&mut a.network).unwrap();
    assert_eq!(a.pool.listen(&a.network, 80), Err(Failure::Closed));
    assert_eq!(
        a.pool.connect(&a.network, 53001, peer()),
        Err(Failure::Closed)
    );
    assert_eq!(
        a.pool.stats(),
        Stats {
            free: 0,
            active: 0,
            revoked: 1,
            identity_exhausted: 0,
            buffer_bytes: 128
        }
    );
}

#[test]
fn foreign_pool_and_network_cannot_release_or_reopen_original_channel() {
    let mut ac = [SocketStorage::EMPTY];
    let mut bc = [SocketStorage::EMPTY];
    let (mut ar, mut at, mut br, mut bt) = ([0; 64], [0; 64], [0; 64], [0; 64]);
    let mut ab = [Some(Buffers::new(&mut ar, &mut at).unwrap())];
    let mut bb = [Some(Buffers::new(&mut br, &mut bt).unwrap())];
    let mut a = node(1, &mut ac, &mut ab);
    let mut b = node(2, &mut bc, &mut bb);
    let c = a.pool.connect(&a.network, 53000, peer()).unwrap();
    assert_eq!(b.pool.state(&b.network, c), Err(Failure::StaleSocket));
    assert_eq!(
        b.pool.release(&mut b.network, c, Remove::AbortUnconfirmed),
        Err(Failure::StaleSocket)
    );
    assert_eq!(
        a.pool.release(&mut b.network, c, Remove::AbortUnconfirmed),
        Err(Failure::StaleSocket)
    );
    assert_eq!(a.pool.state(&a.network, c), Ok(State::SynSent));
    a.network.remove_interface(a.interface).unwrap();
    assert_eq!(
        a.pool.release(&mut a.network, c, Remove::AbortUnconfirmed),
        Ok(Release::Revoked)
    );
    assert_eq!(a.pool.stats().revoked, 1);
    assert_eq!(
        a.pool.connect(&a.network, 53001, peer()),
        Err(Failure::Core(Error::StaleInterface))
    );
    assert_eq!(
        a.pool.shutdown(&mut a.network),
        Ok(Retirement::AlreadyRemoved)
    );
}

#[test]
fn real_tcp_channel_handshake_partial_stream_fin_and_eof_use_original_core() {
    let mut ac = [SocketStorage::EMPTY];
    let mut bc = [SocketStorage::EMPTY];
    let (mut ar, mut at, mut br, mut bt) = ([0; 64], [0; 64], [0; 64], [0; 64]);
    let mut ab = [Some(Buffers::new(&mut ar, &mut at).unwrap())];
    let mut bb = [Some(Buffers::new(&mut br, &mut bt).unwrap())];
    let mut a = node(1, &mut ac, &mut ab);
    let mut b = node(2, &mut bc, &mut bb);
    let server = b.pool.listen(&b.network, 80).unwrap();
    assert_eq!(b.pool.peer(&b.network, server), Ok(Accept::Pending));
    let client = a.pool.connect(&a.network, 53000, peer()).unwrap();
    let mut frames = 0;
    let mut established = None;
    for now in (0..1000).step_by(10) {
        frames += tick(&mut a, &mut b, now);
        if a.pool.state(&a.network, client) == Ok(State::Established)
            && b.pool.state(&b.network, server) == Ok(State::Established)
        {
            established = Some(now);
            break;
        }
    }
    let now = established.expect("actual SYN/SYN-ACK/ACK handshake");
    assert!(frames >= 5);
    assert_eq!(
        b.pool.peer(&b.network, server),
        Ok(Accept::Connected(Endpoint {
            address: Ipv4([10, 0, 0, 1]),
            port: 53000,
        }))
    );
    assert_eq!(a.pool.send(&a.network, client, &[0x5a; 96]), Ok(64));
    let mut received = 0;
    let mut out = [0; 17];
    for step in 1..100 {
        tick(&mut a, &mut b, now + step * 10);
        match b.pool.receive(&b.network, server, &mut out).unwrap() {
            Read::Bytes(n) => {
                assert!(n > 0);
                assert_eq!(&out[..n], &[0x5a; 17][..n]);
                received += n;
                if received == 64 {
                    break;
                }
            }
            Read::WouldBlock => {}
            other => panic!("unexpected stream read {other:?}"),
        }
    }
    assert_eq!(received, 64);
    a.pool.close_write(&a.network, client).unwrap();
    let mut eof = false;
    for step in 100..200 {
        tick(&mut a, &mut b, now + step * 10);
        if b.pool.receive(&b.network, server, &mut out) == Ok(Read::EndOfStream) {
            eof = true;
            break;
        }
    }
    assert!(eof, "real peer FIN must produce EOF");
    for (node, channel) in [(&mut a, client), (&mut b, server)] {
        assert_eq!(
            node.pool
                .release(&mut node.network, channel, Remove::AbortUnconfirmed),
            Ok(Release::Reusable)
        );
        assert_eq!(node.pool.stats().active, 0);
        assert_eq!(node.pool.stats().free, 1);
    }
}

#[test]
fn closed_tcp_channel_drains_buffered_payload_before_fin_eof() {
    let mut a_storage = [SocketStorage::EMPTY];
    let mut b_storage = [SocketStorage::EMPTY];
    let (mut ar, mut at, mut br, mut bt) = ([0; 128], [0; 128], [0; 128], [0; 128]);
    let mut ab = [Some(Buffers::new(&mut ar, &mut at).unwrap())];
    let mut bb = [Some(Buffers::new(&mut br, &mut bt).unwrap())];
    let mut a = node(1, &mut a_storage, &mut ab);
    let mut b = node(2, &mut b_storage, &mut bb);
    let client = a.pool.connect(&a.network, 53000, peer()).unwrap();
    let server = b.pool.listen(&b.network, 80).unwrap();
    let mut established = false;
    for now in (0..5000).step_by(10) {
        tick(&mut a, &mut b, now);
        if a.pool.state(&a.network, client) == Ok(State::Established)
            && b.pool.state(&b.network, server) == Ok(State::Established)
        {
            established = true;
            break;
        }
    }
    assert!(established, "actual TCP handshake");
    let payload = [0x6d; 73];
    assert_eq!(a.pool.send(&a.network, client, &payload), Ok(payload.len()));
    a.pool.close_write(&a.network, client).unwrap();
    b.pool.close_write(&b.network, server).unwrap();
    let mut closed = false;
    for now in (5000..30_000).step_by(10) {
        tick(&mut a, &mut b, now);
        if b.pool.state(&b.network, server) == Ok(State::Closed) {
            closed = true;
            break;
        }
    }
    assert!(
        closed,
        "server transport must reach Closed before buffered receive"
    );
    let mut received = [0; 96];
    assert_eq!(
        b.pool.receive(&b.network, server, &mut received),
        Ok(Read::Bytes(73))
    );
    assert_eq!(&received[..73], &payload);
    assert_eq!(
        b.pool.receive(&b.network, server, &mut received),
        Ok(Read::EndOfStream)
    );
    for (node, channel) in [(&mut a, client), (&mut b, server)] {
        assert_eq!(
            node.pool
                .release(&mut node.network, channel, Remove::AbortUnconfirmed),
            Ok(Release::Reusable)
        );
    }
}
