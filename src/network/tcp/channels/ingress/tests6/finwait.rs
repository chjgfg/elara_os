use super::*;
use crate::network::ingress::Tcp6IngressKind;
use core::{assert, assert_eq, matches};

fn half_closed(
    run: impl FnOnce(&mut Network, &mut Pool<'_>, InterfaceId, Channel, Channel, Frame, Frame)
        + Send
        + 'static,
) {
    connected(move |n, pool, i, server, client, data| {
        assert_eq!(
            n.ingest(i, data.as_bytes(), 100, &mut credit()),
            Ok(Receive::Tcp)
        );
        pool.poll(n, 100, 4).unwrap();
        let mut payload = [0; 8];
        assert_eq!(pool.receive(n, server, &mut payload), Ok(Read::Bytes(5)));
        assert_eq!(&payload[..5], b"hello");
        for now in (110..180).step_by(10) {
            pool.poll(n, now, 4).unwrap();
            while let Ok(frame) = n.take_transmit(i, &mut credit()) {
                n.ingest(i, frame.as_bytes(), now, &mut credit()).unwrap();
            }
        }
        pool.poll(n, 180, 4).unwrap();
        pool.close_write(n, server).unwrap();
        assert_eq!(pool.state(n, server), Ok(State::FinWait1));
        pool.poll(n, 180, 4).unwrap();
        let fin = n.take_transmit(i, &mut credit()).unwrap();
        assert_eq!(fin.len, 60);
        assert_eq!(fin.bytes[53], 0x11);
        n.ingest(i, fin.as_bytes(), 180, &mut credit()).unwrap();
        pool.poll(n, 180, 4).unwrap();
        assert_eq!(pool.state(n, client), Ok(State::CloseWait));
        let ack = n.take_transmit(i, &mut credit()).unwrap();
        assert_eq!(ack.len, 60);
        assert_eq!(ack.bytes[53], 0x10);
        assert_eq!(pool.state(n, server), Ok(State::FinWait1));
        run(n, pool, i, server, client, ack, data);
    });
}

#[test]
fn tcp6_finwait_typed_matrix_keeps_legacy_accept_and_observer_semantics() {
    half_closed(|n, pool, i, server, client, ack, data| {
        let peer = Endpoint6 {
            address: Ipv6::LOOPBACK,
            port: 53000,
        };
        let observation = observed(n, i, &ack);
        assert_eq!(observation.kind(), Tcp6IngressKind::Ack);
        let stats = n.stats(i).unwrap();
        let filters = n.filter_stats(i).unwrap();
        let addresses = n.ipv6_address_table(i).unwrap();
        let sockets =
            [server, client].map(|channel| pool.ingress_debug_for_test(n, channel).unwrap());
        for _ in 0..3 {
            assert_eq!(
                pool.ingress_read_binding6(n, observation),
                Ok(ReadBinding6::Reader {
                    channel: server,
                    phase: ReadPhase6::FinWait1
                })
            );
            assert_eq!(
                pool.ingress_binding6(n, observation),
                Ok(IngressBinding::TransportControl)
            );
            assert_eq!(pool.peer6(n, server), Err(Failure::InvalidState));
            assert_eq!(
                pool.ingress_read_peer6(n, server, ReadPhase6::FinWait1),
                Ok(peer)
            );
            assert_eq!(
                pool.ingress_read_peer6(n, server, ReadPhase6::Established),
                Err(Failure::InvalidState)
            );
            assert_eq!(
                pool.ingress_read_peer6(n, server, ReadPhase6::FinWait2),
                Err(Failure::InvalidState)
            );
        }
        assert_eq!(n.stats(i).unwrap(), stats);
        assert_eq!(n.filter_stats(i).unwrap(), filters);
        assert_eq!(n.ipv6_address_table(i).unwrap(), addresses);
        assert_eq!(
            [server, client].map(|channel| pool.ingress_debug_for_test(n, channel).unwrap()),
            sockets
        );
        assert_eq!(
            pool.ingress_read_binding6(n, observed(n, i, &data)),
            Ok(ReadBinding6::TransportControl)
        );
        n.ingest(i, ack.as_bytes(), 180, &mut credit()).unwrap();
        assert_eq!(pool.state(n, server), Ok(State::FinWait1));
        pool.poll(n, 180, 4).unwrap();
        assert_eq!(pool.state(n, server), Ok(State::FinWait2));
        assert_eq!(
            pool.ingress_read_binding6(n, observation),
            Ok(ReadBinding6::TransportControl)
        );
        let observation = observed(n, i, &data);
        assert_eq!(observation.kind(), Tcp6IngressKind::Data);
        assert_eq!(
            pool.ingress_read_binding6(n, observation),
            Ok(ReadBinding6::Reader {
                channel: server,
                phase: ReadPhase6::FinWait2
            })
        );
        assert_eq!(
            pool.ingress_binding6(n, observation),
            Ok(IngressBinding::TransportControl)
        );
        assert_eq!(pool.peer6(n, server), Err(Failure::InvalidState));
        assert_eq!(
            pool.ingress_read_peer6(n, server, ReadPhase6::FinWait2),
            Ok(peer)
        );
        assert_eq!(
            pool.ingress_read_peer6(n, server, ReadPhase6::FinWait1),
            Err(Failure::InvalidState)
        );
    });
}

#[test]
fn tcp6_finwait_exact_phase_and_kind_keep_epoch_address_tuple_pending_and_ambiguity() {
    half_closed(|n, pool, i, server, _, ack, data| {
        for with_data in [false, true] {
            if with_data {
                n.ingest(i, ack.as_bytes(), 180, &mut credit()).unwrap();
                pool.poll(n, 180, 4).unwrap();
            }
            let observation = observed(n, i, if with_data { &data } else { &ack });
            assert!(matches!(
                pool.ingress_read_binding6(n, observation),
                Ok(ReadBinding6::Reader { .. })
            ));
            let mut wrong = observation;
            wrong.epoch += 1;
            assert_eq!(
                pool.ingress_read_binding6(n, wrong),
                Err(Failure::StaleSocket)
            );
            let mut wrong = observation;
            wrong.address.generation += 1;
            assert_eq!(
                pool.ingress_read_binding6(n, wrong),
                Err(Failure::StaleSocket)
            );
            let foreign = Network::new().unwrap();
            assert!(pool.ingress_read_binding6(&foreign, observation).is_err());
            assert!(pool
                .ingress_read_peer6(
                    &foreign,
                    server,
                    if with_data {
                        ReadPhase6::FinWait2
                    } else {
                        ReadPhase6::FinWait1
                    }
                )
                .is_err());
            for local in [false, true] {
                let mut wrong = observation;
                if local {
                    wrong.local.port += 1;
                } else {
                    wrong.peer.port += 1;
                }
                assert_eq!(
                    pool.ingress_read_binding6(n, wrong),
                    Ok(ReadBinding6::TransportControl)
                );
            }
            let original = pool.slots;
            pool.slots = [Slot::Unused; crate::network::tcp::CONNECTIONS];
            pool.slots[0] = Slot::Active(server.0);
            pool.slots[1] = Slot::Active(server.0);
            assert_eq!(
                pool.ingress_read_binding6(n, observation),
                Ok(ReadBinding6::Ambiguous)
            );
            pool.slots = original;
            let owner = pool
                .bind_listener6(n, if with_data { 84 } else { 82 }, 1)
                .unwrap();
            let slot = pool.active(server).unwrap();
            pool.slots[slot] = Slot::Pending {
                id: server.0,
                owner,
                queued: true,
            };
            assert_eq!(
                pool.ingress_read_binding6(n, observation),
                Ok(ReadBinding6::TransportControl)
            );
            assert!(pool
                .ingress_read_peer6(
                    n,
                    server,
                    if with_data {
                        ReadPhase6::FinWait2
                    } else {
                        ReadPhase6::FinWait1
                    }
                )
                .is_err());
            pool.slots[slot] = Slot::Active(server.0);
        }
    });
}

#[test]
fn tcp6_finwait_all_low_twelve_flags_cannot_expand_the_two_combination_policy() {
    half_closed(|n, pool, i, server, _, ack, data| {
        for phase in [ReadPhase6::FinWait1, ReadPhase6::FinWait2] {
            if phase == ReadPhase6::FinWait2 {
                n.ingest(i, ack.as_bytes(), 180, &mut credit()).unwrap();
                pool.poll(n, 180, 4).unwrap();
            }
            for with_data in [false, true] {
                for flags in 0u16..=0xfff {
                    let mut packet = if with_data { data.clone() } else { ack.clone() };
                    packet.bytes[52] = (packet.bytes[52] & 0xf0) | (flags >> 8) as u8;
                    packet.bytes[53] = flags as u8;
                    fix_checksum(&mut packet);
                    let should_read = if phase == ReadPhase6::FinWait1 {
                        !with_data && flags == 0x010
                    } else {
                        with_data && (flags == 0x010 || flags == 0x018)
                    };
                    match n.preview_tcp6_ingress(i, packet.as_bytes()) {
                        Ok(Some(observation)) => {
                            let expected = if should_read {
                                ReadBinding6::Reader {
                                    channel: server,
                                    phase,
                                }
                            } else {
                                ReadBinding6::TransportControl
                            };
                            assert_eq!(
                                pool.ingress_read_binding6(n, observation),
                                Ok(expected),
                                "actual phase={phase:?} data={with_data} low12={flags:#05x}"
                            );
                            assert_eq!(
                                pool.ingress_binding6(n, observation),
                                Ok(IngressBinding::TransportControl)
                            );
                        }
                        _ => assert!(
                            !should_read,
                            "exact eligible packet must pass original parser"
                        ),
                    }
                }
            }
        }
    });
}
