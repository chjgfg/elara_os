use super::*;
use core::{assert, assert_eq, assert_ne, matches};

fn pure_fin(frame: &Frame) -> Frame {
    let mut fin = frame.clone();
    fin.len = 40 + usize::from(fin.bytes[52] >> 4) * 4;
    assert!(fin.len >= 60 && fin.len <= frame.len);
    fin.bytes[4..6].copy_from_slice(&((fin.len - 40) as u16).to_be_bytes());
    fin.bytes[52] &= 0xf0;
    fin.bytes[53] = 0x11;
    fix_checksum(&mut fin);
    fin
}

#[test]
fn tcp6_pure_fin_preview_is_read_only_until_the_original_poll() {
    connected(|n, pool, i, server, client, frame| {
        let fin = pure_fin(&frame);
        let stats = n.stats(i).unwrap();
        let filters = n.filter_stats(i).unwrap();
        let addresses = n.ipv6_address_table(i).unwrap();
        let pool_stats = pool.stats();
        let server_before = pool.ingress_debug_for_test(n, server).unwrap();
        let client_before = pool.ingress_debug_for_test(n, client).unwrap();
        let candidate = observed(n, i, &fin);
        for _ in 0..3 {
            assert_eq!(observed(n, i, &fin), candidate);
            assert_eq!(
                pool.ingress_binding6(n, candidate),
                Ok(IngressBinding::Established(server))
            );
        }
        assert_eq!(n.stats(i).unwrap(), stats);
        assert_eq!(n.filter_stats(i).unwrap(), filters);
        assert_eq!(n.ipv6_address_table(i).unwrap(), addresses);
        assert_eq!(pool.stats(), pool_stats);
        assert_eq!(
            pool.ingress_debug_for_test(n, server).unwrap(),
            server_before
        );
        assert_eq!(
            pool.ingress_debug_for_test(n, client).unwrap(),
            client_before
        );
        assert_eq!(pool.state(n, server), Ok(State::Established));
        assert_eq!(pool.receive(n, server, &mut [0; 8]), Ok(Read::WouldBlock));
        assert_eq!(
            n.ingest(i, fin.as_bytes(), 100, &mut credit()),
            Ok(Receive::Tcp)
        );
        assert_eq!(
            pool.ingress_debug_for_test(n, server).unwrap(),
            server_before,
            "ingest queues the FIN; only the original poll may apply it"
        );
        pool.poll(n, 100, 4).unwrap();
        assert_eq!(pool.state(n, server), Ok(State::CloseWait));
        assert_eq!(pool.receive(n, server, &mut [0; 8]), Ok(Read::EndOfStream));
        assert_eq!(
            pool.ingress_binding6(n, observed(n, i, &fin)),
            Ok(IngressBinding::TransportControl),
            "the same FIN in CloseWait must return to the worker"
        );
    });
}

#[test]
fn tcp6_pure_fin_requires_empty_payload_and_exact_low_twelve_flags() {
    connected(|n, _, i, _, _, frame| {
        let fin = pure_fin(&frame);
        for flags in 0u16..=0x0fff {
            if flags & 1 == 0 {
                continue;
            }
            let mut wire = fin.clone();
            wire.bytes[52] = (wire.bytes[52] & 0xf0) | (flags >> 8) as u8;
            wire.bytes[53] = flags as u8;
            fix_checksum(&mut wire);
            let preview = n.preview_tcp6_ingress(i, wire.as_bytes());
            if flags == 0x11 {
                assert!(matches!(preview, Ok(Some(_))), "exact FIN+ACK");
            } else {
                assert!(
                    !matches!(preview, Ok(Some(_))),
                    "mixed FIN flags cannot select a reader: {flags:#05x}"
                );
            }
        }
        for payload in [1, 5] {
            let mut wire = fin.clone();
            wire.bytes[wire.len..wire.len + payload].fill(0x5a);
            wire.len += payload;
            wire.bytes[4..6].copy_from_slice(&((wire.len - 40) as u16).to_be_bytes());
            fix_checksum(&mut wire);
            assert_eq!(
                n.preview_tcp6_ingress(i, wire.as_bytes()),
                Ok(None),
                "TCP6 FIN payload must stay worker owned"
            );
        }
    });
}

#[test]
fn tcp6_pure_fin_uses_real_header_length_checksum_and_options_parser() {
    connected(|n, _, i, _, _, frame| {
        let fin = pure_fin(&frame);
        for options in [0usize, 4, 12, 40] {
            let mut wire = fin.clone();
            wire.len = 60 + options;
            wire.bytes[52] = ((5 + options / 4) as u8) << 4;
            wire.bytes[60..wire.len].fill(1); // Valid one-byte NOP options.
            wire.bytes[4..6].copy_from_slice(&((wire.len - 40) as u16).to_be_bytes());
            fix_checksum(&mut wire);
            assert!(matches!(
                n.preview_tcp6_ingress(i, wire.as_bytes()),
                Ok(Some(_))
            ));
        }
        let mut bad = fin.clone();
        bad.bytes[56] ^= 1;
        assert_eq!(
            n.preview_tcp6_ingress(i, bad.as_bytes()),
            Err(PacketError::Checksum.into())
        );
        let mut bad = fin.clone();
        bad.len = 64;
        bad.bytes[4..6].copy_from_slice(&24u16.to_be_bytes());
        bad.bytes[52] = 0x60;
        bad.bytes[60..64].copy_from_slice(&[2, 1, 0, 0]);
        fix_checksum(&mut bad);
        assert_eq!(
            n.preview_tcp6_ingress(i, bad.as_bytes()),
            Err(PacketError::Tcp.into()),
            "TCP6 FIN complete options parser"
        );
        for offset in [0x40, 0xf0] {
            let mut bad = fin.clone();
            bad.bytes[52] = offset;
            fix_checksum(&mut bad);
            assert_eq!(
                n.preview_tcp6_ingress(i, bad.as_bytes()),
                Err(PacketError::Tcp.into())
            );
        }
        for local in [false, true] {
            let mut bad = fin.clone();
            let start = if local { 42 } else { 40 };
            bad.bytes[start..start + 2].fill(0);
            fix_checksum(&mut bad);
            assert_eq!(
                n.preview_tcp6_ingress(i, bad.as_bytes()),
                Err(PacketError::Tcp.into())
            );
        }
        assert!(n
            .preview_tcp6_ingress(i, &fin.as_bytes()[..fin.len - 1])
            .is_err());
        assert!(n.preview_tcp6_ingress(i, &[0x60; 39]).is_err());
    });
}

#[test]
fn tcp6_pure_fin_keeps_identity_epoch_address_and_full_tuple_gates() {
    connected(|n, pool, i, server, _, frame| {
        let fin = pure_fin(&frame);
        let candidate = observed(n, i, &fin);
        let mut wrong = candidate;
        wrong.epoch += 1;
        assert_eq!(pool.ingress_binding6(n, wrong), Err(Failure::StaleSocket));
        let mut wrong = candidate;
        wrong.address.generation += 1;
        assert_eq!(pool.ingress_binding6(n, wrong), Err(Failure::StaleSocket));
        let foreign = Network::new().unwrap();
        assert!(pool.ingress_binding6(&foreign, candidate).is_err());
        for local in [false, true] {
            let mut wrong = candidate;
            if local {
                wrong.local.port += 1;
            } else {
                wrong.peer.port += 1;
            }
            assert_eq!(
                pool.ingress_binding6(n, wrong),
                Ok(IngressBinding::TransportControl)
            );
        }
        let mut wrong = candidate;
        wrong.peer.address.0[15] = 2;
        assert_eq!(
            pool.ingress_binding6(n, wrong),
            Ok(IngressBinding::TransportControl)
        );
        let mut wrong = candidate;
        wrong.local.address.0[15] = 2;
        assert_eq!(pool.ingress_binding6(n, wrong), Err(Failure::StaleSocket));
        let other = n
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
        wrong.interface = other;
        assert_eq!(pool.ingress_binding6(n, wrong), Err(Failure::StaleSocket));
        let mut wrong = candidate;
        wrong.address.interface = other;
        assert_eq!(pool.ingress_binding6(n, wrong), Err(Failure::StaleSocket));
        assert_eq!(
            pool.ingress_binding6(n, candidate),
            Ok(IngressBinding::Established(server))
        );
        n.remove_interface(i).unwrap();
        assert!(pool.ingress_binding6(n, candidate).is_err());
        let fresh = n.add_interface(InterfaceConfig::loopback()).unwrap();
        assert_ne!(fresh, i);
        assert!(n.preview_tcp6_ingress(i, fin.as_bytes()).is_err());
        assert_eq!(n.preview_tcp6_ingress(fresh, fin.as_bytes()), Ok(None));
    });
}

#[test]
fn tcp6_pure_fin_duplicate_pending_and_local_closing_keep_worker() {
    connected(|n, pool, i, server, _, frame| {
        let fin = pure_fin(&frame);
        let candidate = observed(n, i, &fin);
        let original = pool.slots;
        pool.slots = [Slot::Unused; crate::network::tcp::CONNECTIONS];
        pool.slots[0] = Slot::Active(server.0);
        pool.slots[1] = Slot::Active(server.0);
        assert_eq!(
            pool.ingress_binding6(n, candidate),
            Ok(IngressBinding::Ambiguous)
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
            Ok(IngressBinding::TransportControl)
        );
        pool.slots[slot] = Slot::Active(server.0);
        pool.close_write(n, server).unwrap();
        assert_ne!(pool.state(n, server), Ok(State::Established));
        assert_eq!(
            pool.ingress_binding6(n, candidate),
            Ok(IngressBinding::TransportControl)
        );
    });
}

#[test]
fn tcp6_pure_fin_keeps_extension_local_address_filter_and_link_gates() {
    connected(|n, _, i, _, _, frame| {
        let fin = pure_fin(&frame);
        for extension in [0, 43, 44, 50, 51, 60] {
            let mut wire = fin.clone();
            wire.bytes[6] = extension;
            assert_eq!(n.preview_tcp6_ingress(i, wire.as_bytes()), Ok(None));
        }
        for address in [23, 39] {
            let mut wire = fin.clone();
            wire.bytes[address] = 2;
            fix_checksum(&mut wire);
            assert_eq!(n.preview_tcp6_ingress(i, wire.as_bytes()), Ok(None));
        }
        n.set_filter(i, Policy::new(Action::Drop, Action::Allow))
            .unwrap();
        let filters = n.filter_stats(i).unwrap();
        assert_eq!(n.preview_tcp6_ingress(i, fin.as_bytes()), Ok(None));
        assert_eq!(n.filter_stats(i).unwrap(), filters);
        n.set_filter(i, Policy::new(Action::Allow, Action::Allow))
            .unwrap();
        n.set_link(i, false).unwrap();
        assert_eq!(n.preview_tcp6_ingress(i, fin.as_bytes()), Ok(None));
    });
}
