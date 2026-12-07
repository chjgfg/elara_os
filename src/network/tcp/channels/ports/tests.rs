use super::*;
use core::{assert, assert_eq, matches};

#[test]
fn bounded_tcp_ports_preserve_lifetime_history_and_original_buffers() {
    shared_pair(|a, _| {
        let stats = a.pool.stats();
        let lease = a.pool.transport.lease;
        for port in 54000..=54002 {
            assert_eq!(
                a.pool
                    .preflight_bounded_connect(&a.network, [54000, 54002], peer()),
                Ok(port),
                "bounded TCP preflight must skip lifetime-used ports"
            );
            assert_eq!(a.pool.stats(), stats, "preflight must not reserve storage");
            let (channel, chosen) = a
                .pool
                .connect_bounded(&a.network, [54000, 54002], peer())
                .unwrap();
            assert_eq!(chosen, port);
            assert_eq!(
                a.pool
                    .release(&mut a.network, channel, Remove::AbortUnconfirmed),
                Ok(Release::Reusable)
            );
            assert_eq!(a.pool.stats(), stats);
            assert_eq!(a.pool.transport.lease, lease);
        }
        assert_eq!(
            a.pool.connect_bounded(&a.network, [54000, 54002], peer()),
            Err(PortSelectionError::Exhausted)
        );
        assert_eq!(
            a.pool.connect(&a.network, 54000, peer()),
            Err(Failure::PortUsed)
        );
        assert_eq!(a.pool.stats(), stats);
    });
}

#[test]
fn bounded_tcp_preflight_validates_range_identity_and_route_without_consumption() {
    shared_pair(|a, b| {
        let stats = a.pool.stats();
        for bounds in [[0, 1], [54001, 54000], [54000, 54032]] {
            assert_eq!(
                a.pool.preflight_bounded_connect(&a.network, bounds, peer()),
                Err(PortSelectionError::Transport(Failure::InvalidConfig))
            );
        }
        assert!(matches!(
            a.pool
                .preflight_bounded_connect(&b.network, [54000, 54001], peer()),
            Err(PortSelectionError::Transport(Failure::Core(_)))
        ));
        assert!(a
            .pool
            .preflight_bounded_connect(
                &a.network,
                [54000, 54001],
                Endpoint {
                    address: Ipv4([192, 0, 2, 1]),
                    port: 80
                }
            )
            .is_err());
        assert_eq!(
            a.pool.preflight_bounded_connect(
                &a.network,
                [54000, 54001],
                Endpoint { port: 0, ..peer() }
            ),
            Err(PortSelectionError::Transport(Failure::InvalidConfig))
        );
        for _ in 0..3 {
            assert_eq!(
                a.pool
                    .preflight_bounded_connect(&a.network, [65535, 65535], peer()),
                Ok(65535)
            );
            assert_eq!(a.pool.stats(), stats);
        }
        let (channel, port) = a
            .pool
            .connect_bounded(&a.network, [65535, 65535], peer())
            .unwrap();
        assert_eq!(port, 65535);
        a.pool
            .release(&mut a.network, channel, Remove::AbortUnconfirmed)
            .unwrap();
        assert_eq!(
            a.pool
                .preflight_bounded_connect(&a.network, [65535, 65535], peer()),
            Err(PortSelectionError::Exhausted)
        );
        assert_eq!(
            a.pool
                .preflight_bounded_connect(&a.network, [54000, 54001], peer()),
            Ok(54000)
        );
    });
}

#[test]
fn bounded_tcp_three_real_streams_share_one_listener_and_transport_epoch() {
    shared_pair(|a, b| {
        let listener = b.pool.bind_listener(&mut b.network, 80, 1).unwrap();
        let initial = a.pool.stats();
        let lease = a.pool.transport.lease;
        let mut now = 0;
        for ordinal in 0..3u16 {
            let (client, port) = a
                .pool
                .connect_bounded(&a.network, [54000, 54002], peer())
                .unwrap();
            assert_eq!(port, 54000 + ordinal);
            let mut server = None;
            for _ in 0..100 {
                tick(a, b, now);
                now += 10;
                if let Ok(accepted) = b.pool.accept(&b.network, listener) {
                    assert_eq!(accepted.peer.port, port);
                    server = Some(accepted.channel);
                    break;
                }
            }
            let server = server.expect("real handshake through original listener");
            assert_eq!(a.pool.state(&a.network, client), Ok(State::Established));
            let request = [0, ordinal as u8, 255];
            assert_eq!(a.pool.send(&a.network, client, &request), Ok(3));
            let mut received = [0; 8];
            let mut request_seen = false;
            for _ in 0..100 {
                tick(a, b, now);
                now += 10;
                if b.pool.receive(&b.network, server, &mut received) == Ok(Read::Bytes(3)) {
                    assert_eq!(&received[..3], &request);
                    request_seen = true;
                    break;
                }
            }
            assert!(request_seen, "binary request must traverse original TCP");
            assert_eq!(
                b.pool.send(&b.network, server, &[0xff, ordinal as u8]),
                Ok(2)
            );
            let mut response_seen = false;
            for _ in 0..100 {
                tick(a, b, now);
                now += 10;
                if a.pool.receive(&a.network, client, &mut received) == Ok(Read::Bytes(2)) {
                    assert_eq!(&received[..2], &[255, ordinal as u8]);
                    response_seen = true;
                    break;
                }
            }
            assert!(response_seen, "binary response must traverse original TCP");
            a.pool
                .release(&mut a.network, client, Remove::AbortUnconfirmed)
                .unwrap();
            b.pool
                .release(&mut b.network, server, Remove::AbortUnconfirmed)
                .unwrap();
            for _ in 0..3 {
                tick(a, b, now);
                now += 10;
            }
            assert_eq!(a.pool.stats(), initial);
            assert_eq!(a.pool.transport.lease, lease);
        }
        assert_eq!(
            a.pool.connect_bounded(&a.network, [54000, 54002], peer()),
            Err(PortSelectionError::Exhausted)
        );
    });
}
