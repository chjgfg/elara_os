//! Peer-first close must keep an actual FIN acknowledgement, never infer it
//! from Closed alone. Every packet below uses the original protocol engine.
use super::*;
use crate::network::{tcp::Quiescence, wire, Frame};

fn last_ack(run: impl FnOnce(&mut Node<'_>, &mut Node<'_>, Channel, Frame, u64)) {
    shared_pair(|a, b| {
        let (listener, clients, _, mut now) = two_handshakes(a, b);
        let server = b.pool.accept(&b.network, listener).unwrap().channel;
        b.pool.accept(&b.network, listener).unwrap();
        for _ in 0..10 {
            tick(a, b, now);
            now += 10;
        }
        b.pool.close_write(&b.network, server).unwrap();
        for _ in 0..10 {
            tick(a, b, now);
            now += 10;
        }
        assert_eq!(a.pool.state(&a.network, clients[0]), Ok(State::CloseWait));
        assert_eq!(b.pool.state(&b.network, server), Ok(State::FinWait2));
        a.pool.close_write(&a.network, clients[0]).unwrap();
        assert_eq!(a.pool.state(&a.network, clients[0]), Ok(State::LastAck));
        a.pool.poll(&mut a.network, now, 4).unwrap();
        relay(a, b, now);
        b.pool.poll(&mut b.network, now, 4).unwrap();
        now += 100;
        b.pool.poll(&mut b.network, now, 4).unwrap();
        let ack = b
            .network
            .take_transmit(b.interface, &mut Budget::new(65536, 65536, 64))
            .unwrap();
        let ip = wire::ip(&ack.as_bytes()[14..]).unwrap();
        assert_eq!(wire::tcp(&ip).unwrap(), (80, 53000));
        assert_eq!(ip.data[13], 0x10);
        assert_eq!(
            a.pool.quiescence(&a.network, clients[0]),
            Ok(Quiescence::Pending)
        );
        run(a, b, clients[0], ack, now);
    });
}

fn inject(a: &mut Node<'_>, frame: &Frame, now: u64) {
    a.network
        .ingest(
            a.interface,
            frame.as_bytes(),
            now,
            &mut Budget::new(65536, 65536, 64),
        )
        .unwrap();
    a.pool.poll(&mut a.network, now, 4).unwrap();
}

fn changed(ack: &Frame, flags: u8, seq_delta: u32, ack_delta: u32, port_delta: u16) -> Frame {
    let ip = wire::ip(&ack.as_bytes()[14..]).unwrap();
    let mut tcp = ip.data.to_vec();
    tcp[13] = flags;
    let seq = u32::from_be_bytes(tcp[4..8].try_into().unwrap()).wrapping_add(seq_delta);
    let ack = u32::from_be_bytes(tcp[8..12].try_into().unwrap()).wrapping_add(ack_delta);
    let port = u16::from_be_bytes(tcp[2..4].try_into().unwrap()).wrapping_add(port_delta);
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[2..4].copy_from_slice(&port.to_be_bytes());
    tcp[16..18].fill(0);
    let mut pseudo = ip.source.0.to_vec();
    pseudo.extend_from_slice(&ip.destination.0);
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    tcp[16..18].copy_from_slice(&wire::checksum(&pseudo).to_be_bytes());
    let result = wire::wrap_ethernet(
        wire::ipv4(ip.source, ip.destination, 6, &tcp),
        Mac([2, 0, 0, 0, 0, 2]),
        Mac([2, 0, 0, 0, 0, 1]),
    );
    wire::tcp(&wire::ip(&result.as_bytes()[14..]).unwrap()).unwrap();
    result
}

#[test]
fn peer_first_close_keeps_exact_fin_ack_after_descriptor_reap_and_rejects_stale_reuse() {
    last_ack(|a, _, channel, ack, now| {
        inject(a, &ack, now);
        assert_eq!(a.pool.state(&a.network, channel), Ok(State::Closed));
        assert_eq!(
            a.pool.quiescence(&a.network, channel),
            Ok(Quiescence::FinAcknowledged),
            "peer-first close must retain the protocol-accepted FIN acknowledgement"
        );
        let mut bytes = [0; 1];
        assert_eq!(
            a.pool.receive(&a.network, channel, &mut bytes),
            Ok(Read::EndOfStream)
        );
        a.pool.poll(&mut a.network, now + 10, 4).unwrap();
        assert_eq!(
            a.pool.quiescence(&a.network, channel),
            Ok(Quiescence::FinAcknowledged)
        );
        a.pool
            .release(&mut a.network, channel, Remove::AbortUnconfirmed)
            .unwrap();
        let fresh = a.pool.connect(&a.network, 53002, peer()).unwrap();
        assert_ne!(fresh, channel);
        assert_eq!(
            a.pool.quiescence(&a.network, channel),
            Err(Failure::StaleSocket)
        );
        assert_eq!(
            a.pool.quiescence(&a.network, fresh),
            Err(Failure::InvalidState)
        );
    });
}

#[test]
fn peer_first_close_rst_ack_never_confirms_even_with_the_exact_fin_ack_number() {
    last_ack(|a, _, channel, ack, now| {
        let reset = changed(&ack, 0x14, 0, 0, 0);
        inject(a, &reset, now);
        assert_eq!(a.pool.state(&a.network, channel), Ok(State::Closed));
        assert_eq!(
            a.pool.quiescence(&a.network, channel),
            Ok(Quiescence::ClosedUnconfirmed),
            "RST with an exact FIN ACK is still an unconfirmed close"
        );
    });
}

#[test]
fn peer_first_close_duplicate_future_out_of_window_and_sibling_acks_cannot_confirm() {
    for (seq_delta, ack_delta, port_delta) in
        [(0, u32::MAX, 0), (0, 1, 0), (1 << 20, 0, 0), (0, 0, 1)]
    {
        last_ack(|a, _, channel, ack, now| {
            let invalid = changed(&ack, 0x10, seq_delta, ack_delta, port_delta);
            inject(a, &invalid, now);
            assert_eq!(a.pool.state(&a.network, channel), Ok(State::LastAck));
            assert_eq!(
                a.pool.quiescence(&a.network, channel),
                Ok(Quiescence::Pending)
            );
            while a
                .network
                .take_transmit(a.interface, &mut Budget::new(65536, 65536, 64))
                .is_ok()
            {}
            inject(a, &ack, now + 10);
            assert_eq!(
                a.pool.quiescence(&a.network, channel),
                Ok(Quiescence::FinAcknowledged),
                "only the subsequent valid original FIN ACK may establish confirmation"
            );
        });
    }
}

#[test]
fn peer_first_close_timeout_without_final_ack_stays_unconfirmed() {
    for duplicate in [false, true] {
        last_ack(|a, _, channel, ack, now| {
            if duplicate {
                inject(a, &changed(&ack, 0x10, 0, u32::MAX, 0), now);
            }
            a.pool.poll(&mut a.network, now + 6000, 4).unwrap();
            while a
                .network
                .take_transmit(a.interface, &mut Budget::new(65536, 65536, 64))
                .is_ok()
            {}
            assert_eq!(a.pool.state(&a.network, channel), Ok(State::Closed));
            assert_eq!(
                a.pool.quiescence(&a.network, channel),
                Ok(Quiescence::ClosedUnconfirmed),
                "LAST-ACK timeout without a received FIN ACK cannot succeed"
            );
        });
    }
}
