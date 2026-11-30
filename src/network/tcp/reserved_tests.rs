use super::*;

#[test]
fn prebound_passive_buffers_survive_failed_open_rearm_and_stale_generation() {
    let mut storage = [SocketStorage::EMPTY];
    let (mut rx, mut tx) = ([0; 128], [0; 128]);
    let mut a = node(1, &mut storage);
    let slot = a.t.reserve(&a.n, &mut rx, &mut tx).unwrap();
    assert_eq!(
        a.t.listen_reserved(&a.n, slot, 0),
        Err(Failure::InvalidConfig)
    );
    assert_eq!(a.t.state(&a.n, slot), Ok(State::Closed));
    assert!(a.n.take_transmit(a.i, &mut budget()).is_err());
    let first = a.t.listen_reserved(&a.n, slot, 80).unwrap();
    assert_ne!(first, slot);
    assert_eq!(a.t.state(&a.n, slot), Err(Failure::StaleSocket));
    assert_eq!(a.t.state(&a.n, first), Ok(State::Listen));
    assert_eq!(
        a.t.listen_reserved(&a.n, first, 81),
        Err(Failure::InvalidState)
    );
    a.t.retire(&mut a.n, first, Remove::AbortUnconfirmed)
        .unwrap();
    let second = a.t.listen_reserved(&a.n, first, 80).unwrap();
    assert_ne!(first, second);
    assert_eq!(a.t.state(&a.n, first), Err(Failure::StaleSocket));
    assert_eq!(a.t.state(&a.n, second), Ok(State::Listen));
    a.t.retire(&mut a.n, second, Remove::AbortUnconfirmed)
        .unwrap();
    let third = a.t.listen_reserved(&a.n, second, 81).unwrap();
    a.t.retire(&mut a.n, third, Remove::AbortUnconfirmed)
        .unwrap();
    assert_eq!(a.t.listen_reserved(&a.n, third, 80), Err(Failure::PortUsed));
    assert_eq!(a.t.state(&a.n, third), Ok(State::Closed));
    let fourth = a.t.relisten(&a.n, third).unwrap();
    assert_eq!(a.t.state(&a.n, fourth), Ok(State::Listen));
}

#[test]
fn prebound_passive_open_rejects_foreign_lease_and_retains_original_slot() {
    let mut ac = [SocketStorage::EMPTY];
    let mut bc = [SocketStorage::EMPTY];
    let (mut ar, mut at, mut br, mut bt) = ([0; 128], [0; 128], [0; 128], [0; 128]);
    let mut a = node(1, &mut ac);
    let mut b = node(2, &mut bc);
    let own = a.t.reserve(&a.n, &mut ar, &mut at).unwrap();
    let foreign = b.t.reserve(&b.n, &mut br, &mut bt).unwrap();
    assert_eq!(
        a.t.listen_reserved(&a.n, foreign, 80),
        Err(Failure::StaleSocket)
    );
    assert_eq!(
        a.t.listen_reserved(&b.n, own, 80),
        Err(Failure::Core(Error::StaleInterface))
    );
    assert_eq!(a.t.state(&a.n, own), Ok(State::Closed));
    let valid = a.t.listen_reserved(&a.n, own, 80).unwrap();
    assert_eq!(a.t.state(&a.n, valid), Ok(State::Listen));
    a.t.shutdown(&mut a.n).unwrap();
    assert_eq!(a.t.listen_reserved(&a.n, valid, 80), Err(Failure::Closed));
}

#[test]
fn prebound_passive_open_uses_real_handshake_and_original_byte_buffers() {
    let mut ac = [SocketStorage::EMPTY];
    let mut bc = [SocketStorage::EMPTY];
    let (mut ar, mut at, mut br, mut bt) = ([0; 128], [0; 128], [0; 128], [0; 128]);
    let mut a = node(1, &mut ac);
    let mut b = node(2, &mut bc);
    let server = b.t.reserve(&b.n, &mut br, &mut bt).unwrap();
    let server = b.t.listen_reserved(&b.n, server, 80).unwrap();
    let client =
        a.t.connect(
            &a.n,
            53000,
            Endpoint {
                address: ip(2),
                port: 80,
            },
            &mut ar,
            &mut at,
        )
        .unwrap();
    let now = establish(&mut a, &mut b, client, server);
    assert_eq!(a.t.send(&a.n, client, b"reserved-buffer"), Ok(15));
    for step in 1..100 {
        tick(&mut a, &mut b, now + step * 10);
        let mut out = [0; 32];
        match b.t.receive(&b.n, server, &mut out).unwrap() {
            Read::Bytes(n) => {
                assert_eq!(&out[..n], b"reserved-buffer");
                return;
            }
            Read::WouldBlock => {}
            other => panic!("unexpected receive {other:?}"),
        }
    }
    panic!("reserved buffers never delivered bytes");
}
