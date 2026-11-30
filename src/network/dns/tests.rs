use super::*;
use crate::network::tcp;
use crate::network::{Action, Budget, InterfaceConfig, Link, Mac, Policy, Receive};
fn rr(out: &mut [u8; 512], at: &mut usize, owner: &[u8], kind: u16, ttl: u32, data: &[u8]) {
    out[*at..*at + owner.len()].copy_from_slice(owner);
    *at += owner.len();
    out[*at..*at + 2].copy_from_slice(&kind.to_be_bytes());
    out[*at + 3] = 1;
    out[*at + 4..*at + 8].copy_from_slice(&ttl.to_be_bytes());
    out[*at + 8..*at + 10].copy_from_slice(&(data.len() as u16).to_be_bytes());
    *at += 10;
    out[*at..*at + data.len()].copy_from_slice(data);
    *at += data.len();
}
fn base() -> ([u8; 512], usize, Name) {
    let name = Name::new("example.test").unwrap();
    let mut q = [0; 512];
    let len = wire::query(1, name, RecordType::A, &mut q);
    q[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    (q, len, name)
}
#[test]
fn parser_requires_expected_transaction_question_type_and_class() {
    let (q, len, wanted) = base();
    let (mut packet, end) = response(&q[..len], 30, RecordType::A);
    assert_eq!(
        wire::response(&packet[..end], 2, wanted, RecordType::A),
        Err(Failure::Mismatched)
    );
    assert_eq!(
        wire::response(
            &packet[..end],
            1,
            Name::new("other.test").unwrap(),
            RecordType::A
        ),
        Err(Failure::Mismatched)
    );
    assert_eq!(
        wire::response(&packet[..end], 1, wanted, RecordType::Aaaa),
        Err(Failure::Mismatched)
    );
    packet[len - 1] = 2;
    assert_eq!(
        wire::response(&packet[..end], 1, wanted, RecordType::A),
        Err(Failure::Mismatched)
    );
}
#[test]
fn cname_chain_is_order_independent_and_uses_minimum_ttl() {
    let (mut q, mut len, wanted) = base();
    q[7] = 3;
    let alias = Name::new("alias.test").unwrap();
    let target = Name::new("target.test").unwrap();
    rr(&mut q, &mut len, target.as_wire(), 1, 300, &[1, 2, 3, 4]);
    rr(&mut q, &mut len, alias.as_wire(), 5, 20, target.as_wire());
    rr(&mut q, &mut len, &[0xc0, 12], 5, 10, alias.as_wire());
    let (result, ttl) = wire::response(&q[..len], 1, wanted, RecordType::A).unwrap();
    assert_eq!(ttl, 10);
    assert!(
        matches!(result,Resolution::Addresses {canonical,addresses} if canonical==target && addresses[0]==Some(Address::V4(Ipv4([1,2,3,4]))))
    );
}
#[test]
fn cname_cycles_conflicting_targets_and_missing_terminal_are_explicit() {
    let (mut q, mut len, wanted) = base();
    q[7] = 2;
    let alias = Name::new("alias.test").unwrap();
    rr(&mut q, &mut len, &[0xc0, 12], 5, 10, alias.as_wire());
    rr(&mut q, &mut len, alias.as_wire(), 5, 10, wanted.as_wire());
    assert_eq!(
        wire::response(&q[..len], 1, wanted, RecordType::A),
        Err(Failure::Malformed)
    );
    let (mut q, mut len, wanted) = base();
    q[7] = 2;
    rr(&mut q, &mut len, &[0xc0, 12], 5, 10, alias.as_wire());
    rr(
        &mut q,
        &mut len,
        &[0xc0, 12],
        5,
        10,
        Name::new("other.test").unwrap().as_wire(),
    );
    assert_eq!(
        wire::response(&q[..len], 1, wanted, RecordType::A),
        Err(Failure::Malformed)
    );
    let (mut q, mut len, wanted) = base();
    q[7] = 1;
    rr(&mut q, &mut len, &[0xc0, 12], 5, 10, alias.as_wire());
    assert_eq!(
        wire::response(&q[..len], 1, wanted, RecordType::A),
        Err(Failure::IncompleteAlias)
    );
}
#[test]
fn soa_negative_ttl_is_minimum_and_unrelated_zone_cannot_cache() {
    for (owner, expected) in [("test", 20), ("evil.test", 0)] {
        let (mut q, mut len, wanted) = base();
        q[3] = 0x83;
        q[9] = 1;
        let mut soa = [0; 22];
        soa[21] = 20; // root mname/rname and five u32 fields
        rr(
            &mut q,
            &mut len,
            Name::new(owner).unwrap().as_wire(),
            6,
            300,
            &soa,
        );
        assert_eq!(
            wire::response(&q[..len], 1, wanted, RecordType::A),
            Ok((Resolution::NameError, expected))
        );
    }
    let (mut q, len, wanted) = base();
    q[3] = 0x83;
    assert_eq!(
        wire::response(&q[..len], 1, wanted, RecordType::A),
        Ok((Resolution::NameError, 0))
    );
    q[3] = 0x80;
    assert_eq!(
        wire::response(&q[..len], 1, wanted, RecordType::A),
        Ok((Resolution::NoData, 0))
    );
}
#[test]
fn negative_cache_expiration_and_positive_replacement_are_real() {
    let (mut n, i, mut r, s) = setup();
    let id = begin(&mut r, &mut n, 1, 0);
    let (mut q, mut len, to) = request(&mut n, i, s, 0);
    q[2] = 0x81;
    q[3] = 0x83;
    q[9] = 1;
    let mut soa = [0; 22];
    soa[21] = 1;
    rr(
        &mut q,
        &mut len,
        Name::new("test").unwrap().as_wire(),
        6,
        50,
        &soa,
    );
    n.send_udp(s, to, &q[..len], 1).unwrap();
    pump(&mut n, i, 1);
    r.poll(&mut n, 1, 1).unwrap();
    assert_eq!(
        r.take(id),
        Ok(Progress::Ready(Ok(Answer {
            resolution: Resolution::NameError,
            valid_until_ms: 1001
        })))
    );
    assert!(matches!(
        r.begin(
            &mut n,
            Name::new("example.test").unwrap(),
            RecordType::A,
            2,
            1000
        ),
        Ok(Lookup::Cached(_))
    ));
    assert!(matches!(
        r.begin(
            &mut n,
            Name::new("example.test").unwrap(),
            RecordType::A,
            2,
            1001
        ),
        Ok(Lookup::Pending(_))
    ));
    let (q, len, to) = request(&mut n, i, s, 1001);
    answer(&mut r, &mut n, i, s, &q[..len], to, 60, 1002);
    assert_eq!(r.cache.iter().flatten().count(), 1);
    assert!(matches!(
        r.begin(
            &mut n,
            Name::new("example.test").unwrap(),
            RecordType::A,
            3,
            1003
        ),
        Ok(Lookup::Cached(Answer {
            resolution: Resolution::Addresses { .. },
            ..
        }))
    ));
}
#[test]
fn cache_replaces_existing_key_before_a_lower_empty_slot() {
    let (mut n, i, mut r, s) = setup();
    let filler = CacheEntry {
        name: Name::new("filler.test").unwrap(),
        kind: RecordType::A,
        answer: Answer {
            resolution: Resolution::NoData,
            valid_until_ms: 100,
        },
    };
    r.cache[0] = Some(filler);
    let a = begin(&mut r, &mut n, 1, 0);
    let b = begin(&mut r, &mut n, 2, 0);
    let (q, len, to) = request(&mut n, i, s, 0);
    let mut other = [0; 512];
    n.receive_udp(s, &mut other).unwrap();
    answer(&mut r, &mut n, i, s, &q[..len], to, 100, 1);
    r.take(a).unwrap();
    assert!(r.cache[1].is_some());
    r.cache[0] = None;
    answer(&mut r, &mut n, i, s, &other[..len], to, 1, 2);
    r.take(b).unwrap();
    assert_eq!(
        r.cache
            .iter()
            .flatten()
            .filter(|e| e.name == Name::new("example.test").unwrap())
            .count(),
        1
    );
    assert!(matches!(
        r.begin(
            &mut n,
            Name::new("example.test").unwrap(),
            RecordType::A,
            3,
            1002
        ),
        Ok(Lookup::Pending(_))
    ));
}
#[test]
fn forward_compression_pointer_is_rejected_even_if_name_would_decode() {
    let (mut q, mut len, wanted) = base();
    q[7] = 1;
    let target = len + 12;
    let owner = [0xc0, target as u8];
    rr(&mut q, &mut len, &owner, 99, 1, wanted.as_wire());
    assert_eq!(
        wire::response(&q[..len], 1, wanted, RecordType::A),
        Err(Failure::Malformed)
    );
}
#[test]
fn glue_and_unrelated_addresses_do_not_poison_answer() {
    let (mut q, mut len, wanted) = base();
    q[11] = 1;
    rr(&mut q, &mut len, &[0xc0, 12], 1, 60, &[1, 1, 1, 1]);
    assert_eq!(
        wire::response(&q[..len], 1, wanted, RecordType::A),
        Ok((Resolution::NoData, 0))
    );
    let (mut q, mut len, wanted) = base();
    q[7] = 1;
    rr(
        &mut q,
        &mut len,
        Name::new("evil.test").unwrap().as_wire(),
        1,
        60,
        &[1, 1, 1, 1],
    );
    assert_eq!(
        wire::response(&q[..len], 1, wanted, RecordType::A),
        Ok((Resolution::NoData, 0))
    );
}
#[test]
fn record_capacity_and_bad_rdata_lengths_are_rejected() {
    let (mut q, len, wanted) = base();
    q[6] = 1;
    assert_eq!(
        wire::response(&q[..len], 1, wanted, RecordType::A),
        Err(Failure::Capacity)
    );
    let (mut q, mut len, wanted) = base();
    q[7] = 1;
    rr(&mut q, &mut len, &[0xc0, 12], 1, 60, &[1, 2, 3]);
    assert_eq!(
        wire::response(&q[..len], 1, wanted, RecordType::A),
        Err(Failure::Malformed)
    );
}
#[test]
fn late_response_for_cancelled_query_cannot_revive_reused_slot() {
    let (mut n, i, mut r, s) = setup();
    let old = begin(&mut r, &mut n, 1, 0);
    let (q, len, to) = request(&mut n, i, s, 0);
    r.cancel(&mut n, old).unwrap();
    let new = begin(&mut r, &mut n, 2, 0);
    request(&mut n, i, s, 0);
    answer(&mut r, &mut n, i, s, &q[..len], to, 60, 1);
    assert_eq!(r.progress(new), Ok(Progress::Pending));
    assert!(r.cache.iter().all(Option::is_none));
}
fn config() -> Config {
    Config {
        server: Endpoint {
            address: Ipv4::LOOPBACK,
            port: 53,
        },
        source_port: 53000,
        timeout_ms: 1000,
        retry_ms: 100,
        attempts: 3,
        max_ttl_seconds: 3600,
    }
}
fn setup() -> (Network, InterfaceId, Resolver, SocketId) {
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let server = n.bind_udp(i, 53).unwrap();
    let resolver = Resolver::open(&mut n, i, config()).unwrap();
    (n, i, resolver, server)
}
fn credits() -> Budget {
    Budget::new(100_000, 100_000, 1000)
}
fn pump(n: &mut Network, i: InterfaceId, now: u64) {
    let mut budget = credits();
    loop {
        match n.take_transmit(i, &mut budget) {
            Ok(f) => {
                n.ingest(i, f.as_bytes(), now, &mut budget).unwrap();
            }
            Err(Error::WouldBlock) => break,
            Err(e) => panic!("unexpected transport {e:?}"),
        }
    }
}
fn begin(r: &mut Resolver, n: &mut Network, nonce: u16, now: u64) -> QueryId {
    match r
        .begin(
            n,
            Name::new("ExAmPlE.test.").unwrap(),
            RecordType::A,
            nonce,
            now,
        )
        .unwrap()
    {
        Lookup::Pending(id) => id,
        other => panic!("expected query {other:?}"),
    }
}
fn request(
    n: &mut Network,
    i: InterfaceId,
    s: SocketId,
    now: u64,
) -> ([u8; MESSAGE_BYTES], usize, Endpoint) {
    pump(n, i, now);
    let mut query = [0; MESSAGE_BYTES];
    let info = n.receive_udp(s, &mut query).unwrap();
    (query, info.bytes, info.source)
}
fn response(query: &[u8], ttl: u32, kind: RecordType) -> ([u8; MESSAGE_BYTES], usize) {
    let mut out = [0; MESSAGE_BYTES];
    out[..query.len()].copy_from_slice(query);
    out[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    out[6..8].copy_from_slice(&1u16.to_be_bytes());
    let at = query.len();
    out[at..at + 2].copy_from_slice(&[0xc0, 12]);
    out[at + 2..at + 4].copy_from_slice(&(kind as u16).to_be_bytes());
    out[at + 5] = 1;
    out[at + 6..at + 10].copy_from_slice(&ttl.to_be_bytes());
    let data: &[u8] = match kind {
        RecordType::A => &[10, 9, 8, 7],
        RecordType::Aaaa => &[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    };
    out[at + 10..at + 12].copy_from_slice(&(data.len() as u16).to_be_bytes());
    out[at + 12..at + 12 + data.len()].copy_from_slice(data);
    (out, at + 12 + data.len())
}
#[test]
fn automatic_tcp_fallback_preserves_binary_framing_ttl_and_reuses_buffers() {
    let (mut n, i, mut r, server) = setup();
    r.config.timeout_ms = 5000;
    r.config.max_ttl_seconds = 2;
    r.config.retry_ms = 1;
    let mut storage = [tcp::SocketStorage::EMPTY, tcp::SocketStorage::EMPTY];
    let (mut cr, mut ct, mut sr, mut st, mut decoded) =
        ([0; 64], [0; 16], [0; 128], [0; 128], [0; 1024]);
    let mut service = tcp::Service::open(&mut n, i, &mut storage, 0, 1234, 10000).unwrap();
    let mut listener = service.listen(&n, 53, &mut sr, &mut st).unwrap();
    let mut channel = r
        .attach_tcp(&n, &mut service, &mut cr, &mut ct, &mut decoded)
        .unwrap();
    assert_eq!(r.close(&mut n), Err(Failure::TcpChannelRequired));
    let mut now = 0;
    for round in 0..8u16 {
        r.clear_cache();
        let id = begin(&mut r, &mut n, round + 1, now);
        let (mut query, length, to) = request(&mut n, i, server, now);
        let (answer, answer_len) = response(&query[..length], 300, RecordType::A);
        let mut message = [0; MESSAGE_BYTES + 2];
        message[..2].copy_from_slice(&(answer_len as u16).to_be_bytes());
        message[2..2 + answer_len].copy_from_slice(&answer[..answer_len]);
        query[2..4].copy_from_slice(&0x8380u16.to_be_bytes());
        n.send_udp(server, to, &query[..length], now).unwrap();
        pump(&mut n, i, now);
        let (mut got, mut sent) = (0, 0);
        let mut received = [0; MESSAGE_BYTES + 2];
        let deadline = now + 4999;
        loop {
            now += 1;
            assert!(now < deadline, "fallback stalled");
            r.poll_with_tcp(
                &mut n,
                &mut service,
                &mut channel,
                now,
                1,
                PortCredit::Ready(54000 + round),
            )
            .unwrap();
            pump(&mut n, i, now);
            if matches!(
                service.state(&n, listener),
                Ok(tcp::State::Established | tcp::State::CloseWait)
            ) {
                match service.receive(&n, listener, &mut received[got..length + 2]) {
                    Ok(tcp::Read::Bytes(count)) => got += count,
                    Ok(tcp::Read::WouldBlock) => {}
                    other => panic!("server stream read {other:?}"),
                }
                if got == length + 2 && sent < answer_len + 2 {
                    assert_eq!(&received[..2], &(length as u16).to_be_bytes());
                    query[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
                    assert_eq!(&received[2..got], &query[..length]);
                    let end = (sent + 1).min(answer_len + 2);
                    match service.send(&n, listener, &message[sent..end]) {
                        Ok(count) => sent += count,
                        Err(tcp::Failure::WouldBlock) => {}
                        other => panic!("server stream write {other:?}"),
                    }
                }
            }
            if let Progress::Ready(result) = r.progress(id).unwrap() {
                assert_eq!(result.as_ref().map(|_| ()), Ok(()));
                let result = result.unwrap();
                assert_eq!(result.valid_until_ms, now + 2000);
                assert!(
                    matches!(result.resolution, Resolution::Addresses { addresses, .. } if addresses[0] == Some(Address::V4(Ipv4([10,9,8,7]))))
                );
                assert_eq!(sent, answer_len + 2);
                assert_eq!(
                    n.receive_udp(server, &mut [0; MESSAGE_BYTES]).err(),
                    Some(Error::WouldBlock)
                );
                assert!(matches!(r.take(id), Ok(Progress::Ready(Ok(_)))));
                assert!(matches!(
                    r.begin(
                        &mut n,
                        Name::new("example.test").unwrap(),
                        RecordType::A,
                        100 + round,
                        now
                    ),
                    Ok(Lookup::Cached(_))
                ));
                break;
            }
        }
        service
            .retire(&mut n, listener, tcp::Remove::AbortUnconfirmed)
            .unwrap();
        let old = listener;
        listener = service.relisten(&n, listener).unwrap();
        assert_ne!(old, listener);
        assert_eq!(service.state(&n, old), Err(tcp::Failure::StaleSocket));
    }
    channel.close(&mut r, &mut n, &mut service).unwrap();
    r.close(&mut n).unwrap();
    service.shutdown(&mut n).unwrap();
}
fn send_tc(r: &mut Resolver, n: &mut Network, i: InterfaceId, server: SocketId, now: u64) {
    let (mut q, length, to) = request(n, i, server, now);
    q[2..4].copy_from_slice(&0x8380u16.to_be_bytes());
    n.send_udp(server, to, &q[..length], now).unwrap();
    pump(n, i, now);
    assert!(r.pending.iter().flatten().any(|p| p.sent != 0));
}
fn tcp_result(message: &[u8], eof: bool, capacity: usize) -> Result<Answer, Failure> {
    let (mut n, i, mut r, server) = setup();
    r.config.timeout_ms = 5000;
    let mut storage = [tcp::SocketStorage::EMPTY, tcp::SocketStorage::EMPTY];
    let (mut cr, mut ct, mut sr, mut st, mut decoded) =
        ([0; 128], [0; 128], [0; 512], [0; 128], [0; 1024]);
    let mut service = tcp::Service::open(&mut n, i, &mut storage, 0, 1234, 10000).unwrap();
    let listener = service.listen(&n, 53, &mut sr, &mut st).unwrap();
    let mut channel = r
        .attach_tcp(&n, &mut service, &mut cr, &mut ct, &mut decoded[..capacity])
        .unwrap();
    let id = begin(&mut r, &mut n, 1, 0);
    send_tc(&mut r, &mut n, i, server, 0);
    let (mut sent, mut fin) = (0, false);
    for now in 1..5000 {
        r.poll_with_tcp(
            &mut n,
            &mut service,
            &mut channel,
            now,
            4,
            PortCredit::Ready(54000),
        )
        .unwrap();
        pump(&mut n, i, now);
        if service.state(&n, listener) == Ok(tcp::State::Established) {
            if sent < message.len() {
                let end = (sent + 7).min(message.len());
                match service.send(&n, listener, &message[sent..end]) {
                    Ok(count) => sent += count,
                    Err(tcp::Failure::WouldBlock) => {}
                    other => panic!("response send {other:?}"),
                }
            } else if eof && !fin {
                service.close_write(&n, listener).unwrap();
                fin = true;
            }
        }
        if let Progress::Ready(result) = r.progress(id).unwrap() {
            if result.is_err() {
                assert!(r.cache.iter().all(Option::is_none));
            }
            assert!(matches!(r.take(id), Ok(Progress::Ready(_))));
            channel.close(&mut r, &mut n, &mut service).unwrap();
            r.close(&mut n).unwrap();
            service.shutdown(&mut n).unwrap();
            return result;
        }
    }
    panic!("stream did not terminate");
}
#[test]
fn tcp_framing_rejects_short_prefix_early_eof_and_excess_length() {
    assert_eq!(tcp_result(&[0], true, 512), Err(Failure::UnexpectedEof));
    assert_eq!(tcp_result(&[0, 11], false, 512), Err(Failure::Malformed));
    assert_eq!(tcp_result(&[4, 0], false, 512), Err(Failure::Capacity));
    let (q, len, _) = base();
    let (response, len) = response(&q[..len], 3, RecordType::A);
    let mut message = [0; 514];
    message[..2].copy_from_slice(&(len as u16).to_be_bytes());
    message[2..len + 2].copy_from_slice(&response[..len]);
    assert_eq!(
        tcp_result(&message[..len + 1], true, 512),
        Err(Failure::UnexpectedEof)
    );
}
#[test]
fn tcp_response_checks_identity_and_does_not_loop_on_repeated_tc() {
    let (q, len, _) = base();
    let (response, len) = response(&q[..len], 3, RecordType::A);
    let mut message = [0; 514];
    message[..2].copy_from_slice(&(len as u16).to_be_bytes());
    message[2..len + 2].copy_from_slice(&response[..len]);
    message[3] ^= 1;
    assert_eq!(
        tcp_result(&message[..len + 2], false, 512),
        Err(Failure::Mismatched)
    );
    message[3] ^= 1;
    message[4] |= 2;
    assert_eq!(
        tcp_result(&message[..len + 2], false, 512),
        Err(Failure::TcpRequired)
    );
}
#[test]
fn tcp_messages_can_exceed_udp_limit_without_loosening_udp_parser() {
    let (q, len, wanted) = base();
    let (response, len) = response(&q[..len], 3, RecordType::A);
    let mut message = [0; 1024];
    message[2..len + 2].copy_from_slice(&response[..len]);
    message[13] = 1; // one additional unknown RR, not an address answer
    let at = len + 2;
    message[at..at + 2].copy_from_slice(&[0xc0, 12]);
    message[at + 3] = 16;
    message[at + 5] = 1;
    message[at + 10..at + 12].copy_from_slice(&600u16.to_be_bytes());
    message[at + 12..at + 612].fill(b'x');
    let end = at + 612;
    message[..2].copy_from_slice(&((end - 2) as u16).to_be_bytes());
    assert_eq!(
        wire::response(&message[2..end], 1, wanted, RecordType::A),
        Err(Failure::Malformed)
    );
    assert!(tcp_result(&message[..end], false, 1024).is_ok());
    let mut maximum = [0; 65_536];
    maximum[..len].copy_from_slice(&response[..len]);
    maximum[11] = 1;
    maximum[len..len + 2].copy_from_slice(&[0xc0, 12]);
    maximum[len + 3] = 16;
    maximum[len + 5] = 1;
    maximum[len + 10..len + 12].copy_from_slice(&((65_535 - len - 12) as u16).to_be_bytes());
    assert!(wire::tcp_response(&maximum[..65_535], 1, wanted, RecordType::A).is_ok());
    assert_eq!(
        wire::tcp_response(&maximum, 1, wanted, RecordType::A),
        Err(Failure::Malformed)
    );
}
#[test]
fn fallback_port_wait_cannot_extend_deadline_and_cancel_purges_tcp_before_id_release() {
    let (mut n, i, mut r, server) = setup();
    let mut storage = [tcp::SocketStorage::EMPTY];
    let (mut rx, mut tx, mut decoded) = ([0; 128], [0; 128], [0; 512]);
    let mut service = tcp::Service::open(&mut n, i, &mut storage, 0, 123, 5000).unwrap();
    let mut channel = r
        .attach_tcp(&n, &mut service, &mut rx, &mut tx, &mut decoded)
        .unwrap();
    let id = begin(&mut r, &mut n, 1, 0);
    send_tc(&mut r, &mut n, i, server, 0);
    assert_eq!(
        r.poll_with_tcp(
            &mut n,
            &mut service,
            &mut channel,
            1,
            4,
            PortCredit::Backpressured
        )
        .unwrap()
        .stream
        .phase,
        TcpPhase::WaitingPort
    );
    assert_eq!(r.progress(id), Ok(Progress::Pending));
    r.poll_with_tcp(
        &mut n,
        &mut service,
        &mut channel,
        1000,
        4,
        PortCredit::Ready(54000),
    )
    .unwrap();
    assert_eq!(r.take(id), Ok(Progress::Ready(Err(Failure::Timeout))));
    assert_eq!(
        n.take_transmit(i, &mut credits()).err(),
        Some(Error::WouldBlock)
    );
    let id = begin(&mut r, &mut n, 2, 1001);
    send_tc(&mut r, &mut n, i, server, 1001);
    assert_eq!(
        r.poll_with_tcp(
            &mut n,
            &mut service,
            &mut channel,
            1002,
            4,
            PortCredit::Ready(53)
        ),
        Err(Failure::InvalidConfig)
    );
    r.poll_with_tcp(
        &mut n,
        &mut service,
        &mut channel,
        1002,
        4,
        PortCredit::Ready(54000),
    )
    .unwrap();
    r.poll_with_tcp(
        &mut n,
        &mut service,
        &mut channel,
        1003,
        4,
        PortCredit::Backpressured,
    )
    .unwrap();
    assert_eq!(r.cancel(&mut n, id), Err(Failure::TcpChannelRequired));
    n.send_udp(
        server,
        Endpoint {
            address: Ipv4::LOOPBACK,
            port: 53000,
        },
        b"other",
        1003,
    )
    .unwrap();
    channel.cancel(&mut r, &mut n, &mut service, id).unwrap();
    assert_eq!(r.progress(id), Err(Failure::StaleQuery));
    let frame = n.take_transmit(i, &mut credits()).unwrap();
    assert_eq!(frame.as_bytes()[9], 17);
    assert_eq!(
        n.take_transmit(i, &mut credits()).err(),
        Some(Error::WouldBlock)
    );
    let id = begin(&mut r, &mut n, 3, 1004);
    send_tc(&mut r, &mut n, i, server, 1004);
    r.poll_with_tcp(
        &mut n,
        &mut service,
        &mut channel,
        1005,
        4,
        PortCredit::Ready(54001),
    )
    .unwrap();
    r.poll(&mut n, 2004, 0).unwrap();
    assert_eq!(r.take(id), Err(Failure::TcpChannelRequired));
    r.poll_with_tcp(
        &mut n,
        &mut service,
        &mut channel,
        2004,
        0,
        PortCredit::Backpressured,
    )
    .unwrap();
    assert_eq!(r.take(id), Ok(Progress::Ready(Err(Failure::Timeout))));
    channel.close(&mut r, &mut n, &mut service).unwrap();
    r.close(&mut n).unwrap();
    service.shutdown(&mut n).unwrap();
}
#[test]
fn attached_channel_teardown_survives_revocation_without_consuming_foreign_ownership() {
    for shutdown_first in [false, true] {
        let (mut n, i, mut r, server) = setup();
        let mut storage = [tcp::SocketStorage::EMPTY];
        let (mut rx, mut tx, mut decoded) = ([0; 128], [0; 128], [0; 512]);
        let mut service = tcp::Service::open(&mut n, i, &mut storage, 0, 123, 5000).unwrap();
        let mut channel = r
            .attach_tcp(&n, &mut service, &mut rx, &mut tx, &mut decoded)
            .unwrap();
        let id = begin(&mut r, &mut n, 1, 0);
        send_tc(&mut r, &mut n, i, server, 0);
        r.poll_with_tcp(
            &mut n,
            &mut service,
            &mut channel,
            1,
            4,
            PortCredit::Ready(54000),
        )
        .unwrap();
        let mut foreign = Network::new().unwrap();
        assert_eq!(
            channel.close(&mut r, &mut foreign, &mut service),
            Err(Failure::Transport(tcp::Failure::StaleSocket))
        );
        assert!(r.tcp_attached);
        assert!(r
            .poll_with_tcp(
                &mut n,
                &mut service,
                &mut channel,
                1,
                0,
                PortCredit::Backpressured
            )
            .is_ok());
        if shutdown_first {
            service.shutdown(&mut n).unwrap();
        } else {
            n.remove_interface(i).unwrap();
        }
        assert_eq!(
            channel.close(&mut r, &mut n, &mut service),
            Ok(Retirement::AlreadyRemoved)
        );
        assert_eq!(
            r.take(id),
            Ok(Progress::Ready(Err(Failure::TransportClosed)))
        );
        assert!(!r.tcp_attached);
        assert_eq!(
            channel.close(&mut r, &mut n, &mut service),
            Err(Failure::TransportClosed)
        );
        r.close(&mut n).unwrap();
        if !shutdown_first {
            assert_eq!(
                service.shutdown(&mut n),
                Ok(tcp::Retirement::AlreadyRemoved)
            );
        }
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "explicit independent client/server transport fixture"
)]
fn answer(
    r: &mut Resolver,
    n: &mut Network,
    i: InterfaceId,
    s: SocketId,
    query: &[u8],
    to: Endpoint,
    ttl: u32,
    now: u64,
) {
    let (packet, len) = response(query, ttl, RecordType::A);
    n.send_udp(s, to, &packet[..len], now).unwrap();
    pump(n, i, now);
    r.poll(n, now, 4).unwrap();
}
#[test]
fn names_are_canonical_bounded_and_literal() {
    assert_eq!(
        Name::new("EXample.Test.").unwrap(),
        Name::new("example.test").unwrap()
    );
    assert_eq!(
        Name::new("example.test").unwrap().as_wire(),
        b"\x07example\x04test\0"
    );
    for bad in [
        "",
        ".",
        "a..test",
        ".test",
        "test..",
        "a b",
        "中文.test",
        "a/../b",
        "a\0b",
    ] {
        assert_eq!(Name::new(bad), Err(Failure::InvalidName));
    }
    let label = [b'a'; 64];
    assert_eq!(
        Name::new(core::str::from_utf8(&label).unwrap()),
        Err(Failure::InvalidName)
    );
    let mut longest = [b'a'; 253];
    for at in [63, 127, 191] {
        longest[at] = b'.';
    }
    assert_eq!(
        Name::new(core::str::from_utf8(&longest).unwrap())
            .unwrap()
            .as_wire()
            .len(),
        255
    );
}
#[test]
fn actual_udp_query_answer_and_cache_expiration() {
    let (mut n, i, mut r, s) = setup();
    let id = begin(&mut r, &mut n, 0x1234, 0);
    let (query, len, to) = request(&mut n, i, s, 0);
    assert_eq!(&query[..12], &[0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&query[len - 4..len], &[0, 1, 0, 1]);
    answer(&mut r, &mut n, i, s, &query[..len], to, 2, 10);
    let Progress::Ready(Ok(value)) = r.take(id).unwrap() else {
        panic!("missing answer")
    };
    assert_eq!(value.valid_until_ms, 2010);
    assert!(
        matches!(value.resolution, Resolution::Addresses { addresses, .. } if addresses[0] == Some(Address::V4(Ipv4([10,9,8,7]))))
    );
    assert_eq!(
        r.begin(
            &mut n,
            Name::new("example.test").unwrap(),
            RecordType::A,
            99,
            2009
        ),
        Ok(Lookup::Cached(value))
    );
    assert_eq!(
        n.take_transmit(i, &mut credits()).err(),
        Some(Error::WouldBlock)
    );
    assert!(matches!(
        r.begin(
            &mut n,
            Name::new("example.test").unwrap(),
            RecordType::A,
            99,
            2010
        ),
        Ok(Lookup::Pending(_))
    ));
    assert_eq!(r.progress(id), Err(Failure::StaleQuery));
}
#[test]
fn mismatched_source_id_question_and_class_cannot_complete() {
    let (mut n, i, mut r, s) = setup();
    let id = begin(&mut r, &mut n, 55, 0);
    let (q, len, to) = request(&mut n, i, s, 0);
    let (good, length) = response(&q[..len], 3, RecordType::A);
    let attacker = n.bind_udp(i, 54).unwrap();
    n.send_udp(attacker, to, &good[..length], 1).unwrap();
    pump(&mut n, i, 1);
    assert_eq!(r.poll(&mut n, 1, 4).unwrap().ignored, 1);
    for which in 0..4 {
        let mut bad = good;
        match which {
            0 => bad[0] ^= 1,
            1 => bad[13] ^= 1,
            2 => bad[len - 1] = 2,
            _ => bad[2] &= 0x7f,
        }
        n.send_udp(s, to, &bad[..length], 2).unwrap();
        pump(&mut n, i, 2);
        assert_eq!(r.poll(&mut n, 2, 4).unwrap().ignored, 1);
        assert_eq!(r.progress(id), Ok(Progress::Pending));
    }
    answer(&mut r, &mut n, i, s, &q[..len], to, 3, 3);
    assert!(matches!(r.progress(id), Ok(Progress::Ready(Ok(_)))));
}
#[test]
fn wrong_server_address_cannot_complete() {
    let mut n = Network::new().unwrap();
    let a = n
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, 1]), Ipv4([10, 0, 0, 1]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    let mut c = config();
    c.server.address = Ipv4([10, 0, 0, 2]);
    let mut r = Resolver::open(&mut n, a, c).unwrap();
    let id = begin(&mut r, &mut n, 56, 0);
    // Mark the request queued through the actual ARP handshake, not a test-only
    // override of the service's sent-state gate.
    let mut peer = Network::new().unwrap();
    let b = peer
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, 2]), Ipv4([10, 0, 0, 2]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    let mut budget = credits();
    let arp = n.take_transmit(a, &mut budget).unwrap();
    peer.ingest(b, arp.as_bytes(), 0, &mut budget).unwrap();
    let reply = peer.take_transmit(b, &mut budget).unwrap();
    n.ingest(a, reply.as_bytes(), 0, &mut budget).unwrap();
    r.poll(&mut n, 100, 1).unwrap();
    let frame = n.take_transmit(a, &mut budget).unwrap();
    let packet = crate::network::wire::ip(&frame.as_bytes()[14..]).unwrap();
    let udp = crate::network::wire::udp(&packet).unwrap();
    let (data, len) = response(udp.data, 5, RecordType::A);
    let udp = crate::network::wire::udp_packet(
        Ipv4([10, 0, 0, 3]),
        Ipv4([10, 0, 0, 1]),
        53,
        c.source_port,
        &data[..len],
    );
    let ip =
        crate::network::wire::ipv4(Ipv4([10, 0, 0, 3]), Ipv4([10, 0, 0, 1]), 17, udp.as_bytes());
    let frame =
        crate::network::wire::wrap_ethernet(ip, Mac([2, 0, 0, 0, 0, 3]), Mac([2, 0, 0, 0, 0, 1]));
    assert_eq!(
        n.ingest(a, frame.as_bytes(), 100, &mut budget),
        Ok(Receive::Udp)
    );
    assert_eq!(r.poll(&mut n, 100, 1).unwrap().ignored, 1);
    assert_eq!(r.progress(id), Ok(Progress::Pending));
}
#[test]
fn retries_work_limits_absolute_deadlines_and_pending_take() {
    let (mut n, i, mut r, s) = setup();
    let id = begin(&mut r, &mut n, 3, 0);
    request(&mut n, i, s, 0);
    assert_eq!(r.take(id), Ok(Progress::Pending));
    assert_eq!(r.poll(&mut n, 100, 0).unwrap().deferred, 1);
    assert_eq!(r.poll(&mut n, 100, 1).unwrap().queued, 1);
    request(&mut n, i, s, 100);
    assert_eq!(r.poll(&mut n, 200, 1).unwrap().queued, 1);
    assert_eq!(r.poll(&mut n, 300, 1).unwrap().queued, 0);
    assert_eq!(r.poll(&mut n, 1000, 0).unwrap().expired, 1);
    assert_eq!(r.take(id), Ok(Progress::Ready(Err(Failure::Timeout))));
    assert_eq!(
        n.take_transmit(i, &mut credits()).err(),
        Some(Error::WouldBlock)
    );
    assert_eq!(r.poll(&mut n, 999, 1), Err(Failure::ClockReversed));
}
#[test]
fn cancel_and_close_purge_owned_packets_preserve_other_fifo() {
    let (mut n, i, mut r, _) = setup();
    let other = n.bind_udp(i, 54000).unwrap();
    n.send_udp(other, config().server, b"first", 0).unwrap();
    let old = begin(&mut r, &mut n, 80, 0);
    n.send_udp(other, config().server, b"second", 0).unwrap();
    r.cancel(&mut n, old).unwrap();
    assert_eq!(r.progress(old), Err(Failure::StaleQuery));
    assert_eq!(
        r.begin(&mut n, Name::new("x.test").unwrap(), RecordType::A, 80, 0),
        Err(Failure::NonceReused)
    );
    let id = begin(&mut r, &mut n, 81, 0);
    assert_eq!(r.close(&mut n), Ok(Retirement::Closed));
    assert_eq!(r.progress(id), Err(Failure::Closed));
    assert_eq!(n.stats(i).unwrap().tx_discarded, 2);
    let mut data = [0; 16];
    let server = n.bind_udp(i, 54).unwrap();
    n.close_udp(server).unwrap();
    // Close the unrelated owner too: neither old socket can emit after reuse.
    n.close_udp(other).unwrap();
    assert_eq!(n.stats(i).unwrap().tx_discarded, 4);
    pump(&mut n, i, 0);
    assert_eq!(n.receive_udp(other, &mut data), Err(Error::StaleSocket));
}
#[test]
fn per_query_purge_preserves_other_query_and_unrelated_fifo() {
    let (mut n, i, mut r, s) = setup();
    let a = begin(&mut r, &mut n, 1, 0);
    let b = begin(&mut r, &mut n, 2, 0);
    r.cancel(&mut n, a).unwrap();
    let (query, len, to) = request(&mut n, i, s, 0);
    assert_eq!(&query[..2], &[0, 2]);
    answer(&mut r, &mut n, i, s, &query[..len], to, 1, 1);
    assert!(matches!(r.take(b), Ok(Progress::Ready(Ok(_)))));
}
#[test]
fn foreign_resolver_ids_networks_and_removed_interfaces_fail_closed() {
    let (mut a, i, mut r, _) = setup();
    let id = begin(&mut r, &mut a, 1, 0);
    let (mut b, _, other, _) = setup();
    assert_eq!(other.progress(id), Err(Failure::StaleQuery));
    assert_eq!(
        r.poll(&mut b, 0, 1),
        Err(Failure::Network(Error::StaleInterface))
    );
    assert_eq!(r.close(&mut b), Err(Failure::Network(Error::StaleSocket)));
    a.remove_interface(i).unwrap();
    assert_eq!(
        r.poll(&mut a, 0, 1),
        Err(Failure::Network(Error::StaleInterface))
    );
    assert_eq!(r.close(&mut a), Ok(Retirement::AlreadyRemoved));
    assert_eq!(r.close(&mut a), Err(Failure::Closed));
}
#[test]
fn invalid_configuration_and_overflow_do_not_reserve_query_or_port() {
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    for which in 0..6 {
        let mut c = config();
        match which {
            0 => c.source_port = 53,
            1 => c.attempts = 0,
            2 => c.retry_ms = 0,
            3 => c.timeout_ms = 0,
            4 => c.max_ttl_seconds = 604801,
            _ => c.server.port = 0,
        };
        assert!(matches!(
            Resolver::open(&mut n, i, c),
            Err(Failure::InvalidConfig)
        ));
    }
    let mut r = Resolver::open(&mut n, i, config()).unwrap();
    assert_eq!(
        r.begin(
            &mut n,
            Name::new("x.test").unwrap(),
            RecordType::A,
            1,
            u64::MAX
        ),
        Err(Failure::TimeOverflow)
    );
    assert_eq!(r.pending.iter().flatten().count(), 0);
    assert_eq!(r.used[0], 0);
}
#[test]
fn query_capacity_generation_and_nonce_lifetime_are_bounded() {
    let (mut n, _, mut r, _) = setup();
    let mut ids = [None; QUERIES];
    for (at, slot) in ids.iter_mut().enumerate() {
        *slot = Some(begin(&mut r, &mut n, at as u16, 0));
    }
    assert_eq!(
        r.begin(&mut n, Name::new("x.test").unwrap(), RecordType::A, 99, 0),
        Err(Failure::Capacity)
    );
    let old = ids[0].unwrap();
    r.cancel(&mut n, old).unwrap();
    let new = begin(&mut r, &mut n, 99, 0);
    assert_ne!(old, new);
    assert_eq!(r.progress(old), Err(Failure::StaleQuery));
    assert_eq!(r.generations[0], 2);
}
#[test]
fn filter_and_byte_credit_gates_cover_dns() {
    let (mut n, i, mut r, s) = setup();
    n.set_filter(i, Policy::new(Action::Allow, Action::Drop))
        .unwrap();
    assert_eq!(
        r.begin(&mut n, Name::new("x.test").unwrap(), RecordType::A, 1, 0),
        Err(Failure::Network(Error::Filtered))
    );
    assert_eq!(
        n.take_transmit(i, &mut credits()).err(),
        Some(Error::WouldBlock)
    );
    n.set_filter(i, Policy::new(Action::Drop, Action::Allow))
        .unwrap();
    let id = begin(&mut r, &mut n, 2, 0);
    let frame = n.take_transmit(i, &mut credits()).unwrap();
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut Budget::new(0, 0, 1)),
        Err(Error::BudgetExhausted)
    );
    assert_eq!(
        n.ingest(i, frame.as_bytes(), 0, &mut credits()),
        Ok(Receive::Ignored(crate::network::Ignore::Filtered))
    );
    assert_eq!(n.receive_udp(s, &mut [0; 512]), Err(Error::WouldBlock));
    assert_eq!(r.progress(id), Ok(Progress::Pending));
}
#[test]
fn tcp_truncation_and_server_errors_are_explicit_not_fake_answers() {
    for flag in [0x8380u16, 0x8182, 0x8185] {
        let (mut n, i, mut r, s) = setup();
        let id = begin(&mut r, &mut n, 9, 0);
        let (mut q, len, to) = request(&mut n, i, s, 0);
        q[2..4].copy_from_slice(&flag.to_be_bytes());
        n.send_udp(s, to, &q[..len], 1).unwrap();
        pump(&mut n, i, 1);
        r.poll(&mut n, 1, 1).unwrap();
        let expected = if flag & 0x200 != 0 {
            Failure::TcpRequired
        } else {
            Failure::Server((flag & 15) as u8)
        };
        assert_eq!(r.take(id), Ok(Progress::Ready(Err(expected))));
        assert!(r.cache.iter().all(Option::is_none));
    }
}
#[test]
fn aaaa_records_use_ipv4_transport_without_claiming_ipv6_connectivity() {
    let (mut n, i, mut r, s) = setup();
    let Lookup::Pending(id) = r
        .begin(
            &mut n,
            Name::new("example.test").unwrap(),
            RecordType::Aaaa,
            3,
            0,
        )
        .unwrap()
    else {
        panic!("pending")
    };
    let (q, len, to) = request(&mut n, i, s, 0);
    let (p, len) = response(&q[..len], 60, RecordType::Aaaa);
    n.send_udp(s, to, &p[..len], 1).unwrap();
    pump(&mut n, i, 1);
    r.poll(&mut n, 1, 1).unwrap();
    assert!(
        matches!(r.take(id),Ok(Progress::Ready(Ok(Answer {resolution:Resolution::Addresses {addresses,..},..}))) if matches!(addresses[0],Some(Address::V6(_))))
    );
    assert_eq!(n.config(i).unwrap().link(), Link::Loopback);
}
#[test]
fn ttl_zero_high_bit_and_policy_cap_are_not_extended() {
    for (ttl, expected) in [(0, 1), (0x80000001, 1), (7200, 3600001)] {
        let (mut n, i, mut r, s) = setup();
        let id = begin(&mut r, &mut n, 1, 0);
        let (q, len, to) = request(&mut n, i, s, 0);
        answer(&mut r, &mut n, i, s, &q[..len], to, ttl, 1);
        let Progress::Ready(Ok(a)) = r.take(id).unwrap() else {
            panic!("answer")
        };
        assert_eq!(a.valid_until_ms, expected);
        if ttl == 0 || ttl & 0x80000000 != 0 {
            assert!(r.cache.iter().all(Option::is_none));
        }
    }
}
#[test]
fn parser_rejects_each_truncation_trailing_bytes_and_pointer_cycles() {
    let wanted = Name::new("example.test").unwrap();
    let mut q = [0; 512];
    let qlen = wire::query(1, wanted, RecordType::A, &mut q);
    let (p, len) = response(&q[..qlen], 3, RecordType::A);
    for end in 0..len {
        assert!(
            wire::response(&p[..end], 1, wanted, RecordType::A).is_err(),
            "truncation {end}"
        );
    }
    assert_eq!(
        wire::response(&p[..len + 1], 1, wanted, RecordType::A),
        Err(Failure::Malformed)
    );
    let mut bad = p;
    bad[qlen..qlen + 2].copy_from_slice(&[0xc0, qlen as u8]);
    assert_eq!(
        wire::response(&bad[..len], 1, wanted, RecordType::A),
        Err(Failure::Malformed)
    );
    let mut bad = p;
    bad[qlen..qlen + 2].copy_from_slice(&[0xc0, (qlen + 2) as u8]);
    assert_eq!(
        wire::response(&bad[..len], 1, wanted, RecordType::A),
        Err(Failure::Malformed)
    );
    let mut bad = p;
    bad[13] = 0xc0;
    bad[14] = 12; // label then backwards pointer cycle
    assert!(wire::response(&bad[..len], 1, wanted, RecordType::A).is_err());
}
#[test]
fn hostile_dns_sweep_is_bounded_without_panics() {
    let wanted = Name::new("example.test").unwrap();
    let mut q = [0; 512];
    let qlen = wire::query(1, wanted, RecordType::A, &mut q);
    let (p, len) = response(&q[..qlen], 3, RecordType::A);
    for at in 0..len {
        for value in [0, 1, 63, 64, 127, 191, 192, 255] {
            let mut bad = p;
            bad[at] = value;
            let _ = wire::response(&bad[..len], 1, wanted, RecordType::A);
        }
    }
    for length in 0..=512 {
        let mut bad = [0xff; 512];
        bad[..2].copy_from_slice(&1u16.to_be_bytes());
        let _ = wire::response(&bad[..length], 1, wanted, RecordType::A);
    }
}
