use super::*;
use crate::network::dns::{Address, Config, Lookup, Name, Progress, RecordType, Resolution};
use crate::network::{
    Budget, Endpoint, Error, InterfaceConfig, InterfaceId, Ipv4, Receive, SocketId,
};
extern crate std;
use self::std::{println, vec, vec::Vec};

struct Fixture<'a, 'b> {
    n: Network,
    r: Resolver,
    s: tcp::Service<'a>,
    p: TcpPipeline<'b>,
    interface: InterfaceId,
    udp: SocketId,
    server: tcp::Id,
    now: u64,
    syns: usize,
    port: PortCredit,
}
fn fixture(
    config: PipelineConfig,
    tx_size: usize,
    response_size: usize,
    run: impl FnOnce(&mut Fixture<'_, '_>),
) {
    let mut n = Network::new().unwrap();
    let interface = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let udp = n.bind_udp(interface, 53).unwrap();
    let mut r = Resolver::open(
        &mut n,
        interface,
        Config {
            server: Endpoint {
                address: Ipv4::LOOPBACK,
                port: 53,
            },
            source_port: 53000,
            timeout_ms: 5000,
            retry_ms: 100,
            attempts: 3,
            max_ttl_seconds: 2,
        },
    )
    .unwrap();
    let mut storage = [tcp::SocketStorage::EMPTY, tcp::SocketStorage::EMPTY];
    let (mut cr, mut ct, mut sr, mut st, mut decoded) =
        ([0; 128], [0; 256], [0; 2048], [0; 2048], [0; 1024]);
    let mut s = tcp::Service::open(&mut n, interface, &mut storage, 0, 1234, 10000).unwrap();
    let server = s.listen(&n, 53, &mut sr, &mut st).unwrap();
    let p = r
        .attach_tcp_pipeline(
            &n,
            &mut s,
            &mut cr,
            &mut ct[..tx_size],
            &mut decoded[..response_size],
            config,
        )
        .unwrap();
    let (mut extra_rx, mut extra_tx, mut extra_response) = ([0; 128], [0; 128], [0; 512]);
    assert_eq!(
        r.attach_tcp_pipeline(
            &n,
            &mut s,
            &mut extra_rx,
            &mut extra_tx,
            &mut extra_response,
            config
        )
        .err(),
        Some(Failure::InvalidConfig)
    );
    let mut f = Fixture {
        n,
        r,
        s,
        p,
        interface,
        udp,
        server,
        now: 0,
        syns: 0,
        port: PortCredit::Ready(54000),
    };
    run(&mut f);
    if !f.p.closed {
        f.p.close(&mut f.r, &mut f.n, &mut f.s).unwrap();
    }
    f.r.close(&mut f.n).unwrap();
    f.s.shutdown(&mut f.n).unwrap();
}
fn config() -> PipelineConfig {
    PipelineConfig {
        idle_timeout_ms: 500,
        max_queries: 64,
    }
}
impl Fixture<'_, '_> {
    fn pump(&mut self) {
        let mut b = Budget::new(100000, 100000, 1000);
        loop {
            match self.n.take_transmit(self.interface, &mut b) {
                Ok(frame) => {
                    let bytes = frame.as_bytes();
                    if bytes[9] == 6 && bytes[33] & 0x12 == 2 {
                        self.syns += 1;
                    }
                    assert!(matches!(
                        self.n.ingest(self.interface, bytes, self.now, &mut b),
                        Ok(Receive::Udp | Receive::Tcp)
                    ));
                }
                Err(Error::WouldBlock) => break,
                Err(error) => panic!("DNS pipeline wire {error:?}"),
            }
        }
    }
    fn start(&mut self, nonce: u16, name: &str) -> (QueryId, Vec<u8>) {
        let Lookup::Pending(id) = self
            .r
            .begin(
                &mut self.n,
                Name::new(name).unwrap(),
                RecordType::A,
                nonce,
                self.now,
            )
            .unwrap()
        else {
            panic!("query must start");
        };
        self.pump();
        let mut query = [0; 512];
        let info = self.n.receive_udp(self.udp, &mut query).unwrap();
        let original = query[..info.bytes].to_vec();
        query[2..4].copy_from_slice(&0x8380u16.to_be_bytes());
        self.n
            .send_udp(self.udp, info.source, &query[..info.bytes], self.now)
            .unwrap();
        self.pump();
        self.r.poll(&mut self.n, self.now, 4).unwrap();
        (id, original)
    }
    fn step(&mut self, limit: usize) -> PipelineReport {
        self.now += 1;
        let report = self
            .r
            .poll_with_tcp_pipeline(
                &mut self.n,
                &mut self.s,
                &mut self.p,
                self.now,
                limit,
                self.port,
            )
            .unwrap();
        self.pump();
        report
    }
    fn queries(&mut self, queries: &[Vec<u8>]) {
        let expected: Vec<u8> = queries
            .iter()
            .flat_map(|q| {
                let mut x = (q.len() as u16).to_be_bytes().to_vec();
                x.extend_from_slice(q);
                x
            })
            .collect();
        let mut got = Vec::new();
        for _ in 0..2000 {
            self.step(4);
            if self.s.state(&self.n, self.server) == Ok(tcp::State::Established) {
                let mut b = [0; 3];
                match self.s.receive(&self.n, self.server, &mut b).unwrap() {
                    tcp::Read::Bytes(n) => got.extend_from_slice(&b[..n]),
                    tcp::Read::WouldBlock => {}
                    other => panic!("query EOF {other:?}"),
                }
            }
            if got.len() >= expected.len() {
                assert_eq!(got, expected, "exact framed pipelined requests");
                return;
            }
        }
        assert_eq!(got, expected, "all requests must arrive before any replies");
    }
    fn send(&mut self, bytes: &[u8], grain: usize) {
        let mut at = 0;
        for _ in 0..2000 {
            self.step(4);
            match self.s.send(
                &self.n,
                self.server,
                &bytes[at..(at + grain).min(bytes.len())],
            ) {
                Ok(n) => at += n,
                Err(tcp::Failure::WouldBlock) => {}
                other => panic!("reply write {other:?}"),
            }
            if at == bytes.len() {
                return;
            }
        }
        panic!("reply stalled");
    }
    fn ready(&mut self, ids: &[QueryId]) {
        for _ in 0..2000 {
            self.step(4);
            if ids
                .iter()
                .all(|id| matches!(self.r.progress(*id), Ok(Progress::Ready(_))))
            {
                return;
            }
        }
        assert_eq!(
            ids.iter()
                .filter(|id| matches!(self.r.progress(**id), Ok(Progress::Ready(_))))
                .count(),
            ids.len(),
            "responses must complete before deadline"
        );
    }
    fn value(&mut self, id: QueryId, last: u8) {
        let Progress::Ready(Ok(answer)) = self.r.take(id).unwrap() else {
            panic!("matched answer");
        };
        assert!(
            matches!(answer.resolution, Resolution::Addresses { addresses, .. } if addresses[0] == Some(Address::V4(Ipv4([10,9,8,last])))),
            "reply must match its original query"
        );
        assert!(answer.valid_until_ms <= self.now + 2000);
    }
}
fn response(query: &[u8], last: u8) -> Vec<u8> {
    let mut packet = query.to_vec();
    packet[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    packet[7] = 1;
    packet.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 10, 9, 8, last]);
    let mut framed = (packet.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&packet);
    framed
}
#[test]
fn four_queries_pipeline_before_any_response_and_match_reverse_split_replies() {
    fixture(config(), 16, 1024, |f| {
        let mut ids = Vec::new();
        let mut queries = Vec::new();
        for (at, name) in [
            "www.baidu.com",
            "www.youtube.com",
            "m.baidu.com",
            "music.youtube.com",
        ]
        .iter()
        .enumerate()
        {
            let (id, q) = f.start(at as u16 + 1, name);
            ids.push(id);
            queries.push(q);
        }
        f.queries(&queries);
        assert_eq!(
            f.p.in_flight(),
            4,
            "all four requests must be in flight together"
        );
        assert!(ids
            .iter()
            .all(|id| f.r.progress(*id) == Ok(Progress::Pending)));
        for at in (0..4).rev() {
            f.send(&response(&queries[at], at as u8 + 1), 1);
        }
        f.ready(&ids);
        for (at, id) in ids.iter().enumerate() {
            f.value(*id, at as u8 + 1);
        }
        assert_eq!(
            f.syns, 1,
            "one original TCP handshake for four outstanding requests"
        );
        println!("DNS_PIPELINE_REAL_OK requests=4 connections=1 reordered=true transport=in_process_core");
    });
}
#[test]
fn completed_queries_reuse_connection_without_new_port_or_storage() {
    fixture(config(), 16, 1024, |f| {
        let mut original = None;
        for round in 1..=8 {
            f.r.clear_cache();
            let (id, q) = f.start(round, "www.baidu.com");
            f.queries(core::slice::from_ref(&q));
            if let Some(old) = original {
                assert_eq!(
                    f.p.socket, old,
                    "successful query must preserve TCP identity"
                );
            } else {
                original = Some(f.p.socket);
            }
            f.port = PortCredit::Backpressured;
            f.send(&response(&q, round as u8), 7);
            f.ready(&[id]);
            f.value(id, round as u8);
        }
        assert_eq!(
            f.syns, 1,
            "persistent connection must not reconnect per query"
        );
        assert_eq!(f.p.issued, 8);
    });
}
#[test]
fn unknown_id_wrong_question_and_duplicate_reply_never_complete_sibling() {
    fixture(config(), 64, 1024, |f| {
        let (a, qa) = f.start(1, "www.baidu.com");
        let (b, qb) = f.start(2, "www.youtube.com");
        f.queries(&[qa.clone(), qb.clone()]);
        let mut unknown = response(&qa, 1);
        unknown[2..4].copy_from_slice(&999u16.to_be_bytes());
        let mut wrong = response(&qa, 1);
        wrong[15] ^= 1;
        f.send(&unknown, 7);
        f.send(&wrong, 7);
        for _ in 0..20 {
            f.step(4);
        }
        assert_eq!(
            f.r.progress(a),
            Ok(Progress::Pending),
            "wrong question cannot complete known transaction"
        );
        assert_eq!(f.r.progress(b), Ok(Progress::Pending));
        assert!(f.r.cache.iter().all(Option::is_none));
        f.send(&response(&qa, 1), 7);
        f.ready(&[a]);
        f.value(a, 1);
        f.send(&response(&qa, 99), 7);
        for _ in 0..20 {
            f.step(4);
        }
        assert_eq!(
            f.r.progress(b),
            Ok(Progress::Pending),
            "duplicate cannot consume another flight"
        );
        f.send(&response(&qb, 2), 7);
        f.ready(&[b]);
        f.value(b, 2);
    });
}
#[test]
fn cancelling_partly_written_query_aborts_connection_and_accounts_for_sibling() {
    fixture(config(), 8, 1024, |f| {
        let (a, _) = f.start(1, "www.baidu.com");
        let (b, _) = f.start(2, "www.youtube.com");
        for _ in 0..1000 {
            f.step(1);
            if f.p.writing == Some(b) && f.p.sent > 0 && f.p.sent < f.p.query_len {
                break;
            }
        }
        assert!(
            f.p.writing == Some(b) && f.p.sent > 0 && f.p.sent < f.p.query_len,
            "must exercise partially transmitted DNS frame"
        );
        assert_eq!(
            f.p.cancel(&mut f.r, &mut f.n, &mut f.s, b),
            Ok(PipelineCancel::ConnectionAborted { other_failed: 1 })
        );
        assert_eq!(f.r.progress(b), Err(Failure::StaleQuery));
        assert_eq!(
            f.r.take(a),
            Ok(Progress::Ready(Err(Failure::TransportClosed)))
        );
        assert_eq!(f.p.in_flight(), 0);
        assert!(!f.p.connected);
        assert!(f.p.query.iter().all(|b| *b == 0));
    });
}
#[test]
fn cancelling_queued_query_preserves_live_connection_and_other_request() {
    fixture(config(), 64, 1024, |f| {
        let (a, q) = f.start(1, "www.baidu.com");
        f.queries(core::slice::from_ref(&q));
        let socket = f.p.socket;
        let (b, _) = f.start(2, "www.youtube.com");
        assert_eq!(
            f.p.cancel(&mut f.r, &mut f.n, &mut f.s, b),
            Ok(PipelineCancel::BeforeWrite)
        );
        assert_eq!(f.p.socket, socket);
        assert!(f.p.connected);
        f.send(&response(&q, 1), 7);
        f.ready(&[a]);
        f.value(a, 1);
        assert_eq!(f.syns, 1);
    });
}
#[test]
fn expired_flight_keeps_timeout_and_fails_only_other_inflight_queries() {
    fixture(config(), 64, 1024, |f| {
        f.r.config.timeout_ms = 300;
        let (a, qa) = f.start(1, "www.baidu.com");
        f.queries(&[qa]);
        f.now = 100;
        let (b, qb) = f.start(2, "www.youtube.com");
        f.queries(&[qb]);
        f.now = 298;
        let (c, _) = f.start(3, "music.youtube.com");
        f.now = 300;
        let report = f.step(0);
        assert_eq!(
            report.connection,
            PipelineConnection::Retired(PipelineRetirement::Failed(Failure::Timeout))
        );
        assert_eq!(
            report.failed, 1,
            "only nonexpired on-wire sibling receives connection failure"
        );
        assert_eq!(f.r.take(a), Ok(Progress::Ready(Err(Failure::Timeout))));
        assert_eq!(
            f.r.take(b),
            Ok(Progress::Ready(Err(Failure::TransportClosed)))
        );
        assert_eq!(
            f.r.progress(c),
            Ok(Progress::Pending),
            "queued query keeps its own original deadline"
        );
        assert_eq!(f.r.pending[c.slot].unwrap().deadline, 598);
    });
}
#[test]
fn query_budget_retires_then_reconnects_original_buffers_with_fresh_identity() {
    fixture(
        PipelineConfig {
            max_queries: 1,
            ..config()
        },
        64,
        1024,
        |f| {
            let (a, q) = f.start(1, "www.baidu.com");
            f.queries(core::slice::from_ref(&q));
            let old = f.p.socket;
            f.send(&response(&q, 1), 7);
            f.ready(&[a]);
            f.value(a, 1);
            assert_eq!(
                f.step(4).connection,
                PipelineConnection::Retired(PipelineRetirement::QueryLimit)
            );
            f.s.retire(&mut f.n, f.server, tcp::Remove::AbortUnconfirmed)
                .unwrap();
            f.server = f.s.relisten(&f.n, f.server).unwrap();
            f.port = PortCredit::Ready(54001);
            let (b, q) = f.start(2, "www.youtube.com");
            f.queries(core::slice::from_ref(&q));
            assert_ne!(f.p.socket, old);
            assert_eq!(f.s.state(&f.n, old), Err(tcp::Failure::StaleSocket));
            f.send(&response(&q, 2), 7);
            f.ready(&[b]);
            f.value(b, 2);
            assert_eq!(f.syns, 2);
        },
    );
}
#[test]
fn idle_deadline_retires_connection_and_clears_partial_unsolicited_frame() {
    fixture(
        PipelineConfig {
            idle_timeout_ms: 30,
            ..config()
        },
        64,
        1024,
        |f| {
            let (a, q) = f.start(1, "www.baidu.com");
            f.queries(core::slice::from_ref(&q));
            let mut framed = response(&q, 1);
            framed.push(0);
            f.send(&framed, 1024);
            f.ready(&[a]);
            f.value(a, 1);
            for _ in 0..5 {
                f.step(4);
            }
            assert_eq!(f.p.prefix_len, 1);
            f.now = f.p.last_used + 30;
            assert_eq!(
                f.step(0).connection,
                PipelineConnection::Retired(PipelineRetirement::Idle)
            );
            assert_eq!(f.p.prefix_len, 0);
            assert!(!f.p.connected);
        },
    );
}
#[test]
fn bad_frame_lengths_and_early_eof_fail_all_flights_without_cache() {
    for (bytes, error) in [
        (vec![0, 11], Failure::Malformed),
        (vec![4, 1], Failure::Capacity),
        (vec![0], Failure::UnexpectedEof),
    ] {
        fixture(config(), 64, 1024, |f| {
            let (a, qa) = f.start(1, "www.baidu.com");
            let (b, qb) = f.start(2, "www.youtube.com");
            f.queries(&[qa, qb]);
            f.send(&bytes, 1);
            if bytes.len() == 1 {
                f.s.close_write(&f.n, f.server).unwrap();
            }
            f.ready(&[a, b]);
            for id in [a, b] {
                assert_eq!(f.r.take(id), Ok(Progress::Ready(Err(error))));
            }
            assert!(f.r.cache.iter().all(Option::is_none));
            assert_eq!(f.p.in_flight(), 0);
        });
    }
}
#[test]
fn peer_fin_drains_complete_response_before_retirement() {
    fixture(config(), 64, 1024, |f| {
        let (id, q) = f.start(1, "www.baidu.com");
        f.queries(core::slice::from_ref(&q));
        f.send(&response(&q, 1), 1024);
        f.s.close_write(&f.n, f.server).unwrap();
        f.ready(&[id]);
        f.value(id, 1);
        for _ in 0..20 {
            if matches!(
                f.step(4).connection,
                PipelineConnection::Retired(PipelineRetirement::PeerClosed)
            ) {
                break;
            }
        }
        assert!(
            !f.p.connected,
            "peer FIN must retire only after buffered DNS data is consumed"
        );
    });
}
#[test]
fn zero_work_port_wait_and_clock_reversal_cannot_extend_absolute_deadline() {
    fixture(config(), 64, 1024, |f| {
        let (id, _) = f.start(1, "www.baidu.com");
        assert_eq!(f.step(0).connection, PipelineConnection::WaitingPort);
        assert_eq!(f.syns, 0);
        f.port = PortCredit::Backpressured;
        assert_eq!(f.step(4).connection, PipelineConnection::WaitingPort);
        assert_eq!(f.syns, 0);
        assert_eq!(
            f.r.poll_with_tcp_pipeline(
                &mut f.n,
                &mut f.s,
                &mut f.p,
                1,
                4,
                PortCredit::Ready(54000)
            ),
            Err(Failure::ClockReversed)
        );
        f.now = 5000;
        f.step(0);
        assert_eq!(f.r.take(id), Ok(Progress::Ready(Err(Failure::Timeout))));
        assert_eq!(f.syns, 0);
    });
}
#[test]
fn foreign_network_and_revocation_teardown_do_not_consume_wrong_ownership() {
    fixture(config(), 64, 1024, |f| {
        let (id, q) = f.start(1, "www.baidu.com");
        f.queries(&[q]);
        let socket = f.p.socket;
        let mut foreign = Network::new().unwrap();
        assert_eq!(
            f.p.close(&mut f.r, &mut foreign, &mut f.s),
            Err(Failure::Transport(tcp::Failure::StaleSocket))
        );
        assert!(f.r.tcp_attached);
        assert_eq!(f.p.socket, socket);
        assert_eq!(f.r.close(&mut f.n), Err(Failure::TcpChannelRequired));
        f.n.remove_interface(f.interface).unwrap();
        assert_eq!(
            f.p.close(&mut f.r, &mut f.n, &mut f.s),
            Ok(Retirement::AlreadyRemoved)
        );
        assert_eq!(
            f.r.take(id),
            Ok(Progress::Ready(Err(Failure::TransportClosed)))
        );
        assert_eq!(
            f.p.close(&mut f.r, &mut f.n, &mut f.s),
            Err(Failure::TransportClosed)
        );
    });
}

#[test]
fn invalid_configuration_and_exclusive_attachment_do_not_consume_reserved_slot() {
    for (idle, maximum, capacity) in [(0, 1, 512), (1, 0, 512), (1, 65537, 512), (1, 1, 11)] {
        let mut n = Network::new().unwrap();
        let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
        let mut r = Resolver::open(
            &mut n,
            i,
            Config {
                server: Endpoint {
                    address: Ipv4::LOOPBACK,
                    port: 53,
                },
                source_port: 53000,
                timeout_ms: 5000,
                retry_ms: 100,
                attempts: 3,
                max_ttl_seconds: 2,
            },
        )
        .unwrap();
        let mut storage = [tcp::SocketStorage::EMPTY];
        let mut s = tcp::Service::open(&mut n, i, &mut storage, 0, 1234, 10000).unwrap();
        let (mut rx, mut tx, mut response) = ([0; 128], [0; 128], [0; 512]);
        assert_eq!(
            r.attach_tcp_pipeline(
                &n,
                &mut s,
                &mut rx,
                &mut tx,
                &mut response[..capacity],
                PipelineConfig {
                    idle_timeout_ms: idle,
                    max_queries: maximum
                }
            )
            .err(),
            Some(Failure::InvalidConfig)
        );
        assert!(!r.tcp_attached);
        assert_eq!(r.tcp_epoch, 0);
        s.shutdown(&mut n).unwrap();
        r.close(&mut n).unwrap();
    }
    fixture(config(), 64, 1024, |f| {
        let epoch = f.r.tcp_epoch;
        assert!(f.r.tcp_attached);
        // The exclusive owner/epoch is also checked before every operation.
        f.p.epoch += 1;
        assert_eq!(
            f.r.poll_with_tcp_pipeline(
                &mut f.n,
                &mut f.s,
                &mut f.p,
                0,
                4,
                PortCredit::Ready(54000)
            ),
            Err(Failure::StaleQuery)
        );
        f.p.epoch = epoch;
        let (id, q) = f.start(1, "www.baidu.com");
        f.queries(core::slice::from_ref(&q));
        f.send(&response(&q, 1), 7);
        f.ready(&[id]);
        f.value(id, 1);
        assert_eq!(
            f.p.cancel(&mut f.r, &mut f.n, &mut f.s, id),
            Err(Failure::StaleQuery)
        );
    });
}

#[test]
fn cancelling_expired_query_reports_every_collateral_failure() {
    fixture(config(), 64, 1024, |f| {
        f.r.config.timeout_ms = 300;
        let (a, qa) = f.start(1, "www.baidu.com");
        f.queries(&[qa]);
        f.now = 100;
        let (b, qb) = f.start(2, "www.youtube.com");
        f.queries(&[qb]);
        f.now = 300;
        f.r.poll(&mut f.n, f.now, 0).unwrap();
        assert_eq!(f.r.progress(a), Ok(Progress::Ready(Err(Failure::Timeout))));
        assert_eq!(
            f.p.cancel(&mut f.r, &mut f.n, &mut f.s, a),
            Ok(PipelineCancel::ConnectionAborted { other_failed: 1 })
        );
        assert_eq!(f.r.progress(a), Err(Failure::StaleQuery));
        assert_eq!(
            f.r.take(b),
            Ok(Progress::Ready(Err(Failure::TransportClosed)))
        );
    });
}
