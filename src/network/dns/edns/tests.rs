use super::*;
use crate::network::dns::{Answer, Config, Lookup, PortCredit, Progress, TcpChannel, TcpPipeline};
use crate::network::{tcp, Budget, Endpoint, Error, InterfaceConfig, Ipv4, Receive};
use core::matches;
extern crate std;
use self::std::{println, vec, vec::Vec};

fn config() -> Config {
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
    }
}
fn edns(fallback: EdnsFallback) -> EdnsConfig {
    EdnsConfig::new(1232, true, fallback).unwrap()
}
fn wanted() -> Name {
    Name::new("www.baidu.com").unwrap()
}
fn legacy_query() -> Vec<u8> {
    let mut b = [0; 512];
    let n = wire::query(7, wanted(), RecordType::A, &mut b);
    b[..n].to_vec()
}
fn opt(payload: u16, ext: u8, version: u8, flags: u16, data: &[u8]) -> Vec<u8> {
    let mut b = vec![0, 0, 41];
    b.extend_from_slice(&payload.to_be_bytes());
    b.extend_from_slice(&[ext, version]);
    b.extend_from_slice(&flags.to_be_bytes());
    b.extend_from_slice(&(data.len() as u16).to_be_bytes());
    b.extend_from_slice(data);
    b
}
fn answer(extra: &[Vec<u8>]) -> Vec<u8> {
    let mut b = legacy_query();
    b[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    b[7] = 1;
    b[10..12].copy_from_slice(&(extra.len() as u16).to_be_bytes());
    b.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 9, 8, 7]);
    for x in extra {
        b.extend_from_slice(x);
    }
    b
}
fn decode(b: &[u8], e: EdnsConfig, tcp: bool) -> Result<((Resolution, u32), EdnsStatus), Failure> {
    wire::edns_response(b, 7, wanted(), RecordType::A, e, tcp)
}
fn pump(n: &mut Network, i: InterfaceId, now: u64) {
    let mut budget = Budget::new(100000, 100000, 1000);
    loop {
        match n.take_transmit(i, &mut budget) {
            Ok(frame) => assert!(matches!(
                n.ingest(i, frame.as_bytes(), now, &mut budget),
                Ok(Receive::Udp | Receive::Tcp)
            )),
            Err(Error::WouldBlock) => break,
            Err(error) => panic!("EDNS wire {error:?}"),
        }
    }
}
fn udp_exchange(bytes: &[u8], config_edns: EdnsConfig) -> Progress {
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let server = n.bind_udp(i, 53).unwrap();
    let mut r = Resolver::open_with_edns(&mut n, i, config(), config_edns).unwrap();
    let Lookup::Pending(id) = r.begin(&mut n, wanted(), RecordType::A, 7, 0).unwrap() else {
        panic!("new UDP query")
    };
    pump(&mut n, i, 0);
    let mut q = [0; 512];
    let info = n.receive_udp(server, &mut q).unwrap();
    assert_eq!(q[11], 1);
    n.send_udp(server, info.source, bytes, 1).unwrap();
    pump(&mut n, i, 1);
    assert_eq!(r.poll(&mut n, 1, 4).unwrap().received, 1);
    let result = r.take(id).unwrap();
    if !matches!(result, Progress::Ready(Ok(_))) {
        assert!(r.cache.iter().all(Option::is_none));
    }
    r.close(&mut n).unwrap();
    n.close_udp(server).unwrap();
    result
}
#[test]
fn query_opt_bytes_are_exact_and_legacy_advertises_nothing() {
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let mut r =
        Resolver::open_with_edns(&mut n, i, config(), edns(EdnsFallback::AcceptLegacy)).unwrap();
    let mut b = [0; 512];
    let size = r.encode_query(7, wanted(), RecordType::A, &mut b);
    let mut expected = legacy_query();
    expected[11] = 1;
    expected.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
    assert_eq!(&b[..size], expected);
    r.close(&mut n).unwrap();
    let mut r = Resolver::open(&mut n, i, config()).unwrap();
    let size = r.encode_query(7, wanted(), RecordType::A, &mut b);
    assert_eq!(&b[..size], legacy_query());
    r.close(&mut n).unwrap();
}
#[test]
fn configured_udp_capacity_never_relaxes_legacy_or_tcp_limits() {
    let mut data = vec![0, 12, 2, 88];
    data.extend_from_slice(&[0; 600]);
    let b = answer(&[opt(4096, 0, 0, 0, &data)]);
    assert!(b.len() > 512);
    assert!(decode(&b, edns(EdnsFallback::AcceptLegacy), false).is_ok());
    assert!(matches!(
        udp_exchange(&b, edns(EdnsFallback::AcceptLegacy)),
        Progress::Ready(Ok(_))
    ));
    assert_eq!(
        wire::response(&b, 7, wanted(), RecordType::A),
        Err(Failure::Malformed)
    );
    let small = EdnsConfig::new(512, false, EdnsFallback::AcceptLegacy).unwrap();
    assert_eq!(decode(&b, small, false), Err(Failure::Malformed));
    assert!(decode(&b, small, true).is_ok());
}
#[test]
fn duplicate_misplaced_compressed_and_unsolicited_opt_are_rejected() {
    let o = opt(1232, 0, 0, 0, &[]);
    let c = edns(EdnsFallback::AcceptLegacy);
    assert_eq!(
        decode(&answer(&[o.clone(), o.clone()]), c, false),
        Err(Failure::Malformed)
    );
    let mut misplaced = answer(core::slice::from_ref(&o));
    misplaced[7] = 2;
    misplaced[11] = 0;
    assert_eq!(decode(&misplaced, c, false), Err(Failure::Malformed));
    let mut compressed = vec![0xc0, 12];
    compressed.extend_from_slice(&o[1..]);
    assert_eq!(
        decode(&answer(&[compressed]), c, false),
        Err(Failure::Malformed)
    );
    assert_eq!(
        wire::response(&answer(&[o]), 7, wanted(), RecordType::A),
        Err(Failure::Malformed)
    );
}
#[test]
fn option_lengths_boundaries_unknown_options_and_work_limit_are_checked() {
    let c = edns(EdnsFallback::AcceptLegacy);
    for bad in [
        vec![0],
        vec![0, 1, 0],
        vec![0, 1, 0, 1],
        vec![0, 1, 0, 2, 3],
    ] {
        assert_eq!(
            decode(&answer(&[opt(1232, 0, 0, 0, &bad)]), c, false),
            Err(Failure::Malformed)
        );
    }
    assert!(decode(
        &answer(&[opt(1232, 0, 0, 0, &[0xfd, 0xe8, 0, 3, 1, 2, 3])]),
        c,
        false
    )
    .is_ok());
    let mut options = Vec::new();
    for _ in 0..33 {
        options.extend_from_slice(&[0xfd, 0xe8, 0, 0]);
    }
    assert_eq!(
        decode(&answer(&[opt(1232, 0, 0, 0, &options)]), c, false),
        Err(Failure::Capacity)
    );
}
#[test]
fn extended_rcodes_cannot_be_truncated_into_success_or_nxdomain() {
    let c = edns(EdnsFallback::AcceptLegacy);
    assert_eq!(
        udp_exchange(&answer(&[opt(1232, 1, 0, 0, &[])]), c),
        Progress::Ready(Err(Failure::ExtendedServer(16)))
    );
    assert_eq!(
        decode(&answer(&[opt(1232, 1, 0, 0, &[])]), c, false),
        Err(Failure::ExtendedServer(16))
    );
    let mut b = answer(&[opt(1232, 255, 0, 0, &[])]);
    b[3] = 0x8f;
    assert_eq!(decode(&b, c, false), Err(Failure::ExtendedServer(4095)));
}
#[test]
fn legacy_downgrade_is_typed_and_cannot_accept_oversized_udp() {
    let b = answer(&[]);
    assert_eq!(
        udp_exchange(&b, edns(EdnsFallback::RequireEdns)),
        Progress::Ready(Err(Failure::EdnsRequired))
    );
    assert_eq!(
        decode(&b, edns(EdnsFallback::AcceptLegacy), false)
            .unwrap()
            .1,
        EdnsStatus::LegacyResponse
    );
    assert_eq!(
        decode(&b, edns(EdnsFallback::RequireEdns), false),
        Err(Failure::EdnsRequired)
    );
    let mut txt = vec![0, 0, 16, 0, 1, 0, 0, 0, 0, 2, 88];
    txt.extend_from_slice(&[0; 600]);
    assert_eq!(
        decode(&answer(&[txt]), edns(EdnsFallback::AcceptLegacy), false),
        Err(Failure::Capacity)
    );
}
#[test]
fn opt_metadata_is_not_ttl_authentication_or_cached_server_configuration() {
    let b = answer(&[opt(1, 0, 255, 0xffff, &[])]);
    let (answer, status) = decode(&b, edns(EdnsFallback::AcceptLegacy), false).unwrap();
    assert_eq!(answer.1, 60);
    assert_eq!(
        status,
        EdnsStatus::Negotiated(EdnsMetadata {
            udp_payload_size: 512,
            version: 255,
            dnssec_records: true
        })
    );
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let server = n.bind_udp(i, 53).unwrap();
    let mut r =
        Resolver::open_with_edns(&mut n, i, config(), edns(EdnsFallback::AcceptLegacy)).unwrap();
    let Lookup::Pending(id) = r.begin(&mut n, wanted(), RecordType::A, 7, 0).unwrap() else {
        panic!("new query")
    };
    assert_eq!(r.edns_status(id), Ok(EdnsStatus::AwaitingResponse));
    pump(&mut n, i, 0);
    let mut q = [0; 512];
    let info = n.receive_udp(server, &mut q).unwrap();
    n.send_udp(server, info.source, &b, 1).unwrap();
    pump(&mut n, i, 1);
    r.poll(&mut n, 1, 4).unwrap();
    assert_eq!(r.edns_status(id), Ok(status));
    let Progress::Ready(Ok(Answer { valid_until_ms, .. })) = r.take(id).unwrap() else {
        panic!("answer")
    };
    assert_eq!(valid_until_ms, 2001);
    assert!(matches!(
        r.begin(&mut n, wanted(), RecordType::A, 8, 2),
        Ok(Lookup::Cached(_))
    ));
    assert_eq!(r.edns_status(id), Err(Failure::StaleQuery));
    r.clear_cache();
    let mut q = [0; 512];
    let length = r.encode_query(8, wanted(), RecordType::A, &mut q);
    assert_eq!(&q[length - 8..length - 6], &1232u16.to_be_bytes());
    r.close(&mut n).unwrap();
    n.close_udp(server).unwrap();
}
#[test]
fn malformed_opt_preserves_pending_metadata_and_empty_cache() {
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let server = n.bind_udp(i, 53).unwrap();
    let mut r =
        Resolver::open_with_edns(&mut n, i, config(), edns(EdnsFallback::AcceptLegacy)).unwrap();
    let Lookup::Pending(id) = r.begin(&mut n, wanted(), RecordType::A, 7, 0).unwrap() else {
        panic!("query")
    };
    pump(&mut n, i, 0);
    let mut q = [0; 512];
    let info = n.receive_udp(server, &mut q).unwrap();
    let bad = answer(&[opt(1232, 0, 0, 0, &[0, 1, 0, 3, 9])]);
    n.send_udp(server, info.source, &bad, 1).unwrap();
    pump(&mut n, i, 1);
    assert_eq!(r.poll(&mut n, 1, 4).unwrap().ignored, 1);
    assert_eq!(r.progress(id), Ok(Progress::Pending));
    assert_eq!(r.edns_status(id), Ok(EdnsStatus::AwaitingResponse));
    assert!(r.cache.iter().all(Option::is_none));
    r.cancel(&mut n, id).unwrap();
    r.close(&mut n).unwrap();
    n.close_udp(server).unwrap();
}
#[test]
fn retries_preserve_opt_identity_and_original_deadline() {
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let server = n.bind_udp(i, 53).unwrap();
    let mut r =
        Resolver::open_with_edns(&mut n, i, config(), edns(EdnsFallback::AcceptLegacy)).unwrap();
    let Lookup::Pending(id) = r.begin(&mut n, wanted(), RecordType::A, 7, 0).unwrap() else {
        panic!("query")
    };
    pump(&mut n, i, 0);
    let mut a = [0; 512];
    let first = n.receive_udp(server, &mut a).unwrap();
    r.poll(&mut n, 100, 4).unwrap();
    pump(&mut n, i, 100);
    let mut b = [0; 512];
    let second = n.receive_udp(server, &mut b).unwrap();
    assert_eq!(&a[..first.bytes], &b[..second.bytes]);
    assert_eq!(r.pending[id.slot].unwrap().deadline, 5000);
    r.poll(&mut n, 5000, 0).unwrap();
    assert_eq!(r.take(id), Ok(Progress::Ready(Err(Failure::Timeout))));
    r.close(&mut n).unwrap();
    n.close_udp(server).unwrap();
}
enum Channel<'a> {
    Single(TcpChannel<'a>),
    Pipeline(TcpPipeline<'a>),
}
fn tcp_exchange(pipeline: bool) {
    let mut n = Network::new().unwrap();
    let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
    let udp = n.bind_udp(i, 53).unwrap();
    let mut r =
        Resolver::open_with_edns(&mut n, i, config(), edns(EdnsFallback::RequireEdns)).unwrap();
    let mut storage = [tcp::SocketStorage::EMPTY, tcp::SocketStorage::EMPTY];
    let (mut rx, mut tx, mut sr, mut st, mut response) =
        ([0; 128], [0; 16], [0; 2048], [0; 2048], [0; 2048]);
    let mut s = tcp::Service::open(&mut n, i, &mut storage, 0, 1234, 10000).unwrap();
    let server = s.listen(&n, 53, &mut sr, &mut st).unwrap();
    let mut channel = if pipeline {
        Channel::Pipeline(
            r.attach_tcp_pipeline(
                &n,
                &mut s,
                &mut rx,
                &mut tx,
                &mut response,
                super::super::PipelineConfig {
                    idle_timeout_ms: 500,
                    max_queries: 64,
                },
            )
            .unwrap(),
        )
    } else {
        Channel::Single(
            r.attach_tcp(&n, &mut s, &mut rx, &mut tx, &mut response)
                .unwrap(),
        )
    };
    let Lookup::Pending(id) = r.begin(&mut n, wanted(), RecordType::A, 7, 0).unwrap() else {
        panic!("query")
    };
    pump(&mut n, i, 0);
    let mut q = [0; 512];
    let info = n.receive_udp(udp, &mut q).unwrap();
    let mut expected = (info.bytes as u16).to_be_bytes().to_vec();
    expected.extend_from_slice(&q[..info.bytes]);
    q[2..4].copy_from_slice(&0x8380u16.to_be_bytes());
    n.send_udp(udp, info.source, &q[..info.bytes], 0).unwrap();
    pump(&mut n, i, 0);
    let mut options = vec![0, 12, 2, 88];
    options.extend_from_slice(&[0; 600]);
    let b = answer(&[opt(4096, 0, 0, 0x8000, &options)]);
    let mut framed = (b.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&b);
    let mut sent = 0;
    let mut got = Vec::new();
    let mut completed = false;
    for now in 1..2000 {
        match &mut channel {
            Channel::Single(c) => {
                r.poll_with_tcp(&mut n, &mut s, c, now, 4, PortCredit::Ready(54000))
                    .unwrap();
            }
            Channel::Pipeline(c) => {
                r.poll_with_tcp_pipeline(&mut n, &mut s, c, now, 4, PortCredit::Ready(54000))
                    .unwrap();
            }
        }
        pump(&mut n, i, now);
        if s.state(&n, server) == Ok(tcp::State::Established) {
            let mut bytes = [0; 3];
            if let tcp::Read::Bytes(n) = s.receive(&n, server, &mut bytes).unwrap() {
                got.extend_from_slice(&bytes[..n]);
            }
            if got.len() >= expected.len() {
                assert_eq!(got, expected);
                if sent < framed.len() {
                    match s.send(&n, server, &framed[sent..(sent + 7).min(framed.len())]) {
                        Ok(count) => sent += count,
                        Err(tcp::Failure::WouldBlock) => {}
                        other => panic!("reply {other:?}"),
                    }
                }
            }
        }
        if matches!(r.progress(id), Ok(Progress::Ready(Ok(_)))) {
            completed = true;
            break;
        }
    }
    assert!(completed);
    assert_eq!(sent, framed.len());
    assert_eq!(
        r.edns_status(id),
        Ok(EdnsStatus::Negotiated(EdnsMetadata {
            udp_payload_size: 4096,
            version: 0,
            dnssec_records: true
        }))
    );
    assert!(matches!(r.take(id), Ok(Progress::Ready(Ok(_)))));
    match &mut channel {
        Channel::Single(c) => {
            c.close(&mut r, &mut n, &mut s).unwrap();
        }
        Channel::Pipeline(c) => {
            c.close(&mut r, &mut n, &mut s).unwrap();
        }
    }
    r.close(&mut n).unwrap();
    s.shutdown(&mut n).unwrap();
    n.close_udp(udp).unwrap();
}
#[test]
fn tcp_fallback_preserves_opt_for_single_and_persistent_core() {
    tcp_exchange(false);
    tcp_exchange(true);
    println!("DNS_EDNS_CORE_OK transports=udp,tcp_single,tcp_pipeline host_sockets=0");
}
#[test]
fn invalid_payload_sizes_fail_before_any_network_reservation() {
    for size in [0, 1, 511, UDP_BYTES as u16 + 1, u16::MAX] {
        assert_eq!(
            EdnsConfig::new(size, false, EdnsFallback::AcceptLegacy),
            Err(Failure::InvalidConfig)
        );
    }
    assert!(EdnsConfig::new(512, false, EdnsFallback::RequireEdns).is_ok());
    assert!(EdnsConfig::new(UDP_BYTES as u16, false, EdnsFallback::RequireEdns).is_ok());
}
#[test]
fn hostile_edns_sweep_is_bounded_without_panics() {
    let mut state = 123456789u32;
    let mut data = [0; 1400];
    let e = edns(EdnsFallback::AcceptLegacy);
    for round in 0..4096 {
        let size = round % 1401;
        for byte in &mut data[..size] {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            *byte = (state >> 24) as u8;
        }
        let b = answer(&[opt(1232, 0, 0, 0, &data[..size])]);
        let _ = decode(&b, e, false);
    }
}
