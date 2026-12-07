//! Bounded TCP uses the real DHCP publication and IPv4 retirement path.
use super::*;
use crate::network::dhcp::{Config, Progress, Status};
use crate::network::{InterfaceConfig, Mac};
use crate::network_runtime::sockets::{DnsSnapshot, DnsValidation};
use crate::user_runtime::{Boot, TcpBoundedError, TcpBoundedOpen, TcpPorts};
use core::{assert, assert_eq, assert_ne, matches, panic};
use std::{boxed::Box, vec, vec::Vec};
const MAC: Mac = Mac([2, 0, 0, 0, 0, 42]);
const XID: u32 = 0x0102_0304;
fn reply(message: u8, xid: u32, dns: u8) -> Vec<u8> {
    // Independent Ethernet/IPv4/UDP fixture; real production parsing is used.
    let mut payload = vec![0; 240];
    payload[..4].copy_from_slice(&[2, 1, 6, 0]);
    payload[4..8].copy_from_slice(&xid.to_be_bytes());
    if message != 6 {
        payload[16..20].copy_from_slice(&[10, 0, 0, 42]);
    }
    payload[28..34].copy_from_slice(&MAC.0);
    payload[236..240].copy_from_slice(&[99, 130, 83, 99]);
    for (code, value) in [
        (53, &[message][..]),
        (54, &[10, 0, 0, 1][..]),
        (1, &[255, 255, 255, 0][..]),
        (3, &[10, 0, 0, 1][..]),
        (6, &[10, 0, 0, dns, 10, 0, 0, 54][..]),
        (51, &40u32.to_be_bytes()[..]),
        (58, &20u32.to_be_bytes()[..]),
        (59, &35u32.to_be_bytes()[..]),
    ] {
        if code == 6 && dns == 0 {
            continue;
        }
        payload.extend_from_slice(&[code, value.len() as u8]);
        payload.extend_from_slice(value);
    }
    payload.push(255);
    payload.resize(300, 0);
    let len = 20 + 8 + payload.len();
    let mut frame = vec![0; 14 + len];
    frame[..6].fill(255);
    frame[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip = &mut frame[14..34];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&[10, 0, 0, 1]);
    ip[16..20].fill(255);
    let mut sum = 0u32;
    for pair in ip.chunks_exact(2) {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 65535) + (sum >> 16);
    }
    ip[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    frame[34..36].copy_from_slice(&67u16.to_be_bytes());
    frame[36..38].copy_from_slice(&68u16.to_be_bytes());
    frame[38..40].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    frame[42..].copy_from_slice(&payload);
    frame
}
fn credit() -> Budget {
    Budget::new(1_000_000, 1_000_000, 1000)
}

fn transmit(service: &mut Service<'_>, runtime: &mut TestRuntime, boot: Boot, id: InterfaceId) {
    let owner = runtime.io_owner(boot.pid).unwrap();
    let before = runtime.io_totals();
    let mut length = 0;
    assert!(matches!(
        service
            .transmit(runtime, owner, id, &mut credit(), |bytes| {
                length = bytes.len() as u64;
                TransmitStatus::<()>::Accepted
            })
            .unwrap(),
        Transmit::Accepted { .. }
    ));
    let after = runtime.io_totals();
    assert!(length > 0);
    assert_eq!((after.0 - before.0, after.1 - before.1), (length, length));
}
fn ingest(
    service: &mut Service<'_>,
    runtime: &mut TestRuntime,
    boot: Boot,
    id: InterfaceId,
    now: u64,
    message: (u8, u32, u8),
) {
    let (message, xid, dns) = message;
    service.advance(now).unwrap();
    let owner = runtime.io_owner(boot.pid).unwrap();
    let frame = reply(message, xid, dns);
    let before = runtime.io_totals();
    assert!(matches!(
        service
            .ingest(runtime, owner, id, &frame, &mut credit())
            .unwrap(),
        Ingest::Processed {
            result: Ok(crate::network::Receive::Dhcp(_)),
            ..
        }
    ));
    let after = runtime.io_totals();
    assert_eq!(
        (after.0 - before.0, after.1 - before.1),
        (frame.len() as u64, frame.len() as u64)
    );
}

fn acquire(
    service: &mut Service<'_>,
    r: &mut TestRuntime,
    boot: Boot,
    id: InterfaceId,
    start: u64,
    xid: u32,
) {
    let start = match service.dhcp_status(id).unwrap() {
        Status::Disabled => {
            service.start_dhcp(id, Config::bounded(xid), start).unwrap();
            start
        }
        Status::Active(state) => state.next_at.max(start),
    };
    service.poll_dhcp(id, start).unwrap();
    transmit(service, r, boot, id);
    let Status::Active(state) = service.dhcp_status(id).unwrap() else {
        panic!("restarted DHCP on the original client");
    };
    for (message, now) in [(2, start + 1), (5, start + 2)] {
        ingest(
            service,
            r,
            boot,
            id,
            now,
            (message, state.transaction_id, 53),
        );
        service.poll_dhcp(id, now).unwrap();
        transmit(service, r, boot, id);
    }
    service.poll_dhcp(id, start + 3).unwrap();
    let applied = service.poll_dhcp(id, start + 1003);
    assert!(
        matches!(applied, Ok(Progress::Bound(_))),
        "retired original pool permits DHCP reapplication: {applied:?}"
    );
}
fn request() -> TcpBoundedOpen {
    TcpBoundedOpen {
        ports: TcpPorts::new(54000, 54001).unwrap(),
        peer: SocketAddress {
            ipv4: [10, 0, 0, 1],
            port: 80,
        },
        read: true,
        write: true,
    }
}
fn exercise(expiry: bool) {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let mut storage = [SocketStorage::EMPTY; 3];
            let (mut rx, mut tx) = ([[0; 128]; 3], [[0; 128]; 3]);
            let mut buffers = core::array::from_fn::<_, 3, _>(|_| None);
            for (entry, (rx, tx)) in buffers.iter_mut().zip(rx.iter_mut().zip(tx.iter_mut())) {
                *entry = Some(Buffers::new(rx, tx).unwrap());
            }
            let mut n = Network::new().unwrap();
            let id = n
                .add_interface(InterfaceConfig::ethernet_unconfigured(MAC, 1500).unwrap())
                .unwrap();
            let pool = Pool::deferred(&n, id, &mut storage, &mut buffers, 0, 42, 600_000).unwrap();
            let mut s = Box::new(Service::new(n).unwrap());
            s.attach_tcp_pool(id, pool).unwrap();
            let mut r = runtime(1_000_000);
            let boot = spawn(&mut r, 1_000_000);
            acquire(&mut s, &mut r, boot, id, 0, XID);
            s.resume_tcp_pool(id).unwrap();
            let DnsSnapshot::Ready { publication, .. } = s.dns_snapshot(id) else {
                panic!("real DHCP publication");
            };
            s.authorize(
                &mut r,
                boot.pid,
                Policy::tcp(
                    id,
                    [54000, 54001],
                    Ipv4([10, 0, 0, 1]),
                    32,
                    [80, 80],
                    [true; 2],
                )
                .unwrap(),
            )
            .unwrap();
            let old = s.open_tcp_bounded(boot.pid, request()).unwrap();
            s.retain(old).unwrap();
            let after = if expiry {
                s.advance(publication.lease().expires_at).unwrap();
                publication.lease().expires_at
            } else {
                s.stop_dhcp(id, 1004).unwrap();
                1004
            };
            assert!(s.preflight_tcp_bounded(boot.pid, request()).is_err());
            for work in [0, 0, 3] {
                s.poll_tcp(work).unwrap();
                assert_eq!(s.send(old, b"retired"), Err(Errno::BadHandle));
                assert_eq!(s.stats().references, 2);
            }
            assert_ne!(s.validate_dns(publication), DnsValidation::Current);
            acquire(&mut s, &mut r, boot, id, after + 10, XID + 10);
            s.poll_tcp(0).unwrap();
            assert_eq!(
                s.send(old, b"same-address-cannot-revive"),
                Err(Errno::BadHandle)
            );
            let narrow = TcpBoundedOpen {
                ports: TcpPorts::new(54000, 54000).unwrap(),
                ..request()
            };
            assert_eq!(
                s.open_tcp_bounded(boot.pid, narrow),
                Err(TcpBoundedError::Exhausted)
            );
            let fresh = s.open_tcp_bounded(boot.pid, request()).unwrap();
            assert_ne!(old, fresh);
            assert_eq!(s.retire(old), Ok(Retirement::Retained { references: 1 }));
            assert_eq!(s.retire(old), Ok(Retirement::Closed));
            assert_eq!(s.retire(fresh), Ok(Retirement::Closed));
            assert_eq!(
                s.open_tcp_bounded(boot.pid, request()),
                Err(TcpBoundedError::Exhausted)
            );
            assert_eq!((s.stats().sockets, s.stats().references), (0, 0));
        })
        .unwrap()
        .join()
        .unwrap();
}
#[test]
fn bounded_tcp_dhcp_stop_same_address_recovery_keeps_retirement_references_and_port_history() {
    exercise(false);
}
#[test]
fn bounded_tcp_dhcp_expiry_same_address_recovery_keeps_retirement_references_and_port_history() {
    exercise(true);
}
