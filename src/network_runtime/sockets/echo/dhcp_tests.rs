//! Compose real DHCP parsing and Echo ownership at explicit deterministic times.
use super::*;
use crate::user_runtime::{EchoOpen, SocketAddress};

fn acquire(
    s: &mut Service<'_>,
    r: &mut TestRuntime,
    boot: Boot,
    i: InterfaceId,
    now: u64,
    dns: u8,
) {
    s.start_dhcp(i, Config::bounded(XID), now).unwrap();
    s.poll_dhcp(i, now).unwrap();
    transmit(s, r, boot, i);
    ingest(s, r, boot, i, now + 1, (2, XID, dns));
    s.poll_dhcp(i, now + 1).unwrap();
    transmit(s, r, boot, i);
    ingest(s, r, boot, i, now + 2, (5, XID, dns));
    s.poll_dhcp(i, now + 2).unwrap();
    transmit(s, r, boot, i);
    s.poll_dhcp(i, now + 3).unwrap();
    assert!(matches!(s.poll_dhcp(i, now + 1003), Ok(Progress::Bound(_))));
}
fn lease(s: &Service<'_>, i: InterfaceId) -> crate::network::dhcp::Lease {
    match s.dhcp_status(i).unwrap() {
        Status::Active(state) => state.lease.expect("applied lease"),
        _ => panic!("DHCP must remain enabled"),
    }
}
fn open(s: &mut Service<'_>, r: &mut TestRuntime, boot: Boot, i: InterfaceId) -> u64 {
    let address = s.network.config(i).unwrap().address();
    s.authorize(
        r,
        boot.pid,
        Policy::echo(i, address, 32, [true; 2]).unwrap(),
    )
    .unwrap();
    s.open_echo(
        boot.pid,
        EchoOpen {
            peer: SocketAddress {
                ipv4: address.0,
                port: 0,
            },
            read: true,
            write: true,
        },
    )
    .unwrap()
}
fn echo_reply(request: &[u8]) -> Vec<u8> {
    let mut frame = request.to_vec();
    assert_eq!(&frame[12..14], &0x0800u16.to_be_bytes());
    assert_eq!(frame[23], 1);
    assert_eq!(frame[34], 8);
    frame[34] = 0;
    frame[36..38].fill(0);
    let mut sum = 0u32;
    for pair in frame[34..].chunks(2) {
        sum += u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 65535) + (sum >> 16);
    }
    frame[36..38].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    frame
}
fn handoff(s: &mut Service<'_>, r: &mut TestRuntime, boot: Boot, i: InterfaceId) -> Vec<u8> {
    let owner = r.io_owner(boot.pid).unwrap();
    let mut frame = Vec::new();
    let out = s
        .transmit(r, owner, i, &mut credit(), |bytes| {
            frame.extend_from_slice(bytes);
            TransmitStatus::<()>::Accepted
        })
        .unwrap();
    assert!(matches!(out, Transmit::Accepted { .. }));
    echo_reply(&frame)
}
fn delayed(s: &mut Service<'_>, r: &mut TestRuntime, boot: Boot, i: InterfaceId, frame: &[u8]) {
    let owner = r.io_owner(boot.pid).unwrap();
    assert!(matches!(
        s.ingest(r, owner, i, frame, &mut credit()),
        Ok(Ingest::Processed {
            result: Ok(crate::network::Receive::EchoReply),
            ..
        })
    ));
}
fn empty(s: &mut Service<'_>, r: &mut TestRuntime, boot: Boot, i: InterfaceId) {
    let owner = r.io_owner(boot.pid).unwrap();
    assert!(matches!(
        s.transmit(r, owner, i, &mut credit(), |_| -> TransmitStatus<()> {
            panic!("revoked Echo must never reach backend")
        }),
        Err(OpenError::Network(Error::WouldBlock))
    ));
}
#[test]
fn echo_dhcp_stop_and_same_address_reacquisition_never_revive_old_reply() {
    on_stack(|| {
        let (mut s, mut r, boot, i) = setup();
        acquire(&mut s, &mut r, boot, i, 0, 53);
        let old = lease(&s, i);
        let object = open(&mut s, &mut r, boot, i);
        assert_eq!(s.send(object, b"\0\0\x01\0ping"), Ok(8));
        let frame = handoff(&mut s, &mut r, boot, i);
        s.stop_dhcp(i, 1004).unwrap();
        acquire(&mut s, &mut r, boot, i, 1005, 53);
        assert_eq!(lease(&s, i).address, old.address);
        delayed(&mut s, &mut r, boot, i, &frame);
        assert_eq!(
            s.receive(object, &mut [0; 8]),
            Err(Errno::Stale),
            "same address cannot resurrect an old Echo reply"
        );
        assert_eq!(s.send(object, b"\0\0\x02\0ping"), Err(Errno::Stale));
        s.close(object);
        let fresh = s
            .open_echo(
                boot.pid,
                EchoOpen {
                    peer: SocketAddress {
                        ipv4: old.address.0,
                        port: 0,
                    },
                    read: true,
                    write: true,
                },
            )
            .unwrap();
        assert_eq!(s.send(fresh, b"\0\0\x01\0ping"), Ok(8));
        let good = handoff(&mut s, &mut r, boot, i);
        delayed(&mut s, &mut r, boot, i, &frame);
        assert_eq!(
            s.receive(fresh, &mut [0; 8]),
            Err(Errno::Again),
            "old identifier cannot match the fresh descriptor"
        );
        delayed(&mut s, &mut r, boot, i, &good);
        assert_eq!(s.receive(fresh, &mut [0; 8]), Ok(8));
        s.close(fresh);
        assert_eq!((s.stats().sockets, s.stats().references), (0, 0));
    });
}
#[test]
fn echo_dhcp_same_address_lease_change_purges_queued_request_without_dns_dependency() {
    on_stack(|| {
        for dns in [0, 53] {
            let (mut s, mut r, boot, i) = setup();
            acquire(&mut s, &mut r, boot, i, 0, dns);
            let old = lease(&s, i);
            let object = open(&mut s, &mut r, boot, i);
            s.poll_dhcp(i, old.rebind_at).unwrap();
            let xid = match s.dhcp_status(i).unwrap() {
                Status::Active(state) => state.transaction_id,
                _ => panic!("DHCP"),
            };
            transmit(&mut s, &mut r, boot, i);
            assert_eq!(
                s.send(object, b"\0\0\x01\0ping"),
                Ok(8),
                "renewal waiting retains the actual old applied lease"
            );
            s.retain(object).unwrap();
            ingest(&mut s, &mut r, boot, i, old.rebind_at + 1, (5, xid, dns));
            let new = lease(&s, i);
            assert_eq!(old.address, new.address);
            assert_ne!(old.expires_at, new.expires_at);
            empty(&mut s, &mut r, boot, i);
            assert_eq!(s.send(object, b"\0\0\x02\0ping"), Err(Errno::Stale));
            assert_eq!(s.receive(object, &mut [0; 8]), Err(Errno::Stale));
            assert_eq!(s.retire(object), Ok(Retirement::Retained { references: 1 }));
            assert_eq!(s.retire(object), Ok(Retirement::Closed));
            assert_eq!((s.stats().sockets, s.stats().references), (0, 0));
        }
    });
}
#[test]
fn echo_dhcp_expiry_and_nak_revoke_before_pending_reply_delivery() {
    on_stack(|| {
        for nak in [false, true] {
            let (mut s, mut r, boot, i) = setup();
            acquire(&mut s, &mut r, boot, i, 0, 53);
            let old = lease(&s, i);
            let object = open(&mut s, &mut r, boot, i);
            assert_eq!(s.send(object, b"\0\0\x01\0ping"), Ok(8));
            let frame = handoff(&mut s, &mut r, boot, i);
            delayed(&mut s, &mut r, boot, i, &frame);
            if nak {
                s.poll_dhcp(i, old.rebind_at).unwrap();
                let xid = match s.dhcp_status(i).unwrap() {
                    Status::Active(state) => state.transaction_id,
                    _ => panic!("DHCP"),
                };
                transmit(&mut s, &mut r, boot, i);
                ingest(&mut s, &mut r, boot, i, old.rebind_at + 1, (6, xid, 53));
            } else {
                s.advance(old.expires_at).unwrap();
            }
            assert_eq!(s.receive(object, &mut [0; 8]), Err(Errno::Stale));
            assert_eq!(s.send(object, b"\0\0\x02\0ping"), Err(Errno::Stale));
            s.close(object);
            empty(&mut s, &mut r, boot, i);
        }
    });
}
