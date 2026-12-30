//! Actual Service and Runtime tests, separate from Echo6 policy unit tests.
use super::*;
use crate::network::ipv6::echo::{packet, Kind};
use crate::network::{Ipv6, Receive};
use crate::network_runtime::sockets::WireCharge;
use crate::user_runtime::Echo6Open;
use core::matches;
use std::{vec, vec::Vec};
#[path = "service_rx_tests.rs"]
mod rx_tests;

fn request() -> Echo6Open {
    Echo6Open {
        peer: Ipv6::LOOPBACK.0,
        read: true,
        write: true,
    }
}
fn with_echo6(
    test: impl FnOnce(&mut Service<'static>, &mut TestRuntime, InterfaceId, Pid, u64) + Send,
) {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn_scoped(scope, || {
                let mut r = runtime(1_000_000);
                let p = spawn(&mut r, 100_000).pid;
                let mut n = Network::new().unwrap();
                let i = n.add_interface(InterfaceConfig::loopback()).unwrap();
                let mut s = Service::new(n).unwrap();
                s.authorize(
                    &mut r,
                    p,
                    Policy::echo6(i, Ipv6::LOOPBACK, 128, [true; 2]).unwrap(),
                )
                .unwrap();
                let object = s.open_echo6(p, request()).unwrap();
                test(&mut s, &mut r, i, p, object);
            })
            .unwrap()
            .join()
            .unwrap();
    });
}
fn reply(source: Ipv6, identifier: u16, sequence: u16) -> Vec<u8> {
    packet(
        source,
        Ipv6::LOOPBACK,
        Kind::Reply,
        identifier,
        sequence,
        b"ping",
    )
    .unwrap()
    .as_bytes()
    .to_vec()
}
fn inject(
    s: &mut Service<'_>,
    r: &mut TestRuntime,
    p: Pid,
    i: InterfaceId,
    identifier: u16,
    sequence: u16,
) {
    let owner = r.io_owner(p).unwrap();
    assert!(matches!(
        s.ingest(
            r,
            owner,
            i,
            &reply(Ipv6::LOOPBACK, identifier, sequence),
            &mut budget()
        ),
        Ok(Ingest::Processed {
            result: Ok(Receive::EchoReply),
            ..
        })
    ));
}
fn identifier(s: &mut Service<'_>, r: &mut TestRuntime, p: Pid, i: InterfaceId) -> u16 {
    let owner = r.io_owner(p).unwrap();
    let mut id = None;
    assert!(matches!(
        s.transmit(r, owner, i, &mut budget(), |bytes| {
            assert_eq!((bytes[0] >> 4, bytes[6], bytes[40]), (6, 58, 128));
            id = Some(u16::from_be_bytes([bytes[44], bytes[45]]));
            TransmitStatus::<()>::Backpressured
        }),
        Ok(Transmit::Backpressured { .. })
    ));
    id.unwrap()
}
fn empty(s: &mut Service<'_>, r: &mut TestRuntime, p: Pid, i: InterfaceId) {
    let owner = r.io_owner(p).unwrap();
    assert!(matches!(
        s.transmit(r, owner, i, &mut budget(), |_| -> TransmitStatus<()> {
            panic!("Echo6 queue must be empty")
        }),
        Err(OpenError::Network(Error::WouldBlock))
    ));
}

#[test]
fn echo6_service_actual_runtime_default_deny_family_prefix_and_direction() {
    with_echo6(|s, r, i, p, object| {
        let other = spawn(r, 100_000).pid;
        assert_eq!(s.open_echo6(other, request()), Err(Errno::Permission));
        s.authorize(
            r,
            other,
            Policy::echo(i, Ipv4::LOOPBACK, 32, [true; 2]).unwrap(),
        )
        .unwrap();
        assert_eq!(
            s.open_echo6(other, request()),
            Err(Errno::Permission),
            "Echo4 authority must not authorize Echo6"
        );
        assert_eq!(s.open_echo6(p, request()), Err(Errno::Busy));
        let mut wrong = request();
        wrong.peer[15] = 2;
        assert_eq!(s.open_echo6(p, wrong), Err(Errno::Permission));
        s.close(object);
        let q = spawn(r, 100_000).pid;
        s.authorize(
            r,
            q,
            Policy::echo6(i, Ipv6::LOOPBACK, 128, [true, false]).unwrap(),
        )
        .unwrap();
        assert_eq!(s.open_echo6(q, request()), Err(Errno::Permission));
        let mut read = request();
        read.write = false;
        let handle = s.open_echo6(q, read).unwrap();
        assert_eq!(s.send(handle, &[0, 0, 1, 0]), Err(Errno::Permission));
        s.close(handle);
        assert_eq!((s.stats().sockets, s.stats().references), (0, 0));
    });
}
#[test]
fn echo6_service_single_outstanding_strict_sequence_and_nonconsuming_short_buffer() {
    with_echo6(|s, r, i, p, object| {
        assert_eq!(s.send(object, &[0, 0, 1]), Err(Errno::TooBig));
        assert_eq!(s.send(object, &[1, 0, 1, 0]), Err(Errno::Invalid));
        assert_eq!(s.send(object, &vec![0; 1457]), Err(Errno::TooBig));
        assert_eq!(s.send(object, &[0, 0, 1, 0]), Ok(4));
        assert_eq!(s.send(object, &[0, 0, 2, 0]), Err(Errno::Busy));
        let id = identifier(s, r, p, i);
        inject(s, r, p, i, id, 1);
        let before = s.echo6_rx_state_for_test(object).unwrap();
        assert_eq!(s.receive(object, &mut [0; 7]), Err(Errno::TooBig));
        assert_eq!(s.echo6_rx_state_for_test(object), Ok(before));
        let mut out = [0; 8];
        assert_eq!(s.receive(object, &mut out), Ok(8));
        assert_eq!(out[..2], id.to_le_bytes());
        assert_eq!(&out[2..], b"\x01\x00ping");
        assert_eq!(s.receive(object, &mut out), Err(Errno::Again));
        assert_eq!(s.send(object, &[0, 0, 1, 0]), Err(Errno::Invalid));
        assert_eq!(s.send(object, &[0, 0, 0, 0]), Err(Errno::Invalid));
        assert_eq!(s.send(object, &[0, 0, 255, 255]), Ok(4));
        inject(s, r, p, i, id, 65535);
        assert_eq!(s.receive(object, &mut out), Ok(8));
        assert_eq!(
            s.send(object, &[0, 0, 0, 0]),
            Err(Errno::Invalid),
            "sequence cannot wrap"
        );
    });
}
#[test]
fn echo6_service_wrong_identifier_sequence_do_not_consume_matching_reply() {
    with_echo6(|s, r, i, p, object| {
        s.send(object, &[0, 0, 1, 0]).unwrap();
        let id = identifier(s, r, p, i);
        inject(s, r, p, i, id.wrapping_add(1), 1);
        inject(s, r, p, i, id, 0);
        inject(s, r, p, i, id, 1);
        assert_eq!(s.receive(object, &mut [0; 8]), Ok(8));
        assert_eq!(s.stats().filtered_datagrams, 2);
    });
}
#[test]
fn echo6_service_last_close_purges_both_queues_and_never_reuses_identifier() {
    with_echo6(|s, r, i, p, object| {
        s.send(object, &[0, 0, 1, 0]).unwrap();
        let id = identifier(s, r, p, i);
        inject(s, r, p, i, id, 1);
        s.retain(object).unwrap();
        assert_eq!(s.retire(object), Ok(Retirement::Retained { references: 1 }));
        assert_eq!(identifier(s, r, p, i), id);
        s.close(object);
        empty(s, r, p, i);
        let fresh = s.open_echo6(p, request()).unwrap();
        assert_ne!(fresh, object);
        assert_eq!(s.receive(object, &mut [0; 8]), Err(Errno::BadHandle));
        s.send(fresh, &[0, 0, 1, 0]).unwrap();
        let fresh_id = identifier(s, r, p, i);
        assert_ne!(fresh_id, id);
        inject(s, r, p, i, id, 1);
        assert_eq!(s.receive(fresh, &mut [0; 8]), Err(Errno::Again));
        assert_eq!(s.stats().filtered_datagrams, 1);
    });
}
#[test]
fn echo6_service_unobserved_epoch_cycle_permanently_retires_old_description() {
    with_echo6(|s, r, i, p, object| {
        s.send(object, &[0, 0, 1, 0]).unwrap();
        let old_id = identifier(s, r, p, i);
        inject(s, r, p, i, old_id, 1);
        s.retain(object).unwrap();
        let (old, fresh) = s.echo6_cycle_link_for_test(i);
        assert_ne!(old.epoch(), fresh.epoch());
        assert_eq!(old.local(), fresh.local());
        assert_eq!(s.send(object, &[0, 0, 2, 0]), Err(Errno::Stale));
        assert_eq!(s.receive(object, &mut [0; 8]), Err(Errno::Stale));
        s.advance(1).unwrap();
        assert_eq!(s.send(object, &[0, 0, 2, 0]), Err(Errno::Stale));
        assert_eq!(
            s.open_echo6(p, request()),
            Err(Errno::Busy),
            "retained tombstone keeps original ownership"
        );
        assert_eq!(s.retire(object), Ok(Retirement::Retained { references: 1 }));
        assert_eq!(s.retire(object), Ok(Retirement::Closed));
        empty(s, r, p, i);
        let new = s.open_echo6(p, request()).unwrap();
        s.send(new, &[0, 0, 1, 0]).unwrap();
        let new_id = identifier(s, r, p, i);
        assert_ne!(
            old_id, new_id,
            "wire identifier must not reuse across epochs"
        );
        inject(s, r, p, i, old_id, 1);
        assert_eq!(s.receive(new, &mut [0; 8]), Err(Errno::Again));
        inject(s, r, p, i, new_id, 1);
        assert_eq!(s.receive(new, &mut [0; 8]), Ok(8));
    });
}

pub(super) struct Actual<'a, 'p> {
    pub(super) service: &'a mut Service<'p>,
    pub(super) bytes: Vec<u8>,
}
impl DeviceIo for Actual<'_, '_> {
    fn sockets(&mut self) -> Option<&mut dyn SocketServices> {
        Some(self.service)
    }
    fn read(&mut self, object: u64, out: &mut [u8]) -> IoResult {
        assert_eq!(object, u64::MAX);
        assert_eq!(out.len(), self.bytes.len());
        out.copy_from_slice(&self.bytes);
        IoResult::Complete(out.len())
    }
    fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
        panic!("input fixture only")
    }
}
pub(super) fn select(r: &mut TestRuntime, p: Pid) {
    for _ in 0..32 {
        if r.dispatch().unwrap().is_some_and(|b| b.pid == p) {
            return;
        }
    }
    panic!("expected runnable process");
}
pub(super) fn put(
    r: &mut TestRuntime,
    io: &mut Actual<'_, '_>,
    fixture: u64,
    address: u64,
    bytes: Vec<u8>,
) {
    io.bytes = bytes;
    let len = io.bytes.len();
    assert_eq!(
        r.syscall(
            Call {
                number: 0,
                args: [fixture, address, len as u64]
            },
            io
        ),
        SysResult::Return(len as i64)
    );
}
pub(super) fn abi(
    r: &mut TestRuntime,
    io: &mut Actual<'_, '_>,
    fixture: u64,
    op: u64,
    words: [u64; 8],
) -> SysResult {
    put(
        r,
        io,
        fixture,
        STACK_BASE,
        words.into_iter().flat_map(u64::to_le_bytes).collect(),
    );
    r.syscall(
        Call {
            number: 49,
            args: [op, STACK_BASE, 64],
        },
        io,
    )
}
#[test]
fn echo6_service_real_syscall_usercopy_dup_fork_wire_owner_and_exit_cleanup() {
    with_echo6(|s, r, i, p, object| {
        s.close(object);
        select(r, p);
        let fixture = r.grant(p, u64::MAX, true, false).unwrap();
        let worker = spawn(r, 100_000).pid;
        select(r, p);
        let mut io = Actual {
            service: s,
            bytes: Vec::new(),
        };
        for reserved in [6, 7] {
            let mut header = [10, 0, 0, 1, 3, 0, 0, 0];
            header[reserved] = 1;
            assert_eq!(
                abi(r, &mut io, fixture, 0, header),
                SysResult::Error(Errno::Invalid)
            );
            assert_eq!(
                (io.service.stats().sockets, io.service.stats().references),
                (0, 0)
            );
        }
        let opened = abi(r, &mut io, fixture, 0, [10, 0, 0, 1, 3, 0, 0, 0]);
        assert!(opened.abi() > 0);
        let handle = opened.abi() as u64;
        assert_eq!(
            abi(r, &mut io, fixture, 1, [handle, 0, 4, 0, 0, 0, 0, 0]),
            SysResult::Error(Errno::Fault)
        );
        put(
            r,
            &mut io,
            fixture,
            STACK_BASE + 512,
            vec![0, 0, 1, 0, b'p', b'i', b'n', b'g'],
        );
        assert_eq!(
            abi(
                r,
                &mut io,
                fixture,
                1,
                [handle, STACK_BASE + 512, 8, 0, 0, 0, 0, 0]
            ),
            SysResult::Return(8)
        );
        // The existing generic read/write gate rejects every network kind
        // with Invalid; only syscall49 may transfer authorized datagrams.
        assert_eq!(
            r.syscall(
                Call {
                    number: 1,
                    args: [handle, STACK_BASE + 512, 8]
                },
                &mut io
            ),
            SysResult::Error(Errno::Invalid)
        );
        let duplicate = r.syscall(
            Call {
                number: 16,
                args: [handle, 0, 0],
            },
            &mut io,
        );
        assert!(duplicate.abi() > 0);
        assert_eq!(io.service.stats().references, 2);
        assert_eq!(
            r.syscall(
                Call {
                    number: 8,
                    args: [duplicate.abi() as u64, 0, 0]
                },
                &mut io
            ),
            SysResult::Return(0)
        );
        let child = r.fork(p, &mut io).unwrap();
        assert_eq!(io.service.stats().references, 2);
        assert_eq!(
            r.syscall(
                Call {
                    number: 8,
                    args: [handle, 0, 0]
                },
                &mut io
            ),
            SysResult::Return(0)
        );
        let mut packet = Vec::new();
        let control = r.io_owner(worker).unwrap();
        let sent = io
            .service
            .transmit_owned(r, control, i, &mut budget(), |bytes| {
                packet.extend_from_slice(bytes);
                TransmitStatus::<()>::Accepted
            })
            .unwrap();
        assert!(
            matches!(sent.attribution,WireCharge::Inherited{kind:crate::user_runtime::sockets::SocketIoKind::Echo,owner,..} if owner==r.io_owner(child.pid).unwrap())
        );
        assert_eq!(io.service.wire_stats().control_charged, 0);
        let id = u16::from_be_bytes([packet[44], packet[45]]);
        inject(io.service, r, worker, i, id, 1);
        select(r, child.pid);
        assert_eq!(
            abi(
                r,
                &mut io,
                fixture,
                2,
                [handle, STACK_BASE + 512, 7, 0, 0, 0, 0, 0]
            ),
            SysResult::Error(Errno::TooBig)
        );
        assert_eq!(
            abi(
                r,
                &mut io,
                fixture,
                2,
                [handle, STACK_BASE + 512, 8, 0, 0, 0, 0, 0]
            ),
            SysResult::Return(8)
        );
        put(r, &mut io, fixture, STACK_BASE + 512, vec![0, 0, 2, 0]);
        assert_eq!(
            abi(
                r,
                &mut io,
                fixture,
                1,
                [handle, STACK_BASE + 512, 4, 0, 0, 0, 0, 0]
            ),
            SysResult::Return(4)
        );
        assert_eq!(
            r.syscall(
                Call {
                    number: 2,
                    args: [0, 0, 0]
                },
                &mut io
            ),
            SysResult::Exited
        );
        assert_eq!(
            (io.service.stats().sockets, io.service.stats().references),
            (0, 0)
        );
        empty(io.service, r, worker, i);
    });
}
