use super::*;
use crate::network_runtime::sockets::{PolicySet, WireCharge};
use crate::user_runtime::{EchoOpen, Pid, STACK_BASE};
#[path = "rx_tests.rs"]
mod rx_tests;

fn request() -> EchoOpen {
    EchoOpen {
        peer: SocketAddress {
            ipv4: Ipv4::LOOPBACK.0,
            port: 0,
        },
        read: true,
        write: true,
    }
}
fn with_echo(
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
                    Policy::echo(i, Ipv4::LOOPBACK, 32, [true; 2]).unwrap(),
                )
                .unwrap();
                let object = s.open_echo(p, request()).unwrap();
                test(&mut s, &mut r, i, p, object);
            })
            .unwrap()
            .join()
            .unwrap();
    });
}
fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for b in bytes.chunks(2) {
        sum += u16::from_be_bytes([b[0], *b.get(1).unwrap_or(&0)]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 65535) + (sum >> 16);
    }
    !(sum as u16)
}
fn reply(source: Ipv4, identifier: u16, sequence: u16) -> Vec<u8> {
    let mut bytes = vec![0u8; 32];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&32u16.to_be_bytes());
    bytes[8] = 64;
    bytes[9] = 1;
    bytes[12..16].copy_from_slice(&source.0);
    bytes[16..20].copy_from_slice(&Ipv4::LOOPBACK.0);
    bytes[24..26].copy_from_slice(&identifier.to_be_bytes());
    bytes[26..28].copy_from_slice(&sequence.to_be_bytes());
    bytes[28..].copy_from_slice(b"ping");
    let c = checksum(&bytes[20..]);
    bytes[22..24].copy_from_slice(&c.to_be_bytes());
    let c = checksum(&bytes[..20]);
    bytes[10..12].copy_from_slice(&c.to_be_bytes());
    bytes
}
fn inject(
    s: &mut Service<'_>,
    r: &mut TestRuntime,
    p: Pid,
    i: InterfaceId,
    source: Ipv4,
    identifier: u16,
    sequence: u16,
) {
    let owner = r.io_owner(p).unwrap();
    assert!(matches!(
        s.ingest(
            r,
            owner,
            i,
            &reply(source, identifier, sequence),
            &mut budget()
        ),
        Ok(Ingest::Processed {
            result: Ok(crate::network::Receive::EchoReply),
            ..
        })
    ));
}
fn identifier(s: &mut Service<'_>, r: &mut TestRuntime, p: Pid, i: InterfaceId) -> u16 {
    let owner = r.io_owner(p).unwrap();
    let mut id = None;
    assert!(matches!(
        s.transmit(r, owner, i, &mut budget(), |bytes| {
            id = Some(u16::from_be_bytes([bytes[24], bytes[25]]));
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
            panic!("queue must be empty")
        }),
        Err(OpenError::Network(Error::WouldBlock))
    ));
}
#[test]
fn echo_default_deny_prefix_direction_and_single_interface_owner() {
    with_echo(|s, r, i, p, object| {
        let other = spawn(r, 100_000).pid;
        assert_eq!(s.open_echo(other, request()), Err(Errno::Permission));
        s.authorize_policies(
            r,
            other,
            PolicySet::pair(
                policy(i, [1000; 2], [true; 2]),
                Policy::tcp(i, [1000; 2], Ipv4::LOOPBACK, 32, [2000; 2], [true; 2]).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            s.open_echo(other, request()),
            Err(Errno::Permission),
            "UDP and TCP permissions cannot open ICMP"
        );
        assert_eq!(s.open_echo(p, request()), Err(Errno::Busy));
        let mut wrong = request();
        wrong.peer.port = 9;
        assert_eq!(s.open_echo(p, wrong), Err(Errno::Invalid));
        wrong.peer.port = 0;
        wrong.peer.ipv4 = [127, 0, 0, 2];
        assert_eq!(s.open_echo(p, wrong), Err(Errno::Permission));
        s.close(object);
        let q = spawn(r, 100_000).pid;
        s.authorize(
            r,
            q,
            Policy::echo(i, Ipv4::LOOPBACK, 32, [true, false]).unwrap(),
        )
        .unwrap();
        let mut read = request();
        read.write = false;
        let handle = s.open_echo(q, read).unwrap();
        assert_eq!(s.send(handle, &[0, 0, 1, 0]), Err(Errno::Permission));
        s.close(handle);
        assert_eq!((s.stats().sockets, s.stats().references), (0, 0));
    });
}
#[test]
fn echo_single_outstanding_strict_sequence_and_nonconsuming_short_buffer() {
    with_echo(|s, r, i, p, object| {
        assert_eq!(s.send(object, &[0, 0, 1]), Err(Errno::TooBig));
        assert_eq!(s.send(object, &[1, 0, 1, 0]), Err(Errno::Invalid));
        assert_eq!(s.send(object, &[0, 0, 1, 0]), Ok(4));
        assert_eq!(s.send(object, &[0, 0, 2, 0]), Err(Errno::Busy));
        let id = identifier(s, r, p, i);
        inject(s, r, p, i, Ipv4::LOOPBACK, id, 1);
        assert_eq!(s.receive(object, &mut [0; 7]), Err(Errno::TooBig));

        let mut out = [0; 8];
        assert_eq!(s.receive(object, &mut out), Ok(8));
        assert_eq!(out[..2], id.to_le_bytes());
        assert_eq!(&out[2..], b"\x01\x00ping");
        assert_eq!(s.receive(object, &mut out), Err(Errno::Again));
        assert_eq!(s.send(object, &[0, 0, 1, 0]), Err(Errno::Invalid));
        assert_eq!(s.send(object, &[0, 0, 2, 0]), Ok(4));
    });
}
#[test]
fn echo_foreign_source_identifier_and_sequence_cannot_block_valid_reply() {
    with_echo(|s, r, i, p, object| {
        s.send(object, &[0, 0, 1, 0]).unwrap();
        let id = identifier(s, r, p, i);
        inject(s, r, p, i, Ipv4([127, 0, 0, 2]), id, 1);
        inject(s, r, p, i, Ipv4::LOOPBACK, id.wrapping_add(1), 1);
        inject(s, r, p, i, Ipv4::LOOPBACK, id, 0);
        inject(s, r, p, i, Ipv4::LOOPBACK, id, 1);
        assert_eq!(s.receive(object, &mut [0; 8]), Ok(8));
        assert_eq!(s.stats().filtered_datagrams, 3);
    });
}
#[test]
fn echo_last_close_purges_queued_frames_reply_and_identifiers_never_reuse() {
    with_echo(|s, r, i, p, object| {
        s.send(object, &[0, 0, 1, 0]).unwrap();
        let id = identifier(s, r, p, i);
        inject(s, r, p, i, Ipv4::LOOPBACK, id, 1);
        s.retain(object).unwrap();
        assert_eq!(s.stats().references, 2);
        assert_eq!(s.retire(object), Ok(Retirement::Retained { references: 1 }));
        assert_eq!(identifier(s, r, p, i), id);
        s.close(object);
        empty(s, r, p, i);

        let fresh = s.open_echo(p, request()).unwrap();
        s.send(fresh, &[0, 0, 1, 0]).unwrap();
        assert_ne!(identifier(s, r, p, i), id);
        inject(s, r, p, i, Ipv4::LOOPBACK, id, 1);
        assert_eq!(s.receive(fresh, &mut [0; 8]), Err(Errno::Again));
        assert_eq!(s.stats().filtered_datagrams, 1);
    });
}

struct Actual<'a, 'p> {
    service: &'a mut Service<'p>,
    bytes: Vec<u8>,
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
fn select(r: &mut TestRuntime, p: Pid) {
    for _ in 0..32 {
        if r.dispatch().unwrap().is_some_and(|b| b.pid == p) {
            return;
        }
    }
    panic!("expected runnable process");
}
fn put(r: &mut TestRuntime, io: &mut Actual<'_, '_>, fixture: u64, address: u64, bytes: Vec<u8>) {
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
fn abi(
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
fn echo_real_syscall_usercopy_dup_fork_wire_owner_and_exit_cleanup() {
    with_echo(|s, r, i, p, object| {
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
            let mut header = [
                9,
                0,
                u32::from_be_bytes(Ipv4::LOOPBACK.0) as u64,
                0,
                3,
                0,
                0,
                0,
            ];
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
        let opened = abi(
            r,
            &mut io,
            fixture,
            0,
            [
                9,
                0,
                u32::from_be_bytes(Ipv4::LOOPBACK.0) as u64,
                0,
                3,
                0,
                0,
                0,
            ],
        );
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
        let id = u16::from_be_bytes([packet[24], packet[25]]);
        inject(io.service, r, worker, i, Ipv4::LOOPBACK, id, 1);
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
