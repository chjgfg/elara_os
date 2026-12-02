use super::*;

#[test]
fn network_stream_never_aliases_local_ipc_or_charges_generic_read_write() {
    for protocol in [2, 6] {
        let (mut r, p, mut io) = setup();
        let pair = r.pipe(p.pid, true).unwrap();
        let object = r
            .process(p.pid)
            .unwrap()
            .handles
            .iter()
            .flatten()
            .find(|handle| handle.token == pair[0])
            .unwrap()
            .object;
        let address = STACK_BASE + 256;
        for (handle, byte) in pair.into_iter().zip([b'A', b'B']) {
            r.memory.write(p.space, address, &[byte]).unwrap();
            assert_eq!(
                invoke(&mut r, &mut io, 1, [handle, address, 1]),
                SysResult::Return(1)
            );
        }
        // Network and IPC providers own independent object-number namespaces.
        // A deliberate collision must never grant access to either IPC buffer.
        io.net.fixed_tcp_object = Some(object);
        let opened = if protocol == 2 {
            tcp_open(
                &mut r,
                p,
                &mut io,
                2,
                Some(SocketAddress {
                    ipv4: [127, 0, 0, 1],
                    port: 1300,
                }),
            )
        } else {
            request(&mut r, p, &mut io, 0, [6, 1200, 0, 1, 3, 0, 1300, 0])
        };
        assert!(opened.abi() > 0);
        let stream = opened.abi() as u64;
        let handle = r
            .process(p.pid)
            .unwrap()
            .handles
            .iter()
            .flatten()
            .find(|handle| handle.token == stream)
            .copied()
            .unwrap();
        assert!(handle.kind == crate::user_runtime::ipc::Kind::NetworkStream);
        assert_eq!(handle.object, object);
        let before = r.io_totals();
        for number in [0, 1, 22, 23] {
            for count in [1, 0] {
                assert_eq!(
                    invoke(&mut r, &mut io, number, [stream, address, count]),
                    SysResult::Error(Errno::Invalid),
                    "generic syscall must reject NetworkStream before namespace lookup"
                );
                assert_eq!(r.io_totals(), before);
                assert_eq!(r.stats().physical.pinned, 0);
            }
        }
        assert!(io.net.sent.is_empty());
        assert_eq!(io.net.reads, 0);
        for (handle, expected) in pair.into_iter().zip([b'B', b'A']) {
            assert_eq!(
                invoke(&mut r, &mut io, 0, [handle, address, 1]),
                SysResult::Return(1)
            );
            let mut actual = [0];
            r.memory.read(p.space, address, &mut actual).unwrap();
            assert_eq!(actual, [expected], "both IPC directions remain intact");
        }
    }
}
