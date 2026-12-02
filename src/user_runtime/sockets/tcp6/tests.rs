use super::*;
#[test]
fn tcp6_old_provider_compiles_and_returns_explicit_not_implemented_without_fallback() {
    struct Old(ServiceKey);
    impl SocketServices for Old {
        fn key(&self) -> &ServiceKey {
            &self.0
        }
        fn open_udp(&mut self, _: Pid, _: UdpOpen) -> Result<u64, Errno> {
            panic!("no TCP6 to UDP fallback")
        }
        fn retain(&mut self, _: u64) -> Result<(), Errno> {
            Err(Errno::BadHandle)
        }
        fn close(&mut self, _: u64) {}
        fn send(&mut self, _: u64, _: &[u8]) -> Result<usize, Errno> {
            Err(Errno::BadHandle)
        }
        fn receive(&mut self, _: u64, _: &mut [u8]) -> Result<usize, Errno> {
            Err(Errno::BadHandle)
        }
        fn inherit(&mut self, _: Pid, _: Pid) -> Result<(), Errno> {
            Ok(())
        }
        fn forget(&mut self, _: Pid) {}
    }
    let (_r, p, _io) = setup();
    let mut provider = Old(ServiceKey::new().unwrap());
    assert_eq!(
        provider.open_tcp6(
            p.pid,
            Tcp6Open {
                local_port: 1200,
                peer: Some(SocketAddress6 {
                    ipv6: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    port: 80
                }),
                read: true,
                write: true
            }
        ),
        Err(Errno::NotImplemented)
    );
}
fn socket6(r: &mut TestRuntime, p: Boot, io: &mut impl DeviceIo, flags: u64) -> u64 {
    let result = request(r, p, io, 0, [6, 1200, 0, 1, 3, flags, 1300, 0]);
    assert!(result.abi() > 0, "TCP6 open: {result:?}");
    result.abi() as u64
}
#[test]
fn tcp6_open_decodes_all_address_bits_passive_tuple_rights_cloexec_and_stream_kind() {
    let (mut r, p, mut io) = setup();
    for (protocol, rights, flags) in [(6, 1, 0), (6, 2, 1), (6, 3, 0), (7, 3, 1)] {
        let (high, low, port) = if protocol == 6 {
            (0x20010db812345678, 0x90abcdef01234567, 65534)
        } else {
            (0, 0, 0)
        };
        let result = request(
            &mut r,
            p,
            &mut io,
            0,
            [protocol, 65535, high, low, rights, flags, port, 0],
        );
        assert!(result.abi() > 0);
        let peer = if protocol == 6 {
            Some(SocketAddress6 {
                ipv6: [
                    0x20, 1, 0xd, 0xb8, 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef, 1, 0x23,
                    0x45, 0x67,
                ],
                port: 65534,
            })
        } else {
            None
        };
        assert_eq!(
            io.net.tcp6_opened.last(),
            Some(&(
                p.pid,
                Tcp6Open {
                    local_port: 65535,
                    peer,
                    read: rights & 1 != 0,
                    write: rights & 2 != 0
                }
            ))
        );
        let process = r.process(p.pid).unwrap();
        let h = process
            .handles
            .iter()
            .flatten()
            .find(|h| h.token == result.abi() as u64)
            .unwrap();
        assert_eq!(h.cloexec, flags == 1);
        assert!(matches!(
            h.kind,
            crate::user_runtime::ipc::Kind::NetworkStream
        ));
        assert_eq!(
            invoke(&mut r, &mut io, 8, [result.abi() as u64, 0, 0]),
            SysResult::Return(0)
        );
    }
    assert!(
        io.net.udp6_opened.is_empty() && io.net.tcp_opened.is_empty() && io.net.objects.is_empty()
    );
    assert_eq!(r.io_totals(), (4, 0));
}
#[test]
fn tcp6_malformed_connect_passive_and_reserved_words_fail_before_backend_or_charge() {
    let (mut r, p, mut io) = setup();
    let before = r.io_totals();
    for (at, bad) in [
        (0, 0),
        (0, 9),
        (1, 0),
        (1, 65536),
        (4, 0),
        (4, 4),
        (5, 2),
        (6, 0),
        (6, 65536),
        (7, 1),
    ] {
        let mut words = [6, 1200, 0, 1, 3, 0, 1300, 0];
        words[at] = bad;
        assert_eq!(
            request(&mut r, p, &mut io, 0, words),
            SysResult::Error(Errno::Invalid)
        );
    }
    for (at, bad) in [(1, 0), (2, 1), (3, 1), (4, 0), (5, 2), (6, 1), (7, 1)] {
        let mut words = [7, 1200, 0, 0, 3, 0, 0, 0];
        words[at] = bad;
        assert_eq!(
            request(&mut r, p, &mut io, 0, words),
            SysResult::Error(Errno::Invalid)
        );
    }
    for protocol in 1..=3 {
        assert_eq!(
            request(
                &mut r,
                p,
                &mut io,
                0,
                [protocol, 1200, 0x7f000001, 1300, 3, 0, 1, 0]
            ),
            SysResult::Error(Errno::Invalid)
        );
    }
    for (op, ptr, len, error) in [
        (0, 0, 64, Errno::Fault),
        (0, STACK_BASE, 63, Errno::Invalid),
        (0, u64::MAX - 31, 64, Errno::Fault),
        (7, STACK_BASE, 64, Errno::Invalid),
    ] {
        assert_eq!(
            invoke(&mut r, &mut io, 49, [op, ptr, len]),
            SysResult::Error(error)
        );
    }
    assert!(io.net.tcp6_opened.is_empty() && io.net.objects.is_empty());
    assert_eq!(r.io_totals(), before);
    assert_eq!(r.stats().physical.pinned, 0);
}
#[test]
fn tcp6_direction_usercopy_and_half_close_rights_reuse_original_stream_gates() {
    let (mut r, p, mut io) = setup();
    let result = request(&mut r, p, &mut io, 0, [6, 1200, 0, 1, 1, 0, 1300, 0]);
    assert!(result.abi() > 0);
    let h = result.abi() as u64;
    let before = r.io_totals();
    for op in [1, 3, 5] {
        let words = if op == 1 {
            [h, STACK_BASE + 256, 1, 0, 0, 0, 0, 0]
        } else {
            [h, 0, 0, 0, 0, 0, 0, 0]
        };
        assert_eq!(
            request(&mut r, p, &mut io, op, words),
            SysResult::Error(Errno::Permission)
        );
    }
    assert_eq!(r.io_totals(), before);
    assert!(
        io.net.sent.is_empty()
            && io.net.half_closed.is_empty()
            && io.net.quiescence_queries.is_empty()
    );
    io.net.queued.push_back(b"safe".to_vec());
    let base = USER_BASE + 0x400000;
    r.memory
        .map(p.space, base, 1, Permissions::WRITE, Source::Anonymous)
        .unwrap();
    r.memory
        .map(
            p.space,
            base + 4096,
            1,
            Permissions::READ,
            Source::Anonymous,
        )
        .unwrap();
    assert_eq!(
        request(&mut r, p, &mut io, 2, [h, base + 4094, 4, 0, 0, 0, 0, 0]),
        SysResult::Error(Errno::Fault)
    );
    assert_eq!(io.net.reads, 0);
    assert_eq!(io.net.queued.len(), 1);
    assert_eq!(r.io_totals(), before);
    assert_eq!(r.stats().physical.pinned, 0);
    assert_eq!(
        request(
            &mut r,
            p,
            &mut io,
            2,
            [h, STACK_BASE + 256, 4, 0, 0, 0, 0, 0]
        ),
        SysResult::Return(4)
    );
    let mut out = [0; 4];
    r.read_user(p.pid, STACK_BASE + 256, &mut out).unwrap();
    assert_eq!(&out, b"safe");
    let writable = socket6(&mut r, p, &mut io, 0);
    assert_eq!(
        request(&mut r, p, &mut io, 3, [writable, 0, 0, 0, 0, 0, 0, 0]),
        SysResult::Return(0)
    );
    for (state, value) in [
        (TcpQuiescence::Pending, 0),
        (TcpQuiescence::FinAcknowledged, 1),
        (TcpQuiescence::ClosedUnconfirmed, 2),
    ] {
        io.net.quiescence_state = state;
        assert_eq!(
            request(&mut r, p, &mut io, 5, [writable, 0, 0, 0, 0, 0, 0, 0]),
            SysResult::Return(value)
        );
    }
    assert_eq!(io.net.half_closed.len(), 1);
    assert_eq!(io.net.quiescence_queries.len(), 3);
}
#[test]
fn tcp6_wrong_provider_cannot_transfer_or_partially_release_file_and_socket() {
    let (mut r, p, mut io) = setup();
    open(&mut r, p, &mut io, OPEN_READ);
    let h = socket6(&mut r, p, &mut io, 0);
    let key = ServiceKey::new().unwrap();
    let original = core::mem::replace(&mut io.net.key, key);
    let before = r.io_totals();
    assert_eq!(
        request(
            &mut r,
            p,
            &mut io,
            1,
            [h, STACK_BASE + 256, 0, 0, 0, 0, 0, 0]
        ),
        SysResult::Error(Errno::Permission)
    );
    assert!(io.net.sent.is_empty());
    assert_eq!(r.io_totals(), before);
    r.exit(p.pid, Exit::Code(0)).unwrap();
    assert_eq!(r.flush_io(&mut io), Err(Errno::Permission));
    assert_eq!(io.files.objects.len(), 1);
    assert_eq!(io.net.objects.len(), 1);
    io.net.key = original;
    r.dispatch().unwrap();
    r.flush_io(&mut io).unwrap();
    assert!(io.files.objects.is_empty() && io.net.objects.is_empty() && io.net.actors.is_empty());
}
#[test]
fn tcp6_original_task_budget_wait_is_free_and_failure_retains_full_reservation() {
    use crate::task_runtime::policy::Bandwidth;
    let mut r = runtime();
    let p = r
        .spawn(
            &elf(),
            Spawn {
                bandwidth: Bandwidth {
                    bytes: 4,
                    period: 1,
                    burst: 4,
                },
                ..Spawn::default()
            },
        )
        .unwrap();
    r.dispatch().unwrap();
    let mut io = Both::new(p.pid);
    let h = socket6(&mut r, p, &mut io, 0);
    r.memory.write(p.space, STACK_BASE + 256, b"data").unwrap();
    assert_eq!(
        request(
            &mut r,
            p,
            &mut io,
            1,
            [h, STACK_BASE + 256, 4, 0, 0, 0, 0, 0]
        ),
        SysResult::Error(Errno::Again)
    );
    assert_eq!(r.io_totals(), (1, 0));
    assert!(io.net.sent.is_empty());
    assert_eq!(r.stats().physical.pinned, 0);
    r.tick().unwrap();
    io.net.fail_send = true;
    assert_eq!(
        request(
            &mut r,
            p,
            &mut io,
            1,
            [h, STACK_BASE + 256, 4, 0, 0, 0, 0, 0]
        ),
        SysResult::Error(Errno::Io)
    );
    assert_eq!(r.io_totals(), (5, 0));
    io.net.fail_send = false;
    assert_eq!(
        request(
            &mut r,
            p,
            &mut io,
            1,
            [h, STACK_BASE + 256, 1, 0, 0, 0, 0, 0]
        ),
        SysResult::Error(Errno::Again)
    );
    r.tick().unwrap();
    assert_eq!(
        request(
            &mut r,
            p,
            &mut io,
            1,
            [h, STACK_BASE + 256, 4, 0, 0, 0, 0, 0]
        ),
        SysResult::Return(4)
    );
    assert_eq!(io.net.sent, vec![b"data".to_vec()]);
    assert_eq!(r.io_totals(), (9, 4));
}
#[test]
fn tcp6_blocking_network_wait_revalidates_on_wake_without_retaining_user_pins() {
    let (mut r, p, mut io) = setup();
    let h = socket6(&mut r, p, &mut io, 0);
    assert_eq!(
        request(
            &mut r,
            p,
            &mut io,
            2,
            [h, STACK_BASE + 256, 4, 1, 0, 0, 0, 0]
        ),
        SysResult::Switch
    );
    assert_eq!(r.stats().physical.pinned, 0);
    assert_eq!(io.net.reads, 1);
    assert!(r.dispatch().unwrap().is_none());
    r.poll_io(&mut io).unwrap();
    assert_eq!(io.net.reads, 1);
    io.net.queued.push_back(b"wake".to_vec());
    r.tick().unwrap();
    r.poll_io(&mut io).unwrap();
    let resumed = r.dispatch().unwrap().unwrap();
    assert_eq!(resumed.pid, p.pid);
    assert_eq!(resumed.resume, Some(4));
    assert_eq!(io.net.reads, 2);
    assert!(io.net.queued.is_empty());
    assert_eq!(r.stats().physical.pinned, 0);
}
#[test]
fn tcp6_interrupted_wait_can_restart_but_exited_process_never_replays_it() {
    let (mut r, p, mut io) = setup();
    let h = socket6(&mut r, p, &mut io, 0);
    let parent = p;
    let p = r.fork(parent.pid, &mut io).unwrap();
    while r.dispatch().unwrap().unwrap().pid != p.pid {}
    assert_eq!(
        request(
            &mut r,
            p,
            &mut io,
            2,
            [h, STACK_BASE + 256, 4, 1, 0, 0, 0, 0]
        ),
        SysResult::Switch
    );
    r.interrupt(parent.pid, p.pid).unwrap();
    let resumed = loop {
        let next = r.dispatch().unwrap().unwrap();
        if next.pid == p.pid {
            break next;
        }
    };
    assert_eq!(resumed.resume, Some(-(Errno::Interrupted as i64)));
    io.net.queued.push_back(b"once".to_vec());
    assert_eq!(invoke(&mut r, &mut io, 25, [0; 3]), SysResult::Return(4));
    assert_eq!(io.net.reads, 2);
    assert_eq!(
        invoke(&mut r, &mut io, 25, [0; 3]),
        SysResult::Error(Errno::Invalid)
    );
    assert_eq!(
        request(
            &mut r,
            p,
            &mut io,
            2,
            [h, STACK_BASE + 256, 4, 1, 0, 0, 0, 0]
        ),
        SysResult::Switch
    );
    r.exit(p.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    r.flush_io(&mut io).unwrap();
    r.tick().unwrap();
    r.poll_io(&mut io).unwrap();
    assert_eq!(io.net.reads, 3);
    r.exit(parent.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    r.flush_io(&mut io).unwrap();
    assert!(io.net.objects.is_empty());
}
#[test]
fn tcp6_fork_network_retain_and_domain_failures_roll_back_all_prior_service_effects() {
    let (mut r, p, mut io) = setup();
    let _file = open(&mut r, p, &mut io, OPEN_READ);
    let net = socket6(&mut r, p, &mut io, 0);
    let before = (r.stats().physical, r.stats().spaces);
    io.net.fail_inherit = true;
    assert_eq!(r.fork(p.pid, &mut io), Err(Errno::Permission));
    assert_eq!(io.files.actors, vec![p.pid.raw()]);
    assert_eq!(io.net.actors, vec![p.pid]);
    io.net.fail_inherit = false;
    io.net.fail_retain = true;
    assert_eq!(r.fork(p.pid, &mut io), Err(Errno::Io));
    assert_eq!(io.files.actors, vec![p.pid.raw()]);
    assert_eq!(io.net.actors, vec![p.pid]);
    assert_eq!(io.files.objects[&1].1, 1);
    assert_eq!(io.net.objects[&50_000], 1);
    assert_eq!((r.stats().physical, r.stats().spaces), before);
    io.net.fail_retain = false;
    let child = r.fork(p.pid, &mut io).unwrap();
    assert_eq!(io.net.objects[&50_000], 2);
    assert!(io.net.actors.contains(&child.pid));
    assert_eq!(
        invoke(&mut r, &mut io, 8, [net, 0, 0]),
        SysResult::Return(0)
    );
    assert_eq!(io.net.objects[&50_000], 1);
    r.exit(child.pid, Exit::Code(0)).unwrap();
    r.flush_io(&mut io).unwrap();
    assert!(io.net.objects.is_empty());
    assert_eq!(io.files.objects[&1].1, 1);
}
#[test]
fn tcp6_exec_cloexec_and_explicit_spawn_inheritance_preserve_exact_socket_references() {
    let (mut r, p, mut io) = setup();
    let keep = socket6(&mut r, p, &mut io, 0);
    let close = socket6(&mut r, p, &mut io, 1);
    r.tick().unwrap();
    let child = r
        .spawn_path(p.pid, "/bin/prog", &[], &[], &[keep], &mut io)
        .unwrap();
    assert_eq!(io.net.objects[&50_000], 2);
    assert_eq!(io.net.objects[&50_001], 1);
    r.exit(child.pid, Exit::Code(0)).unwrap();
    r.flush_io(&mut io).unwrap();
    r.tick().unwrap();
    let next = r.exec_path(p.pid, "/bin/prog", &[], &[], &mut io).unwrap();
    assert!(matches!(next, ExecOutcome::Replaced(_)));
    assert_eq!(io.net.objects.len(), 1);
    assert_eq!(io.net.objects[&50_000], 1);
    assert_eq!(io.net.actors, vec![p.pid]);
    assert_eq!(
        invoke(&mut r, &mut io, 8, [close, 0, 0]),
        SysResult::Error(Errno::BadHandle)
    );
    assert_eq!(
        invoke(&mut r, &mut io, 8, [keep, 0, 0]),
        SysResult::Return(0)
    );
    assert!(io.net.objects.is_empty());
}
