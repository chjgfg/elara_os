use super::*;
fn socket6(r: &mut TestRuntime, p: Boot, io: &mut impl DeviceIo, flags: u64) -> u64 {
    let result = request(r, p, io, 0, [5, 1200, 0, 1, 3, flags, 1300, 0]);
    assert!(result.abi() > 0, "UDP6 open: {result:?}");
    result.abi() as u64
}
#[test]
fn udp6_open_preserves_network_order_all_address_bits_rights_and_cloexec() {
    let (mut r, p, mut io) = setup();
    for (rights, flags) in [(1, 0), (2, 1), (3, 0)] {
        let h = request(
            &mut r,
            p,
            &mut io,
            0,
            [
                5,
                65535,
                0x20010db812345678,
                0x90abcdef01234567,
                rights,
                flags,
                65534,
                0,
            ],
        );
        assert!(h.abi() > 0);
        assert_eq!(
            io.net.udp6_opened.last(),
            Some(&(
                p.pid,
                Udp6Open {
                    local_port: 65535,
                    peer: SocketAddress6 {
                        ipv6: [
                            0x20, 1, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef, 1,
                            0x23, 0x45, 0x67
                        ],
                        port: 65534
                    },
                    read: rights & 1 != 0,
                    write: rights & 2 != 0,
                }
            ))
        );
        let process = r.process(p.pid).unwrap();
        let handle = process
            .handles
            .iter()
            .flatten()
            .find(|row| row.token == h.abi() as u64)
            .unwrap();
        assert_eq!(handle.cloexec, flags == 1);
        assert!(matches!(
            handle.kind,
            crate::user_runtime::ipc::Kind::Network
        ));
        assert_eq!(
            invoke(&mut r, &mut io, 8, [h.abi() as u64, 0, 0]),
            SysResult::Return(0)
        );
    }
    assert!(io.net.tcp_opened.is_empty() && io.net.objects.is_empty());
    assert_eq!(r.io_totals(), (3, 0));
}
#[test]
fn udp6_malformed_words_and_request_faults_fail_before_backend_or_budget() {
    let (mut r, p, mut io) = setup();
    let valid = [5, 1200, 0, 1, 3, 0, 1300, 0];
    let before = r.io_totals();
    for (at, bad) in [
        (0, 0),
        (0, 6),
        (1, 0),
        (1, 65536),
        (4, 0),
        (4, 4),
        (5, 2),
        (6, 0),
        (6, 65536),
        (7, 1),
    ] {
        let mut words = valid;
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
        (6, STACK_BASE, 64, Errno::Invalid),
    ] {
        assert_eq!(
            invoke(&mut r, &mut io, 49, [op, ptr, len]),
            SysResult::Error(error)
        );
    }
    assert!(
        io.net.udp6_opened.is_empty() && io.net.objects.is_empty() && io.net.tcp_opened.is_empty()
    );
    assert_eq!(r.io_totals(), before);
    assert_eq!(r.stats().physical.pinned, 0);
}
#[test]
fn udp6_usercopy_rights_short_buffer_and_empty_datagrams_reuse_original_gates() {
    let (mut r, p, mut io) = setup();
    let h = socket6(&mut r, p, &mut io, 0);
    io.net.queued.push_back(b"data".to_vec());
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
    let before = r.io_totals();
    assert_eq!(
        request(&mut r, p, &mut io, 2, [h, base + 4094, 4, 0, 0, 0, 0, 0]),
        SysResult::Error(Errno::Fault)
    );
    assert_eq!(io.net.reads, 0);
    assert_eq!(r.io_totals(), before);
    assert_eq!(
        request(
            &mut r,
            p,
            &mut io,
            2,
            [h, STACK_BASE + 256, 2, 0, 0, 0, 0, 0]
        ),
        SysResult::Error(Errno::TooBig)
    );
    assert_eq!(io.net.queued.len(), 1);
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
    assert_eq!(&out, b"data");
    io.net.queued.push_back(Vec::new());
    let before = r.io_totals();
    for op in [2, 1] {
        assert_eq!(
            request(
                &mut r,
                p,
                &mut io,
                op,
                [h, STACK_BASE + 256, 0, 0, 0, 0, 0, 0]
            ),
            SysResult::Return(0)
        );
    }
    assert_eq!(r.io_totals(), (before.0 + 2, before.1));
    assert_eq!(io.net.sent, vec![Vec::<u8>::new()]);
    let read_only = request(&mut r, p, &mut io, 0, [5, 1201, 0, 1, 1, 0, 1300, 0]).abi() as u64;
    let write_only = request(&mut r, p, &mut io, 0, [5, 1202, 0, 1, 2, 0, 1300, 0]).abi() as u64;
    let before = r.io_totals();
    let reads = io.net.reads;
    for (op, h) in [(1, read_only), (2, write_only)] {
        assert_eq!(
            request(
                &mut r,
                p,
                &mut io,
                op,
                [h, STACK_BASE + 256, 0, 0, 0, 0, 0, 0]
            ),
            SysResult::Error(Errno::Permission)
        );
    }
    assert_eq!(io.net.reads, reads);
    assert_eq!(r.io_totals(), before);
    assert_eq!(r.stats().physical.pinned, 0);
}
#[test]
fn udp6_wrong_provider_cannot_transfer_or_partially_release_file_and_socket() {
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
fn udp6_original_task_budget_wait_is_free_and_failure_retains_full_reservation() {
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
fn udp6_blocking_network_wait_revalidates_on_wake_without_retaining_user_pins() {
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
fn udp6_interrupted_wait_can_restart_but_exited_process_never_replays_it() {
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
fn udp6_fork_network_retain_and_domain_failures_roll_back_all_prior_service_effects() {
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
    assert_eq!(io.net.objects[&40_000], 1);
    assert_eq!((r.stats().physical, r.stats().spaces), before);
    io.net.fail_retain = false;
    let child = r.fork(p.pid, &mut io).unwrap();
    assert_eq!(io.net.objects[&40_000], 2);
    assert!(io.net.actors.contains(&child.pid));
    assert_eq!(
        invoke(&mut r, &mut io, 8, [net, 0, 0]),
        SysResult::Return(0)
    );
    assert_eq!(io.net.objects[&40_000], 1);
    r.exit(child.pid, Exit::Code(0)).unwrap();
    r.flush_io(&mut io).unwrap();
    assert!(io.net.objects.is_empty());
    assert_eq!(io.files.objects[&1].1, 1);
}
#[test]
fn udp6_exec_cloexec_and_explicit_spawn_inheritance_preserve_exact_socket_references() {
    let (mut r, p, mut io) = setup();
    let keep = socket6(&mut r, p, &mut io, 0);
    let close = socket6(&mut r, p, &mut io, 1);
    r.tick().unwrap();
    let child = r
        .spawn_path(p.pid, "/bin/prog", &[], &[], &[keep], &mut io)
        .unwrap();
    assert_eq!(io.net.objects[&40_000], 2);
    assert_eq!(io.net.objects[&40_001], 1);
    r.exit(child.pid, Exit::Code(0)).unwrap();
    r.flush_io(&mut io).unwrap();
    r.tick().unwrap();
    let next = r.exec_path(p.pid, "/bin/prog", &[], &[], &mut io).unwrap();
    assert!(matches!(next, ExecOutcome::Replaced(_)));
    assert_eq!(io.net.objects.len(), 1);
    assert_eq!(io.net.objects[&40_000], 1);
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
