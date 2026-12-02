use super::*;

fn backlog6(r: &mut TestRuntime, p: Boot, io: &mut Both, rights: u64, flags: u64) -> u64 {
    let result = request(r, p, io, 0, [8, 1200, 0, 0, rights, flags, 2, 0]);
    assert!(result.abi() > 0);
    result.abi() as u64
}
fn ready6(io: &mut Both) {
    io.net.accept_peers6.push_back(SocketAddress6 {
        ipv6: [
            0x20, 1, 0xd, 0xb8, 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef, 1, 0x23, 0x45, 0x67,
        ],
        port: 53000,
    });
}

#[test]
fn listener6_legacy_provider_returns_explicit_not_implemented_without_ipv4_fallback() {
    struct Old(ServiceKey);
    impl SocketServices for Old {
        fn key(&self) -> &ServiceKey {
            &self.0
        }
        fn open_udp(&mut self, _: Pid, _: UdpOpen) -> Result<u64, Errno> {
            panic!("no listener6 UDP fallback")
        }
        fn open_listener(&mut self, _: Pid, _: TcpListen) -> Result<u64, Errno> {
            panic!("no listener6 IPv4 fallback")
        }
        fn accept(&mut self, _: u64, _: bool, _: bool) -> Result<TcpAccepted, Errno> {
            panic!("no accept6 IPv4 fallback")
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
    let (_, p, _) = setup();
    let mut old = Old(ServiceKey::new().unwrap());
    assert_eq!(
        old.open_listener6(
            p.pid,
            TcpListen {
                local_port: 80,
                backlog: 2,
                read: true,
                write: true
            }
        ),
        Err(Errno::NotImplemented)
    );
    assert_eq!(old.accept6(1, true, true), Err(Errno::NotImplemented));
}

#[test]
fn listener6_open_and_accept_copy_exact_twenty_bytes_across_pages_and_keep_stream_kind() {
    let (mut r, p, mut io) = setup();
    let listener = backlog6(&mut r, p, &mut io, 3, 1);
    assert_eq!(
        io.net.listeners6[0].1,
        TcpListen {
            local_port: 1200,
            backlog: 2,
            read: true,
            write: true
        }
    );
    let h = r
        .process(p.pid)
        .unwrap()
        .handles
        .iter()
        .flatten()
        .copied()
        .find(|h| h.token == listener)
        .unwrap();
    assert_eq!((h.read, h.write, h.cloexec), (true, true, true));
    assert!(h.kind == crate::user_runtime::ipc::Kind::NetworkListener);
    ready6(&mut io);
    let ptr = STACK_BASE + PAGE_SIZE - 10;
    r.memory.write(p.space, ptr, &[0xa5; 22]).unwrap();
    let result = request(&mut r, p, &mut io, 6, [listener, ptr, 1, 1, 0, 0, 0, 0]);
    assert!(result.abi() > 0);
    let mut bytes = [0; 22];
    r.read_user(p.pid, ptr, &mut bytes).unwrap();
    assert_eq!(
        bytes,
        [
            0x20, 1, 0xd, 0xb8, 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef, 1, 0x23, 0x45,
            0x67, 8, 207, 0, 0, 0xa5, 0xa5
        ]
    );
    let h = r
        .process(p.pid)
        .unwrap()
        .handles
        .iter()
        .flatten()
        .copied()
        .find(|h| h.token == result.abi() as u64)
        .unwrap();
    assert_eq!((h.read, h.write, h.cloexec), (true, false, true));
    assert!(h.kind == crate::user_runtime::ipc::Kind::NetworkStream);
    assert_eq!(r.stats().physical.pinned, 0);
    assert_eq!(io.net.accepts, 1);
}

#[test]
fn listener6_malformed_backlog_and_accept_frames_fail_before_backend_or_charge() {
    let (mut r, p, mut io) = setup();
    let before = r.io_totals();
    for (at, bad) in [
        (0, 0),
        (0, 9),
        (1, 0),
        (1, 65536),
        (2, 1),
        (3, 1),
        (4, 0),
        (4, 4),
        (5, 2),
        (6, 0),
        (6, 5),
        (6, u64::MAX),
        (7, 1),
    ] {
        let mut words = [8, 1200, 0, 0, 3, 0, 2, 0];
        words[at] = bad;
        assert_eq!(
            request(&mut r, p, &mut io, 0, words),
            SysResult::Error(Errno::Invalid)
        );
    }
    assert!(io.net.listeners6.is_empty());
    assert_eq!(r.io_totals(), before);
    let listener = backlog6(&mut r, p, &mut io, 3, 0);
    ready6(&mut io);
    let before = r.io_totals();
    for (at, bad) in [(2, 0), (2, 4), (3, 2), (4, 2), (5, 1), (6, 1), (7, 1)] {
        let mut words = [listener, 0, 3, 0, 0, 0, 0, 0];
        words[at] = bad;
        assert_eq!(
            request(&mut r, p, &mut io, 6, words),
            SysResult::Error(Errno::Invalid)
        );
    }
    assert_eq!(
        request(&mut r, p, &mut io, 7, [listener, 0, 3, 0, 0, 0, 0, 0]),
        SysResult::Error(Errno::Invalid)
    );
    assert_eq!(io.net.accepts, 0);
    assert_eq!(io.net.accept_peers6.len(), 1);
    assert_eq!(r.io_totals(), before);
}

#[test]
fn listener6_twenty_byte_write_preflight_rejects_readonly_second_page_without_dequeue() {
    let (mut r, p, mut io) = setup();
    let listener = backlog6(&mut r, p, &mut io, 3, 0);
    ready6(&mut io);
    let base = USER_BASE + 0x400000;
    r.memory
        .map(p.space, base, 1, Permissions::WRITE, Source::Anonymous)
        .unwrap();
    r.memory
        .map(
            p.space,
            base + PAGE_SIZE,
            1,
            Permissions::READ,
            Source::Anonymous,
        )
        .unwrap();
    let before = r.io_totals();
    for ptr in [
        base + PAGE_SIZE - 8,
        USER_BASE + 4096,
        STACK_BASE - 4,
        u64::MAX - 19,
        USER_END - 8,
    ] {
        assert_eq!(
            request(&mut r, p, &mut io, 6, [listener, ptr, 3, 0, 0, 0, 0, 0]),
            SysResult::Error(Errno::Fault)
        );
    }
    assert_eq!(r.io_totals(), before);
    assert_eq!(io.net.accepts, 0);
    assert_eq!(io.net.accept_peers6.len(), 1);
    assert_eq!(r.stats().physical.pinned, 0);
}

#[test]
fn listener6_wrong_family_and_handle_kind_preserve_ready_peer_and_listener_authority() {
    let (mut r, p, mut io) = setup();
    let listener = backlog6(&mut r, p, &mut io, 1, 0);
    ready6(&mut io);
    let v4 = backlog(&mut r, p, &mut io, 3);
    ready_peer(&mut io);
    assert_eq!(
        request(&mut r, p, &mut io, 4, [listener, 0, 1, 0, 0, 0, 0, 0]),
        SysResult::Error(Errno::Invalid)
    );
    assert_eq!(
        request(&mut r, p, &mut io, 6, [v4, 0, 3, 0, 0, 0, 0, 0]),
        SysResult::Error(Errno::Invalid)
    );
    let datagram = socket(&mut r, p, &mut io, 0);
    let before = r.io_totals();
    assert_eq!(
        request(&mut r, p, &mut io, 6, [datagram, 0, 3, 0, 0, 0, 0, 0]),
        SysResult::Error(Errno::BadHandle)
    );
    assert_eq!(
        request(&mut r, p, &mut io, 6, [listener, 0, 3, 0, 0, 0, 0, 0]),
        SysResult::Error(Errno::Permission)
    );
    assert_eq!(
        request(
            &mut r,
            p,
            &mut io,
            1,
            [listener, STACK_BASE + 256, 1, 0, 0, 0, 0, 0]
        ),
        SysResult::Error(Errno::BadHandle)
    );
    assert_eq!(r.io_totals(), before);
    assert_eq!(io.net.accepts, 0);
    assert_eq!(io.net.accept_peers6.len(), 1);
    assert_eq!(io.net.accept_peers.len(), 1);
    assert!(request(&mut r, p, &mut io, 6, [listener, 0, 1, 0, 0, 0, 0, 0]).abi() > 0);
}

#[test]
fn listener6_handle_capacity_and_provider_identity_fail_before_pending_peer_is_removed() {
    let (mut r, p, mut io) = setup();
    let listener = backlog6(&mut r, p, &mut io, 3, 0);
    ready6(&mut io);
    let original = core::mem::replace(&mut io.net.key, ServiceKey::new().unwrap());
    let before = r.io_totals();
    assert_eq!(
        request(&mut r, p, &mut io, 6, [listener, 0, 3, 0, 0, 0, 0, 0]),
        SysResult::Error(Errno::Permission)
    );
    assert_eq!(r.io_totals(), before);
    io.net.key = original;
    while r.grant(p.pid, 88, true, true).is_ok() {}
    let before = r.io_totals();
    assert_eq!(
        request(&mut r, p, &mut io, 6, [listener, 0, 3, 0, 0, 0, 0, 0]),
        SysResult::Error(Errno::TooManyFiles)
    );
    assert_eq!(r.io_totals(), before);
    assert_eq!(io.net.accepts, 0);
    assert_eq!(io.net.accept_peers6.len(), 1);
}

#[test]
fn listener6_blocking_accept_reuses_task_budget_and_releases_pins_before_wake() {
    use crate::task_runtime::policy::Bandwidth;
    let mut r = runtime();
    let p = r
        .spawn(
            &elf(),
            Spawn {
                bandwidth: Bandwidth {
                    bytes: 1,
                    period: 1,
                    burst: 1,
                },
                ..Spawn::default()
            },
        )
        .unwrap();
    r.dispatch().unwrap();
    let mut io = Both::new(p.pid);
    let listener = backlog6(&mut r, p, &mut io, 3, 0);
    assert_eq!(
        request(&mut r, p, &mut io, 6, [listener, 0, 3, 0, 0, 0, 0, 0]),
        SysResult::Error(Errno::Again)
    );
    assert_eq!(io.net.accepts, 0);
    assert_eq!(r.io_totals(), (1, 0));
    r.tick().unwrap();
    assert_eq!(
        request(
            &mut r,
            p,
            &mut io,
            6,
            [listener, STACK_BASE + PAGE_SIZE - 10, 3, 0, 1, 0, 0, 0]
        ),
        SysResult::Switch
    );
    assert_eq!(io.net.accepts, 1);
    assert_eq!(r.stats().physical.pinned, 0);
    ready6(&mut io);
    r.tick().unwrap();
    r.poll_io(&mut io).unwrap();
    assert_eq!(io.net.accepts, 2);
    assert!(io.net.objects.contains_key(&70_000));
    assert_eq!(r.io_totals(), (3, 0));
    assert_eq!(r.stats().physical.pinned, 0);
}

#[test]
fn listener6_interrupted_accept_restarts_once_and_revalidates_original_provider() {
    let (mut r, parent, mut io) = setup();
    let listener = backlog6(&mut r, parent, &mut io, 3, 0);
    let p = r.fork(parent.pid, &mut io).unwrap();
    while r.dispatch().unwrap().unwrap().pid != p.pid {}
    assert_eq!(
        request(&mut r, p, &mut io, 6, [listener, 0, 3, 0, 1, 0, 0, 0]),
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
    ready6(&mut io);
    let original = core::mem::replace(&mut io.net.key, ServiceKey::new().unwrap());
    assert_eq!(
        invoke(&mut r, &mut io, 25, [0, 0, 0]),
        SysResult::Error(Errno::Permission)
    );
    assert_eq!(io.net.accepts, 1);
    io.net.key = original;
    assert!(invoke(&mut r, &mut io, 25, [0, 0, 0]).abi() > 0);
    assert_eq!(io.net.accepts, 2);
    assert_eq!(r.stats().physical.pinned, 0);
}

#[test]
fn listener6_dup_fork_exit_keep_accepted_stream_independent_and_reclaim_exact_references() {
    let (mut r, p, mut io) = setup();
    let listener = backlog6(&mut r, p, &mut io, 3, 0);
    ready6(&mut io);
    let accepted = request(&mut r, p, &mut io, 6, [listener, 0, 3, 0, 0, 0, 0, 0]).abi();
    assert!(accepted > 0);
    let duplicate = invoke(&mut r, &mut io, 16, [listener, 0, 0]);
    assert!(duplicate.abi() > 0);
    let child = r.fork(p.pid, &mut io).unwrap();
    assert_eq!(io.net.objects[&60_000], 4);
    assert_eq!(io.net.objects[&70_000], 2);
    assert_eq!(
        invoke(&mut r, &mut io, 8, [listener, 0, 0]),
        SysResult::Return(0)
    );
    assert_eq!(
        invoke(&mut r, &mut io, 8, [duplicate.abi() as u64, 0, 0]),
        SysResult::Return(0)
    );
    assert_eq!(io.net.objects[&70_000], 2);
    r.exit(child.pid, Exit::Code(0)).unwrap();
    r.flush_io(&mut io).unwrap();
    assert!(!io.net.objects.contains_key(&60_000));
    assert_eq!(io.net.objects[&70_000], 1);
    r.exit(p.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    r.flush_io(&mut io).unwrap();
    assert!(io.net.objects.is_empty());
    assert!(io.net.actors.is_empty());
    assert_eq!(r.stats().physical.pinned, 0);
}
