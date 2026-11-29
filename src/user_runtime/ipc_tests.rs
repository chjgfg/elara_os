use super::*;
fn transfer(r: &mut TestRuntime, h: u64, input: bool, bytes: &[u8]) -> SysResult {
    let p = r.current().unwrap();
    let space = r.process(p).unwrap().space;
    if !input {
        r.memory.write(space, STACK_BASE, bytes).unwrap();
    }
    call(
        r,
        &mut io(),
        u64::from(!input),
        [h, STACK_BASE, bytes.len() as u64],
    )
}
#[test]
fn pipes_preserve_bytes_backpressure_eof_and_broken_peer_without_device_fallback() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let [read, write] = r.pipe(p.pid, false).unwrap();
    assert_eq!(
        transfer(&mut r, read, true, b"x"),
        SysResult::Partial {
            completed: 0,
            external: 0,
            error: Errno::Again
        }
    );
    assert_eq!(
        transfer(&mut r, write, false, &[7; 256]),
        SysResult::Return(256)
    );
    assert_eq!(
        transfer(&mut r, write, false, &[8; 256]),
        SysResult::Return(256)
    );
    assert_eq!(
        transfer(&mut r, write, false, b"x"),
        SysResult::Partial {
            completed: 0,
            external: 0,
            error: Errno::Again
        }
    );
    assert_eq!(
        transfer(&mut r, read, true, &[0; 256]),
        SysResult::Return(256)
    );
    let mut bytes = [0; 256];
    r.read_user(p.pid, STACK_BASE, &mut bytes).unwrap();
    assert_eq!(bytes, [7; 256]);
    assert_eq!(
        call(&mut r, &mut io(), 8, [write, 0, 0]),
        SysResult::Return(0)
    );
    assert_eq!(
        transfer(&mut r, read, true, &[0; 256]),
        SysResult::Return(256)
    );
    r.read_user(p.pid, STACK_BASE, &mut bytes).unwrap();
    assert_eq!(bytes, [8; 256]);
    assert_eq!(
        transfer(&mut r, read, true, b"x"),
        SysResult::Return(0),
        "closed writer did not produce EOF"
    );
    let [read2, write2] = r.pipe(p.pid, false).unwrap();
    call(&mut r, &mut io(), 8, [read2, 0, 0]);
    r.sigaction(p.pid, 13, 1, 0).unwrap();
    assert_eq!(
        transfer(&mut r, write2, false, b"x"),
        SysResult::Partial {
            completed: 0,
            external: 0,
            error: Errno::BrokenPipe
        }
    );
    assert_eq!(
        transfer(&mut r, write, true, b"x"),
        SysResult::Error(Errno::BadHandle)
    );
    assert_eq!(
        transfer(&mut r, read, false, b"x"),
        SysResult::Error(Errno::Permission)
    );
}
#[test]
fn socketpair_is_full_duplex_and_pipe_ids_do_not_cross_runtimes_or_reuse() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let [a, b] = r.pipe(p.pid, true).unwrap();
    assert_eq!(transfer(&mut r, a, false, b"one"), SysResult::Return(3));
    assert_eq!(transfer(&mut r, b, false, b"two"), SysResult::Return(3));
    assert_eq!(transfer(&mut r, a, true, b"---"), SysResult::Return(3));
    let mut bytes = [0; 3];
    r.read_user(p.pid, STACK_BASE, &mut bytes).unwrap();
    assert_eq!(&bytes, b"two");
    assert_eq!(transfer(&mut r, b, true, b"---"), SysResult::Return(3));
    r.read_user(p.pid, STACK_BASE, &mut bytes).unwrap();
    assert_eq!(&bytes, b"one");
    let mut other = runtime();
    let q = other.spawn(&elf(), Spawn::default()).unwrap();
    other.dispatch().unwrap();
    let _ = other.pipe(q.pid, true).unwrap();
    assert_eq!(
        transfer(&mut other, a, true, b"x"),
        SysResult::Error(Errno::BadHandle)
    );
    call(&mut r, &mut io(), 8, [a, 0, 0]);
    call(&mut r, &mut io(), 8, [b, 0, 0]);
    r.collect_streams();
    assert!(r.streams.iter().all(Option::is_none));
    let next = r.pipe(p.pid, true).unwrap();
    assert!(!next.contains(&a) && !next.contains(&b));
}
#[test]
fn pipe_copyout_failure_does_not_create_endpoints_or_consume_capacity() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    assert_eq!(
        call(&mut r, &mut io(), 38, [USER_BASE, 0, 0]),
        SysResult::Error(Errno::Fault)
    );
    assert!(r.streams.iter().all(Option::is_none));
    assert!(r
        .process(p.pid)
        .unwrap()
        .handles
        .iter()
        .all(Option::is_none));
    assert_eq!(
        call(&mut r, &mut io(), 38, [STACK_BASE, 0, 0]),
        SysResult::Return(0)
    );
    let mut pair = [0; 16];
    r.read_user(p.pid, STACK_BASE, &mut pair).unwrap();
    assert_ne!(pair, [0; 16]);
}

#[test]
fn internal_dup_survives_fork_closes_to_eof_and_sigpipe_default_terminates() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let [read, write] = r.pipe(p.pid, false).unwrap();
    let copy = call(&mut r, &mut io(), 16, [write, 0, 0]).abi();
    assert!(copy > 0);
    let c = r.fork(p.pid, &mut io()).unwrap();
    r.exit(c.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    call(&mut r, &mut io(), 8, [write, 0, 0]);
    assert_eq!(
        transfer(&mut r, copy as u64, false, b"ok"),
        SysResult::Return(2)
    );
    call(&mut r, &mut io(), 8, [copy as u64, 0, 0]);
    assert_eq!(transfer(&mut r, read, true, b"--"), SysResult::Return(2));
    assert_eq!(transfer(&mut r, read, true, b"-"), SysResult::Return(0));
    let [read, write] = r.pipe(p.pid, false).unwrap();
    call(&mut r, &mut io(), 8, [read, 0, 0]);
    assert_eq!(transfer(&mut r, write, false, b"x"), SysResult::Switch);
    assert!(matches!(
        r.state(p.pid),
        Ok(ProcessState::Zombie {
            exit: Exit::Signal(13),
            ..
        })
    ));
}
