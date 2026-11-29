use super::*;
#[test]
fn waitpid_stop_blocks_until_child_detaches_and_continue_is_observable_once() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let c = r.fork(p.pid, &mut io()).unwrap();
    assert_eq!(
        call(&mut r, &mut io(), 47, [c.pid.raw(), 2, 0]),
        SysResult::Switch
    );
    r.dispatch().unwrap();
    assert_eq!(r.current(), Some(c.pid));
    r.signal(c.pid, c.pid.raw(), 19, false).unwrap();
    r.tick().unwrap();
    r.poll_io(&mut io()).unwrap();
    assert_eq!(
        r.execution(p.pid).unwrap().state,
        ProcessState::Blocked,
        "reported stop before remote detach"
    );
    r.dispatch().unwrap();
    r.poll_io(&mut io()).unwrap();
    let boot = r.dispatch().unwrap().unwrap();
    assert_eq!(boot.pid, p.pid);
    assert_eq!(boot.resume, Some(0x4_0000_0000 | 19));
    assert_eq!(
        call(&mut r, &mut io(), 47, [c.pid.raw(), 3, 0]),
        SysResult::Error(Errno::Again)
    );
    r.signal(p.pid, c.pid.raw(), 18, false).unwrap();
    assert_eq!(
        call(&mut r, &mut io(), 47, [c.pid.raw(), 5, 0]),
        SysResult::Return(0x5_0000_0000)
    );
    assert_eq!(
        call(&mut r, &mut io(), 47, [c.pid.raw(), 5, 0]),
        SysResult::Error(Errno::Again)
    );
}
#[test]
fn signals_mask_pending_user_handler_and_trusted_sigreturn_restore_state() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    assert_eq!(
        r.sigaction(p.pid, 10, USER_BASE + 4096, USER_BASE + 4100),
        Ok(0)
    );
    assert_eq!(r.sigmask(p.pid, 0, 1 << 9), Ok(0));
    r.signal(p.pid, p.pid.raw(), 10, false).unwrap();
    assert_eq!(r.prepare_signal(p.pid, USER_END - 512), Ok(None));
    assert_eq!(
        call(&mut r, &mut io(), 43, [0; 3]),
        SysResult::Return(1 << 9)
    );
    r.sigmask(p.pid, 1, 1 << 9).unwrap();
    let delivery = r.prepare_signal(p.pid, USER_END - 512).unwrap().unwrap();
    assert_eq!(delivery.number, 10);
    assert_eq!(delivery.handler, USER_BASE + 4096);
    assert_eq!(delivery.stack & 15, 8);
    let mut frame = [0; 8];
    r.read_user(p.pid, delivery.stack, &mut frame).unwrap();
    assert_eq!(u64::from_le_bytes(frame), USER_BASE + 4100);
    r.signal(p.pid, p.pid.raw(), 10, false).unwrap();
    assert_eq!(r.prepare_signal(p.pid, USER_END - 512), Ok(None));
    assert_eq!(call(&mut r, &mut io(), 44, [0; 3]), SysResult::SignalReturn);
    assert!(r.prepare_signal(p.pid, USER_END - 512).unwrap().is_some());
    assert_eq!(call(&mut r, &mut io(), 44, [0; 3]), SysResult::SignalReturn);
    assert_eq!(
        call(&mut r, &mut io(), 44, [0; 3]),
        SysResult::Error(Errno::Invalid)
    );
}
#[test]
fn process_groups_stop_continue_terminal_and_kill_preserve_offcpu_reclamation() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.grant(p.pid, 44, true, false).unwrap();
    r.bind_terminal(p.pid, 44).unwrap();
    r.dispatch().unwrap();
    let c = r.fork(p.pid, &mut io()).unwrap();
    r.setpgid(p.pid, c.pid.raw(), 0).unwrap();
    r.foreground(p.pid, c.pid.raw()).unwrap();
    assert_eq!(r.terminal_input(26), Ok(true));
    assert_eq!(r.state(c.pid), Ok(ProcessState::Suspended));
    assert_eq!(r.state(p.pid), Ok(ProcessState::Live));
    r.signal(p.pid, c.pid.raw(), 18, true).unwrap();
    assert_eq!(r.state(c.pid), Ok(ProcessState::Live));
    assert_eq!(r.sigaction(c.pid, 9, 1, 0), Err(Errno::Invalid));
    r.sigmask(c.pid, 2, u32::MAX).unwrap();
    r.signal(p.pid, c.pid.raw(), 19, false).unwrap();
    assert_eq!(
        r.state(c.pid),
        Ok(ProcessState::Suspended),
        "STOP was masked"
    );
    r.signal(p.pid, c.pid.raw(), 9, false).unwrap();
    assert!(
        matches!(
            r.state(c.pid),
            Ok(ProcessState::Zombie {
                exit: Exit::Signal(9),
                ..
            })
        ),
        "KILL was masked"
    );
    r.dispatch().unwrap();
    assert_eq!(r.wait(p.pid, c.pid), Ok(Wait::Exited(Exit::Signal(9))));
}
#[test]
fn foreign_sessions_and_nonexecutable_handlers_are_rejected_and_wait_is_interrupted() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let q = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    assert_eq!(
        r.signal(p.pid, q.pid.raw(), 9, false),
        Err(Errno::Permission)
    );
    assert_eq!(
        r.sigaction(p.pid, 10, STACK_BASE, USER_BASE + 4096),
        Err(Errno::Permission)
    );
    r.sigaction(p.pid, 10, USER_BASE + 4096, USER_BASE + 4100)
        .unwrap();
    assert_eq!(call(&mut r, &mut io(), 26, [100, 0, 0]), SysResult::Switch);
    r.dispatch().unwrap();
    r.signal(p.pid, p.pid.raw(), 10, false).unwrap();
    let t = r.execution(p.pid).unwrap();
    assert_eq!(t.state, ProcessState::Live);
    assert_eq!(t.resume, Some(-(Errno::Interrupted as i64)));
}
