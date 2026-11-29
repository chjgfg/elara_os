use super::*;
fn call(r: &mut TestRuntime, io: &mut impl DeviceIo, n: u64, args: [u64; 3]) -> SysResult {
    r.syscall(Call { number: n, args }, io)
}
struct Delayed {
    ready: bool,
    calls: usize,
    partial: bool,
}
impl DeviceIo for Delayed {
    fn read(&mut self, _: u64, out: &mut [u8]) -> IoResult {
        self.calls += 1;
        if self.ready {
            out[0] = b'R';
            IoResult::Complete(1)
        } else {
            IoResult::Failed {
                completed: 0,
                error: Errno::Again,
            }
        }
    }
    fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
        self.calls += 1;
        IoResult::Failed {
            completed: usize::from(self.partial),
            error: Errno::Again,
        }
    }
}
fn delayed() -> Delayed {
    Delayed {
        ready: false,
        calls: 0,
        partial: false,
    }
}

#[test]
fn blocking_io_sleeps_without_pins_and_consumes_completion_once() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let fd = r.grant(p.pid, 1, true, true).unwrap();
    r.dispatch().unwrap();
    let mut io = delayed();
    assert_eq!(
        call(&mut r, &mut io, 22, [fd, USER_END - 16, 1]),
        SysResult::Switch
    );
    assert_eq!(r.state(p.pid), Ok(ProcessState::Blocked));
    assert_eq!(r.dispatch().unwrap(), None);
    r.poll_io(&mut io).unwrap();
    assert_eq!(io.calls, 1);
    r.tick().unwrap();
    io.ready = true;
    r.poll_io(&mut io).unwrap();
    let next = r.dispatch().unwrap().unwrap();
    assert_eq!(next.resume, Some(1));
    r.poll_io(&mut io).unwrap();
    assert_eq!(io.calls, 2);
    let mut b = [0];
    r.read_user(p.pid, USER_END - 16, &mut b).unwrap();
    assert_eq!(b, [b'R']);
    assert_eq!(r.dispatch().unwrap().unwrap().resume, None);
    r.exit(p.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    assert_eq!(r.stats().physical.free, 128, "blocking call retained a pin");
}

#[test]
fn cancellation_is_parent_scoped_and_restart_revalidates_handle() {
    let mut r = runtime();
    let parent = r.spawn(&elf(), Spawn::default()).unwrap();
    let child = r
        .spawn(
            &elf(),
            Spawn {
                parent: Some(parent.pid),
                ..Spawn::default()
            },
        )
        .unwrap();
    let stranger = r.spawn(&elf(), Spawn::default()).unwrap();
    let fd = r.grant(child.pid, 1, true, false).unwrap();
    let mut io = delayed();
    while r.dispatch().unwrap().unwrap().pid != child.pid {}
    assert_eq!(
        call(&mut r, &mut io, 22, [fd, USER_END - 16, 1]),
        SysResult::Switch
    );
    assert_eq!(r.interrupt(stranger.pid, child.pid), Err(Errno::Permission));
    assert_eq!(r.interrupt(parent.pid, child.pid), Ok(()));
    let mut resumed = None;
    for _ in 0..3 {
        let b = r.dispatch().unwrap().unwrap();
        if b.pid == child.pid {
            resumed = b.resume;
            break;
        }
    }
    assert_eq!(resumed, Some(-4));
    assert_eq!(call(&mut r, &mut io, 8, [fd, 0, 0]), SysResult::Return(0));
    io.ready = true;
    assert_eq!(
        call(&mut r, &mut io, 25, [0; 3]),
        SysResult::Error(Errno::BadHandle)
    );
    assert_eq!(
        io.calls, 1,
        "restart performed I/O through revoked capability"
    );
    assert_eq!(
        call(&mut r, &mut io, 25, [0; 3]),
        SysResult::Error(Errno::Invalid)
    );
}

#[test]
fn partial_write_is_never_restarted_or_replayed() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let fd = r.grant(p.pid, 1, false, true).unwrap();
    r.dispatch().unwrap();
    let mut io = delayed();
    io.partial = true;
    assert_eq!(call(&mut r, &mut io, 23, [fd, p.entry, 8]).abi(), 1);
    assert_eq!(r.state(p.pid), Ok(ProcessState::Live));
    assert_eq!(
        call(&mut r, &mut io, 25, [0; 3]),
        SysResult::Error(Errno::Invalid)
    );
    r.tick().unwrap();
    r.poll_io(&mut io).unwrap();
    assert_eq!(io.calls, 1, "partial write replayed");
}

#[test]
fn absolute_sleep_and_cancelled_child_wait_restart_keep_deadline_and_status() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let mut io = delayed();
    assert_eq!(call(&mut r, &mut io, 26, [2, 0, 0]), SysResult::Switch);
    r.dispatch().unwrap();
    r.tick().unwrap();
    r.poll_io(&mut io).unwrap();
    assert_eq!(r.dispatch().unwrap(), None);
    r.tick().unwrap();
    r.poll_io(&mut io).unwrap();
    assert_eq!(r.dispatch().unwrap().unwrap().resume, Some(0));
    assert_eq!(call(&mut r, &mut io, 26, [1, 0, 0]), SysResult::Return(0));
    let child = r
        .spawn(
            &elf(),
            Spawn {
                parent: Some(p.pid),
                ..Spawn::default()
            },
        )
        .unwrap();
    assert_eq!(
        call(&mut r, &mut io, 3, [child.pid.raw(), 0, 0]),
        SysResult::Switch
    );
    // Privileged self-interruption is allowed only while a live caller exists;
    // parent/root injection is intentionally unavailable for a waiting process.
    assert_eq!(r.interrupt(child.pid, p.pid), Err(Errno::Permission));
    r.exit(child.pid, Exit::Code(19)).unwrap();
    assert_eq!(r.dispatch().unwrap().unwrap().resume, Some(19));
}

#[test]
fn cancelled_sleep_restart_retains_original_absolute_deadline() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let c = r
        .spawn(
            &elf(),
            Spawn {
                parent: Some(p.pid),
                ..Spawn::default()
            },
        )
        .unwrap();
    let mut io = delayed();
    while r.dispatch().unwrap().unwrap().pid != c.pid {}
    assert_eq!(call(&mut r, &mut io, 26, [2, 0, 0]), SysResult::Switch);
    r.interrupt(p.pid, c.pid).unwrap();
    r.tick().unwrap();
    r.tick().unwrap();
    while r.dispatch().unwrap().unwrap().pid != c.pid {}
    assert_eq!(call(&mut r, &mut io, 25, [0; 3]), SysResult::Return(0));
    assert_eq!(r.state(c.pid), Ok(ProcessState::Live));
}

#[test]
fn forked_read_only_buffers_can_be_pinned_before_and_after_child_reclaim() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let fd = r.grant(p.pid, 1, false, true).unwrap();
    r.dispatch().unwrap();
    let mut io = delayed();
    io.partial = true;
    let child = r.fork(p.pid, &mut io).unwrap();
    for _ in 0..2 {
        assert_eq!(
            call(&mut r, &mut io, 1, [fd, p.entry, 8]).abi(),
            1,
            "read pin rejected immutable COW"
        );
        if r.state(child.pid).is_ok_and(|s| s == ProcessState::Live) {
            r.exit(child.pid, Exit::Code(0)).unwrap();
            while r.dispatch().unwrap().unwrap().pid != p.pid {}
        }
    }
    assert_eq!(r.wait(p.pid, child.pid), Ok(Wait::Exited(Exit::Code(0))));
}

#[test]
fn read_pin_cannot_be_upgraded_through_cow_or_forked_until_unpinned() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let address = USER_END - 16;
    r.memory.write(p.space, address, b"A").unwrap();
    let child = r.fork(p.pid, &mut io()).unwrap();
    assert_eq!(r.memory.pin(p.space, address), Err(VmError::Busy));
    assert_eq!(
        r.memory.pin_access(p.space, address, Access::Read),
        Ok(()),
        "read-only COW pin"
    );
    let before = r.stats();
    assert_eq!(
        r.memory.write(p.space, address, b"B").unwrap_err().error,
        VmError::Pinned
    );
    assert_eq!(r.stats(), before);
    assert!(r.fork(p.pid, &mut io()).is_err());
    r.memory.unpin(p.space, address).unwrap();
    r.memory
        .pin_access(p.space, address, Access::Write)
        .unwrap();
    r.memory.write(p.space, address, b"B").unwrap();
    r.memory.unpin(p.space, address).unwrap();
    let mut byte = [0];
    r.read_user(child.pid, address, &mut byte).unwrap();
    assert_eq!(&byte, b"A");
    r.read_user(p.pid, address, &mut byte).unwrap();
    assert_eq!(&byte, b"B");
}

#[test]
fn parent_can_interrupt_child_wait_and_restart_consumes_grandchild_status_once() {
    let mut r = runtime();
    let grandparent = r.spawn(&elf(), Spawn::default()).unwrap();
    let parent = r
        .spawn(
            &elf(),
            Spawn {
                parent: Some(grandparent.pid),
                ..Spawn::default()
            },
        )
        .unwrap();
    let child = r
        .spawn(
            &elf(),
            Spawn {
                parent: Some(parent.pid),
                ..Spawn::default()
            },
        )
        .unwrap();
    let mut io = delayed();
    while r.dispatch().unwrap().unwrap().pid != parent.pid {}
    assert_eq!(
        call(&mut r, &mut io, 3, [child.pid.raw(), 0, 0]),
        SysResult::Switch
    );
    r.interrupt(grandparent.pid, parent.pid).unwrap();
    while r.dispatch().unwrap().unwrap().pid != parent.pid {}
    assert_eq!(call(&mut r, &mut io, 25, [0; 3]), SysResult::Switch);
    r.exit(child.pid, Exit::Code(23)).unwrap();
    let mut resumed = None;
    for _ in 0..4 {
        let b = r.dispatch().unwrap().unwrap();
        if b.pid == parent.pid {
            resumed = b.resume;
            break;
        }
    }
    assert_eq!(resumed, Some(23));
    assert_eq!(
        call(&mut r, &mut io, 25, [0; 3]),
        SysResult::Error(Errno::Invalid)
    );
    assert_eq!(
        call(&mut r, &mut io, 3, [child.pid.raw(), 0, 0]),
        SysResult::Error(Errno::NoChild)
    );
}

#[test]
fn cow_read_pin_rejects_write_even_after_other_owner_exits() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let child = r.fork(p.pid, &mut io()).unwrap();
    let address = USER_END - 16;
    r.memory.pin_access(p.space, address, Access::Read).unwrap();
    r.exit(child.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    let result = r.memory.write(p.space, address, b"B");
    assert_eq!(
        result,
        Err(TransferError {
            completed: 0,
            error: VmError::Pinned
        }),
        "COW write upgraded a read pin"
    );
    r.memory.unpin(p.space, address).unwrap();
    assert_eq!(r.memory.write(p.space, address, b"B"), Ok(1));
}
