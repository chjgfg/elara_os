use super::*;
struct Device {
    source: IoSource,
    ticket: Option<IoTicket>,
    irq: bool,
    cancel_ack: bool,
    starts: usize,
    cancellations: usize,
    data: [u8; 256],
    count: usize,
    claim: usize,
    rejections: usize,
}
impl Device {
    fn new() -> Self {
        Self {
            source: IoSource::new(),
            ticket: None,
            irq: false,
            cancel_ack: false,
            starts: 0,
            cancellations: 0,
            data: [0; 256],
            count: 0,
            claim: 1,
            rejections: 0,
        }
    }
}
impl DeviceIo for Device {
    fn read(&mut self, _: u64, _: &mut [u8]) -> IoResult {
        panic!("async operation fell back to synchronous read")
    }
    fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
        panic!("async operation fell back to synchronous write")
    }
    fn supports_async(&self, object: u64, _: bool) -> bool {
        object == 44
    }
    fn reservation(&self, _: u64, _: bool, _: usize) -> u64 {
        512
    }
    fn start_async(&mut self, _: u64, input: bool, buffer: &[u8]) -> Result<IoTicket, Errno> {
        if self.rejections != 0 {
            self.rejections -= 1;
            return Err(Errno::Again);
        }
        assert!(self.ticket.is_none());
        self.starts += 1;
        self.count = buffer.len();
        if !input {
            self.data[..buffer.len()].copy_from_slice(buffer)
        }
        let t = self.source.issue()?;
        self.ticket = Some(t);
        Ok(t)
    }
    fn poll_async(&mut self, t: IoTicket, buffer: &mut [u8]) -> IoPoll {
        assert_eq!(self.ticket, Some(t));
        if !self.irq {
            return IoPoll::Pending;
        }
        self.ticket = None;
        buffer[0] = b'R';
        IoPoll::Complete(IoResult::Complete(self.claim))
    }
    fn cancel_async(&mut self, t: IoTicket) -> IoCancel {
        assert_eq!(self.ticket, Some(t));
        self.cancellations += 1;
        if self.cancel_ack {
            self.ticket = None;
            IoCancel::Complete
        } else {
            IoCancel::Draining
        }
    }
}
fn start(r: &mut TestRuntime, io: &mut Device, number: u64, fd: u64) -> SysResult {
    r.syscall(
        Call {
            number,
            args: [fd, USER_END - 16, 1],
        },
        io,
    )
}
fn setup() -> (TestRuntime, Boot, u64, Device) {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let fd = r.grant(p.pid, 44, true, true).unwrap();
    r.dispatch().unwrap();
    (r, p, fd, Device::new())
}
#[test]
fn real_deferred_request_sleeps_until_irq_without_recharging_or_resubmitting() {
    let (mut r, p, fd, mut io) = setup();
    assert_eq!(start(&mut r, &mut io, 22, fd), SysResult::Switch);
    assert_eq!(r.state(p.pid), Ok(ProcessState::Blocked));
    assert_eq!(r.pending_device_io(), 1);
    assert_eq!(r.dispatch().unwrap(), None);
    for _ in 0..3 {
        r.tick().unwrap();
        r.poll_io(&mut io).unwrap();
        assert_eq!(r.dispatch().unwrap(), None)
    }
    assert_eq!(io.starts, 1);
    assert_eq!(r.io_totals(), (512, 0));
    io.irq = true;
    r.complete_device_io(&mut io).unwrap();
    assert_eq!(r.dispatch().unwrap().unwrap().resume, Some(1));
    let mut b = [0];
    r.read_user(p.pid, USER_END - 16, &mut b).unwrap();
    assert_eq!(&b, b"R");
    r.complete_device_io(&mut io).unwrap();
    assert_eq!(r.io_totals(), (512, 1));
    assert_eq!(r.pending_device_io(), 0);
    assert_eq!(io.starts, 1);
}
#[test]
fn immediate_irq_before_sleep_is_consumed_without_lost_wakeup() {
    let (mut r, _, fd, mut io) = setup();
    io.irq = true;
    assert_eq!(start(&mut r, &mut io, 22, fd), SysResult::Switch);
    r.poll_io(&mut io).unwrap();
    assert_eq!(r.dispatch().unwrap().unwrap().resume, Some(1));
}
#[test]
fn cancelled_published_write_cannot_be_restarted_or_lose_dma_owner() {
    let mut r = runtime();
    let parent = r.spawn(&elf(), Spawn::default()).unwrap();
    let p = r
        .spawn(
            &elf(),
            Spawn {
                parent: Some(parent.pid),
                ..Spawn::default()
            },
        )
        .unwrap();
    let fd = r.grant(p.pid, 44, true, true).unwrap();
    let mut io = Device::new();
    while r.dispatch().unwrap().unwrap().pid != p.pid {}
    r.memory.write(p.space, USER_END - 16, b"W").unwrap();
    assert_eq!(start(&mut r, &mut io, 23, fd), SysResult::Switch);
    assert_eq!(io.data[0], b'W');
    r.interrupt(parent.pid, p.pid).unwrap();
    let resumed = loop {
        let next = r.dispatch().unwrap().unwrap();
        if next.pid == p.pid {
            break next;
        }
    };
    assert_eq!(resumed.resume, Some(-4));
    assert_eq!(
        r.syscall(
            Call {
                number: 25,
                args: [0; 3]
            },
            &mut io
        ),
        SysResult::Error(Errno::Invalid)
    );
    r.poll_io(&mut io).unwrap();
    assert_eq!(r.pending_device_io(), 1);
    assert!(io.cancellations > 0);
    assert_eq!(
        start(&mut r, &mut io, 23, fd),
        SysResult::Error(Errno::Busy)
    );
    io.irq = true;
    r.complete_device_io(&mut io).unwrap();
    assert_eq!(r.pending_device_io(), 0);
    assert_eq!(io.starts, 1);
    assert_eq!(r.io_totals(), (512, 0));
}
#[test]
fn exited_owner_is_reclaimed_without_pins_but_late_dma_stays_owned() {
    let (mut r, p, fd, mut io) = setup();
    assert_eq!(start(&mut r, &mut io, 22, fd), SysResult::Switch);
    r.exit(p.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    assert_eq!(r.stats().physical.free, 128);
    assert_eq!(r.pending_device_io(), 1);
    r.complete_device_io(&mut io).unwrap();
    assert_eq!(r.pending_device_io(), 1);
    io.cancel_ack = true;
    r.complete_device_io(&mut io).unwrap();
    assert_eq!(r.pending_device_io(), 0);
    assert_eq!(r.io_totals(), (512, 0));
}
#[test]
fn capability_revocation_discards_completion_and_wakes_with_bad_handle() {
    let (mut r, p, fd, mut io) = setup();
    r.memory.write(p.space, USER_END - 16, b"U").unwrap();
    assert_eq!(start(&mut r, &mut io, 22, fd), SysResult::Switch);
    r.processes[p.task.slot()].as_mut().unwrap().handles = [None; 8];
    io.irq = true;
    r.complete_device_io(&mut io).unwrap();
    assert_eq!(
        r.dispatch().unwrap().unwrap().resume,
        Some(-(Errno::BadHandle as i64))
    );
    let mut b = [0];
    r.read_user(p.pid, USER_END - 16, &mut b).unwrap();
    assert_eq!(&b, b"U");
}
#[test]
fn user_unmap_during_dma_faults_copyout_without_retaining_a_user_pin() {
    let (mut r, p, fd, mut io) = setup();
    assert_eq!(start(&mut r, &mut io, 22, fd), SysResult::Switch);
    r.memory.unmap(p.space, STACK_BASE).unwrap();
    io.irq = true;
    r.complete_device_io(&mut io).unwrap();
    assert_eq!(
        r.dispatch().unwrap().unwrap().resume,
        Some(-(Errno::Fault as i64))
    );
    assert_eq!(r.io_totals(), (512, 1));
}
#[test]
fn write_is_copied_at_submission_and_oversized_completion_is_rejected() {
    let (mut r, p, fd, mut io) = setup();
    r.memory.write(p.space, USER_END - 16, b"A").unwrap();
    assert_eq!(start(&mut r, &mut io, 23, fd), SysResult::Switch);
    r.memory.write(p.space, USER_END - 16, b"B").unwrap();
    assert_eq!(io.data[0], b'A');
    io.claim = 2;
    io.irq = true;
    r.complete_device_io(&mut io).unwrap();
    assert_eq!(
        r.dispatch().unwrap().unwrap().resume,
        Some(-(Errno::Io as i64))
    );
    assert_eq!(r.io_totals(), (512, 0));
}
#[test]
fn device_ticket_namespaces_and_sequences_never_alias() {
    let mut a = IoSource::new();
    let mut b = IoSource::new();
    let t = a.issue().unwrap();
    let u = b.issue().unwrap();
    assert!(a.owns(t));
    assert!(b.owns(u));
    // Both sources have sequence 1: only the namespace gate rejects a peer.
    assert!(!b.owns(t));
    assert!(!a.owns(u));
    assert_ne!(t, u);
    assert_ne!(t, a.issue().unwrap());
    assert_ne!(u, b.issue().unwrap());
}

#[test]
fn unpublished_backpressure_retry_becomes_device_wait_without_sleeping_twice() {
    let (mut r, _, fd, mut io) = setup();
    io.rejections = 1;
    assert_eq!(start(&mut r, &mut io, 22, fd), SysResult::Switch);
    assert_eq!(io.starts, 0);
    assert_eq!(r.pending_device_io(), 0);
    r.dispatch().unwrap();
    r.tick().unwrap();
    r.poll_io(&mut io).unwrap();
    assert_eq!(io.starts, 1);
    assert_eq!(r.pending_device_io(), 1);
    assert_eq!(r.dispatch().unwrap(), None);
    io.irq = true;
    r.complete_device_io(&mut io).unwrap();
    assert_eq!(r.dispatch().unwrap().unwrap().resume, Some(1));
    assert_eq!(r.io_totals(), (1024, 1));
}
#[test]
fn suspended_waiter_consumes_irq_once_but_is_not_scheduled_until_continued() {
    let (mut r, p, fd, mut io) = setup();
    assert_eq!(start(&mut r, &mut io, 22, fd), SysResult::Switch);
    let mut thread = r.threads[p.task.slot()].unwrap();
    thread.suspended = true;
    r.update_thread(thread);
    io.irq = true;
    r.complete_device_io(&mut io).unwrap();
    assert_eq!(r.pending_device_io(), 0);
    assert_eq!(r.dispatch().unwrap(), None);
    let mut thread = r.threads[p.task.slot()].unwrap();
    thread.suspended = false;
    r.scheduler.wake(thread.task).unwrap();
    r.update_thread(thread);
    assert_eq!(r.dispatch().unwrap().unwrap().resume, Some(1));
    assert_eq!(io.starts, 1);
}
