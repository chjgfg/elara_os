use super::*;
use std::collections::VecDeque;
struct Sockets {
    key: ServiceKey,
    objects: BTreeMap<u64, usize>,
    actors: Vec<Pid>,
    sent: Vec<Vec<u8>>,
    queued: VecDeque<Vec<u8>>,
    reads: usize,
    fail_retain: bool,
    fail_inherit: bool,
    fail_send: bool,
}
struct Both {
    files: Files,
    net: Sockets,
}
impl Both {
    fn new(pid: Pid) -> Self {
        Self {
            files: Files::new(pid),
            net: Sockets {
                key: ServiceKey::new().unwrap(),
                objects: BTreeMap::new(),
                actors: vec![pid],
                sent: Vec::new(),
                queued: VecDeque::new(),
                reads: 0,
                fail_retain: false,
                fail_inherit: false,
                fail_send: false,
            },
        }
    }
}
impl SocketServices for Sockets {
    fn key(&self) -> &ServiceKey {
        &self.key
    }
    fn open_udp(&mut self, pid: Pid, _: UdpOpen) -> Result<u64, Errno> {
        if !self.actors.contains(&pid) {
            return Err(Errno::Permission);
        }
        let id = (1..).find(|id| !self.objects.contains_key(id)).unwrap();
        self.objects.insert(id, 1);
        Ok(id)
    }
    fn retain(&mut self, id: u64) -> Result<(), Errno> {
        if self.fail_retain {
            return Err(Errno::Io);
        }
        *self.objects.get_mut(&id).ok_or(Errno::BadHandle)? += 1;
        Ok(())
    }
    fn close(&mut self, id: u64) {
        let count = self.objects.get_mut(&id).expect("exact socket reference");
        *count -= 1;
        if *count == 0 {
            self.objects.remove(&id);
        }
    }
    fn send(&mut self, id: u64, data: &[u8]) -> Result<usize, Errno> {
        assert!(self.objects.contains_key(&id));
        if self.fail_send {
            return Err(Errno::Io);
        }
        self.sent.push(data.to_vec());
        Ok(data.len())
    }
    fn receive(&mut self, id: u64, out: &mut [u8]) -> Result<usize, Errno> {
        assert!(self.objects.contains_key(&id));
        self.reads += 1;
        let data = self.queued.front().ok_or(Errno::Again)?;
        if out.len() < data.len() {
            return Err(Errno::TooBig);
        }
        let n = data.len();
        out[..n].copy_from_slice(data);
        self.queued.pop_front();
        Ok(n)
    }
    fn inherit(&mut self, parent: Pid, child: Pid) -> Result<(), Errno> {
        if self.fail_inherit {
            return Err(Errno::Permission);
        }
        if self.actors.contains(&parent) {
            self.actors.push(child);
        }
        Ok(())
    }
    fn forget(&mut self, pid: Pid) {
        self.actors.retain(|id| *id != pid);
    }
}
impl DeviceIo for Both {
    fn files(&mut self) -> Option<&mut dyn FileServices> {
        Some(&mut self.files)
    }
    fn sockets(&mut self) -> Option<&mut dyn SocketServices> {
        Some(&mut self.net)
    }
    fn read(&mut self, id: u64, out: &mut [u8]) -> IoResult {
        self.files.read(id, out)
    }
    fn write(&mut self, id: u64, data: &[u8]) -> IoResult {
        self.files.write(id, data)
    }
}
fn request(
    r: &mut TestRuntime,
    p: Boot,
    io: &mut impl DeviceIo,
    op: u64,
    words: [u64; 8],
) -> SysResult {
    let mut bytes = [0; 64];
    for (at, word) in words.into_iter().enumerate() {
        bytes[at * 8..at * 8 + 8].copy_from_slice(&word.to_le_bytes());
    }
    r.memory.write(p.space, STACK_BASE, &bytes).unwrap();
    invoke(r, io, 49, [op, STACK_BASE, 64])
}
fn socket(r: &mut TestRuntime, p: Boot, io: &mut impl DeviceIo, flags: u64) -> u64 {
    let result = request(r, p, io, 0, [1, 1200, 0x7f000001, 1300, 3, flags, 0, 0]);
    assert!(result.abi() > 0, "open {result:?}");
    result.abi() as u64
}
fn setup() -> (TestRuntime, Boot, Both) {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let io = Both::new(p.pid);
    (r, p, io)
}
#[test]
fn datagram_handles_cannot_alias_files_or_local_streams_and_dup_closes_exact_service() {
    let (mut r, p, mut io) = setup();
    let file = open(&mut r, p, &mut io, OPEN_READ | OPEN_WRITE);
    let net = socket(&mut r, p, &mut io, 0);
    assert_eq!(io.files.objects[&1].1, 1);
    assert_eq!(io.net.objects[&1], 1);
    assert_eq!(
        invoke(&mut r, &mut io, 0, [net, STACK_BASE + 256, 1]),
        SysResult::Error(Errno::Invalid)
    );
    assert_eq!(
        invoke(&mut r, &mut io, 13, [net, 0, 0]),
        SysResult::Error(Errno::Invalid)
    );
    assert_eq!(
        request(
            &mut r,
            p,
            &mut io,
            1,
            [file, STACK_BASE + 256, 1, 0, 0, 0, 0, 0]
        ),
        SysResult::Error(Errno::BadHandle)
    );
    let dup = invoke(&mut r, &mut io, 16, [net, 1, 0]).abi() as u64;
    assert_ne!(net, dup);
    assert_eq!(io.net.objects[&1], 2);
    assert_eq!(io.files.objects[&1].1, 1);
    assert_eq!(
        invoke(&mut r, &mut io, 8, [net, 0, 0]),
        SysResult::Return(0)
    );
    assert_eq!(io.net.objects[&1], 1);
    assert_eq!(
        invoke(&mut r, &mut io, 8, [dup, 0, 0]),
        SysResult::Return(0)
    );
    assert!(io.net.objects.is_empty());
    assert_eq!(io.files.objects.len(), 1);
    r.exit(p.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    r.flush_io(&mut io).unwrap();
    assert!(io.files.objects.is_empty() && io.net.actors.is_empty());
}
#[test]
fn malformed_socket_request_and_usercopy_fault_never_reach_backend_or_charge() {
    let (mut r, p, mut io) = setup();
    let h = socket(&mut r, p, &mut io, 0);
    let before = r.io_totals();
    for words in [
        [h, 0, 1, 0, 0, 0, 0, 0],
        [h, STACK_BASE + 256, 1473, 0, 0, 0, 0, 0],
        [h, STACK_BASE + 256, 1, 0, 1, 0, 0, 0],
        [h, STACK_BASE + 256, 1, 0, 0, 0, 0, 1],
    ] {
        assert!(request(&mut r, p, &mut io, 1, words).abi() < 0);
    }
    assert_eq!(r.io_totals(), before);
    assert!(io.net.sent.is_empty());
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
    let ptr = base + 4094;
    assert_eq!(
        request(&mut r, p, &mut io, 2, [h, ptr, 4, 0, 0, 0, 0, 0]),
        SysResult::Error(Errno::Fault)
    );
    assert_eq!(io.net.reads, 0);
    assert_eq!(io.net.queued.len(), 1);
    assert_eq!(r.stats().physical.pinned, 0);
}
#[test]
fn short_receive_keeps_datagram_and_zero_length_datagrams_are_real_operations() {
    let (mut r, p, mut io) = setup();
    let h = socket(&mut r, p, &mut io, 0);
    io.net.queued.push_back(b"data".to_vec());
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
    io.net.queued.push_back(vec![]);
    let before = r.io_totals();
    assert_eq!(
        request(
            &mut r,
            p,
            &mut io,
            2,
            [h, STACK_BASE + 256, 0, 0, 0, 0, 0, 0]
        ),
        SysResult::Return(0)
    );
    assert!(io.net.queued.is_empty());
    assert_eq!(r.io_totals(), (before.0 + 1, before.1));
    assert_eq!(
        request(
            &mut r,
            p,
            &mut io,
            1,
            [h, STACK_BASE + 256, 0, 0, 0, 0, 0, 0]
        ),
        SysResult::Return(0)
    );
    assert_eq!(io.net.sent, vec![Vec::<u8>::new()]);
    assert_eq!(r.stats().physical.pinned, 0);
}
#[test]
fn original_task_budget_wait_is_free_and_failure_retains_full_reservation() {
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
    let h = socket(&mut r, p, &mut io, 0);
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
fn blocking_network_wait_revalidates_on_wake_without_retaining_user_pins() {
    let (mut r, p, mut io) = setup();
    let h = socket(&mut r, p, &mut io, 0);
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
fn interrupted_wait_can_restart_but_exited_process_never_replays_it() {
    let (mut r, p, mut io) = setup();
    let h = socket(&mut r, p, &mut io, 0);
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
fn fork_network_retain_and_domain_failures_roll_back_all_prior_service_effects() {
    let (mut r, p, mut io) = setup();
    let _file = open(&mut r, p, &mut io, OPEN_READ);
    let net = socket(&mut r, p, &mut io, 0);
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
    assert_eq!(io.net.objects[&1], 1);
    assert_eq!((r.stats().physical, r.stats().spaces), before);
    io.net.fail_retain = false;
    let child = r.fork(p.pid, &mut io).unwrap();
    assert_eq!(io.net.objects[&1], 2);
    assert!(io.net.actors.contains(&child.pid));
    assert_eq!(
        invoke(&mut r, &mut io, 8, [net, 0, 0]),
        SysResult::Return(0)
    );
    assert_eq!(io.net.objects[&1], 1);
    r.exit(child.pid, Exit::Code(0)).unwrap();
    r.flush_io(&mut io).unwrap();
    assert!(io.net.objects.is_empty());
    assert_eq!(io.files.objects[&1].1, 1);
}
#[test]
fn exec_cloexec_and_explicit_spawn_inheritance_preserve_exact_socket_references() {
    let (mut r, p, mut io) = setup();
    let keep = socket(&mut r, p, &mut io, 0);
    let close = socket(&mut r, p, &mut io, 1);
    r.tick().unwrap();
    let child = r
        .spawn_path(p.pid, "/bin/prog", &[], &[], &[keep], &mut io)
        .unwrap();
    assert_eq!(io.net.objects[&1], 2);
    assert_eq!(io.net.objects[&2], 1);
    r.exit(child.pid, Exit::Code(0)).unwrap();
    r.flush_io(&mut io).unwrap();
    r.tick().unwrap();
    let next = r.exec_path(p.pid, "/bin/prog", &[], &[], &mut io).unwrap();
    assert!(matches!(next, ExecOutcome::Replaced(_)));
    assert_eq!(io.net.objects.len(), 1);
    assert_eq!(io.net.objects[&1], 1);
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
#[test]
fn wrong_socket_service_cannot_partially_drain_original_file_or_network_cleanup() {
    let (mut r, p, mut io) = setup();
    open(&mut r, p, &mut io, OPEN_READ);
    socket(&mut r, p, &mut io, 0);
    r.exit(p.pid, Exit::Code(0)).unwrap();
    let key = ServiceKey::new().unwrap();
    let original = core::mem::replace(&mut io.net.key, key);
    assert_eq!(r.flush_io(&mut io), Err(Errno::Permission));
    assert_eq!(io.files.objects.len(), 1);
    assert_eq!(io.net.objects.len(), 1);
    io.net.key = original;
    r.flush_io(&mut io).unwrap();
    assert!(io.files.objects.is_empty() && io.net.objects.is_empty());
}
