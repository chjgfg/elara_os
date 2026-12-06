#[path = "echo6/runtime_tests.rs"]
mod echo6_tests;
#[path = "dhcp_control/tests.rs"]
mod dhcp_control_tests;
#[path = "diagnostic/tests.rs"]
mod diagnostic_tests;
#[path = "dns_query/tests.rs"]
mod dns_query_tests;
#[path = "isolation/tests.rs"]
mod isolation_tests;
#[path = "listeners/tests.rs"]
mod listener6_tests;
#[path = "ownership/tests.rs"]
mod ownership_tests;
#[path = "query/tests.rs"]
mod query_tests;
#[path = "tcp6/tests.rs"]
mod tcp6_tests;
#[path = "tcp_ports/tests.rs"]
mod tcp_ports_tests;
#[path = "udp6/tests.rs"]
mod udp6_tests;
use super::*;
use std::collections::VecDeque;
use std::vec;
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
    tcp_opened: Vec<(Pid, TcpOpen)>,
    udp6_opened: Vec<(Pid, Udp6Open)>,
    tcp6_opened: Vec<(Pid, Tcp6Open)>,
    fixed_tcp_object: Option<u64>,
    half_closed: Vec<u64>,
    quiescence_queries: Vec<u64>,
    quiescence_state: TcpQuiescence,
    tcp_streams: Vec<u64>,
    listeners: Vec<(u64, TcpListen)>,
    listeners6: Vec<(u64, TcpListen)>,
    accept_peers: VecDeque<SocketAddress>,
    accept_peers6: VecDeque<SocketAddress6>,
    accepts: usize,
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
                tcp_opened: Vec::new(),
                udp6_opened: Vec::new(),
                tcp6_opened: Vec::new(),
                fixed_tcp_object: None,
                half_closed: Vec::new(),
                quiescence_queries: Vec::new(),
                quiescence_state: TcpQuiescence::Pending,
                tcp_streams: Vec::new(),
                listeners: Vec::new(),
                listeners6: Vec::new(),
                accept_peers: VecDeque::new(),
                accept_peers6: VecDeque::new(),
                accepts: 0,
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
    fn open_udp6(&mut self, pid: Pid, request: Udp6Open) -> Result<u64, Errno> {
        if !self.actors.contains(&pid) {
            return Err(Errno::Permission);
        }
        let id = (40_000..)
            .find(|id| !self.objects.contains_key(id))
            .unwrap();
        self.objects.insert(id, 1);
        self.udp6_opened.push((pid, request));
        Ok(id)
    }
    fn open_tcp(&mut self, pid: Pid, request: TcpOpen) -> Result<u64, Errno> {
        if !self.actors.contains(&pid) {
            return Err(Errno::Permission);
        }
        let id = self.fixed_tcp_object.unwrap_or_else(|| {
            (10_000..)
                .find(|id| !self.objects.contains_key(id))
                .unwrap()
        });
        self.objects.insert(id, 1);
        if request.peer.is_some() {
            self.tcp_streams.push(id);
        }
        self.tcp_opened.push((pid, request));
        Ok(id)
    }
    fn open_listener(&mut self, pid: Pid, request: TcpListen) -> Result<u64, Errno> {
        if !self.actors.contains(&pid) {
            return Err(Errno::Permission);
        }
        let id = (20_000..)
            .find(|id| !self.objects.contains_key(id))
            .unwrap();
        self.objects.insert(id, 1);
        self.listeners.push((id, request));
        Ok(id)
    }
    fn open_tcp6(&mut self, pid: Pid, request: Tcp6Open) -> Result<u64, Errno> {
        if !self.actors.contains(&pid) {
            return Err(Errno::Permission);
        }
        let id = self.fixed_tcp_object.unwrap_or_else(|| {
            (50_000..)
                .find(|id| !self.objects.contains_key(id))
                .unwrap()
        });
        self.objects.insert(id, 1);
        self.tcp6_opened.push((pid, request));
        self.tcp_streams.push(id);
        Ok(id)
    }
    fn open_listener6(&mut self, pid: Pid, request: TcpListen) -> Result<u64, Errno> {
        if !self.actors.contains(&pid) {
            return Err(Errno::Permission);
        }
        let id = (60_000..)
            .find(|id| !self.objects.contains_key(id))
            .unwrap();
        self.objects.insert(id, 1);
        self.listeners6.push((id, request));
        Ok(id)
    }
    fn accept(&mut self, listener: u64, _: bool, _: bool) -> Result<TcpAccepted, Errno> {
        assert!(self.objects.contains_key(&listener));
        if self.listeners6.iter().any(|(id, _)| *id == listener) {
            return Err(Errno::Invalid);
        }
        assert!(self.listeners.iter().any(|(id, _)| *id == listener));
        self.accepts += 1;
        let peer = self.accept_peers.pop_front().ok_or(Errno::Again)?;
        let id = (30_000..)
            .find(|id| !self.objects.contains_key(id))
            .unwrap();
        self.objects.insert(id, 1);
        self.tcp_streams.push(id);
        Ok(TcpAccepted { object: id, peer })
    }
    fn accept6(&mut self, listener: u64, _: bool, _: bool) -> Result<TcpAccepted6, Errno> {
        assert!(self.objects.contains_key(&listener));
        if !self.listeners6.iter().any(|(id, _)| *id == listener) {
            return Err(Errno::Invalid);
        }
        self.accepts += 1;
        let peer = self.accept_peers6.pop_front().ok_or(Errno::Again)?;
        let id = (70_000..)
            .find(|id| !self.objects.contains_key(id))
            .unwrap();
        self.objects.insert(id, 1);
        self.tcp_streams.push(id);
        Ok(TcpAccepted6 { object: id, peer })
    }
    fn close_write(&mut self, id: u64) -> Result<(), Errno> {
        if !self.objects.contains_key(&id) {
            return Err(Errno::BadHandle);
        }
        if !self.tcp_streams.contains(&id) {
            return Err(Errno::Invalid);
        }
        self.half_closed.push(id);
        Ok(())
    }
    fn quiescence(&mut self, id: u64) -> Result<TcpQuiescence, Errno> {
        if !self.objects.contains_key(&id) || !self.tcp_streams.contains(&id) {
            return Err(Errno::BadHandle);
        }
        self.quiescence_queries.push(id);
        Ok(self.quiescence_state)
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
fn tcp_open(
    r: &mut TestRuntime,
    p: Boot,
    io: &mut impl DeviceIo,
    protocol: u64,
    peer: Option<SocketAddress>,
) -> SysResult {
    let (ip, port) = peer.map_or((0, 0), |peer| {
        (u32::from_be_bytes(peer.ipv4) as u64, peer.port as u64)
    });
    request(r, p, io, 0, [protocol, 1200, ip, port, 3, 0, 0, 0])
}
fn setup() -> (TestRuntime, Boot, Both) {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let io = Both::new(p.pid);
    (r, p, io)
}
fn backlog(r: &mut TestRuntime, p: Boot, io: &mut Both, rights: u64) -> u64 {
    let result = request(r, p, io, 0, [4, 1200, 0, 0, rights, 0, 2, 0]);
    assert!(result.abi() > 0, "backlog listener: {result:?}");
    result.abi() as u64
}
fn ready_peer(io: &mut Both) {
    io.net.accept_peers.push_back(SocketAddress {
        ipv4: [10, 2, 3, 4],
        port: 53000,
    });
}

#[test]
fn tcp4_backlog_accept_checks_rights_peer_copy_and_distinct_listener_kind_before_dequeue() {
    let (mut r, p, mut io) = setup();
    let listener = backlog(&mut r, p, &mut io, 1);
    ready_peer(&mut io);
    let before = r.io_totals();
    for (words, error) in [
        (
            [listener, STACK_BASE + 512, 3, 0, 0, 0, 0, 0],
            Errno::Permission,
        ),
        ([listener, USER_BASE + 4096, 1, 0, 0, 0, 0, 0], Errno::Fault),
        ([listener, STACK_BASE - 4, 1, 0, 0, 0, 0, 0], Errno::Fault),
        ([listener, u64::MAX - 3, 1, 0, 0, 0, 0, 0], Errno::Fault),
    ] {
        assert_eq!(
            request(&mut r, p, &mut io, 4, words),
            SysResult::Error(error)
        );
    }
    assert_eq!(io.net.accepts, 0);
    assert_eq!(r.io_totals(), before);
    assert_eq!(io.net.accept_peers.len(), 1);
    assert_eq!(
        invoke(&mut r, &mut io, 0, [listener, STACK_BASE + 512, 1]),
        SysResult::Error(Errno::Invalid)
    );
    assert_eq!(
        request(
            &mut r,
            p,
            &mut io,
            1,
            [listener, STACK_BASE + 512, 1, 0, 0, 0, 0, 0]
        ),
        SysResult::Error(Errno::BadHandle)
    );
    assert_eq!(
        request(&mut r, p, &mut io, 3, [listener, 0, 0, 0, 0, 0, 0, 0]),
        SysResult::Error(Errno::BadHandle)
    );
    let peer_ptr = STACK_BASE + PAGE_SIZE - 4;
    let result = request(
        &mut r,
        p,
        &mut io,
        4,
        [listener, peer_ptr, 1, 1, 0, 0, 0, 0],
    );
    assert!(result.abi() > 0, "accepted capability: {result:?}");
    let token = result.abi() as u64;
    let mut bytes = [0; 8];
    r.memory.read(p.space, peer_ptr, &mut bytes).unwrap();
    assert_eq!(bytes, [10, 2, 3, 4, 8, 207, 0, 0]);
    let handle = r
        .process(p.pid)
        .unwrap()
        .handles
        .iter()
        .flatten()
        .copied()
        .find(|h| h.token == token)
        .unwrap();
    assert_eq!(
        (handle.read, handle.write, handle.cloexec),
        (true, false, true)
    );
    assert!(handle.kind == crate::user_runtime::ipc::Kind::NetworkStream);
    assert_eq!(r.stats().physical.pinned, 0);
    let duplicate = invoke(&mut r, &mut io, 16, [listener, 0, 0]);
    assert!(duplicate.abi() > 0);
    assert_eq!(io.net.objects[&20_000], 2);
    assert_eq!(
        invoke(&mut r, &mut io, 8, [listener, 0, 0]),
        SysResult::Return(0)
    );
    assert_eq!(
        invoke(&mut r, &mut io, 8, [duplicate.abi() as u64, 0, 0]),
        SysResult::Return(0)
    );
    assert_eq!(
        io.net.objects[&30_000], 1,
        "accepted stream outlives final listener reference"
    );
    r.exit(p.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    r.flush_io(&mut io).unwrap();
    assert!(io.net.objects.is_empty());
}

#[test]
fn tcp4_backlog_malformed_requests_and_full_handle_table_do_not_consume_pending_peer() {
    let (mut r, p, mut io) = setup();
    let before = r.io_totals();
    for words in [
        [4, 1200, 0, 0, 3, 0, 0, 0],
        [4, 1200, 0, 0, 3, 0, 5, 0],
        [4, 1200, 1, 0, 3, 0, 2, 0],
        [3, 1200, 0, 0, 3, 0, 2, 0],
    ] {
        assert_eq!(
            request(&mut r, p, &mut io, 0, words),
            SysResult::Error(Errno::Invalid)
        );
    }
    assert_eq!(r.io_totals(), before);
    assert!(io.net.listeners.is_empty());
    let listener = backlog(&mut r, p, &mut io, 3);
    ready_peer(&mut io);
    let wrong = socket(&mut r, p, &mut io, 0);
    assert_eq!(
        request(&mut r, p, &mut io, 4, [wrong, 0, 3, 0, 0, 0, 0, 0]),
        SysResult::Error(Errno::BadHandle)
    );
    while r.grant(p.pid, 88, true, true).is_ok() {}
    let before = r.io_totals();
    assert_eq!(
        request(&mut r, p, &mut io, 4, [listener, 0, 3, 0, 0, 0, 0, 0]),
        SysResult::Error(Errno::TooManyFiles)
    );
    assert_eq!(r.io_totals(), before);
    assert_eq!(io.net.accepts, 0);
    assert_eq!(io.net.accept_peers.len(), 1);
}

#[test]
fn tcp4_backlog_accept_budget_wait_is_free_and_blocking_wait_drops_pins_before_retry() {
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
    let listener = backlog(&mut r, p, &mut io, 3);
    assert_eq!(
        request(&mut r, p, &mut io, 4, [listener, 0, 3, 0, 0, 0, 0, 0]),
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
            4,
            [listener, STACK_BASE + 512, 3, 0, 1, 0, 0, 0]
        ),
        SysResult::Switch
    );
    assert_eq!(io.net.accepts, 1);
    assert_eq!(r.stats().physical.pinned, 0);
    ready_peer(&mut io);
    r.tick().unwrap();
    r.poll_io(&mut io).unwrap();
    assert_eq!(io.net.accepts, 2);
    assert!(io.net.objects.contains_key(&30_000));
    assert_eq!(r.stats().physical.pinned, 0);
    assert_eq!(r.io_totals(), (3, 0));
}

#[test]
fn tcp4_backlog_accept_interruption_restarts_and_revalidates_original_service_identity() {
    let (mut r, p, mut io) = setup();
    let listener = backlog(&mut r, p, &mut io, 3);
    let parent = p;
    let p = r.fork(parent.pid, &mut io).unwrap();
    while r.dispatch().unwrap().unwrap().pid != p.pid {}
    assert_eq!(
        request(&mut r, p, &mut io, 4, [listener, 0, 3, 0, 1, 0, 0, 0]),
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
    ready_peer(&mut io);
    let key = core::mem::replace(&mut io.net.key, ServiceKey::new().unwrap());
    assert_eq!(
        invoke(&mut r, &mut io, 25, [0, 0, 0]),
        SysResult::Error(Errno::Permission)
    );
    assert_eq!(io.net.accepts, 1);
    io.net.key = key;
    let accepted = invoke(&mut r, &mut io, 25, [0, 0, 0]);
    assert!(
        accepted.abi() > 0,
        "restart accepts exactly once: {accepted:?}"
    );
    assert_eq!(io.net.accepts, 2);
}
#[test]
fn tcp4_connect_listen_and_half_close_use_network_stream_capabilities() {
    let (mut r, p, mut io) = setup();
    let peer = SocketAddress {
        ipv4: [10, 2, 3, 4],
        port: 443,
    };
    let connected = tcp_open(&mut r, p, &mut io, 2, Some(peer));
    assert!(connected.abi() > 0, "TCP4 connect open: {connected:?}");
    let connected = connected.abi() as u64;
    assert_eq!(
        io.net.tcp_opened,
        vec![(
            p.pid,
            TcpOpen {
                local_port: 1200,
                peer: Some(peer),
                read: true,
                write: true,
            }
        )]
    );
    assert_eq!(
        request(&mut r, p, &mut io, 3, [connected, 0, 0, 0, 0, 0, 0, 0]),
        SysResult::Return(0)
    );
    assert_eq!(
        io.net.half_closed,
        vec![io
            .net
            .objects
            .keys()
            .copied()
            .find(|id| *id >= 10_000)
            .unwrap()]
    );
    let listener = tcp_open(&mut r, p, &mut io, 3, None);
    assert!(listener.abi() > 0, "TCP4 listen open: {listener:?}");
    assert_eq!(
        io.net.tcp_opened[1].1,
        TcpOpen {
            local_port: 1200,
            peer: None,
            read: true,
            write: true,
        }
    );
    assert_eq!(
        request(
            &mut r,
            p,
            &mut io,
            3,
            [listener.abi() as u64, 0, 0, 0, 0, 0, 0, 0]
        ),
        SysResult::Error(Errno::Invalid)
    );
    assert_eq!(
        io.net.half_closed.len(),
        1,
        "a listener cannot half-close a stream"
    );
}

#[test]
fn tcp4_open_rejects_malformed_listener_tuple_and_keeps_udp_abi_unchanged() {
    let (mut r, p, mut io) = setup();
    assert_eq!(
        tcp_open(
            &mut r,
            p,
            &mut io,
            3,
            Some(SocketAddress {
                ipv4: [10, 0, 0, 1],
                port: 80
            })
        ),
        SysResult::Error(Errno::Invalid)
    );
    let udp = socket(&mut r, p, &mut io, 0);
    assert_eq!(io.net.objects.len(), 1);
    assert_eq!(
        request(&mut r, p, &mut io, 3, [udp, 0, 0, 0, 0, 0, 0, 0]),
        SysResult::Error(Errno::BadHandle)
    );
}
#[test]
fn tcp4_shutdown_requires_write_capability_before_backend_or_charge() {
    let (mut r, p, mut io) = setup();
    let handle = request(&mut r, p, &mut io, 0, [2, 1200, 0x0a000001, 80, 1, 0, 0, 0]);
    assert!(handle.abi() > 0);
    let before = r.io_totals();
    assert_eq!(
        request(
            &mut r,
            p,
            &mut io,
            3,
            [handle.abi() as u64, 0, 0, 0, 0, 0, 0, 0]
        ),
        SysResult::Error(Errno::Permission),
        "read-only stream cannot shut down the shared write half"
    );
    assert!(io.net.half_closed.is_empty());
    assert_eq!(r.io_totals(), before);
    assert_eq!(
        request(
            &mut r,
            p,
            &mut io,
            5,
            [handle.abi() as u64, 0, 0, 0, 0, 0, 0, 0]
        ),
        SysResult::Error(Errno::Permission),
        "read-only stream cannot query write-half progress"
    );
    assert!(io.net.quiescence_queries.is_empty());
    assert_eq!(r.io_totals(), before);
}
#[test]
fn tcp4_shutdown_uses_original_task_metadata_budget_and_retries_without_side_effects() {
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
    let h = request(&mut r, p, &mut io, 0, [2, 1200, 0x0a000001, 80, 3, 0, 0, 0]);
    assert!(h.abi() > 0);
    assert_eq!(r.io_totals(), (1, 0));
    let args = [h.abi() as u64, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        request(&mut r, p, &mut io, 3, args),
        SysResult::Error(Errno::Again),
        "shutdown cannot bypass the original exhausted task budget"
    );
    assert!(io.net.half_closed.is_empty());
    assert_eq!(r.io_totals(), (1, 0));
    r.tick().unwrap();
    assert_eq!(request(&mut r, p, &mut io, 3, args), SysResult::Return(0));
    assert_eq!(io.net.half_closed.len(), 1);
    assert_eq!(r.io_totals(), (2, 0));
    assert_eq!(
        request(&mut r, p, &mut io, 5, args),
        SysResult::Error(Errno::Again)
    );
    assert!(io.net.quiescence_queries.is_empty());
    assert_eq!(r.io_totals(), (2, 0));
    for (state, result) in [
        (TcpQuiescence::Pending, 0),
        (TcpQuiescence::FinAcknowledged, 1),
        (TcpQuiescence::ClosedUnconfirmed, 2),
    ] {
        r.tick().unwrap();
        io.net.quiescence_state = state;
        assert_eq!(
            request(&mut r, p, &mut io, 5, args),
            SysResult::Return(result)
        );
    }
    assert_eq!(io.net.quiescence_queries.len(), 3);
    assert_eq!(io.net.half_closed.len(), 1, "queries never repeat shutdown");
    assert_eq!(r.io_totals(), (5, 0));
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
