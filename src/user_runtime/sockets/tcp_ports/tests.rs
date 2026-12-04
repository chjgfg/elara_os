use super::*;
use crate::task_runtime::policy::Bandwidth;
use crate::user_runtime::sockets::{SocketIoKind, SocketIoOwner};
use core::cell::Cell;
use core::{assert, assert_eq, assert_ne, matches, panic};

struct PortIo {
    base: Both,
    other: ServiceKey,
    key_reads: Cell<usize>,
    replace_on: Option<usize>,
    preflights: usize,
    opens: usize,
    preflight_error: Option<TcpBoundedError>,
    final_error: Option<TcpBoundedError>,
    observed: Vec<TcpBoundedOpen>,
}
impl PortIo {
    fn new(base: Both) -> Self {
        Self {
            base,
            other: ServiceKey::new().unwrap(),
            key_reads: Cell::new(0),
            replace_on: None,
            preflights: 0,
            opens: 0,
            preflight_error: None,
            final_error: None,
            observed: Vec::new(),
        }
    }
}
impl SocketServices for PortIo {
    fn key(&self) -> &ServiceKey {
        let reads = self.key_reads.get() + 1;
        self.key_reads.set(reads);
        if self.replace_on == Some(reads) && self.opens == 0 {
            &self.other
        } else {
            self.base.net.key()
        }
    }
    fn preflight_tcp_bounded(
        &mut self,
        _: Pid,
        request: TcpBoundedOpen,
    ) -> Result<(), TcpBoundedError> {
        self.preflights += 1;
        self.observed.push(request);
        self.preflight_error.map_or(Ok(()), Err)
    }
    fn open_tcp_bounded(&mut self, _: Pid, _: TcpBoundedOpen) -> Result<u64, TcpBoundedError> {
        self.opens += 1;
        if let Some(error) = self.final_error {
            return Err(error);
        }
        let object = 20_000 + self.opens as u64;
        self.base.net.objects.insert(object, 1);
        self.base.net.tcp_streams.push(object);
        Ok(object)
    }
    fn open_udp(&mut self, pid: Pid, request: UdpOpen) -> Result<u64, Errno> {
        self.base.net.open_udp(pid, request)
    }
    fn retain(&mut self, object: u64) -> Result<(), Errno> {
        self.base.net.retain(object)
    }
    fn close(&mut self, object: u64) {
        assert_ne!(object, 0, "placeholder must never reach provider");
        self.base.net.close(object);
    }
    fn send(&mut self, object: u64, bytes: &[u8]) -> Result<usize, Errno> {
        self.base.net.send(object, bytes)
    }
    fn receive(&mut self, object: u64, out: &mut [u8]) -> Result<usize, Errno> {
        self.base.net.receive(object, out)
    }
    fn inherit(&mut self, parent: Pid, child: Pid) -> Result<(), Errno> {
        self.base.net.inherit(parent, child)
    }
    fn forget(&mut self, pid: Pid) {
        self.base.net.forget(pid);
    }
}
impl DeviceIo for PortIo {
    fn files(&mut self) -> Option<&mut dyn FileServices> {
        Some(&mut self.base.files)
    }
    fn sockets(&mut self) -> Option<&mut dyn SocketServices> {
        Some(self)
    }
    fn read(&mut self, object: u64, out: &mut [u8]) -> IoResult {
        self.base.read(object, out)
    }
    fn write(&mut self, object: u64, bytes: &[u8]) -> IoResult {
        self.base.write(object, bytes)
    }
}
fn words() -> [u64; 8] {
    [1, 54000 | (54015 << 16), 0x7f000001, 80, 3, 1, 0, 0]
}
fn fixture() -> (TestRuntime, Boot, PortIo) {
    let (mut r, p, base) = setup();
    let io = PortIo::new(base);
    r.bind_socket_service(p.pid, io.base.net.key()).unwrap();
    (r, p, io)
}
fn handle_count(r: &TestRuntime, p: Boot) -> usize {
    r.process(p.pid).unwrap().handles.iter().flatten().count()
}

#[test]
fn bounded_tcp_abi_rejects_reserved_malformed_and_faulted_requests_before_provider_or_cost() {
    let (mut r, p, mut io) = fixture();
    for (index, value) in [
        (0, 0),
        (0, 2),
        (1, 0),
        (1, 54001 | (54000 << 16)),
        (1, 54000 | (54032 << 16)),
        (1, 1u64 << 32),
        (2, 1u64 << 32),
        (3, 0),
        (3, 65536),
        (4, 0),
        (4, 4),
        (5, 2),
        (6, 1),
        (7, 1),
    ] {
        let mut request_words = words();
        request_words[index] = value;
        assert_eq!(
            request(&mut r, p, &mut io, 12, request_words),
            SysResult::Error(Errno::Invalid)
        );
    }
    for args in [
        [12, STACK_BASE, 63],
        [12, STACK_BASE - 1, 64],
        [12, u64::MAX - 31, 64],
    ] {
        assert!(matches!(
            invoke(&mut r, &mut io, 49, args),
            SysResult::Error(Errno::Fault | Errno::Invalid)
        ));
    }
    assert_eq!((io.preflights, io.opens, handle_count(&r, p)), (0, 0, 0));
    assert_eq!(r.io_totals(), (0, 0));
    assert_eq!(r.stats().physical.pinned, 0);
}

#[test]
fn bounded_tcp_abi_checks_full_service_identity_before_and_after_preflight() {
    // The replacement is visible to the operation's identity probe. If a
    // mutant skips that probe and incorrectly opens a socket, the provider
    // returns to its original identity so syscall exit flush can complete and
    // the required Permission assertion reports the actual ABI success.
    for replace_on in [2, 3] {
        let (mut r, p, mut io) = fixture();
        io.replace_on = Some(replace_on);
        assert_eq!(
            request(&mut r, p, &mut io, 12, words()),
            SysResult::Error(Errno::Permission),
            "bounded TCP must reject an identity change before any admission"
        );
        assert_eq!(io.key_reads.get(), replace_on + 1);
        assert_eq!(io.preflights, usize::from(replace_on == 3));
        assert_eq!(io.opens, 0);
        assert_eq!(handle_count(&r, p), 0);
        assert_eq!(r.io_totals(), (0, 0));
    }
}

#[test]
fn bounded_tcp_abi_preflight_errors_and_default_provider_never_fallback_or_charge() {
    for (error, expected) in [
        (TcpBoundedError::Exhausted, Errno::AddressNotAvailable),
        (TcpBoundedError::Errno(Errno::Permission), Errno::Permission),
        (
            TcpBoundedError::Errno(Errno::NotImplemented),
            Errno::NotImplemented,
        ),
    ] {
        let (mut r, p, mut io) = fixture();
        io.preflight_error = Some(error);
        assert_eq!(
            request(&mut r, p, &mut io, 12, words()),
            SysResult::Error(expected)
        );
        assert_eq!((io.preflights, io.opens, handle_count(&r, p)), (1, 0, 0));
        assert_eq!(r.io_totals(), (0, 0));
    }
    let (mut r, p, mut io) = setup();
    r.bind_socket_service(p.pid, io.net.key()).unwrap();
    assert_eq!(
        request(&mut r, p, &mut io, 12, words()),
        SysResult::Error(Errno::NotImplemented)
    );
    assert!(io.net.tcp_opened.is_empty());
    assert_eq!(r.io_totals(), (0, 0));
}

#[test]
fn bounded_tcp_abi_final_failure_releases_placeholder_but_retains_original_metadata_cost() {
    for (error, expected) in [
        (TcpBoundedError::Exhausted, Errno::AddressNotAvailable),
        (TcpBoundedError::Errno(Errno::Permission), Errno::Permission),
    ] {
        let (mut r, p, mut io) = fixture();
        io.final_error = Some(error);
        assert_eq!(
            request(&mut r, p, &mut io, 12, words()),
            SysResult::Error(expected)
        );
        assert_eq!((io.preflights, io.opens, handle_count(&r, p)), (1, 1, 0));
        assert_eq!(r.io_totals(), (1, 0));
        assert!(io.base.net.objects.is_empty());
        r.flush_io(&mut io).unwrap();
    }
}

#[test]
fn bounded_tcp_abi_budget_wait_releases_placeholder_without_port_occupation() {
    let mut r = runtime();
    let p = r
        .spawn(
            &elf(),
            Spawn {
                bandwidth: Bandwidth {
                    bytes: 1,
                    period: 100,
                    burst: 1,
                },
                ..Spawn::default()
            },
        )
        .unwrap();
    r.dispatch().unwrap();
    let mut io = PortIo::new(Both::new(p.pid));
    r.bind_socket_service(p.pid, io.base.net.key()).unwrap();
    let task = r.process(p.pid).unwrap().task;
    let permit = match r.io.admit(task, 1, r.now()) {
        crate::task_runtime::policy::IoAdmission::Permit(p) => p,
        other => panic!("initial budget {other:?}"),
    };
    r.io.complete(permit, 0).unwrap();
    assert_eq!(
        request(&mut r, p, &mut io, 12, words()),
        SysResult::Error(Errno::Again)
    );
    assert_eq!((io.preflights, io.opens, handle_count(&r, p)), (1, 0, 0));
    assert_eq!(r.io_totals(), (1, 0));
    r.flush_io(&mut io).unwrap();
}

#[test]
fn bounded_tcp_abi_handle_capacity_is_checked_before_preflight_and_occupation() {
    let (mut r, p, mut io) = fixture();
    for object in 1..=8 {
        r.grant(p.pid, object, true, true).unwrap();
    }
    assert_eq!(
        request(&mut r, p, &mut io, 12, words()),
        SysResult::Error(Errno::TooManyFiles)
    );
    assert_eq!((io.preflights, io.opens, handle_count(&r, p)), (0, 0, 8));
    assert_eq!(r.io_totals(), (0, 0));
}

#[test]
fn bounded_tcp_abi_registers_owned_streams_cloexec_and_original_close_path() {
    let (mut r, p, mut io) = fixture();
    for ordinal in 1..=3 {
        let result = request(&mut r, p, &mut io, 12, words());
        let token = result.abi();
        assert!(token > 0, "bounded connect {result:?}");
        let handle = *r
            .process(p.pid)
            .unwrap()
            .handles
            .iter()
            .flatten()
            .find(|h| h.token == token as u64)
            .unwrap();
        assert!(handle.owned && handle.cloexec && handle.read && handle.write);
        assert!(matches!(
            handle.kind,
            crate::user_runtime::ipc::Kind::NetworkStream
        ));
        assert_eq!(handle.object, 20_000 + ordinal);
        assert_eq!(
            r.socket_read_io_owner(
                io.base.net.key(),
                handle.object,
                SocketIoKind::Stream,
                p.pid
            ),
            Ok(SocketIoOwner::Creator(r.io_owner(p.pid).unwrap()))
        );
        assert_eq!(
            invoke(&mut r, &mut io, 8, [token as u64, 0, 0]),
            SysResult::Return(0)
        );
        assert_eq!(handle_count(&r, p), 0);
        assert!(io.base.net.objects.is_empty());
    }
    assert_eq!(r.io_totals(), (3, 0));
    assert_eq!(io.observed[0].ports.bounds(), [54000, 54015]);
    assert_eq!(
        io.observed[0].peer,
        SocketAddress {
            ipv4: [127, 0, 0, 1],
            port: 80
        }
    );
}

#[test]
fn bounded_tcp_actual_runtime_and_service_preserve_port_history_across_three_owned_closes() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            use crate::network::tcp::{
                channels::{Buffers, Pool},
                SocketStorage,
            };
            use crate::network::{InterfaceConfig, Ipv4, Network};
            use crate::network_runtime::sockets::{Policy, Service};
            use std::boxed::Box;
            struct Actual(Box<Service<'static>>);
            impl DeviceIo for Actual {
                fn sockets(&mut self) -> Option<&mut dyn SocketServices> {
                    Some(self.0.as_mut())
                }
                fn read(&mut self, _: u64, _: &mut [u8]) -> IoResult {
                    IoResult::Failed {
                        completed: 0,
                        error: Errno::BadHandle,
                    }
                }
                fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
                    IoResult::Failed {
                        completed: 0,
                        error: Errno::BadHandle,
                    }
                }
            }
            let (mut r, p, _) = setup();
            let mut n = Network::new().unwrap();
            let interface = n.add_interface(InterfaceConfig::loopback()).unwrap();
            let storage = Box::leak(Box::new([SocketStorage::EMPTY; 4]));
            let rx = Box::leak(Box::new([[0u8; 128]; 4]));
            let tx = Box::leak(Box::new([[0u8; 128]; 4]));
            let mut buffers = core::array::from_fn::<_, 4, _>(|_| None);
            for (entry, (rx, tx)) in buffers.iter_mut().zip(rx.iter_mut().zip(tx.iter_mut())) {
                *entry = Some(Buffers::new(rx, tx).unwrap());
            }
            let pool = Pool::open(&mut n, interface, storage, &mut buffers, 0, 17, 5000).unwrap();
            let mut io = Actual(Box::new(Service::new(n).unwrap()));
            io.0.attach_tcp_pool(interface, pool).unwrap();
            io.0.authorize(
                &mut r,
                p.pid,
                Policy::tcp(
                    interface,
                    [54000, 54002],
                    Ipv4::LOOPBACK,
                    32,
                    [80, 80],
                    [true, true],
                )
                .unwrap(),
            )
            .unwrap();
            let stats = io.0.stats();
            let mut frame = words();
            frame[1] = 54000 | (54002 << 16);
            for ordinal in 0..3 {
                let result = request(&mut r, p, &mut io, 12, frame);
                let token = result.abi();
                assert!(token > 0, "actual bounded open {ordinal}: {result:?}");
                let mut narrow = frame;
                narrow[1] = (54000 + ordinal) | ((54000 + ordinal) << 16);
                let before = r.io_totals();
                assert_eq!(
                    request(&mut r, p, &mut io, 12, narrow),
                    SysResult::Error(Errno::AddressNotAvailable)
                );
                assert_eq!(r.io_totals(), before, "exhausted preflight is free");
                assert_eq!(
                    invoke(&mut r, &mut io, 8, [token as u64, 0, 0]),
                    SysResult::Return(0)
                );
                assert_eq!(io.0.stats(), stats);
                assert_eq!(handle_count(&r, p), 0);
            }
            assert_eq!(
                request(&mut r, p, &mut io, 12, frame),
                SysResult::Error(Errno::AddressNotAvailable)
            );
            assert_eq!(r.io_totals(), (3, 0));
            assert_eq!(io.0.stats(), stats);
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn bounded_tcp_repeated_final_failures_leave_capacity_for_success_and_exact_close() {
    let (mut r, p, mut io) = fixture();
    io.final_error = Some(TcpBoundedError::Exhausted);
    for attempt in 1..=16 {
        assert_eq!(
            request(&mut r, p, &mut io, 12, words()),
            SysResult::Error(Errno::AddressNotAvailable)
        );
        assert_eq!(
            handle_count(&r, p),
            0,
            "final failure leaked placeholder on attempt {attempt}"
        );
        assert_eq!(r.io_totals(), (attempt, 0));
        assert!(io.base.net.objects.is_empty());
        assert_eq!(r.stats().physical.pinned, 0);
    }
    io.final_error = None;
    let token = request(&mut r, p, &mut io, 12, words()).abi();
    assert!(token > 0);
    assert_eq!(handle_count(&r, p), 1);
    assert_eq!(
        invoke(&mut r, &mut io, 8, [token as u64, 0, 0]),
        SysResult::Return(0)
    );
    assert_eq!(handle_count(&r, p), 0);
    assert!(io.base.net.objects.is_empty());
    assert_eq!(r.io_totals(), (17, 0));
}

#[test]
fn bounded_tcp_owned_stream_dup_fork_exec_and_exit_keep_exact_references() {
    let (mut r, p, mut io) = fixture();
    let mut keep_words = words();
    keep_words[5] = 0;
    let keep = request(&mut r, p, &mut io, 12, keep_words).abi() as u64;
    let cloexec = request(&mut r, p, &mut io, 12, words()).abi() as u64;
    assert_eq!(io.base.net.objects.len(), 2);
    let duplicate = invoke(&mut r, &mut io, 16, [keep, 0, 0]).abi() as u64;
    assert_eq!(io.base.net.objects[&20_001], 2);
    let child = r.fork(p.pid, &mut io).unwrap();
    assert_eq!(io.base.net.objects[&20_001], 4);
    assert_eq!(io.base.net.objects[&20_002], 2);
    assert_eq!(
        r.socket_read_io_owner(io.base.net.key(), 20_001, SocketIoKind::Stream, p.pid),
        Ok(SocketIoOwner::Creator(r.io_owner(p.pid).unwrap()))
    );
    r.exit(child.pid, Exit::Code(0)).unwrap();
    r.flush_io(&mut io).unwrap();
    assert_eq!(io.base.net.objects[&20_001], 2);
    assert_eq!(io.base.net.objects[&20_002], 1);
    r.tick().unwrap();
    assert!(matches!(
        r.exec_path(p.pid, "/bin/prog", &[], &[], &mut io).unwrap(),
        ExecOutcome::Replaced(_)
    ));
    assert_eq!(io.base.net.objects.len(), 1);
    assert_eq!(io.base.net.objects[&20_001], 2);
    assert_eq!(
        invoke(&mut r, &mut io, 8, [cloexec, 0, 0]),
        SysResult::Error(Errno::BadHandle)
    );
    assert_eq!(
        invoke(&mut r, &mut io, 8, [duplicate, 0, 0]),
        SysResult::Return(0)
    );
    assert_eq!(io.base.net.objects[&20_001], 1);
    r.exit(p.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    r.flush_io(&mut io).unwrap();
    assert!(io.base.net.objects.is_empty());
    assert!(io.base.net.actors.is_empty());
}
