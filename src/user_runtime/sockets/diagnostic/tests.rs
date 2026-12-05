//! Actual Service diagnostics through the original Runtime syscall49 gates.
use super::*;
use crate::network::{InterfaceConfig, InterfaceId, Ipv4, Mac, Network};
use crate::network_runtime::sockets::{Policy, Service};
use crate::task_runtime::policy::{Bandwidth, IoShaper};
use crate::user_runtime::sockets::DIAGNOSTIC_BYTES;
use core::{assert, assert_eq, matches};
fn make_network() -> (Network, [InterfaceId; 2]) {
    let mut network = Network::new().unwrap();
    let ids = [1, 2].map(|last| {
        network
            .add_interface(
                InterfaceConfig::ethernet(
                    Mac([2, 7, 6, 5, 4, last]),
                    Ipv4([10, 7, 8, last]),
                    24,
                    1500,
                )
                .unwrap(),
            )
            .unwrap()
    });
    (network, ids)
}
fn diagnostic(r: &mut TestRuntime, p: Boot, io: &mut impl DeviceIo, address: u64) -> SysResult {
    request(r, p, io, 13, [1, address, 1024, 0, 0, 0, 0, 0])
}
fn word_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}
fn on_stack(run: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}
// Observe entry to the actual provider, including denied calls. A final Fault
// or Permission alone cannot prove that no provider call/charge occurred.
struct ObservedDiagnostic {
    inner: Service<'static>,
    observations: usize,
    key_override: Option<ServiceKey>,
    key_probe: std::cell::Cell<usize>,
    replace_key_on: Option<usize>,
    available: bool,
    files: Option<Files>,
}
impl ObservedDiagnostic {
    fn new(network: Network) -> Self {
        Self {
            inner: Service::new(network).unwrap(),
            observations: 0,
            key_override: None,
            key_probe: std::cell::Cell::new(0),
            replace_key_on: None,
            available: true,
            files: None,
        }
    }
}
impl SocketServices for ObservedDiagnostic {
    fn key(&self) -> &ServiceKey {
        let probe = self.key_probe.get() + 1;
        self.key_probe.set(probe);
        if self.replace_key_on.is_none_or(|at| at == probe) {
            self.key_override
                .as_ref()
                .unwrap_or_else(|| self.inner.key())
        } else {
            self.inner.key()
        }
    }
    fn diagnostic_sockets(
        &mut self,
        caller: Pid,
        out: &mut [u8; DIAGNOSTIC_BYTES],
    ) -> Result<(), Errno> {
        self.observations += 1;
        // A transient replacement ends on provider entry as well. Removing
        // the inner key gate must fail the query assertion, not a later flush.
        if self.replace_key_on.take().is_some() {
            self.key_override = None;
        }
        self.inner.diagnostic_sockets(caller, out)
    }
    fn open_udp(&mut self, caller: Pid, request: UdpOpen) -> Result<u64, Errno> {
        self.inner.open_udp(caller, request)
    }
    fn retain(&mut self, object: u64) -> Result<(), Errno> {
        self.inner.retain(object)
    }
    fn close(&mut self, object: u64) {
        self.inner.close(object);
    }
    fn send(&mut self, object: u64, bytes: &[u8]) -> Result<usize, Errno> {
        self.inner.send(object, bytes)
    }
    fn receive(&mut self, object: u64, bytes: &mut [u8]) -> Result<usize, Errno> {
        self.inner.receive(object, bytes)
    }
    fn inherit(&mut self, parent: Pid, child: Pid) -> Result<(), Errno> {
        self.inner.inherit(parent, child)
    }
    fn forget(&mut self, pid: Pid) {
        self.inner.forget(pid);
    }
}
impl DeviceIo for ObservedDiagnostic {
    fn files(&mut self) -> Option<&mut dyn FileServices> {
        self.files
            .as_mut()
            .map(|files| files as &mut dyn FileServices)
    }
    fn sockets(&mut self) -> Option<&mut dyn SocketServices> {
        if self.available {
            Some(self)
        } else {
            None
        }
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
#[test]
fn diagnostic_readonly_destination_is_rejected_before_provider_or_budget() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = ObservedDiagnostic::new(n);
        io.inner
            .authorize_diagnostic(&mut r, p.pid, [ids[0]])
            .unwrap();
        let out = USER_BASE + PAGE_SIZE;
        assert!(r
            .memory
            .check_access(p.space, out, DIAGNOSTIC_BYTES, Access::Read)
            .is_ok());
        assert!(r
            .memory
            .check_access(p.space, out, DIAGNOSTIC_BYTES, Access::Write)
            .is_err());
        let mut before = [0; DIAGNOSTIC_BYTES];
        r.memory.read(p.space, out, &mut before).unwrap();
        assert_eq!(
            diagnostic(&mut r, p, &mut io, out),
            SysResult::Error(Errno::Fault)
        );
        assert_eq!(
            io.observations, 0,
            "readonly output must not enter the provider"
        );
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(r.stats().physical.pinned, 0);
        let mut after = [0; DIAGNOSTIC_BYTES];
        r.memory.read(p.space, out, &mut after).unwrap();
        assert_eq!(before, after);
    });
}

#[test]
fn diagnostic_second_pin_failure_releases_first_and_preserves_foreign_pin_without_charge() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = ObservedDiagnostic::new(n);
        io.inner
            .authorize_diagnostic(&mut r, p.pid, [ids[0]])
            .unwrap();
        let out = STACK_BASE + PAGE_SIZE - 512;
        let second = STACK_BASE + PAGE_SIZE;
        r.memory
            .write(p.space, out, &[0xa5; DIAGNOSTIC_BYTES])
            .unwrap();
        r.memory.pin_access(p.space, second, Access::Write).unwrap();
        assert_eq!(r.stats().physical.pinned, 1);
        assert_eq!(
            diagnostic(&mut r, p, &mut io, out),
            SysResult::Error(Errno::Fault)
        );
        assert_eq!(
            io.observations, 0,
            "second pin failure must not enter the provider"
        );
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(
            r.stats().physical.pinned,
            1,
            "only the caller's existing pin survives"
        );
        // The first page must be unlocked; the failed second pin must not
        // release another owner's lock. No production fault-injection hook.
        r.memory
            .pin_access(p.space, STACK_BASE, Access::Write)
            .unwrap();
        assert_eq!(r.stats().physical.pinned, 2);
        r.memory.unpin(p.space, STACK_BASE).unwrap();
        let mut bytes = [0; DIAGNOSTIC_BYTES];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        assert_eq!(bytes, [0xa5; DIAGNOSTIC_BYTES]);
        r.memory.unpin(p.space, second).unwrap();
        assert_eq!(r.stats().physical.pinned, 0);
        assert_eq!(diagnostic(&mut r, p, &mut io, out), SysResult::Return(1024));
        assert_eq!(io.observations, 1);
        assert_eq!(r.io_totals(), (1024, 1024));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}

#[test]
fn diagnostic_wrong_or_absent_service_never_calls_provider_or_consumes_budget() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = ObservedDiagnostic::new(n);
        io.inner
            .authorize_diagnostic(&mut r, p.pid, [ids[0]])
            .unwrap();
        io.key_override = Some(ServiceKey::new().unwrap());
        let out = STACK_BASE + PAGE_SIZE - 512;
        r.memory
            .write(p.space, out, &[0xa5; DIAGNOSTIC_BYTES])
            .unwrap();
        assert_eq!(
            diagnostic(&mut r, p, &mut io, out),
            SysResult::Error(Errno::Permission)
        );
        assert_eq!(io.observations, 0, "wrong key must not enter the provider");
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(r.stats().physical.pinned, 0);
        io.available = false;
        // Runtime::syscall first calls flush_io. Once bound, a disappearing
        // provider is an identity failure (Permission), before op13 is entered.
        assert_eq!(
            diagnostic(&mut r, p, &mut io, out),
            SysResult::Error(Errno::Permission)
        );
        assert_eq!(io.observations, 0);
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(r.stats().physical.pinned, 0);
        let mut bytes = [0; DIAGNOSTIC_BYTES];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        assert_eq!(bytes, [0xa5; DIAGNOSTIC_BYTES]);
        io.available = true;
        io.key_override = None;
        assert_eq!(diagnostic(&mut r, p, &mut io, out), SysResult::Return(1024));
        assert_eq!(io.observations, 1);
        assert_eq!(r.io_totals(), (1024, 1024));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}

#[test]
fn diagnostic_inner_service_key_is_revalidated_after_runtime_entry_without_charge() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = ObservedDiagnostic::new(n);
        io.inner
            .authorize_diagnostic(&mut r, p.pid, [ids[0]])
            .unwrap();
        io.key_override = Some(ServiceKey::new().unwrap());
        // flush_io's entry probe sees the bound Service. The next key probe
        // inside op13 sees the replacement; the exit flush sees the original.
        io.replace_key_on = Some(2);
        let out = STACK_BASE + PAGE_SIZE - 512;
        r.memory
            .write(p.space, out, &[0xa5; DIAGNOSTIC_BYTES])
            .unwrap();
        assert_eq!(
            diagnostic(&mut r, p, &mut io, out),
            SysResult::Error(Errno::Permission)
        );
        assert_eq!(
            io.observations, 0,
            "inner key rejection must precede provider entry"
        );
        assert_eq!(
            io.key_probe.get(),
            3,
            "entry, op13 and exit all validate identity"
        );
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(r.stats().physical.pinned, 0);
        let mut bytes = [0; DIAGNOSTIC_BYTES];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        assert_eq!(bytes, [0xa5; DIAGNOSTIC_BYTES]);
        io.key_override = None;
        io.replace_key_on = None;
        assert_eq!(diagnostic(&mut r, p, &mut io, out), SysResult::Return(1024));
        assert_eq!(io.observations, 1);
        assert_eq!(r.io_totals(), (1024, 1024));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}

#[test]
fn diagnostic_missing_independent_grant_keeps_admitted_cost_and_never_copies_snapshot() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = ObservedDiagnostic::new(n);
        let policy = Policy::udp(
            ids[0],
            [1000, 1000],
            Ipv4([10, 7, 8, 1]),
            32,
            [53, 53],
            [true, false],
        )
        .unwrap();
        io.inner.authorize(&mut r, p.pid, policy).unwrap();
        io.inner.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        let other = r.spawn(&elf(), Spawn::default()).unwrap();
        io.inner
            .authorize_diagnostic(&mut r, other.pid, [ids[1]])
            .unwrap();
        let out = STACK_BASE + 512;
        r.memory
            .write(p.space, out, &[0xa5; DIAGNOSTIC_BYTES])
            .unwrap();
        assert_eq!(
            diagnostic(&mut r, p, &mut io, out),
            SysResult::Error(Errno::Permission)
        );
        assert_eq!(
            io.observations, 1,
            "the actual provider rejects the independent grant"
        );
        assert_eq!(
            r.io_totals(),
            (1024, 0),
            "admitted failure keeps the original reserved cost"
        );
        assert_eq!(r.stats().physical.pinned, 0);
        let mut bytes = [0; DIAGNOSTIC_BYTES];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        assert_eq!(bytes, [0xa5; DIAGNOSTIC_BYTES]);
        io.inner
            .authorize_diagnostic(&mut r, p.pid, [ids[0]])
            .unwrap();
        assert_eq!(diagnostic(&mut r, p, &mut io, out), SysResult::Return(1024));
        assert_eq!(io.observations, 2);
        assert_eq!(r.io_totals(), (2048, 1024));
    });
}

#[test]
fn diagnostic_task_and_global_budget_denials_never_enter_provider_or_charge() {
    on_stack(|| {
        for global in [false, true] {
            let mut r = runtime();
            let limit = Bandwidth {
                bytes: 512,
                period: 100,
                burst: 512,
            };
            if global {
                r.io = IoShaper::new(limit).unwrap();
            }
            let p = r
                .spawn(
                    &elf(),
                    Spawn {
                        bandwidth: if global {
                            Spawn::default().bandwidth
                        } else {
                            limit
                        },
                        ..Spawn::default()
                    },
                )
                .unwrap();
            r.dispatch().unwrap();
            let (n, ids) = make_network();
            let mut io = ObservedDiagnostic::new(n);
            io.inner
                .authorize_diagnostic(&mut r, p.pid, [ids[0]])
                .unwrap();
            let out = STACK_BASE + PAGE_SIZE - 512;
            r.memory
                .write(p.space, out, &[0xa5; DIAGNOSTIC_BYTES])
                .unwrap();
            assert_eq!(
                diagnostic(&mut r, p, &mut io, out),
                SysResult::Error(Errno::Permission)
            );
            assert_eq!(
                io.observations, 0,
                "task/global denial must not enter the provider"
            );
            assert_eq!(r.io_totals(), (0, 0));
            assert_eq!(r.stats().physical.pinned, 0);
            let mut bytes = [0; DIAGNOSTIC_BYTES];
            r.memory.read(p.space, out, &mut bytes).unwrap();
            assert_eq!(bytes, [0xa5; DIAGNOSTIC_BYTES]);
        }
    });
}

#[test]
fn diagnostic_abi_invalid_request_or_user_buffer_does_not_charge_or_disclose() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = ObservedDiagnostic::new(n);
        io.inner
            .authorize_diagnostic(&mut r, p.pid, [ids[0]])
            .unwrap();
        let valid = [1, STACK_BASE + 512, DIAGNOSTIC_BYTES as u64, 0, 0, 0, 0, 0];
        for (index, value) in [
            (0, 0),
            (0, 2),
            (2, 1023),
            (2, 1025),
            (3, 1),
            (4, 1),
            (5, 1),
            (6, 1),
            (7, 1),
        ] {
            let mut words = valid;
            words[index] = value;
            assert_eq!(
                request(&mut r, p, &mut io, 13, words),
                SysResult::Error(Errno::Invalid)
            );
        }
        for out in [
            USER_BASE,
            USER_BASE + PAGE_SIZE,
            STACK_BASE - 512,
            u64::MAX - 1,
            0,
        ] {
            assert_eq!(
                diagnostic(&mut r, p, &mut io, out),
                SysResult::Error(Errno::Fault)
            );
        }
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}

#[test]
fn diagnostic_abi_success_copies_complete_zero_filled_snapshot_across_pages() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (network, ids) = make_network();
        let mut io = ObservedDiagnostic::new(network);
        io.inner
            .authorize(
                &mut r,
                p.pid,
                Policy::udp(
                    ids[0],
                    [53000, 53000],
                    Ipv4([10, 7, 8, 80]),
                    32,
                    [53, 53],
                    [true; 2],
                )
                .unwrap(),
            )
            .unwrap();
        io.inner
            .open_udp(
                p.pid,
                UdpOpen {
                    local_port: 53000,
                    peer: SocketAddress {
                        ipv4: [10, 7, 8, 80],
                        port: 53,
                    },
                    read: true,
                    write: true,
                },
            )
            .unwrap();
        io.inner
            .authorize_diagnostic(&mut r, p.pid, [ids[0]])
            .unwrap();
        let out = STACK_BASE + PAGE_SIZE - 512;
        r.memory.write(p.space, out, &[0xa5; 1024]).unwrap();
        assert_eq!(diagnostic(&mut r, p, &mut io, out), SysResult::Return(1024));
        let mut bytes = [0xa5; 1024];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        for (at, expected) in [1, 1024, 1, 40, 16, 4, 0, 0].into_iter().enumerate() {
            assert_eq!(word_at(&bytes, at * 8), expected);
        }
        assert_eq!(
            (
                word_at(&bytes, 64),
                word_at(&bytes, 72),
                word_at(&bytes, 80)
            ),
            (1, 1, (ids[0].slot + 1) as u64)
        );
        assert_eq!(&bytes[88..96], &[10, 7, 8, 1, 10, 7, 8, 80]);
        assert_eq!(u16::from_le_bytes(bytes[96..98].try_into().unwrap()), 53000);
        assert_eq!(u16::from_le_bytes(bytes[98..100].try_into().unwrap()), 53);
        assert!(bytes[100..].iter().all(|value| *value == 0));
        assert_eq!(io.observations, 1);
        assert_eq!(r.io_totals(), (1024, 1024));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}

#[test]
fn diagnostic_task_and_global_wait_keep_output_then_retry_charges_once() {
    on_stack(|| {
        for global in [false, true] {
            let mut r = runtime();
            let bandwidth = Bandwidth {
                bytes: 1024,
                period: 1,
                burst: 1024,
            };
            if global {
                r.io = IoShaper::new(bandwidth).unwrap();
            }
            let p = r
                .spawn(
                    &elf(),
                    Spawn {
                        bandwidth: if global {
                            Spawn::default().bandwidth
                        } else {
                            bandwidth
                        },
                        ..Spawn::default()
                    },
                )
                .unwrap();
            r.dispatch().unwrap();
            let (network, ids) = make_network();
            let mut io = ObservedDiagnostic::new(network);
            io.inner
                .authorize_diagnostic(&mut r, p.pid, [ids[0]])
                .unwrap();
            let out = STACK_BASE + PAGE_SIZE - 512;
            assert_eq!(diagnostic(&mut r, p, &mut io, out), SysResult::Return(1024));
            r.memory.write(p.space, out, &[0xa5; 1024]).unwrap();
            assert_eq!(
                diagnostic(&mut r, p, &mut io, out),
                SysResult::Error(Errno::Again)
            );
            assert_eq!(io.observations, 1);
            assert_eq!(r.io_totals(), (1024, 1024));
            assert_eq!(r.stats().physical.pinned, 0);
            let mut bytes = [0; 1024];
            r.memory.read(p.space, out, &mut bytes).unwrap();
            assert_eq!(bytes, [0xa5; 1024]);
            r.tick().unwrap();
            assert_eq!(diagnostic(&mut r, p, &mut io, out), SysResult::Return(1024));
            assert_eq!(io.observations, 2);
            assert_eq!(r.io_totals(), (2048, 2048));
            assert_eq!(r.stats().physical.pinned, 0);
        }
    });
}

#[test]
fn diagnostic_fork_spawn_exec_and_exit_follow_original_domain_and_description_refs() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (network, ids) = make_network();
        let mut io = ObservedDiagnostic::new(network);
        io.files = Some(Files::new(p.pid));
        io.inner
            .authorize(
                &mut r,
                p.pid,
                Policy::udp(
                    ids[0],
                    [1200, 1200],
                    Ipv4([127, 0, 0, 1]),
                    32,
                    [1300, 1300],
                    [true; 2],
                )
                .unwrap(),
            )
            .unwrap();
        io.inner
            .authorize_diagnostic(&mut r, p.pid, [ids[0]])
            .unwrap();
        let keep = socket(&mut r, p, &mut io, 0);
        let child = match invoke(&mut r, &mut io, 19, [0, 0, 0]) {
            SysResult::Forked(child) => child,
            other => panic!("diagnostic fork: {other:?}"),
        };
        let mut bytes = [0; 1024];
        io.inner.diagnostic_sockets(child.pid, &mut bytes).unwrap();
        assert_eq!(
            word_at(&bytes, 16),
            1,
            "fork references must not duplicate rows"
        );
        assert_eq!(io.inner.stats().references, 2);
        r.tick().unwrap();
        let observer = r
            .spawn_path(p.pid, "/bin/prog", &[], &[], &[], &mut io)
            .unwrap();
        io.inner
            .diagnostic_sockets(observer.pid, &mut bytes)
            .unwrap();
        assert_eq!(
            word_at(&bytes, 16),
            1,
            "spawned observer needs no socket handle"
        );
        r.tick().unwrap();
        assert!(matches!(
            r.exec_path(p.pid, "/bin/prog", &[], &[], &mut io).unwrap(),
            ExecOutcome::Replaced(_)
        ));
        io.inner.diagnostic_sockets(p.pid, &mut bytes).unwrap();
        assert_eq!(
            word_at(&bytes, 16),
            1,
            "exec preserves independent diagnostic grant"
        );
        assert_eq!(
            invoke(&mut r, &mut io, 8, [keep, 0, 0]),
            SysResult::Return(0)
        );
        io.inner
            .diagnostic_sockets(observer.pid, &mut bytes)
            .unwrap();
        assert_eq!(
            word_at(&bytes, 16),
            1,
            "child's inherited reference keeps original row"
        );
        r.exit(child.pid, Exit::Code(0)).unwrap();
        r.flush_io(&mut io).unwrap();
        io.inner
            .diagnostic_sockets(observer.pid, &mut bytes)
            .unwrap();
        assert_eq!(word_at(&bytes, 16), 0);
        let mut denied = [0xa5; 1024];
        assert_eq!(
            io.inner.diagnostic_sockets(child.pid, &mut denied),
            Err(Errno::Permission)
        );
        assert_eq!(denied, [0xa5; 1024]);
        r.exit(observer.pid, Exit::Code(0)).unwrap();
        r.flush_io(&mut io).unwrap();
        assert_eq!(
            io.inner.diagnostic_sockets(observer.pid, &mut denied),
            Err(Errno::Permission)
        );
    });
}
