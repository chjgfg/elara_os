//! Actual Network/Service and Runtime gates, not a synthetic snapshot provider.
use super::*;
use crate::network::{InterfaceConfig, InterfaceId, Ipv4, Ipv6, Ipv6Config, Mac, Network, Route};
use crate::network_runtime::sockets::{Policy, Service};
use crate::task_runtime::policy::{Bandwidth, IoShaper};
use crate::user_runtime::sockets::QUERY_BYTES;
struct QueryIo(Service<'static>);
impl DeviceIo for QueryIo {
    fn sockets(&mut self) -> Option<&mut dyn SocketServices> {
        Some(&mut self.0)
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
fn make_network() -> (Network, [InterfaceId; 2]) {
    let mut n = Network::new().unwrap();
    let ids = [
        n.add_interface(
            InterfaceConfig::ethernet(Mac([2, 3, 4, 5, 6, 7]), Ipv4([10, 7, 8, 9]), 23, 1400)
                .unwrap(),
        )
        .unwrap(),
        n.add_interface(
            InterfaceConfig::ethernet(Mac([2, 3, 4, 5, 6, 8]), Ipv4([10, 8, 9, 10]), 24, 1500)
                .unwrap(),
        )
        .unwrap(),
    ];
    n.configure_ipv6(
        ids[0],
        Ipv6Config::new(
            Ipv6([0xfd, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]),
            64,
            Some(Ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])),
        )
        .unwrap(),
        0,
        0,
    )
    .unwrap();
    for (i, id) in ids.into_iter().enumerate() {
        n.add_route(Route {
            interface: id,
            network: Ipv4([0; 4]),
            prefix: 0,
            gateway: Some(Ipv4(if i == 0 { [10, 7, 8, 1] } else { [10, 8, 9, 1] })),
            metric: 57 + i as u16,
        })
        .unwrap();
    }
    (n, ids)
}
fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}
fn query(r: &mut TestRuntime, p: Boot, io: &mut impl DeviceIo, address: u64) -> SysResult {
    request(r, p, io, 7, [1, address, QUERY_BYTES as u64, 0, 0, 0, 0, 0])
}

#[test]
fn ipv6_status_requires_explicit_extension_even_with_static_query_rights() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = QueryIo(Service::new(n).unwrap());
        io.0.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        let out = STACK_BASE + PAGE_SIZE - 512;
        r.memory.write(p.space, out, &[0xa5; QUERY_BYTES]).unwrap();
        let words = [1, out, QUERY_BYTES as u64, 1, 0, 0, 0, 0];
        assert_eq!(
            request(&mut r, p, &mut io, 16, words),
            SysResult::Error(Errno::Permission),
            "IPV6_QUERY_EXPLICIT_GRANT"
        );
        assert_eq!(r.io_totals(), (1024, 0));
        assert_eq!(r.stats().physical.pinned, 0);
        let mut bytes = [0; QUERY_BYTES];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        assert_eq!(bytes, [0xa5; QUERY_BYTES]);
        assert_eq!(query(&mut r, p, &mut io, out), SysResult::Return(1024));
    });
}

#[test]
fn ipv6_status_exact_index_pins_admission_and_process_lifetime() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (mut n, ids) = make_network();
        n.expire_fragments(321).unwrap();
        let mut io = QueryIo(Service::new(n).unwrap());
        assert_eq!(
            io.0.authorize_ipv6_query(&mut r, p.pid, ids[0]),
            Err(Errno::Permission)
        );
        io.0.authorize_query(&mut r, p.pid, [ids[1], ids[0]])
            .unwrap();
        io.0.authorize_ipv6_query(&mut r, p.pid, ids[0]).unwrap();
        assert_eq!(
            io.0.authorize_ipv6_query(&mut r, p.pid, ids[0]),
            Err(Errno::Busy)
        );
        let out = STACK_BASE + PAGE_SIZE - 512;
        let words = [1, out, QUERY_BYTES as u64, 1, 0, 0, 0, 0];
        r.memory.write(p.space, out, &[0xa5; QUERY_BYTES]).unwrap();
        for (at, value) in [
            (0, 2),
            (2, 1023),
            (2, 1025),
            (3, 0),
            (3, 5),
            (4, 1),
            (5, 1),
            (6, 1),
            (7, 1),
        ] {
            let mut bad = words;
            bad[at] = value;
            assert_eq!(
                request(&mut r, p, &mut io, 16, bad),
                SysResult::Error(Errno::Invalid),
                "IPV6_QUERY_LAYOUT"
            );
        }
        let second = STACK_BASE + PAGE_SIZE;
        r.memory.pin_access(p.space, second, Access::Write).unwrap();
        assert_eq!(
            request(&mut r, p, &mut io, 16, words),
            SysResult::Error(Errno::Fault)
        );
        assert_eq!(r.stats().physical.pinned, 1);
        r.memory.unpin(p.space, second).unwrap();
        assert_eq!(r.io_totals(), (0, 0));
        let mut denied = words;
        denied[3] = 2;
        assert_eq!(
            request(&mut r, p, &mut io, 16, denied),
            SysResult::Error(Errno::Permission),
            "IPV6_QUERY_SCOPE"
        );
        assert_eq!(r.io_totals(), (1024, 0));
        let mut b = [0; QUERY_BYTES];
        r.memory.read(p.space, out, &mut b).unwrap();
        assert_eq!(b, [0xa5; QUERY_BYTES]);
        assert_eq!(
            request(&mut r, p, &mut io, 16, words),
            SysResult::Return(1024),
            "IPV6_QUERY_RETURN"
        );
        assert_eq!(r.io_totals(), (2048, 1024));
        assert_eq!(r.stats().physical.pinned, 0);
        r.memory.read(p.space, out, &mut b).unwrap();
        assert_eq!(
            [0, 8, 16, 24].map(|at| u64_at(&b, at)),
            [1, 1024, 1, 321],
            "IPV6_QUERY_CLOCK"
        );
        assert_eq!(&b[42..44], &[64, 1]);
        assert_eq!(
            &b[80..96],
            &[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );
        assert_eq!(
            &b[96..112],
            &[0xfd, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]
        );
        assert_eq!(&b[144..148], &[1, 1, 2, 2]);
        assert_eq!(b[160..], [0; QUERY_BYTES - 160]);
        let child = match invoke(&mut r, &mut io, 19, [0, 0, 0]) {
            SysResult::Forked(child) => child,
            other => panic!("{other:?}"),
        };
        assert_eq!(invoke(&mut r, &mut io, 2, [0, 0, 0]), SysResult::Exited);
        let mut again = [0; QUERY_BYTES];
        assert_eq!(
            io.0.query_ipv6(p.pid, 1, &mut again),
            Err(Errno::Permission)
        );
        io.0.query_ipv6(child.pid, 1, &mut again).unwrap();
        assert_eq!(again, b);
        assert_eq!(
            io.0.query_ipv6(child.pid, 2, &mut again),
            Err(Errno::Permission)
        );
        io.0.forget(child.pid);
        assert_eq!(
            io.0.query_ipv6(child.pid, 1, &mut again),
            Err(Errno::Permission)
        );
    });
}

// Observe entry to the actual provider, including denied calls. A final Fault
// or Permission alone cannot prove that no provider call/charge occurred.
struct ObservedQuery {
    inner: Service<'static>,
    queries: usize,
    key_override: Option<ServiceKey>,
    key_probe: std::cell::Cell<usize>,
    replace_key_on: Option<usize>,
    available: bool,
}
impl ObservedQuery {
    fn new(network: Network) -> Self {
        Self {
            inner: Service::new(network).unwrap(),
            queries: 0,
            key_override: None,
            key_probe: std::cell::Cell::new(0),
            replace_key_on: None,
            available: true,
        }
    }
}
impl SocketServices for ObservedQuery {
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
    fn query_network(&mut self, caller: Pid, out: &mut [u8; QUERY_BYTES]) -> Result<(), Errno> {
        self.queries += 1;
        // A transient replacement ends on provider entry as well. Removing
        // the inner key gate must fail the query assertion, not a later flush.
        if self.replace_key_on.take().is_some() {
            self.key_override = None;
        }
        self.inner.query_network(caller, out)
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
impl DeviceIo for ObservedQuery {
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
fn query_readonly_destination_is_rejected_before_provider_or_budget() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = ObservedQuery::new(n);
        io.inner.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        let out = USER_BASE + PAGE_SIZE;
        assert!(r
            .memory
            .check_access(p.space, out, QUERY_BYTES, Access::Read)
            .is_ok());
        assert!(r
            .memory
            .check_access(p.space, out, QUERY_BYTES, Access::Write)
            .is_err());
        let mut before = [0; QUERY_BYTES];
        r.memory.read(p.space, out, &mut before).unwrap();
        assert_eq!(
            query(&mut r, p, &mut io, out),
            SysResult::Error(Errno::Fault)
        );
        assert_eq!(io.queries, 0, "readonly output must not enter the provider");
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(r.stats().physical.pinned, 0);
        let mut after = [0; QUERY_BYTES];
        r.memory.read(p.space, out, &mut after).unwrap();
        assert_eq!(before, after);
    });
}

#[test]
fn query_second_pin_failure_releases_first_and_preserves_foreign_pin_without_charge() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = ObservedQuery::new(n);
        io.inner.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        let out = STACK_BASE + PAGE_SIZE - 512;
        let second = STACK_BASE + PAGE_SIZE;
        r.memory.write(p.space, out, &[0xa5; QUERY_BYTES]).unwrap();
        r.memory.pin_access(p.space, second, Access::Write).unwrap();
        assert_eq!(r.stats().physical.pinned, 1);
        assert_eq!(
            query(&mut r, p, &mut io, out),
            SysResult::Error(Errno::Fault)
        );
        assert_eq!(
            io.queries, 0,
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
        let mut bytes = [0; QUERY_BYTES];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        assert_eq!(bytes, [0xa5; QUERY_BYTES]);
        r.memory.unpin(p.space, second).unwrap();
        assert_eq!(r.stats().physical.pinned, 0);
        assert_eq!(query(&mut r, p, &mut io, out), SysResult::Return(1024));
        assert_eq!(io.queries, 1);
        assert_eq!(r.io_totals(), (1024, 1024));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}

#[test]
fn query_wrong_or_absent_service_never_calls_provider_or_consumes_budget() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = ObservedQuery::new(n);
        io.inner.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        io.key_override = Some(ServiceKey::new().unwrap());
        let out = STACK_BASE + PAGE_SIZE - 512;
        r.memory.write(p.space, out, &[0xa5; QUERY_BYTES]).unwrap();
        assert_eq!(
            query(&mut r, p, &mut io, out),
            SysResult::Error(Errno::Permission)
        );
        assert_eq!(io.queries, 0, "wrong key must not enter the provider");
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(r.stats().physical.pinned, 0);
        io.available = false;
        // Runtime::syscall first calls flush_io. Once bound, a disappearing
        // provider is an identity failure (Permission), before op7 is entered.
        assert_eq!(
            query(&mut r, p, &mut io, out),
            SysResult::Error(Errno::Permission)
        );
        assert_eq!(io.queries, 0);
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(r.stats().physical.pinned, 0);
        let mut bytes = [0; QUERY_BYTES];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        assert_eq!(bytes, [0xa5; QUERY_BYTES]);
        io.available = true;
        io.key_override = None;
        assert_eq!(query(&mut r, p, &mut io, out), SysResult::Return(1024));
        assert_eq!(io.queries, 1);
        assert_eq!(r.io_totals(), (1024, 1024));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}

#[test]
fn query_inner_service_key_is_revalidated_after_runtime_entry_without_charge() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = ObservedQuery::new(n);
        io.inner.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        io.key_override = Some(ServiceKey::new().unwrap());
        // flush_io's entry probe sees the bound Service. The next key probe
        // inside op7 sees the replacement; the exit flush sees the original.
        io.replace_key_on = Some(2);
        let out = STACK_BASE + PAGE_SIZE - 512;
        r.memory.write(p.space, out, &[0xa5; QUERY_BYTES]).unwrap();
        assert_eq!(
            query(&mut r, p, &mut io, out),
            SysResult::Error(Errno::Permission)
        );
        assert_eq!(
            io.queries, 0,
            "inner key rejection must precede provider entry"
        );
        assert_eq!(
            io.key_probe.get(),
            3,
            "entry, op7 and exit all validate identity"
        );
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(r.stats().physical.pinned, 0);
        let mut bytes = [0; QUERY_BYTES];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        assert_eq!(bytes, [0xa5; QUERY_BYTES]);
        io.key_override = None;
        io.replace_key_on = None;
        assert_eq!(query(&mut r, p, &mut io, out), SysResult::Return(1024));
        assert_eq!(io.queries, 1);
        assert_eq!(r.io_totals(), (1024, 1024));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}

#[test]
fn query_missing_independent_grant_keeps_admitted_cost_and_never_copies_snapshot() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = ObservedQuery::new(n);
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
        let other = r.spawn(&elf(), Spawn::default()).unwrap();
        io.inner
            .authorize_query(&mut r, other.pid, [ids[1]])
            .unwrap();
        let out = STACK_BASE + 512;
        r.memory.write(p.space, out, &[0xa5; QUERY_BYTES]).unwrap();
        assert_eq!(
            query(&mut r, p, &mut io, out),
            SysResult::Error(Errno::Permission)
        );
        assert_eq!(
            io.queries, 1,
            "the actual provider rejects the independent grant"
        );
        assert_eq!(
            r.io_totals(),
            (1024, 0),
            "admitted failure keeps the original reserved cost"
        );
        assert_eq!(r.stats().physical.pinned, 0);
        let mut bytes = [0; QUERY_BYTES];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        assert_eq!(bytes, [0xa5; QUERY_BYTES]);
        io.inner.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        assert_eq!(query(&mut r, p, &mut io, out), SysResult::Return(1024));
        assert_eq!(io.queries, 2);
        assert_eq!(r.io_totals(), (2048, 1024));
    });
}

#[test]
fn query_task_and_global_budget_denials_never_enter_provider_or_charge() {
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
            let mut io = ObservedQuery::new(n);
            io.inner.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
            let out = STACK_BASE + PAGE_SIZE - 512;
            r.memory.write(p.space, out, &[0xa5; QUERY_BYTES]).unwrap();
            assert_eq!(
                query(&mut r, p, &mut io, out),
                SysResult::Error(Errno::Permission)
            );
            assert_eq!(
                io.queries, 0,
                "task/global denial must not enter the provider"
            );
            assert_eq!(r.io_totals(), (0, 0));
            assert_eq!(r.stats().physical.pinned, 0);
            let mut bytes = [0; QUERY_BYTES];
            r.memory.read(p.space, out, &mut bytes).unwrap();
            assert_eq!(bytes, [0xa5; QUERY_BYTES]);
        }
    });
}
fn on_stack(action: impl FnOnce() + Send + 'static) {
    // Real Network plus two independent Runtime fixtures exceed Windows' 2MiB
    // test-thread default. Only the test harness receives this bounded stack.
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(action)
        .unwrap()
        .join()
        .unwrap();
}
#[test]
fn query_explicit_grant_filters_real_interface_and_routes_without_socket_authority() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = QueryIo(Service::new(n).unwrap());
        let mut bytes = [0xa5; QUERY_BYTES];
        assert_eq!(
            io.0.query_network(p.pid, &mut bytes),
            Err(Errno::Permission)
        );
        assert_eq!(bytes, [0xa5; QUERY_BYTES]);
        io.0.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        assert_eq!(
            io.0.open_udp(
                p.pid,
                UdpOpen {
                    local_port: 1234,
                    peer: SocketAddress {
                        ipv4: [10, 7, 8, 1],
                        port: 53
                    },
                    read: true,
                    write: true
                }
            ),
            Err(Errno::Permission)
        );
        io.0.query_network(p.pid, &mut bytes).unwrap();
        assert_eq!(
            (
                u64_at(&bytes, 0),
                u64_at(&bytes, 8),
                u64_at(&bytes, 16),
                u64_at(&bytes, 24)
            ),
            (1, 1, 1, 1024)
        );
        assert_eq!(
            (
                u64_at(&bytes, 32),
                u64_at(&bytes, 40),
                u64_at(&bytes, 48),
                u64_at(&bytes, 56)
            ),
            (1, 2, 1, 1400)
        );
        assert_eq!(&bytes[64..70], &[2, 3, 4, 5, 6, 7]);
        assert_eq!(&bytes[72..78], &[10, 7, 8, 9, 23, 1]);
        assert_eq!(bytes[96], 64);
        assert_eq!(bytes[97], 1);
        assert_eq!(bytes[98], 1);
        assert_eq!(
            &bytes[104..120],
            &[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );
        assert_eq!(u64_at(&bytes, 416), 1);
        assert_eq!(&bytes[428..436], &[0, 1, 57, 0, 10, 7, 8, 1]);
        assert!(bytes[128..416].iter().all(|b| *b == 0));
        assert!(bytes[464..].iter().all(|b| *b == 0));
        assert_eq!(io.0.stats().sockets, 0);
        assert_eq!(r.io_totals(), (0, 0));
    });
}
#[test]
fn query_socket_grant_is_independent_and_existing_grants_cannot_be_replaced() {
    on_stack(|| {
        for query_first in [false, true] {
            let (mut r, p, _) = setup();
            let (n, ids) = make_network();
            let mut s = Service::new(n).unwrap();
            let policy = Policy::udp(
                ids[0],
                [1000, 1000],
                Ipv4([10, 7, 8, 1]),
                32,
                [53, 53],
                [true, false],
            )
            .unwrap();
            if query_first {
                s.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
            }
            s.authorize(&mut r, p.pid, policy).unwrap();
            if !query_first {
                assert_eq!(
                    s.query_network(p.pid, &mut [0; QUERY_BYTES]),
                    Err(Errno::Permission)
                );
                s.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
            }
            assert_eq!(s.authorize_query(&mut r, p.pid, [ids[1]]), Err(Errno::Busy));
            assert_eq!(s.authorize(&mut r, p.pid, policy), Err(Errno::Busy));
            assert_eq!(s.stats().actors, 1);
            assert_eq!(
                s.open_udp(
                    p.pid,
                    UdpOpen {
                        local_port: 1001,
                        peer: SocketAddress {
                            ipv4: [10, 7, 8, 1],
                            port: 53
                        },
                        read: true,
                        write: false
                    }
                ),
                Err(Errno::Permission)
            );
            assert!(s
                .open_udp(
                    p.pid,
                    UdpOpen {
                        local_port: 1000,
                        peer: SocketAddress {
                            ipv4: [10, 7, 8, 1],
                            port: 53
                        },
                        read: true,
                        write: false
                    }
                )
                .is_ok());
        }
    });
}
#[test]
fn query_authorization_is_atomic_for_foreign_stale_duplicate_and_empty_interfaces() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (mut n, ids) = make_network();
        n.remove_interface(ids[1]).unwrap();
        let mut other = Network::new().unwrap();
        let foreign = other.add_interface(InterfaceConfig::loopback()).unwrap();
        let mut s = Service::new(n).unwrap();
        for interfaces in [[ids[0], ids[1]], [ids[0], foreign], [ids[0], ids[0]]] {
            assert!(s.authorize_query(&mut r, p.pid, interfaces).is_err());
            assert_eq!(s.stats().actors, 0);
        }
        assert_eq!(s.authorize_query(&mut r, p.pid, []), Err(Errno::Invalid));
        let (mut foreign_runtime, _, _) = setup();
        assert_eq!(
            s.authorize_query(&mut foreign_runtime, p.pid, [ids[0]]),
            Err(Errno::Permission)
        );
        assert_eq!(s.stats().actors, 0);
        s.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
    });
}
#[test]
fn query_abi_copies_actual_state_across_pages_and_charges_original_bucket() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = QueryIo(Service::new(n).unwrap());
        io.0.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        let out = STACK_BASE + PAGE_SIZE - 512;
        assert_eq!(query(&mut r, p, &mut io, out), SysResult::Return(1024));
        let mut bytes = [0; QUERY_BYTES];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        assert_eq!(&bytes[72..78], &[10, 7, 8, 9, 23, 1]);
        assert_eq!(u64_at(&bytes, 8), 1);
        assert_eq!(r.io_totals(), (1024, 1024));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}
#[test]
fn query_abi_invalid_request_or_user_buffer_does_not_charge_or_disclose() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = QueryIo(Service::new(n).unwrap());
        io.0.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        let valid = [1, STACK_BASE + 512, QUERY_BYTES as u64, 0, 0, 0, 0, 0];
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
                request(&mut r, p, &mut io, 7, words),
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
                query(&mut r, p, &mut io, out),
                SysResult::Error(Errno::Fault)
            );
        }
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}
#[test]
fn query_inherit_forget_and_exit_preserve_exact_provider_lifecycle() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = QueryIo(Service::new(n).unwrap());
        io.0.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        let child = match invoke(&mut r, &mut io, 19, [0, 0, 0]) {
            SysResult::Forked(b) => b,
            other => panic!("{other:?}"),
        };
        assert_eq!(io.0.stats().actors, 2);
        io.0.query_network(child.pid, &mut [0; QUERY_BYTES])
            .unwrap();
        let foreign = QueryIo(Service::new(Network::new().unwrap()).unwrap());
        assert_eq!(
            r.bind_socket_service(p.pid, foreign.0.key()),
            Err(Errno::Permission)
        );
        assert_eq!(invoke(&mut r, &mut io, 2, [0, 0, 0]), SysResult::Exited);
        assert_eq!(
            io.0.query_network(p.pid, &mut [0; QUERY_BYTES]),
            Err(Errno::Permission)
        );
        io.0.query_network(child.pid, &mut [0; QUERY_BYTES])
            .unwrap();
        io.0.forget(child.pid);
        assert_eq!(
            io.0.query_network(child.pid, &mut [0; QUERY_BYTES]),
            Err(Errno::Permission)
        );
    });
}
#[test]
fn query_budget_denial_never_pins_discloses_or_bypasses_original_bucket() {
    on_stack(|| {
        let mut r = runtime();
        let p = r
            .spawn(
                &elf(),
                Spawn {
                    bandwidth: Bandwidth {
                        bytes: 512,
                        period: 1,
                        burst: 512,
                    },
                    ..Spawn::default()
                },
            )
            .unwrap();
        r.dispatch().unwrap();
        let (n, ids) = make_network();
        let mut io = QueryIo(Service::new(n).unwrap());
        io.0.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        let out = STACK_BASE + 512;
        r.memory.write(p.space, out, &[0xa5; QUERY_BYTES]).unwrap();
        assert_eq!(
            query(&mut r, p, &mut io, out),
            SysResult::Error(Errno::Permission)
        );
        let mut bytes = [0; QUERY_BYTES];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        assert_eq!(bytes, [0xa5; QUERY_BYTES]);
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}
#[test]
fn query_exhausted_budget_waits_without_output_or_persistent_pins() {
    on_stack(|| {
        let mut r = runtime();
        let p = r
            .spawn(
                &elf(),
                Spawn {
                    bandwidth: Bandwidth {
                        bytes: 1024,
                        period: 100,
                        burst: 1024,
                    },
                    ..Spawn::default()
                },
            )
            .unwrap();
        r.dispatch().unwrap();
        let (n, ids) = make_network();
        let mut io = QueryIo(Service::new(n).unwrap());
        io.0.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        let out = STACK_BASE + 512;
        assert_eq!(query(&mut r, p, &mut io, out), SysResult::Return(1024));
        r.memory.write(p.space, out, &[0xa5; QUERY_BYTES]).unwrap();
        assert_eq!(
            query(&mut r, p, &mut io, out),
            SysResult::Error(Errno::Again)
        );
        let mut bytes = [0; QUERY_BYTES];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        assert_eq!(bytes, [0xa5; QUERY_BYTES]);
        assert_eq!(r.io_totals(), (1024, 1024));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}
