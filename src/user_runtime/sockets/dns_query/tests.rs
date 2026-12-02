//! Actual Network/Service and Runtime gates, not a synthetic snapshot provider.
use super::*;
use crate::network::{InterfaceConfig, InterfaceId, Ipv4, Ipv6, Ipv6Config, Mac, Network, Route};
use crate::network_runtime::sockets::{Policy, Service};
use crate::task_runtime::policy::{Bandwidth, IoShaper};
use crate::user_runtime::sockets::{DnsQuery, DNS_CONFIG_BYTES};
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
    request(
        r,
        p,
        io,
        9,
        [1, 1, 0, 0, 0, 0, address, DNS_CONFIG_BYTES as u64],
    )
}

// Observe entry to the actual provider, including denied calls. A final Fault
// or Permission alone cannot prove that no provider call/charge occurred.
struct ObservedQuery {
    inner: Service<'static>,
    queries: usize,
    last_query: Option<DnsQuery>,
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
            last_query: None,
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
    fn query_dns(
        &mut self,
        caller: Pid,
        query: DnsQuery,
        out: &mut [u8; DNS_CONFIG_BYTES],
    ) -> Result<(), Errno> {
        self.queries += 1;
        self.last_query = Some(query);
        // A transient replacement ends on provider entry as well. Removing
        // the inner key gate must fail the query assertion, not a later flush.
        if self.replace_key_on.take().is_some() {
            self.key_override = None;
        }
        self.inner.query_dns(caller, query, out)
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
fn dns_query_readonly_destination_is_rejected_before_provider_or_budget() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = ObservedQuery::new(n);
        io.inner.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        let out = USER_BASE + PAGE_SIZE;
        assert!(r
            .memory
            .check_access(p.space, out, DNS_CONFIG_BYTES, Access::Read)
            .is_ok());
        assert!(r
            .memory
            .check_access(p.space, out, DNS_CONFIG_BYTES, Access::Write)
            .is_err());
        let mut before = [0; DNS_CONFIG_BYTES];
        r.memory.read(p.space, out, &mut before).unwrap();
        assert_eq!(
            query(&mut r, p, &mut io, out),
            SysResult::Error(Errno::Fault)
        );
        assert_eq!(io.queries, 0, "readonly output must not enter the provider");
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(r.stats().physical.pinned, 0);
        let mut after = [0; DNS_CONFIG_BYTES];
        r.memory.read(p.space, out, &mut after).unwrap();
        assert_eq!(before, after);
    });
}

#[test]
fn dns_query_second_pin_failure_releases_first_and_preserves_foreign_pin_without_charge() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = ObservedQuery::new(n);
        io.inner.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        let out = STACK_BASE + PAGE_SIZE - 64;
        let second = STACK_BASE + PAGE_SIZE;
        r.memory
            .write(p.space, out, &[0xa5; DNS_CONFIG_BYTES])
            .unwrap();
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
        let mut bytes = [0; DNS_CONFIG_BYTES];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        assert_eq!(bytes, [0xa5; DNS_CONFIG_BYTES]);
        r.memory.unpin(p.space, second).unwrap();
        assert_eq!(r.stats().physical.pinned, 0);
        assert_eq!(query(&mut r, p, &mut io, out), SysResult::Return(128));
        assert_eq!(io.queries, 1);
        assert_eq!(r.io_totals(), (128, 128));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}

#[test]
fn dns_query_wrong_or_absent_service_never_calls_provider_or_consumes_budget() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = ObservedQuery::new(n);
        io.inner.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        io.key_override = Some(ServiceKey::new().unwrap());
        let out = STACK_BASE + PAGE_SIZE - 64;
        r.memory
            .write(p.space, out, &[0xa5; DNS_CONFIG_BYTES])
            .unwrap();
        assert_eq!(
            query(&mut r, p, &mut io, out),
            SysResult::Error(Errno::Permission)
        );
        assert_eq!(io.queries, 0, "wrong key must not enter the provider");
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(r.stats().physical.pinned, 0);
        io.available = false;
        // Runtime::syscall first calls flush_io. Once bound, a disappearing
        // provider is an identity failure (Permission), before op9 is entered.
        assert_eq!(
            query(&mut r, p, &mut io, out),
            SysResult::Error(Errno::Permission)
        );
        assert_eq!(io.queries, 0);
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(r.stats().physical.pinned, 0);
        let mut bytes = [0; DNS_CONFIG_BYTES];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        assert_eq!(bytes, [0xa5; DNS_CONFIG_BYTES]);
        io.available = true;
        io.key_override = None;
        assert_eq!(query(&mut r, p, &mut io, out), SysResult::Return(128));
        assert_eq!(io.queries, 1);
        assert_eq!(r.io_totals(), (128, 128));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}

#[test]
fn dns_query_inner_service_key_is_revalidated_after_runtime_entry_without_charge() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = ObservedQuery::new(n);
        io.inner.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        io.key_override = Some(ServiceKey::new().unwrap());
        // flush_io's entry probe sees the bound Service. The next key probe
        // inside op9 sees the replacement; the exit flush sees the original.
        io.replace_key_on = Some(2);
        let out = STACK_BASE + PAGE_SIZE - 64;
        r.memory
            .write(p.space, out, &[0xa5; DNS_CONFIG_BYTES])
            .unwrap();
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
            "entry, op9 and exit all validate identity"
        );
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(r.stats().physical.pinned, 0);
        let mut bytes = [0; DNS_CONFIG_BYTES];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        assert_eq!(bytes, [0xa5; DNS_CONFIG_BYTES]);
        io.key_override = None;
        io.replace_key_on = None;
        assert_eq!(query(&mut r, p, &mut io, out), SysResult::Return(128));
        assert_eq!(io.queries, 1);
        assert_eq!(r.io_totals(), (128, 128));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}

#[test]
fn dns_query_missing_independent_grant_keeps_admitted_cost_and_never_copies_snapshot() {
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
            .authorize_query(&mut r, other.pid, [ids[0]])
            .unwrap();
        let out = STACK_BASE + 64;
        r.memory
            .write(p.space, out, &[0xa5; DNS_CONFIG_BYTES])
            .unwrap();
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
            (128, 0),
            "admitted failure keeps the original reserved cost"
        );
        assert_eq!(r.stats().physical.pinned, 0);
        let mut bytes = [0; DNS_CONFIG_BYTES];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        assert_eq!(bytes, [0xa5; DNS_CONFIG_BYTES]);
        io.inner.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        assert_eq!(query(&mut r, p, &mut io, out), SysResult::Return(128));
        assert_eq!(io.queries, 2);
        assert_eq!(r.io_totals(), (256, 128));
    });
}

#[test]
fn dns_query_task_and_global_budget_denials_never_enter_provider_or_charge() {
    on_stack(|| {
        for global in [false, true] {
            let mut r = runtime();
            let limit = Bandwidth {
                bytes: 64,
                period: 100,
                burst: 64,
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
            let out = STACK_BASE + PAGE_SIZE - 64;
            r.memory
                .write(p.space, out, &[0xa5; DNS_CONFIG_BYTES])
                .unwrap();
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
            let mut bytes = [0; DNS_CONFIG_BYTES];
            r.memory.read(p.space, out, &mut bytes).unwrap();
            assert_eq!(bytes, [0xa5; DNS_CONFIG_BYTES]);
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
fn dns_query_budget_denial_never_pins_discloses_or_bypasses_original_bucket() {
    on_stack(|| {
        let mut r = runtime();
        let p = r
            .spawn(
                &elf(),
                Spawn {
                    bandwidth: Bandwidth {
                        bytes: 64,
                        period: 1,
                        burst: 64,
                    },
                    ..Spawn::default()
                },
            )
            .unwrap();
        r.dispatch().unwrap();
        let (n, ids) = make_network();
        let mut io = QueryIo(Service::new(n).unwrap());
        io.0.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        let out = STACK_BASE + 64;
        r.memory
            .write(p.space, out, &[0xa5; DNS_CONFIG_BYTES])
            .unwrap();
        assert_eq!(
            query(&mut r, p, &mut io, out),
            SysResult::Error(Errno::Permission)
        );
        let mut bytes = [0; DNS_CONFIG_BYTES];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        assert_eq!(bytes, [0xa5; DNS_CONFIG_BYTES]);
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}
#[test]
fn dns_query_exhausted_budget_waits_without_output_or_persistent_pins() {
    on_stack(|| {
        let mut r = runtime();
        let p = r
            .spawn(
                &elf(),
                Spawn {
                    bandwidth: Bandwidth {
                        bytes: 128,
                        period: 100,
                        burst: 128,
                    },
                    ..Spawn::default()
                },
            )
            .unwrap();
        r.dispatch().unwrap();
        let (n, ids) = make_network();
        let mut io = QueryIo(Service::new(n).unwrap());
        io.0.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        let out = STACK_BASE + 64;
        assert_eq!(query(&mut r, p, &mut io, out), SysResult::Return(128));
        r.memory
            .write(p.space, out, &[0xa5; DNS_CONFIG_BYTES])
            .unwrap();
        assert_eq!(
            query(&mut r, p, &mut io, out),
            SysResult::Error(Errno::Again)
        );
        let mut bytes = [0; DNS_CONFIG_BYTES];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        assert_eq!(bytes, [0xa5; DNS_CONFIG_BYTES]);
        assert_eq!(r.io_totals(), (128, 128));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}

#[test]
fn dns_query_invalid_identity_and_header_never_enter_provider() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = ObservedQuery::new(n);
        io.inner.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        let valid = [1, 1, 0, 0, 0, 0, STACK_BASE + 512, 128];
        for (at, value) in [
            (0, 0),
            (0, 2),
            (1, 0),
            (1, 5),
            (1, 1 | (1 << 32)),
            (1, 1 | (5 << 32)),
            (2, 1),
            (3, 1),
            (4, 1),
            (5, 1),
            (7, 127),
            (7, 129),
        ] {
            let mut words = valid;
            words[at] = value;
            assert_eq!(
                request(&mut r, p, &mut io, 9, words),
                SysResult::Error(Errno::Invalid)
            );
        }
        assert_eq!(io.queries, 0);
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(
            invoke(&mut r, &mut io, 49, [9, USER_BASE + PAGE_SIZE, 63]),
            SysResult::Error(Errno::Invalid)
        );
        assert_eq!(
            invoke(&mut r, &mut io, 49, [9, 0, 64]),
            SysResult::Error(Errno::Fault)
        );
        assert_eq!(r.stats().physical.pinned, 0);
    });
}
#[test]
fn dns_query_fixed_layout_crosses_pages_through_original_runtime() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = ObservedQuery::new(n);
        io.inner.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        let out = STACK_BASE + PAGE_SIZE - 64;
        assert_eq!(query(&mut r, p, &mut io, out), SysResult::Return(128));
        let mut bytes = [0; DNS_CONFIG_BYTES];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        assert_eq!(
            [u64_at(&bytes, 0), u64_at(&bytes, 8), u64_at(&bytes, 16)],
            [1, 128, 1]
        );
        assert_eq!([u64_at(&bytes, 56), u64_at(&bytes, 64)], [2, 1]);
        assert_eq!(&bytes[24..56], &[0; 32]);
        assert_eq!(&bytes[80..], &[0; 48]);
        assert_eq!(r.io_totals(), (128, 128));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}
#[test]
fn dns_query_runtime_copies_all_four_expected_identity_words() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, ids) = make_network();
        let mut io = ObservedQuery::new(n);
        io.inner.authorize_query(&mut r, p.pid, [ids[0]]).unwrap();
        let words = [u64::MAX - 1, 17, 19, 23];
        let out = STACK_BASE + PAGE_SIZE - 64;
        assert_eq!(
            request(
                &mut r,
                p,
                &mut io,
                9,
                [
                    1,
                    1 | (1 << 32),
                    words[0],
                    words[1],
                    words[2],
                    words[3],
                    out,
                    128
                ]
            ),
            SysResult::Return(128)
        );
        assert_eq!(
            io.last_query,
            Some(DnsQuery {
                interface_index: 1,
                expected: crate::user_runtime::sockets::DnsExpectation::Exact(
                    crate::user_runtime::sockets::DnsIdentity::new(1, words).unwrap()
                ),
            })
        );
        let mut bytes = [0; DNS_CONFIG_BYTES];
        r.memory.read(p.space, out, &mut bytes).unwrap();
        assert_eq!(u64_at(&bytes, 56), 5);
        assert_eq!(&bytes[24..56], &[0; 32]);
        assert_eq!(&bytes[80..], &[0; 48]);
        assert_eq!(r.io_totals(), (128, 128));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}
