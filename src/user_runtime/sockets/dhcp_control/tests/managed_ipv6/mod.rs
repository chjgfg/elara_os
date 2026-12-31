//! The old query, DHCP, policy and manual grants never authorize op17.
use super::*;
use crate::network::{Ipv6, Ipv6Config};
use core::assert_eq;

fn configured() -> (DhcpIo, InterfaceId) {
    let (mut n, id) = network();
    let link = Ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    n.configure_ipv6(id, Ipv6Config::new(link, 64, None).unwrap(), 0, 0)
        .unwrap();
    (DhcpIo(Service::new(n).unwrap()), id)
}

#[test]
fn managed_ipv6_needs_independent_authority() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (mut io, id) = configured();
        io.0.authorize_query(&mut r, p.pid, [id]).unwrap();
        io.0.authorize_ipv6_query(&mut r, p.pid, id).unwrap();
        io.0.authorize_dhcp(&mut r, p.pid, id, config()).unwrap();
        io.0.authorize_dhcp_policy(&mut r, p.pid).unwrap();
        io.0.authorize_manual_config(&mut r, p.pid, id).unwrap();
        let out = STACK_BASE + PAGE_SIZE - 128;
        r.memory.write(p.space, out, &[0xa5; 256]).unwrap();
        for action in [1, 2, 0] {
            let before = r.io_totals();
            assert_eq!(
                request(&mut r, p, &mut io, 17, [1, action, out, 256, 0, 0, 0, 0]),
                SysResult::Error(Errno::Permission),
                "IPV6_MANAGER_EXPLICIT_AUTHORITY"
            );
            assert_eq!(r.io_totals(), (before.0 + 256, before.1));
            assert_eq!(read(&mut r, p, out), [0xa5; 256]);
            assert_eq!(r.stats().physical.pinned, 0);
        }
    });
}

use crate::user_runtime::sockets::ManagedIpv6Action as Action;

fn grant(io: &mut DhcpIo, r: &mut TestRuntime, pid: Pid, id: InterfaceId) {
    io.0.authorize_dhcp(r, pid, id, config()).unwrap();
    let iid = 17u64.to_be_bytes();
    let worker = r.io_owner(pid).unwrap();
    assert_eq!(
        io.0.grant_ipv6_for_test(pid, worker, id, iid),
        Err(Errno::Permission)
    );
    io.0.authorize_dhcp_policy(r, pid).unwrap();
    assert_eq!(
        io.0.grant_ipv6_for_test(pid, worker, id, [0; 8]),
        Err(Errno::Invalid)
    );
    let (_, foreign) = network();
    assert_eq!(
        io.0.grant_ipv6_for_test(pid, worker, foreign, iid),
        Err(Errno::Permission)
    );
    io.0.grant_ipv6_for_test(pid, worker, id, iid).unwrap();
    assert_eq!(
        io.0.grant_ipv6_for_test(pid, worker, id, iid),
        Err(Errno::Busy)
    );
}

#[test]
fn managed_ipv6_pins_full_reply_before_intent_and_never_inherits_control() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (mut io, id) = configured();
        grant(&mut io, &mut r, p.pid, id);
        let out = STACK_BASE + PAGE_SIZE - 128;
        let start = [1, 1, out, 256, 0, 0, 0, 0];
        for (index, value) in [(0, 2), (1, 3), (3, 255), (4, 1), (5, 1), (6, 1), (7, 1)] {
            let mut bad = start;
            bad[index] = value;
            assert_eq!(
                request(&mut r, p, &mut io, 17, bad),
                SysResult::Error(Errno::Invalid)
            );
        }
        for addr in [
            USER_BASE,
            USER_BASE + PAGE_SIZE,
            STACK_BASE - 128,
            u64::MAX - 1,
        ] {
            let mut bad = start;
            bad[2] = addr;
            assert_eq!(
                request(&mut r, p, &mut io, 17, bad),
                SysResult::Error(Errno::Fault)
            );
            assert_eq!(r.stats().physical.pinned, 0);
        }
        let (mut foreign, _) = configured();
        assert_eq!(
            request(&mut r, p, &mut foreign, 17, start),
            SysResult::Error(Errno::Permission)
        );
        assert_eq!(r.io_totals(), (0, 0));
        io.0.advance(42).unwrap();
        for (action, phase) in [(0, 0), (1, 2), (1, 2), (0, 2), (2, 0), (2, 0), (1, 2)] {
            let mut header = start;
            header[1] = action;
            let before = r.io_totals();
            r.memory.write(p.space, out, &[0xa5; 256]).unwrap();
            assert_eq!(
                request(&mut r, p, &mut io, 17, header),
                SysResult::Return(256)
            );
            let b = read(&mut r, p, out);
            assert_eq!(
                [0, 8, 16, 24, 32].map(|at| word_at(&b, at)),
                [1, 256, 1, 42, phase],
                "IPV6_MANAGER_ABI"
            );
            assert_eq!(&b[40..], &[0; 216]);
            assert_eq!(r.stats().physical.pinned, 0);
            assert_eq!(r.io_totals(), (before.0 + 256, before.1 + 256));
        }
        let child = match invoke(&mut r, &mut io, 19, [0, 0, 0]) {
            SysResult::Forked(child) => child,
            state => panic!("{state:?}"),
        };
        let mut bytes = [0xa5; 256];
        assert_eq!(
            io.0.control_managed_ipv6(child.pid, Action::Stop, &mut bytes),
            Err(Errno::Permission),
            "IPV6_MANAGER_FORK"
        );
        assert_eq!(invoke(&mut r, &mut io, 2, [0, 0, 0]), SysResult::Exited);
        assert_eq!(
            io.0.control_managed_ipv6(p.pid, Action::Start, &mut bytes),
            Err(Errno::Permission)
        );
        assert_eq!(bytes, [0xa5; 256]);
        io.0.authorize_dhcp_policy(&mut r, child.pid).unwrap();
        io.0.grant_ipv6_for_test(
            child.pid,
            r.io_owner(child.pid).unwrap(),
            id,
            17u64.to_be_bytes(),
        )
        .unwrap();
        io.0.control_managed_ipv6(child.pid, Action::Status, &mut bytes)
            .unwrap();
        assert_eq!(word_at(&bytes, 32), 0, "IPV6_MANAGER_NEW_OWNER_STOPPED");
    });
}

#[test]
fn managed_ipv6_denied_or_deferred_budget_leaves_policy_stopped() {
    on_stack(|| {
        for burst in [128, 256] {
            let mut r = runtime();
            let p = r
                .spawn(
                    &elf(),
                    Spawn {
                        bandwidth: Bandwidth {
                            bytes: burst,
                            period: 100,
                            burst,
                        },
                        ..Spawn::default()
                    },
                )
                .unwrap();
            r.dispatch().unwrap();
            let (mut io, id) = configured();
            grant(&mut io, &mut r, p.pid, id);
            let out = STACK_BASE + 512;
            if burst == 256 {
                assert_eq!(
                    request(&mut r, p, &mut io, 17, [1, 0, out, 256, 0, 0, 0, 0]),
                    SysResult::Return(256)
                );
            }
            let before = r.io_totals();
            r.memory.write(p.space, out, &[0xa5; 256]).unwrap();
            let error = if burst == 256 {
                Errno::Again
            } else {
                Errno::Permission
            };
            assert_eq!(
                request(&mut r, p, &mut io, 17, [1, 1, out, 256, 0, 0, 0, 0]),
                SysResult::Error(error)
            );
            assert_eq!(r.io_totals(), before);
            assert_eq!(read(&mut r, p, out), [0xa5; 256]);
            let mut b = [0xa5; 256];
            io.0.control_managed_ipv6(p.pid, Action::Status, &mut b)
                .unwrap();
            assert_eq!(word_at(&b, 32), 0, "IPV6_MANAGER_BUDGET");
            assert_eq!(r.stats().physical.pinned, 0);
        }
    });
}
