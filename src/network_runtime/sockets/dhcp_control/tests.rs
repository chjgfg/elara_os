use super::*;
use crate::memory::*;
use crate::network::dhcp::{Config, Status};
use crate::network::{InterfaceConfig, Mac};
use crate::task_runtime::policy::Bandwidth;
use crate::user_runtime::sockets::DhcpAction;
use crate::user_runtime::{Boot, Spawn, USER_BASE};
use std::{collections::BTreeMap, vec, vec::Vec};

#[test]
fn managed_controller_cannot_follow_a_reused_interface_slot() {
    use crate::network::Ipv6Config;
    use crate::user_runtime::sockets::ManagedIpv6Action as Action;
    on_stack(|| {
        let mut r = runtime(100_000);
        let pid = spawn(&mut r, 100_000).pid;
        let mut n = Network::new().unwrap();
        let id = unconfigured(&mut n);
        let link = Ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let config = Ipv6Config::new(link, 64, None).unwrap();
        n.configure_ipv6(id, config, 0, 0).unwrap();
        let mut service = Service::new(n).unwrap();
        service
            .authorize_dhcp(&mut r, pid, id, Config::bounded(1))
            .unwrap();
        service.authorize_dhcp_policy(&mut r, pid).unwrap();
        service
            .grant_ipv6_for_test(pid, r.io_owner(pid).unwrap(), id, 17u64.to_be_bytes())
            .unwrap();
        service
            .control_managed_ipv6(pid, Action::Start, &mut [0; 256])
            .unwrap();
        service.network.remove_interface(id).unwrap();
        let next = unconfigured(&mut service.network);
        assert_eq!(next.slot, id.slot);
        assert_ne!(next, id);
        service.network.configure_ipv6(next, config, 0, 0).unwrap();
        service.set_ipv6_router_discovery(next, true).unwrap();
        let mut b = [0xa5; 256];
        assert_eq!(
            service.control_managed_ipv6(pid, Action::Stop, &mut b),
            Err(Errno::Io)
        );
        assert_eq!(b, [0xa5; 256]);
        service.forget(pid);
        assert_ne!(
            service.ipv6_router_discovery(next).unwrap(),
            crate::network::ipv6::ra::RouterDiscovery6::Disabled
        );
    });
}

#[test]
fn policy_owner_is_exact_not_inherited_and_restart_keeps_active_configuration() {
    use crate::user_runtime::sockets::{DhcpPolicy, DhcpPolicyAction};
    on_stack(|| {
        let mut r = runtime(100000);
        let p = spawn(&mut r, 100000);
        let q = spawn(&mut r, 100000);
        let mut n = Network::new().unwrap();
        let id = unconfigured(&mut n);
        let mut s = Service::new(n).unwrap();
        let grant = Config::bounded(42);
        let policy = DhcpPolicy {
            retry_ms: 9000,
            ..DhcpPolicy::default()
        };
        s.authorize_dhcp(&mut r, p.pid, id, grant).unwrap();
        s.authorize_dhcp_policy(&mut r, p.pid).unwrap();
        s.control_dhcp_policy(p.pid, DhcpPolicyAction::Apply(policy), &mut [0; 256])
            .unwrap();
        let child = spawn(&mut r, 100000);
        s.inherit(p.pid, child.pid).unwrap();
        let mut inherited = [0xa5; 256];
        s.control_dhcp(child.pid, DhcpAction::Status, &mut inherited)
            .unwrap();
        assert_eq!(
            s.control_dhcp_policy(child.pid, DhcpPolicyAction::Read, &mut inherited),
            Err(Errno::Permission)
        );
        s.forget(child.pid);
        s.authorize_dhcp(&mut r, q.pid, id, grant).unwrap();
        let mut out = [0xa5; 256];
        assert_eq!(
            s.control_dhcp_policy(q.pid, DhcpPolicyAction::Read, &mut out),
            Err(Errno::Permission)
        );
        assert_eq!(out, [0xa5; 256]);
        assert_eq!(s.authorize_dhcp_policy(&mut r, q.pid), Err(Errno::Busy));
        s.control_dhcp(p.pid, DhcpAction::Start, &mut [0; 256])
            .unwrap();
        let before = s.network.dhcp_status(id).unwrap();
        s.forget(p.pid);
        assert_eq!(
            s.control_dhcp_policy(p.pid, DhcpPolicyAction::Read, &mut out),
            Err(Errno::Permission)
        );
        r.exit(p.pid, crate::user_runtime::Exit::Code(0)).unwrap();
        s.authorize_dhcp_policy(&mut r, q.pid).unwrap();
        s.control_dhcp_policy(q.pid, DhcpPolicyAction::Apply(policy), &mut out)
            .unwrap();
        assert_eq!(u64::from_le_bytes(out[40..48].try_into().unwrap()), 9000);
        assert_eq!(
            s.control_dhcp_policy(
                q.pid,
                DhcpPolicyAction::Apply(DhcpPolicy::default()),
                &mut out
            ),
            Err(Errno::Busy)
        );
        assert_eq!(s.network.dhcp_status(id).unwrap(), before);
        s.network.remove_interface(id).unwrap();
        let next = unconfigured(&mut s.network);
        assert_ne!(id, next);
        out = [0xa5; 256];
        assert_eq!(
            s.control_dhcp_policy(q.pid, DhcpPolicyAction::Read, &mut out),
            Err(Errno::Io)
        );
        assert_eq!(out, [0xa5; 256]);
    });
}

struct Ram {
    pages: Vec<[u8; 4096]>,
    active: Option<SpaceId>,
    maps: BTreeMap<(usize, u64), u64>,
}
impl Backend for Ram {
    fn create(&mut self, _: SpaceId) -> Result<(), BackendError> {
        Ok(())
    }
    fn destroy(&mut self, id: SpaceId) {
        self.maps.retain(|(slot, _), _| *slot != id.slot());
    }
    fn activate(&mut self, id: Option<SpaceId>) {
        self.active = id;
    }
    fn is_active(&self, id: SpaceId) -> bool {
        self.active == Some(id)
    }
    fn prepare(&mut self, _: SpaceId, _: u64) -> Result<(), BackendError> {
        Ok(())
    }
    fn install(&mut self, id: SpaceId, v: u64, p: u64, _: Permissions) {
        self.maps.insert((id.slot(), v), p);
    }
    fn remove(&mut self, id: SpaceId, v: u64) {
        self.maps.remove(&(id.slot(), v));
    }
    fn read(&self, p: u64, out: &mut [u8; 4096]) {
        out.copy_from_slice(&self.pages[p as usize / 4096]);
    }
    fn write(&mut self, p: u64, bytes: &[u8; 4096]) {
        self.pages[p as usize / 4096].copy_from_slice(bytes);
    }
}
type TestRuntime = Runtime<Ram, 128, 64, 128, 2>;
fn bandwidth(burst: u64) -> Bandwidth {
    Bandwidth {
        bytes: burst,
        period: 1,
        burst,
    }
}
fn runtime(burst: u64) -> TestRuntime {
    let pool = PhysicalMemory::new(
        0,
        &[MemoryRegion {
            start: 0,
            bytes: 128 * 4096,
            kind: MemoryKind::Usable,
        }],
        &[],
        0,
    )
    .unwrap();
    Runtime::with_bandwidth(
        MemoryManager::new(
            pool,
            Ram {
                pages: vec![[0; 4096]; 128],
                active: None,
                maps: BTreeMap::new(),
            },
        ),
        bandwidth(burst),
    )
    .unwrap()
}
fn spawn(r: &mut TestRuntime, burst: u64) -> Boot {
    let mut elf = vec![0; 8192];
    elf[..7].copy_from_slice(&[127, 69, 76, 70, 2, 1, 1]);
    for (at, value, n) in [
        (16, 2u64, 2),
        (18, 62, 2),
        (20, 1, 4),
        (24, USER_BASE + 4096, 8),
        (32, 64, 8),
        (52, 64, 2),
        (54, 56, 2),
        (56, 1, 2),
        (64, 1, 4),
        (68, 5, 4),
        (72, 4096, 8),
        (80, USER_BASE + 4096, 8),
        (96, 16, 8),
        (104, 4096, 8),
        (112, 4096, 8),
    ] {
        elf[at..at + n].copy_from_slice(&value.to_le_bytes()[..n]);
    }
    elf[4096..4112].copy_from_slice(b"ELARA ELF BYTES!");
    r.spawn(
        &elf,
        Spawn {
            bandwidth: bandwidth(burst),
            ..Spawn::default()
        },
    )
    .unwrap()
}
fn on_stack(action: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(action)
        .unwrap()
        .join()
        .unwrap();
}
fn unconfigured(n: &mut Network) -> InterfaceId {
    n.add_interface(InterfaceConfig::ethernet_unconfigured(Mac([2, 0, 0, 0, 0, 42]), 1500).unwrap())
        .unwrap()
}
#[test]
fn dhcp_control_ungranted_actor_cannot_borrow_another_control_record() {
    on_stack(|| {
        let mut r = runtime(100_000);
        let p = spawn(&mut r, 100_000);
        let q = spawn(&mut r, 100_000);
        let mut n = Network::new().unwrap();
        let id = unconfigured(&mut n);
        let mut s = Service::new(n).unwrap();
        s.authorize_query(&mut r, p.pid, [id]).unwrap();
        s.authorize_dhcp(&mut r, q.pid, id, Config::bounded(42))
            .unwrap();
        let mut b = [0xa5; 256];
        assert_eq!(
            s.control_dhcp(p.pid, DhcpAction::Start, &mut b),
            Err(Errno::Permission)
        );
        assert_eq!(b, [0xa5; 256]);
        assert_eq!(s.dhcp_status(id), Ok(Status::Disabled));
    });
}
#[test]
fn dhcp_control_link_down_is_recoverable_and_poll_resumes_after_link_up() {
    on_stack(|| {
        let mut runtime = runtime(100_000);
        let boot = spawn(&mut runtime, 100_000);
        let mut network = Network::new().unwrap();
        let id = unconfigured(&mut network);
        let mut service = Service::new(network).unwrap();
        service
            .authorize_dhcp(&mut runtime, boot.pid, id, Config::bounded(42))
            .unwrap();
        service
            .control_dhcp(boot.pid, DhcpAction::Start, &mut [0; 256])
            .unwrap();
        service.network.set_link(id, false).unwrap();

        let mut snapshot = [0; 256];
        service
            .control_dhcp(boot.pid, DhcpAction::Poll, &mut snapshot)
            .unwrap();
        assert_eq!(u64::from_le_bytes(snapshot[40..48].try_into().unwrap()), 1);
        assert_eq!(u64::from_le_bytes(snapshot[88..96].try_into().unwrap()), 8);

        service.network.set_link(id, true).unwrap();
        service
            .control_dhcp(boot.pid, DhcpAction::Poll, &mut snapshot)
            .unwrap();
        assert_eq!(u64::from_le_bytes(snapshot[88..96].try_into().unwrap()), 1);
    });
}
#[test]
fn dhcp_control_each_operation_rechecks_full_interface_generation() {
    on_stack(|| {
        let mut r = runtime(100_000);
        let p = spawn(&mut r, 100_000);
        let q = spawn(&mut r, 100_000);
        let mut n = Network::new().unwrap();
        let id = unconfigured(&mut n);
        let mut s = Service::new(n).unwrap();
        s.authorize_dhcp(&mut r, p.pid, id, Config::bounded(42))
            .unwrap();
        s.network.remove_interface(id).unwrap();
        let replacement = unconfigured(&mut s.network);
        assert_ne!(replacement, id);
        s.authorize_dhcp(&mut r, q.pid, replacement, Config::bounded(43))
            .unwrap();
        for action in [
            DhcpAction::Status,
            DhcpAction::Start,
            DhcpAction::Stop,
            DhcpAction::Poll,
            DhcpAction::StartPreferred([10, 0, 0, 42]),
        ] {
            let mut b = [0xa5; 256];
            assert_eq!(s.control_dhcp(p.pid, action, &mut b), Err(Errno::Io));
            assert_eq!(b, [0xa5; 256]);
            assert_eq!(s.dhcp_status(replacement), Ok(Status::Disabled));
        }
        s.control_dhcp(q.pid, DhcpAction::Start, &mut [0; 256])
            .unwrap();
    });
}
#[test]
fn dhcp_control_shared_interface_requires_identical_trusted_config() {
    on_stack(|| {
        let mut r = runtime(100_000);
        let p = spawn(&mut r, 100_000);
        let q = spawn(&mut r, 100_000);
        let mut n = Network::new().unwrap();
        let id = unconfigured(&mut n);
        let mut s = Service::new(n).unwrap();
        let config = Config::bounded(42);
        s.authorize_dhcp(&mut r, p.pid, id, config).unwrap();
        assert_eq!(
            s.authorize_dhcp(
                &mut r,
                q.pid,
                id,
                Config {
                    probe_wait_ms: 2000,
                    ..config
                }
            ),
            Err(Errno::Busy)
        );
        assert_eq!(
            s.authorize_dhcp(&mut r, q.pid, id, Config::bounded(43)),
            Err(Errno::Busy)
        );
        assert_eq!(s.stats().actors, 1);
        s.authorize_dhcp(&mut r, q.pid, id, config).unwrap();
        s.control_dhcp(p.pid, DhcpAction::Start, &mut [0; 256])
            .unwrap();
        s.control_dhcp(q.pid, DhcpAction::Stop, &mut [0; 256])
            .unwrap();
        let mut b = [0; 256];
        s.control_dhcp(q.pid, DhcpAction::Start, &mut b).unwrap();
        assert_eq!(u64::from_le_bytes(b[48..56].try_into().unwrap()), 43);
    });
}
#[test]
fn dhcp_control_domain_capacity_fails_before_any_existing_grant_changes() {
    on_stack(|| {
        let mut r = runtime(100_000);
        let mut n = Network::new().unwrap();
        let id = unconfigured(&mut n);
        let mut s = Service::new(n).unwrap();
        let root = spawn(&mut r, 100_000);
        s.authorize_dhcp(&mut r, root.pid, id, Config::bounded(42))
            .unwrap();
        for _ in 1..16 {
            let p = spawn(&mut r, 100_000);
            s.authorize_dhcp(&mut r, p.pid, id, Config::bounded(42))
                .unwrap();
        }
        // The real scheduler also caps each Runtime at16 tasks. A second
        // fixture supplies only a distinct live Pid for this rejected grant;
        // it performs no network work and lends no I/O budget to the first.
        let mut other = runtime(100_000);
        let extra = spawn(&mut other, 100_000);
        assert_eq!(
            s.authorize_dhcp(&mut other, extra.pid, id, Config::bounded(42)),
            Err(Errno::Again)
        );
        assert_eq!(other.io_totals(), (0, 0));
        assert_eq!(s.stats().actors, 16);
        assert_eq!(
            s.control_dhcp(extra.pid, DhcpAction::Start, &mut [0; 256]),
            Err(Errno::Permission)
        );
        s.control_dhcp(root.pid, DhcpAction::Start, &mut [0; 256])
            .unwrap();
        assert_eq!(s.stats().actors, 16);
    });
}
