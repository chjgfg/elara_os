//! Actual Runtime, Service, DHCP state machine and original backend admission.
use super::*;
#[path = "tests/managed_ipv6/mod.rs"]
mod managed_ipv6;
#[path = "tests/manual_config/mod.rs"]
mod manual_config;
use crate::network::{
    dhcp::{Config, Status},
    Budget, InterfaceConfig, InterfaceId, Ipv4, Mac, Network, Receive, TransmitStatus,
};
use crate::network_runtime::{
    sockets::{Policy, Service},
    Ingest, Transmit,
};
use crate::task_runtime::policy::Bandwidth;
use crate::user_runtime::sockets::{DhcpAction, DHCP_CONTROL_BYTES};
const MAC: Mac = Mac([2, 0, 0, 0, 0, 42]);
const XID: u32 = 0x0102_0304;

#[test]
fn configurable_policy_is_separate_pinned_charged_and_drives_original_dhcp() {
    use crate::user_runtime::sockets::{DhcpPolicy, DhcpPolicyAction};
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, id) = network();
        let mut io = DhcpIo(Service::new(n).unwrap());
        io.0.authorize_dhcp(&mut r, p.pid, id, config()).unwrap();
        let out = STACK_BASE + 512;
        let packed = 20000u64 | (321u64 << 32) | (3u64 << 48);
        let mut apply = [1, 1, out, 256, 750, 7000, 2000, packed];
        r.memory.write(p.space, out, &[0xa5; 256]).unwrap();
        let charged = r.io_totals();
        assert_eq!(
            request(&mut r, p, &mut io, 14, apply),
            SysResult::Error(Errno::Permission)
        );
        assert_eq!(read(&mut r, p, out), [0xa5; 256]);
        assert_ne!(r.io_totals(), charged);
        io.0.authorize_dhcp_policy(&mut r, p.pid).unwrap();
        assert_eq!(io.0.authorize_dhcp_policy(&mut r, p.pid), Err(Errno::Busy));
        let charged = r.io_totals();
        for (index, value) in [
            (0, 2),
            (1, 2),
            (3, 255),
            (4, 1001),
            (5, 999),
            (6, 999),
            (7, packed | (1u64 << 63)),
        ] {
            let mut bad = apply;
            bad[index] = value;
            assert_eq!(
                request(&mut r, p, &mut io, 14, bad),
                SysResult::Error(Errno::Invalid)
            );
            assert_eq!(r.io_totals(), charged);
            assert_eq!(read(&mut r, p, out), [0xa5; 256]);
        }
        for address in [0, USER_BASE, STACK_BASE - 128, u64::MAX - 1] {
            apply[2] = address;
            assert_eq!(
                request(&mut r, p, &mut io, 14, apply),
                SysResult::Error(Errno::Fault)
            );
            assert_eq!(r.io_totals(), charged);
            assert_eq!(r.stats().physical.pinned, 0);
        }
        apply[2] = out;
        assert_eq!(
            request(&mut r, p, &mut io, 14, apply),
            SysResult::Return(256)
        );
        let policy = read(&mut r, p, out);
        assert_eq!(
            [
                word_at(&policy, 32),
                word_at(&policy, 40),
                word_at(&policy, 48),
                word_at(&policy, 56),
                word_at(&policy, 64),
                word_at(&policy, 72)
            ],
            [750, 7000, 3, 2000, 20000, 321]
        );
        assert!(policy[80..].iter().all(|b| *b == 0));
        assert_eq!(call(&mut r, p, &mut io, 1, out), SysResult::Return(256));
        assert_eq!(word_at(&read(&mut r, p, out), 64), 750);
        assert_eq!(
            request(&mut r, p, &mut io, 14, apply),
            SysResult::Return(256)
        );
        apply[5] = 8000;
        assert_eq!(
            request(&mut r, p, &mut io, 14, apply),
            SysResult::Error(Errno::Busy)
        );
        assert_eq!(
            request(&mut r, p, &mut io, 14, [1, 0, out, 256, 0, 0, 0, 0]),
            SysResult::Return(256)
        );
        assert_eq!(word_at(&read(&mut r, p, out), 40), 7000);
        assert_eq!(
            io.0.control_dhcp_policy(
                p.pid,
                DhcpPolicyAction::Apply(DhcpPolicy {
                    retry_ms: 999,
                    ..DhcpPolicy::default()
                }),
                &mut [0; 256]
            ),
            Err(Errno::Invalid)
        );
        assert_eq!(r.stats().physical.pinned, 0);
    });
}
struct DhcpIo(Service<'static>);
impl DeviceIo for DhcpIo {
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
fn on_stack(action: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(action)
        .unwrap()
        .join()
        .unwrap();
}
fn network() -> (Network, InterfaceId) {
    let mut n = Network::new().unwrap();
    let id = n
        .add_interface(InterfaceConfig::ethernet_unconfigured(MAC, 1500).unwrap())
        .unwrap();
    (n, id)
}
fn config() -> Config {
    Config::bounded(XID)
}
fn word_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
fn call(r: &mut TestRuntime, p: Boot, io: &mut impl DeviceIo, action: u64, out: u64) -> SysResult {
    request(
        r,
        p,
        io,
        8,
        [1, action, out, DHCP_CONTROL_BYTES as u64, 0, 0, 0, 0],
    )
}
fn read(r: &mut TestRuntime, p: Boot, out: u64) -> [u8; DHCP_CONTROL_BYTES] {
    let mut b = [0; DHCP_CONTROL_BYTES];
    r.memory.read(p.space, out, &mut b).unwrap();
    b
}
#[test]
fn dhcp_control_grant_is_independent_of_query_and_socket_rights() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, id) = network();
        let mut io = DhcpIo(Service::new(n).unwrap());
        let mut b = [0xa5; DHCP_CONTROL_BYTES];
        io.0.authorize_query(&mut r, p.pid, [id]).unwrap();
        io.0.authorize(
            &mut r,
            p.pid,
            Policy::udp(id, [1000; 2], Ipv4([10, 0, 0, 1]), 32, [53; 2], [true; 2]).unwrap(),
        )
        .unwrap();
        for action in [
            DhcpAction::Status,
            DhcpAction::Start,
            DhcpAction::Stop,
            DhcpAction::Poll,
            DhcpAction::StartPreferred([10, 0, 0, 42]),
        ] {
            assert_eq!(
                io.0.control_dhcp(p.pid, action, &mut b),
                Err(Errno::Permission)
            );
            assert_eq!(b, [0xa5; DHCP_CONTROL_BYTES]);
        }
        assert_eq!(io.0.dhcp_status(id), Ok(Status::Disabled));
        io.0.authorize_dhcp(&mut r, p.pid, id, config()).unwrap();
        io.0.control_dhcp(p.pid, DhcpAction::Start, &mut b).unwrap();
        assert_eq!(
            (
                word_at(&b, 0),
                word_at(&b, 8),
                word_at(&b, 16),
                word_at(&b, 32),
                word_at(&b, 40),
                word_at(&b, 48)
            ),
            (1, 256, 1, 1, 1, XID as u64)
        );
        assert_eq!(word_at(&b, 56), 0);
        assert!(b[72..].iter().all(|v| *v == 0));
        assert_eq!(
            io.0.authorize_dhcp(&mut r, p.pid, id, config()),
            Err(Errno::Busy)
        );
        let before = io.0.dhcp_status(id).unwrap();
        assert_eq!(
            io.0.control_dhcp(p.pid, DhcpAction::Start, &mut b),
            Err(Errno::Busy)
        );
        assert_eq!(io.0.dhcp_status(id).unwrap(), before);
        assert_eq!(io.0.stats().actors, 1);
    });
}
#[test]
fn dhcp_control_only_grant_confers_neither_query_nor_socket_authority() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, id) = network();
        let mut s = Service::new(n).unwrap();
        s.authorize_dhcp(&mut r, p.pid, id, config()).unwrap();
        assert_eq!(
            s.query_network(p.pid, &mut [0; 1024]),
            Err(Errno::Permission)
        );
        assert_eq!(
            s.open_udp(
                p.pid,
                UdpOpen {
                    local_port: 1000,
                    peer: SocketAddress {
                        ipv4: [10, 0, 0, 1],
                        port: 53
                    },
                    read: true,
                    write: true
                }
            ),
            Err(Errno::Permission)
        );
        s.authorize_query(&mut r, p.pid, [id]).unwrap();
        s.authorize(
            &mut r,
            p.pid,
            Policy::udp(id, [1000; 2], Ipv4([10, 0, 0, 1]), 32, [53; 2], [true; 2]).unwrap(),
        )
        .unwrap();
        s.control_dhcp(p.pid, DhcpAction::Start, &mut [0; 256])
            .unwrap();
    });
}
#[test]
fn dhcp_control_authorization_rejects_foreign_stale_and_unsafe_config_atomically() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (mut n, id) = network();
        let stale = n.add_interface(InterfaceConfig::loopback()).unwrap();
        n.remove_interface(stale).unwrap();
        let loopback = n.add_interface(InterfaceConfig::loopback()).unwrap();
        let (_, foreign) = network();
        let mut s = Service::new(n).unwrap();
        for bad in [stale, foreign, loopback] {
            assert!(s.authorize_dhcp(&mut r, p.pid, bad, config()).is_err());
            assert_eq!(s.stats().actors, 0);
        }
        for bad in [
            Config {
                transaction_id: 0,
                ..config()
            },
            Config {
                probe_wait_ms: 0,
                ..config()
            },
            Config {
                retry_ms: 0,
                ..config()
            },
        ] {
            assert_eq!(
                s.authorize_dhcp(&mut r, p.pid, id, bad),
                Err(Errno::Invalid)
            );
            assert_eq!(s.stats().actors, 0);
        }
        let (mut other, _, _) = setup();
        assert_eq!(
            s.authorize_dhcp(&mut other, p.pid, id, config()),
            Err(Errno::Permission)
        );
        s.authorize_dhcp(&mut r, p.pid, id, config()).unwrap();
    });
}
#[test]
fn dhcp_control_validates_and_pins_output_before_any_configuration_effect() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, id) = network();
        let mut io = DhcpIo(Service::new(n).unwrap());
        io.0.authorize_dhcp(&mut r, p.pid, id, config()).unwrap();
        for out in [
            0,
            USER_BASE,
            USER_BASE + PAGE_SIZE,
            STACK_BASE - 128,
            u64::MAX - 1,
        ] {
            assert_eq!(
                call(&mut r, p, &mut io, 1, out),
                SysResult::Error(Errno::Fault)
            );
            assert_eq!(io.0.dhcp_status(id), Ok(Status::Disabled));
        }
        let valid = [1, 1, STACK_BASE + 512, 256, 0, 0, 0, 0];
        for (index, value) in [
            (0, 0),
            (0, 2),
            (1, 5),
            (3, 255),
            (4, 1),
            (5, 1),
            (6, 1),
            (7, 1),
        ] {
            let mut words = valid;
            words[index] = value;
            assert_eq!(
                request(&mut r, p, &mut io, 8, words),
                SysResult::Error(Errno::Invalid)
            );
            assert_eq!(io.0.dhcp_status(id), Ok(Status::Disabled));
        }
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(r.stats().physical.pinned, 0);
        let out = STACK_BASE + PAGE_SIZE - 128;
        assert_eq!(call(&mut r, p, &mut io, 1, out), SysResult::Return(256));
        assert_eq!(word_at(&read(&mut r, p, out), 48), XID as u64);
        assert_eq!(r.io_totals(), (256, 256));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}
#[test]
fn dhcp_control_original_budget_denial_and_wait_never_mutate() {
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
            let (n, id) = network();
            let mut io = DhcpIo(Service::new(n).unwrap());
            io.0.authorize_dhcp(&mut r, p.pid, id, config()).unwrap();
            let out = STACK_BASE + 512;
            if burst == 256 {
                assert_eq!(call(&mut r, p, &mut io, 0, out), SysResult::Return(256));
            }
            r.memory.write(p.space, out, &[0xa5; 256]).unwrap();
            assert_eq!(
                call(&mut r, p, &mut io, 1, out),
                SysResult::Error(if burst == 128 {
                    Errno::Permission
                } else {
                    Errno::Again
                })
            );
            assert_eq!(read(&mut r, p, out), [0xa5; 256]);
            assert_eq!(io.0.dhcp_status(id), Ok(Status::Disabled));
            assert_eq!(
                r.io_totals(),
                if burst == 128 { (0, 0) } else { (256, 256) }
            );
            assert_eq!(r.stats().physical.pinned, 0);
        }
    });
}
#[test]
fn dhcp_control_failed_admitted_calls_keep_cost_and_exact_provider_identity() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, id) = network();
        let mut io = DhcpIo(Service::new(n).unwrap());
        io.0.authorize_query(&mut r, p.pid, [id]).unwrap();
        let out = STACK_BASE + 512;
        r.memory.write(p.space, out, &[0xa5; 256]).unwrap();
        assert_eq!(
            call(&mut r, p, &mut io, 1, out),
            SysResult::Error(Errno::Permission)
        );
        assert_eq!(r.io_totals(), (256, 0));
        assert_eq!(read(&mut r, p, out), [0xa5; 256]);
        let (n, id) = network();
        let mut foreign = DhcpIo(Service::new(n).unwrap());
        assert_eq!(
            foreign.0.authorize_dhcp(&mut r, p.pid, id, config()),
            Err(Errno::Permission)
        );
        assert_eq!(
            call(&mut r, p, &mut foreign, 1, out),
            SysResult::Error(Errno::Permission)
        );
        assert_eq!(foreign.0.dhcp_status(id), Ok(Status::Disabled));
        assert_eq!(r.io_totals(), (256, 0));
        assert_eq!(r.stats().physical.pinned, 0);
    });
}
#[test]
fn dhcp_control_inherited_grants_share_identity_and_exit_does_not_stop_lease() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, id) = network();
        let mut io = DhcpIo(Service::new(n).unwrap());
        io.0.authorize_dhcp(&mut r, p.pid, id, config()).unwrap();
        let child = match invoke(&mut r, &mut io, 19, [0, 0, 0]) {
            SysResult::Forked(b) => b,
            other => panic!("{other:?}"),
        };
        io.0.control_dhcp(p.pid, DhcpAction::Start, &mut [0; 256])
            .unwrap();
        assert_eq!(invoke(&mut r, &mut io, 2, [0, 0, 0]), SysResult::Exited);
        assert!(matches!(io.0.dhcp_status(id), Ok(Status::Active(_))));
        assert_eq!(
            io.0.control_dhcp(p.pid, DhcpAction::Stop, &mut [0; 256]),
            Err(Errno::Permission)
        );
        io.0.control_dhcp(child.pid, DhcpAction::Stop, &mut [0; 256])
            .unwrap();
        let mut b = [0; 256];
        io.0.control_dhcp(child.pid, DhcpAction::Start, &mut b)
            .unwrap();
        assert_eq!(word_at(&b, 48), XID as u64 + 1);
        io.0.forget(child.pid);
        assert_eq!(
            io.0.control_dhcp(child.pid, DhcpAction::Poll, &mut b),
            Err(Errno::Permission)
        );
    });
}
#[test]
fn dhcp_control_identity_exhaustion_never_wraps_or_reuses_xid() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, id) = network();
        let mut s = Service::new(n).unwrap();
        s.authorize_dhcp(&mut r, p.pid, id, Config::bounded(u32::MAX))
            .unwrap();
        let mut b = [0; 256];
        s.control_dhcp(p.pid, DhcpAction::Start, &mut b).unwrap();
        assert_eq!(word_at(&b, 48), u32::MAX as u64);
        s.control_dhcp(p.pid, DhcpAction::Stop, &mut b).unwrap();
        assert_eq!(
            s.control_dhcp(p.pid, DhcpAction::Start, &mut b),
            Err(Errno::NoMemory)
        );
        assert_eq!(s.dhcp_status(id), Ok(Status::Disabled));
    });
}
fn credit() -> Budget {
    Budget::new(1_000_000, 1_000_000, 1000)
}
fn transmit(
    io: &mut DhcpIo,
    r: &mut TestRuntime,
    p: Boot,
    id: InterfaceId,
    accepted: bool,
) -> Vec<u8> {
    let owner = r.io_owner(p.pid).unwrap();
    let before = r.io_totals();
    let mut frame = Vec::new();
    let result =
        io.0.transmit(r, owner, id, &mut credit(), |bytes| {
            frame.extend_from_slice(bytes);
            if accepted {
                TransmitStatus::<()>::Accepted
            } else {
                TransmitStatus::Backpressured
            }
        })
        .unwrap();
    assert!(if accepted {
        matches!(result, Transmit::Accepted { .. })
    } else {
        matches!(result, Transmit::Backpressured { .. })
    });
    let after = r.io_totals();
    assert_eq!(after.0 - before.0, frame.len() as u64);
    assert_eq!(
        after.1 - before.1,
        if accepted { frame.len() as u64 } else { 0 }
    );
    frame
}
fn reply(message: u8) -> Vec<u8> {
    // Independent Ethernet/IPv4/UDP fixture; real production parsing is used.
    let mut payload = vec![0; 240];
    payload[..4].copy_from_slice(&[2, 1, 6, 0]);
    payload[4..8].copy_from_slice(&XID.to_be_bytes());
    payload[16..20].copy_from_slice(&[10, 0, 0, 42]);
    payload[28..34].copy_from_slice(&MAC.0);
    payload[236..240].copy_from_slice(&[99, 130, 83, 99]);
    for (code, value) in [
        (53, &[message][..]),
        (54, &[10, 0, 0, 1][..]),
        (1, &[255, 255, 255, 0][..]),
        (3, &[10, 0, 0, 1][..]),
        (6, &[10, 0, 0, 53, 10, 0, 0, 54][..]),
        (51, &40u32.to_be_bytes()[..]),
        (58, &20u32.to_be_bytes()[..]),
        (59, &35u32.to_be_bytes()[..]),
    ] {
        payload.extend_from_slice(&[code, value.len() as u8]);
        payload.extend_from_slice(value);
    }
    payload.push(255);
    payload.resize(300, 0);
    let len = 20 + 8 + payload.len();
    let mut frame = vec![0; 14 + len];
    frame[..6].fill(255);
    frame[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip = &mut frame[14..34];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&[10, 0, 0, 1]);
    ip[16..20].fill(255);
    let mut sum = 0u32;
    for pair in ip.chunks_exact(2) {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 65535) + (sum >> 16);
    }
    ip[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    frame[34..36].copy_from_slice(&67u16.to_be_bytes());
    frame[36..38].copy_from_slice(&68u16.to_be_bytes());
    frame[38..40].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    frame[42..].copy_from_slice(&payload);
    frame
}
fn ingest(io: &mut DhcpIo, r: &mut TestRuntime, p: Boot, id: InterfaceId, message: u8) {
    let owner = r.io_owner(p.pid).unwrap();
    let frame = reply(message);
    let before = r.io_totals();
    assert!(matches!(
        io.0.ingest(r, owner, id, &frame, &mut credit()).unwrap(),
        Ingest::Processed {
            result: Ok(Receive::Dhcp(_)),
            ..
        }
    ));
    let after = r.io_totals();
    assert_eq!(
        (after.0 - before.0, after.1 - before.1),
        (frame.len() as u64, frame.len() as u64)
    );
}
#[test]
fn dhcp_control_abi_drives_real_dora_and_requires_backend_and_full_probe_wait() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, id) = network();
        let mut io = DhcpIo(Service::new(n).unwrap());
        io.0.authorize_dhcp(&mut r, p.pid, id, config()).unwrap();
        let out = STACK_BASE + 512;
        io.0.advance(100).unwrap();
        assert_eq!(call(&mut r, p, &mut io, 1, out), SysResult::Return(256));
        let before = io.0.dhcp_status(id).unwrap();
        assert_eq!(call(&mut r, p, &mut io, 0, out), SysResult::Return(256));
        assert_eq!(io.0.dhcp_status(id).unwrap(), before);
        assert_eq!(call(&mut r, p, &mut io, 3, out), SysResult::Return(256));
        assert_eq!(word_at(&read(&mut r, p, out), 88), 1);
        assert_eq!(call(&mut r, p, &mut io, 3, out), SysResult::Return(256));
        assert_eq!(word_at(&read(&mut r, p, out), 88), 2);
        let discover = transmit(&mut io, &mut r, p, id, true);
        assert_eq!(&discover[282..285], &[53, 1, 1]);
        io.0.advance(101).unwrap();
        ingest(&mut io, &mut r, p, id, 2);
        assert_eq!(call(&mut r, p, &mut io, 3, out), SysResult::Return(256));
        let request = transmit(&mut io, &mut r, p, id, true);
        assert_eq!(&request[282..285], &[53, 1, 3]);
        io.0.advance(102).unwrap();
        ingest(&mut io, &mut r, p, id, 5);
        assert_eq!(call(&mut r, p, &mut io, 3, out), SysResult::Return(256));
        let b = read(&mut r, p, out);
        assert_eq!(
            (word_at(&b, 40), word_at(&b, 96), word_at(&b, 176)),
            (3, 0, 1)
        );
        transmit(&mut io, &mut r, p, id, false);
        io.0.advance(5000).unwrap();
        assert_eq!(call(&mut r, p, &mut io, 3, out), SysResult::Return(256));
        assert_eq!(word_at(&read(&mut r, p, out), 40), 3);
        let arp = transmit(&mut io, &mut r, p, id, true);
        assert_eq!(&arp[12..14], &0x0806u16.to_be_bytes());
        assert_eq!(call(&mut r, p, &mut io, 3, out), SysResult::Return(256));
        assert_eq!(word_at(&read(&mut r, p, out), 64), 6000);
        io.0.advance(5999).unwrap();
        assert_eq!(call(&mut r, p, &mut io, 3, out), SysResult::Return(256));
        assert_eq!(word_at(&read(&mut r, p, out), 40), 3);
        io.0.advance(6000).unwrap();
        assert_eq!(call(&mut r, p, &mut io, 3, out), SysResult::Return(256));
        let b = read(&mut r, p, out);
        assert_eq!(
            (
                word_at(&b, 40),
                word_at(&b, 88),
                word_at(&b, 96),
                word_at(&b, 176)
            ),
            (4, 5, 1, 0)
        );
        assert_eq!(&b[104..110], &[10, 0, 0, 42, 24, 7]);
        assert_eq!(
            io.0.advance(5999),
            Err(crate::network::Error::ClockReversed)
        );
        assert_eq!(r.now(), 0, "Runtime ticks are not Service milliseconds");
        io.0.advance(20102).unwrap();
        io.0.poll_dhcp(id, 20102).unwrap();
        assert_eq!(call(&mut r, p, &mut io, 0, out), SysResult::Return(256));
        assert_eq!(word_at(&read(&mut r, p, out), 48), XID as u64 + 1);
        assert_eq!(call(&mut r, p, &mut io, 2, out), SysResult::Return(256));
        let b = read(&mut r, p, out);
        assert!(b[32..].iter().all(|v| *v == 0));
        assert_eq!(call(&mut r, p, &mut io, 1, out), SysResult::Return(256));
        assert_eq!(word_at(&read(&mut r, p, out), 48), XID as u64 + 2);
        assert_eq!(r.stats().physical.pinned, 0);
    });
}
#[test]
fn dhcp_control_start_never_overwrites_a_static_address() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let mut n = Network::new().unwrap();
        let id = n
            .add_interface(InterfaceConfig::ethernet(MAC, Ipv4([10, 0, 0, 99]), 24, 1500).unwrap())
            .unwrap();
        let mut io = DhcpIo(Service::new(n).unwrap());
        io.0.authorize_dhcp(&mut r, p.pid, id, config()).unwrap();
        assert_eq!(
            call(&mut r, p, &mut io, 1, STACK_BASE + 512),
            SysResult::Error(Errno::Invalid)
        );
        assert_eq!(io.0.dhcp_status(id), Ok(Status::Disabled));
        assert_eq!(r.io_totals(), (256, 0));
    });
}

#[test]
fn preferred_start_uses_original_output_grant_budget_and_busy_gates() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, id) = network();
        let mut io = DhcpIo(Service::new(n).unwrap());
        io.0.authorize_query(&mut r, p.pid, [id]).unwrap();
        let out = STACK_BASE + PAGE_SIZE - 128;
        let valid = [1, 4, out, 256, 0x0a00_002b, 0, 0, 0];
        r.memory.write(p.space, out, &[0xa5; 256]).unwrap();
        assert_eq!(
            request(&mut r, p, &mut io, 8, valid),
            SysResult::Error(Errno::Permission)
        );
        assert_eq!(read(&mut r, p, out), [0xa5; 256]);
        assert_eq!(io.0.dhcp_status(id), Ok(Status::Disabled));
        io.0.authorize_dhcp(&mut r, p.pid, id, config()).unwrap();
        let charged = r.io_totals();
        for (index, value) in [(4, 1u64 << 32), (5, 1), (6, 1), (7, 1)] {
            let mut invalid = valid;
            invalid[index] = value;
            assert_eq!(
                request(&mut r, p, &mut io, 8, invalid),
                SysResult::Error(Errno::Invalid)
            );
        }
        for address in [
            0,
            USER_BASE,
            USER_BASE + PAGE_SIZE,
            STACK_BASE - 128,
            u64::MAX - 1,
        ] {
            let mut invalid = valid;
            invalid[2] = address;
            assert_eq!(
                request(&mut r, p, &mut io, 8, invalid),
                SysResult::Error(Errno::Fault)
            );
            assert_eq!(r.stats().physical.pinned, 0);
            assert_eq!(io.0.dhcp_status(id), Ok(Status::Disabled));
        }
        assert_eq!(r.io_totals(), charged);
        for address in [0, 0x7f00_0001, 0xe000_0001, 0xffff_ffff] {
            let mut invalid = valid;
            invalid[4] = address;
            assert_eq!(
                request(&mut r, p, &mut io, 8, invalid),
                SysResult::Error(Errno::Invalid)
            );
            assert_eq!(io.0.dhcp_status(id), Ok(Status::Disabled));
            assert_eq!(read(&mut r, p, out), [0xa5; 256]);
        }
        assert_eq!(
            request(&mut r, p, &mut io, 8, valid),
            SysResult::Return(256)
        );
        assert_eq!(r.stats().physical.pinned, 0);
        assert_eq!(word_at(&read(&mut r, p, out), 40), 1);
        assert_eq!(word_at(&read(&mut r, p, out), 96), 0);
        let before = io.0.dhcp_status(id);
        assert_eq!(
            request(&mut r, p, &mut io, 8, valid),
            SysResult::Error(Errno::Busy)
        );
        assert_eq!(io.0.dhcp_status(id), before);
        assert_eq!(call(&mut r, p, &mut io, 3, out), SysResult::Return(256));
        let frame = transmit(&mut io, &mut r, p, id, true);
        assert_eq!(&frame[26..30], &[0; 4]);
        assert!(frame[282..].windows(6).any(|b| b == [50, 4, 10, 0, 0, 43]));
    });
}

#[test]
fn preferred_start_cannot_bypass_existing_runtime_budget() {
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
            let (n, id) = network();
            let mut io = DhcpIo(Service::new(n).unwrap());
            io.0.authorize_dhcp(&mut r, p.pid, id, config()).unwrap();
            let out = STACK_BASE + 512;
            if burst == 256 {
                assert_eq!(call(&mut r, p, &mut io, 0, out), SysResult::Return(256));
            }
            let before = r.io_totals();
            r.memory.write(p.space, out, &[0xa5; 256]).unwrap();
            assert_eq!(
                request(
                    &mut r,
                    p,
                    &mut io,
                    8,
                    [1, 4, out, 256, 0x0a00_002a, 0, 0, 0]
                ),
                SysResult::Error(if burst == 128 {
                    Errno::Permission
                } else {
                    Errno::Again
                })
            );
            assert_eq!(read(&mut r, p, out), [0xa5; 256]);
            assert_eq!(io.0.dhcp_status(id), Ok(Status::Disabled));
            assert_eq!(r.io_totals(), before);
            assert_eq!(r.stats().physical.pinned, 0);
        }
    });
}
