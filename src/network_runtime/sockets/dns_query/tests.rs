use super::*;
#[path = "../diagnostic/dns_tests.rs"]
mod diagnostic_tests;
mod manual_config;
use crate::memory::*;
use crate::network::dhcp::{Config, Progress, Status};
use crate::network::{InterfaceConfig, Mac};
use crate::task_runtime::policy::Bandwidth;
use crate::user_runtime::sockets::DNS_BINDING_STATUS_BYTES;
use crate::user_runtime::{Boot, Spawn, USER_BASE};
use std::{collections::BTreeMap, vec, vec::Vec};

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

const MAC: Mac = Mac([2, 0, 0, 0, 0, 42]);
const XID: u32 = 0x0102_0304;
fn reply(message: u8, xid: u32, dns: u8) -> Vec<u8> {
    // Independent Ethernet/IPv4/UDP fixture; real production parsing is used.
    let mut payload = vec![0; 240];
    payload[..4].copy_from_slice(&[2, 1, 6, 0]);
    payload[4..8].copy_from_slice(&xid.to_be_bytes());
    if message != 6 {
        payload[16..20].copy_from_slice(&[10, 0, 0, 42]);
    }
    payload[28..34].copy_from_slice(&MAC.0);
    payload[236..240].copy_from_slice(&[99, 130, 83, 99]);
    for (code, value) in [
        (53, &[message][..]),
        (54, &[10, 0, 0, 1][..]),
        (1, &[255, 255, 255, 0][..]),
        (3, &[10, 0, 0, 1][..]),
        (6, &[10, 0, 0, dns, 10, 0, 0, 54][..]),
        (51, &40u32.to_be_bytes()[..]),
        (58, &20u32.to_be_bytes()[..]),
        (59, &35u32.to_be_bytes()[..]),
    ] {
        if code == 6 && dns == 0 {
            continue;
        }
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
fn single_dns(mut frame: Vec<u8>) -> Vec<u8> {
    let payload = 42;
    let mut at = payload + 240;
    while at < frame.len() {
        let option = frame[at];
        if option == 255 {
            break;
        }
        let length = frame[at + 1] as usize;
        if option == 6 {
            assert_eq!(length, 8);
            frame[at + 1] = 4;
            frame.drain(at + 6..at + 10);
            let ip_len = u16::from_be_bytes([frame[16], frame[17]]) - 4;
            frame[16..18].copy_from_slice(&ip_len.to_be_bytes());
            let udp_len = u16::from_be_bytes([frame[38], frame[39]]) - 4;
            frame[38..40].copy_from_slice(&udp_len.to_be_bytes());
            frame[24..26].fill(0);
            let mut sum = 0u32;
            for pair in frame[14..34].chunks_exact(2) {
                sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
            }
            while sum >> 16 != 0 {
                sum = (sum & 65535) + (sum >> 16);
            }
            frame[24..26].copy_from_slice(&(!(sum as u16)).to_be_bytes());
            return frame;
        }
        at += 2 + length;
    }
    panic!("DHCP response has no DNS option")
}
fn credit() -> Budget {
    Budget::new(1_000_000, 1_000_000, 1000)
}
fn setup() -> (Service<'static>, TestRuntime, Boot, InterfaceId) {
    let mut network = Network::new().unwrap();
    let interface = network
        .add_interface(InterfaceConfig::ethernet_unconfigured(MAC, 1500).unwrap())
        .unwrap();
    let service = Service::new(network).unwrap();
    let mut runtime = runtime(1_000_000);
    let boot = spawn(&mut runtime, 1_000_000);
    (service, runtime, boot, interface)
}
fn transmit(service: &mut Service<'_>, runtime: &mut TestRuntime, boot: Boot, id: InterfaceId) {
    let owner = runtime.io_owner(boot.pid).unwrap();
    let before = runtime.io_totals();
    let mut length = 0;
    assert!(matches!(
        service
            .transmit(runtime, owner, id, &mut credit(), |bytes| {
                length = bytes.len() as u64;
                TransmitStatus::<()>::Accepted
            })
            .unwrap(),
        Transmit::Accepted { .. }
    ));
    let after = runtime.io_totals();
    assert!(length > 0);
    assert_eq!((after.0 - before.0, after.1 - before.1), (length, length));
}
fn ingest(
    service: &mut Service<'_>,
    runtime: &mut TestRuntime,
    boot: Boot,
    id: InterfaceId,
    now: u64,
    message: (u8, u32, u8),
) {
    let (message, xid, dns) = message;
    service.advance(now).unwrap();
    let owner = runtime.io_owner(boot.pid).unwrap();
    let frame = reply(message, xid, dns);
    let before = runtime.io_totals();
    assert!(matches!(
        service
            .ingest(runtime, owner, id, &frame, &mut credit())
            .unwrap(),
        Ingest::Processed {
            result: Ok(crate::network::Receive::Dhcp(_)),
            ..
        }
    ));
    let after = runtime.io_totals();
    assert_eq!(
        (after.0 - before.0, after.1 - before.1),
        (frame.len() as u64, frame.len() as u64)
    );
}
fn probing(service: &mut Service<'_>, runtime: &mut TestRuntime, boot: Boot, id: InterfaceId) {
    service.start_dhcp(id, Config::bounded(XID), 0).unwrap();
    assert!(matches!(
        service.dns_snapshot(id),
        DnsSnapshot::Unavailable(DnsUnavailable::Pending {
            phase: Phase::Selecting
        })
    ));
    service.poll_dhcp(id, 0).unwrap();
    transmit(service, runtime, boot, id);
    ingest(service, runtime, boot, id, 1, (2, XID, 53));
    service.poll_dhcp(id, 1).unwrap();
    transmit(service, runtime, boot, id);
    ingest(service, runtime, boot, id, 2, (5, XID, 53));
    assert!(
        matches!(
            service.dns_snapshot(id),
            DnsSnapshot::Unavailable(DnsUnavailable::Pending {
                phase: Phase::Probing
            })
        ),
        "candidate must not publish DNS"
    );
    service.poll_dhcp(id, 2).unwrap();
    transmit(service, runtime, boot, id);
    service.poll_dhcp(id, 3).unwrap();
}
fn ready(service: &mut Service<'_>, id: InterfaceId) -> DnsPublication {
    match service.dns_snapshot(id) {
        DnsSnapshot::Ready { publication, .. } => publication,
        other => panic!("{other:?}"),
    }
}
fn bound(
    service: &mut Service<'_>,
    runtime: &mut TestRuntime,
    boot: Boot,
    id: InterfaceId,
) -> DnsPublication {
    probing(service, runtime, boot, id);
    assert!(matches!(
        service.poll_dhcp(id, 1003),
        Ok(Progress::Bound(_))
    ));
    ready(service, id)
}
fn renew(
    service: &mut Service<'_>,
    runtime: &mut TestRuntime,
    boot: Boot,
    id: InterfaceId,
    dns: u8,
) -> DnsPublication {
    let before = ready(service, id);
    let now = before.lease().rebind_at;
    service.poll_dhcp(id, now).unwrap();
    assert_eq!(
        ready(service, id),
        before,
        "renewal waiting must retain only the old applied lease"
    );
    let xid = match service.dhcp_status(id).unwrap() {
        Status::Active(state) => state.transaction_id,
        _ => panic!("DHCP disabled"),
    };
    transmit(service, runtime, boot, id);
    ingest(service, runtime, boot, id, now + 1, (5, xid, dns));
    ready(service, id)
}

use crate::user_runtime::sockets::{
    DnsBindingOpenError, DnsBindingReason, DnsBindingRetirement, DnsBoundOpen, DnsExpectation,
    DnsIdentity, DnsQuery, DnsQueryState, DNS_CONFIG_BYTES,
};
fn dns_policy(id: InterfaceId) -> Policy {
    Policy::udp(
        id,
        [9000, 9001],
        Ipv4([10, 0, 0, 0]),
        24,
        [53, 54],
        [true; 2],
    )
    .unwrap()
}
fn ticket(publication: DnsPublication, id: InterfaceId) -> DnsIdentity {
    DnsIdentity::new(
        (id.slot + 1) as u64,
        [
            publication.publisher(),
            id.instance,
            id.generation,
            publication.generation(),
        ],
    )
    .unwrap()
}
fn dns_open(identity: DnsIdentity, dns_slot: u64) -> DnsBoundOpen {
    DnsBoundOpen {
        interface_index: identity.interface_index(),
        expected: identity,
        dns_slot,
        local_port: 9000,
        read: true,
        write: true,
    }
}
fn word_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}
fn query(
    service: &mut Service<'_>,
    pid: Pid,
    id: InterfaceId,
    expected: DnsExpectation,
) -> [u8; DNS_CONFIG_BYTES] {
    let mut output = [0xa5; DNS_CONFIG_BYTES];
    service
        .query_dns(
            pid,
            DnsQuery {
                interface_index: (id.slot + 1) as u64,
                expected,
            },
            &mut output,
        )
        .unwrap();
    output
}
fn identity(bytes: &[u8]) -> DnsIdentity {
    DnsIdentity::new(
        word_at(bytes, 16),
        core::array::from_fn(|i| word_at(bytes, 24 + i * 8)),
    )
    .unwrap()
}
fn no_config(bytes: &[u8]) {
    assert_eq!(&bytes[24..56], &[0; 32]);
    assert_eq!(&bytes[80..], &[0; 48], "non-ready must not disclose DNS");
}
#[test]
fn dns_query_grant_is_independent_and_display_index_cannot_escape_it() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        bound(&mut service, &mut runtime, boot, id);
        let mut output = [0xa5; DNS_CONFIG_BYTES];
        let request = DnsQuery {
            interface_index: 1,
            expected: DnsExpectation::Any,
        };
        assert_eq!(
            service.query_dns(boot.pid, request, &mut output),
            Err(Errno::Permission),
            "ungranted query must be refused"
        );
        assert_eq!(output, [0xa5; DNS_CONFIG_BYTES]);
        let other = service
            .network
            .add_interface(InterfaceConfig::loopback())
            .unwrap();
        service
            .authorize_query(&mut runtime, boot.pid, [id])
            .unwrap();
        assert_eq!(
            service.query_dns(
                boot.pid,
                DnsQuery {
                    interface_index: (other.slot + 1) as u64,
                    ..request
                },
                &mut output
            ),
            Err(Errno::Permission),
            "display index must not grant interface authority"
        );
        assert_eq!(output, [0xa5; DNS_CONFIG_BYTES]);
        assert_eq!(
            service.control_dhcp(
                boot.pid,
                crate::user_runtime::sockets::DhcpAction::Status,
                &mut [0; 256]
            ),
            Err(Errno::Permission)
        );
        assert_eq!(
            service.open_udp(
                boot.pid,
                UdpOpen {
                    local_port: 9000,
                    peer: crate::user_runtime::SocketAddress {
                        ipv4: [10, 0, 0, 53],
                        port: 53
                    },
                    read: true,
                    write: true
                }
            ),
            Err(Errno::Permission)
        );
    });
}
#[test]
fn dns_query_only_applied_dns_and_full_identity_are_disclosed() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        service
            .authorize_query(&mut runtime, boot.pid, [id])
            .unwrap();
        probing(&mut service, &mut runtime, boot, id);
        let candidate = query(&mut service, boot.pid, id, DnsExpectation::Any);
        assert_eq!(
            word_at(&candidate, 56),
            DnsQueryState::Unavailable as u64,
            "candidate must remain unavailable"
        );
        no_config(&candidate);
        service.poll_dhcp(id, 1003).unwrap();
        let bytes = query(&mut service, boot.pid, id, DnsExpectation::Any);
        assert_eq!(word_at(&bytes, 56), DnsQueryState::Ready as u64);
        assert_eq!(&bytes[80..88], &[10, 0, 0, 53, 10, 0, 0, 54]);
        assert_eq!(&bytes[88..96], &[10, 0, 0, 42, 24, 3, 0, 0]);
        assert_eq!(word_at(&bytes, 72), 1003);
        assert_eq!(word_at(&bytes, 120), 40_002);
        let ticket = identity(&bytes);
        assert!(ticket.words().iter().all(|n| *n != 0));
        assert_eq!(ticket.words()[1..3], [id.instance, id.generation]);
        assert_eq!(
            query(&mut service, boot.pid, id, DnsExpectation::Exact(ticket)),
            bytes
        );
    });
}
#[test]
fn dns_query_revalidates_each_identity_component_without_adopting_current_dns() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        bound(&mut service, &mut runtime, boot, id);
        service
            .authorize_query(&mut runtime, boot.pid, [id])
            .unwrap();
        let bytes = query(&mut service, boot.pid, id, DnsExpectation::Any);
        let ticket = identity(&bytes);
        for at in 0..4 {
            let mut words = ticket.words();
            words[at] = words[at].checked_add(1).unwrap();
            let output = query(
                &mut service,
                boot.pid,
                id,
                DnsExpectation::Exact(DnsIdentity::new((id.slot + 1) as u64, words).unwrap()),
            );
            assert_eq!(
                word_at(&output, 56),
                if at == 0 { 5 } else { 4 },
                "each identity component must be checked"
            );
            no_config(&output);
        }
        renew(&mut service, &mut runtime, boot, id, 55);
        let stale = query(&mut service, boot.pid, id, DnsExpectation::Exact(ticket));
        assert_eq!(word_at(&stale, 56), 4);
        no_config(&stale);
        let current = query(&mut service, boot.pid, id, DnsExpectation::Any);
        assert_eq!(current[83], 55);
        assert_ne!(identity(&current), ticket);
        renew(&mut service, &mut runtime, boot, id, 53);
        let stale = query(&mut service, boot.pid, id, DnsExpectation::Exact(ticket));
        assert_eq!(word_at(&stale, 56), 4);
        no_config(&stale);
    });
}
#[test]
fn dns_query_withdrawal_link_loss_and_expiry_zero_the_configuration() {
    on_stack(|| {
        for action in 0..3 {
            let (mut service, mut runtime, boot, id) = setup();
            let publication = bound(&mut service, &mut runtime, boot, id);
            service
                .authorize_query(&mut runtime, boot.pid, [id])
                .unwrap();
            let ticket = identity(&query(&mut service, boot.pid, id, DnsExpectation::Any));
            match action {
                0 => {
                    service.stop_dhcp(id, 1004).unwrap();
                }
                1 => {
                    service.network.set_link(id, false).unwrap();
                }
                _ => {
                    service.advance(publication.lease().expires_at).unwrap();
                }
            }
            let output = query(&mut service, boot.pid, id, DnsExpectation::Exact(ticket));
            assert_eq!(word_at(&output, 56), if action == 1 { 3 } else { 2 });
            no_config(&output);
            if action == 1 {
                service.set_link(id, true).unwrap();
                let restored = query(&mut service, boot.pid, id, DnsExpectation::Any);
                assert_eq!(word_at(&restored, 56), 2);
                assert_eq!(word_at(&restored, 64), 0x205);
                no_config(&restored);
            }
        }
    });
}
#[test]
fn dns_query_ticket_includes_original_interface_slot_even_with_equal_generations() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        bound(&mut service, &mut runtime, boot, id);
        let other = service
            .network
            .add_interface(InterfaceConfig::loopback())
            .unwrap();
        assert_eq!(
            (id.instance, id.generation),
            (other.instance, other.generation)
        );
        service
            .authorize_query(&mut runtime, boot.pid, [id, other])
            .unwrap();
        let ticket = identity(&query(&mut service, boot.pid, id, DnsExpectation::Any));
        let output = query(&mut service, boot.pid, other, DnsExpectation::Exact(ticket));
        assert_eq!(
            word_at(&output, 56),
            4,
            "ticket must bind original interface slot"
        );
        no_config(&output);
    });
}
#[test]
fn dns_query_stale_grant_never_follows_reused_interface_slot() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        service
            .authorize_query(&mut runtime, boot.pid, [id])
            .unwrap();
        service.network.remove_interface(id).unwrap();
        let replacement = service
            .network
            .add_interface(InterfaceConfig::ethernet_unconfigured(MAC, 1500).unwrap())
            .unwrap();
        assert_eq!(replacement.slot, id.slot);
        assert_ne!(replacement, id);
        let mut output = [0xa5; DNS_CONFIG_BYTES];
        assert!(
            service
                .query_dns(
                    boot.pid,
                    DnsQuery {
                        interface_index: 1,
                        expected: DnsExpectation::Any
                    },
                    &mut output
                )
                .is_err(),
            "stale grant must not follow reused slot"
        );
        assert_eq!(output, [0xa5; DNS_CONFIG_BYTES]);
    });
}
#[test]
fn dns_query_original_grant_inherit_and_forget_apply_to_dns() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        service
            .authorize_query(&mut runtime, boot.pid, [id])
            .unwrap();
        let child = spawn(&mut runtime, 1_000_000);
        service.inherit(boot.pid, child.pid).unwrap();
        assert_eq!(
            word_at(&query(&mut service, child.pid, id, DnsExpectation::Any), 56),
            2
        );
        service.forget(boot.pid);
        let mut output = [0xa5; DNS_CONFIG_BYTES];
        assert_eq!(
            service.query_dns(
                boot.pid,
                DnsQuery {
                    interface_index: 1,
                    expected: DnsExpectation::Any
                },
                &mut output
            ),
            Err(Errno::Permission)
        );
        query(&mut service, child.pid, id, DnsExpectation::Any);
        service.forget(child.pid);
        assert_eq!(service.stats().actors, 0);
    });
}
#[test]
fn dns_bound_open_requires_both_grants_and_the_exact_publication() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        let publication = bound(&mut service, &mut runtime, boot, id);
        let identity = ticket(publication, id);
        service
            .authorize_query(&mut runtime, boot.pid, [id])
            .unwrap();
        assert_eq!(
            service.open_udp_dns(boot.pid, dns_open(identity, 0)),
            Err(DnsBindingOpenError::Errno(Errno::Permission)),
            "a query grant and identity alone must not grant UDP"
        );
    });
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        let publication = bound(&mut service, &mut runtime, boot, id);
        let identity = ticket(publication, id);
        service
            .authorize(&mut runtime, boot.pid, dns_policy(id))
            .unwrap();
        assert_eq!(
            service.open_udp_dns(boot.pid, dns_open(identity, 0)),
            Err(DnsBindingOpenError::Errno(Errno::Permission)),
            "a UDP grant without the independent query grant must fail"
        );
    });
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        let publication = bound(&mut service, &mut runtime, boot, id);
        let identity = ticket(publication, id);
        service
            .authorize(&mut runtime, boot.pid, dns_policy(id))
            .unwrap();
        service
            .authorize_query(&mut runtime, boot.pid, [id])
            .unwrap();
        for component in 0..4 {
            let mut words = identity.words();
            words[component] += 1;
            let wrong = DnsIdentity::new(identity.interface_index(), words).unwrap();
            assert!(matches!(
                service.open_udp_dns(boot.pid, dns_open(wrong, 0)),
                Err(DnsBindingOpenError::State(
                    DnsBindingReason::ForeignService | DnsBindingReason::Stale
                ))
            ));
        }
        assert!(matches!(
            service.open_udp_dns(boot.pid, dns_open(identity, 2)),
            Err(DnsBindingOpenError::Errno(Errno::Invalid))
        ));
        let object = service
            .open_udp_dns(boot.pid, dns_open(identity, 0))
            .unwrap();
        let status = service.dns_binding_status(boot.pid, object).unwrap();
        assert_eq!(status.reason, DnsBindingReason::Ready);
        assert_eq!(status.retirement, DnsBindingRetirement::Active);
        let outsider = spawn(&mut runtime, 1_000_000);
        assert_eq!(
            service.dns_binding_status(outsider.pid, object),
            Err(Errno::Permission),
            "status requires both independent grants"
        );
        let child = spawn(&mut runtime, 1_000_000);
        service.inherit(boot.pid, child.pid).unwrap();
        assert_eq!(
            service
                .dns_binding_status(child.pid, object)
                .unwrap()
                .reason,
            DnsBindingReason::Ready,
            "inherited grants see the shared locked description"
        );
        service.retain(object).unwrap();
        service.close(object);
        assert_eq!(
            service.dns_binding_status(boot.pid, object).unwrap().reason,
            DnsBindingReason::Ready,
            "a duplicated reference shares the same locked description"
        );
        let plain = service
            .open_udp(
                boot.pid,
                UdpOpen {
                    local_port: 9001,
                    peer: crate::user_runtime::SocketAddress {
                        ipv4: [10, 0, 0, 53],
                        port: 53,
                    },
                    read: true,
                    write: true,
                },
            )
            .unwrap();
        service.close(plain);
        service.close(object);
    });
}
#[test]
fn dns_bound_open_rejects_an_explicit_dns_slot_absent_from_the_applied_lease() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        service.start_dhcp(id, Config::bounded(XID), 0).unwrap();
        service.poll_dhcp(id, 0).unwrap();
        transmit(&mut service, &mut runtime, boot, id);
        ingest(&mut service, &mut runtime, boot, id, 1, (2, XID, 53));
        service.poll_dhcp(id, 1).unwrap();
        transmit(&mut service, &mut runtime, boot, id);
        service.advance(2).unwrap();
        let frame = single_dns(reply(5, XID, 53));
        let owner = runtime.io_owner(boot.pid).unwrap();
        assert!(matches!(
            service.ingest(&mut runtime, owner, id, &frame, &mut credit()),
            Ok(Ingest::Processed {
                result: Ok(crate::network::Receive::Dhcp(_)),
                ..
            })
        ));
        service.poll_dhcp(id, 2).unwrap();
        transmit(&mut service, &mut runtime, boot, id);
        service.poll_dhcp(id, 3).unwrap();
        assert!(matches!(
            service.poll_dhcp(id, 1003),
            Ok(Progress::Bound(_))
        ));
        let publication = ready(&mut service, id);
        assert_eq!(publication.lease().dns, [Some(Ipv4([10, 0, 0, 53])), None]);
        service
            .authorize(&mut runtime, boot.pid, dns_policy(id))
            .unwrap();
        service
            .authorize_query(&mut runtime, boot.pid, [id])
            .unwrap();
        assert_eq!(
            service.open_udp_dns(boot.pid, dns_open(ticket(publication, id), 1)),
            Err(DnsBindingOpenError::State(DnsBindingReason::NoServer))
        );
    });
}
#[test]
fn dns_bound_description_latches_stale_and_purges_only_its_unhanded_datagram() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        let publication = bound(&mut service, &mut runtime, boot, id);
        service
            .authorize(&mut runtime, boot.pid, dns_policy(id))
            .unwrap();
        service
            .authorize_query(&mut runtime, boot.pid, [id])
            .unwrap();
        let locked = service
            .open_udp_dns(boot.pid, dns_open(ticket(publication, id), 0))
            .unwrap();
        assert_eq!(service.send(locked, b"stale"), Err(Errno::Again));
        // Resolve the DHCP DNS server's neighbor using a real ARP exchange;
        // the first Again must leave the bound description reusable.
        let owner = runtime.io_owner(boot.pid).unwrap();
        let mut arp_request = Vec::new();
        assert!(matches!(
            service
                .transmit(&mut runtime, owner, id, &mut credit(), |frame| {
                    arp_request.extend_from_slice(frame);
                    TransmitStatus::<()>::Accepted
                })
                .unwrap(),
            Transmit::Accepted { .. }
        ));
        assert_eq!(&arp_request[12..14], &0x0806u16.to_be_bytes());
        let server_mac = [2, 0, 0, 0, 0, 53];
        let mut arp_reply = [0; 42];
        arp_reply[..6].copy_from_slice(&MAC.0);
        arp_reply[6..12].copy_from_slice(&server_mac);
        arp_reply[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        arp_reply[14..16].copy_from_slice(&1u16.to_be_bytes());
        arp_reply[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        arp_reply[18..20].copy_from_slice(&[6, 4]);
        arp_reply[20..22].copy_from_slice(&2u16.to_be_bytes());
        arp_reply[22..28].copy_from_slice(&server_mac);
        arp_reply[28..32].copy_from_slice(&[10, 0, 0, 53]);
        arp_reply[32..38].copy_from_slice(&MAC.0);
        arp_reply[38..42].copy_from_slice(&[10, 0, 0, 42]);
        assert!(matches!(
            service.ingest(&mut runtime, owner, id, &arp_reply, &mut credit()),
            Ok(Ingest::Processed {
                result: Ok(crate::network::Receive::NeighborLearned),
                ..
            })
        ));
        let renew_at = publication.lease().rebind_at;
        service.poll_dhcp(id, renew_at).unwrap();
        let xid = match service.dhcp_status(id).unwrap() {
            Status::Active(state) => state.transaction_id,
            Status::Disabled => panic!("DHCP disabled"),
        };
        transmit(&mut service, &mut runtime, boot, id);
        assert_eq!(service.send(locked, b"stale").unwrap(), 5);
        let plain = service
            .open_udp(
                boot.pid,
                UdpOpen {
                    local_port: 9001,
                    peer: crate::user_runtime::SocketAddress {
                        ipv4: [10, 0, 0, 53],
                        port: 53,
                    },
                    read: true,
                    write: true,
                },
            )
            .unwrap();
        assert_eq!(service.send(plain, b"still-live").unwrap(), 10);
        ingest(
            &mut service,
            &mut runtime,
            boot,
            id,
            renew_at + 1,
            (5, xid, 55),
        );
        let status = service.dns_binding_status(boot.pid, locked).unwrap();
        assert_eq!(status.reason, DnsBindingReason::Stale);
        assert_eq!(status.retirement, DnsBindingRetirement::Closed);
        assert_eq!(service.send(locked, b"again"), Err(Errno::Stale));
        let owner = runtime.io_owner(boot.pid).unwrap();
        let mut handed_off = Vec::new();
        assert!(matches!(
            service
                .transmit(&mut runtime, owner, id, &mut credit(), |frame| {
                    handed_off.extend_from_slice(frame);
                    TransmitStatus::<()>::Accepted
                })
                .unwrap(),
            Transmit::Accepted { .. }
        ));
        assert_eq!(&handed_off[30..34], &[10, 0, 0, 53]);
        assert_eq!(u16::from_be_bytes([handed_off[16], handed_off[17]]), 38);
        assert_eq!(&handed_off[42..52], b"still-live");
        service.close(locked);
        service.close(plain);
    });
}
#[test]
fn dns_bound_udp_and_query_grants_must_name_the_same_full_interface() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        let publication = bound(&mut service, &mut runtime, boot, id);
        let other = service
            .network
            .add_interface(InterfaceConfig::loopback())
            .unwrap();
        assert_ne!(id, other);
        service
            .authorize(&mut runtime, boot.pid, dns_policy(other))
            .unwrap();
        service
            .authorize_query(&mut runtime, boot.pid, [id, other])
            .unwrap();
        assert_eq!(
            service.open_udp_dns(boot.pid, dns_open(ticket(publication, id), 0)),
            Err(DnsBindingOpenError::State(
                DnsBindingReason::InterfaceMismatch
            ))
        );
    });
}
#[test]
fn dns_bound_description_latches_withdrawal_block_and_expiry_reasons() {
    on_stack(|| {
        for cause in 0..3 {
            let (mut service, mut runtime, boot, id) = setup();
            let publication = bound(&mut service, &mut runtime, boot, id);
            service
                .authorize(&mut runtime, boot.pid, dns_policy(id))
                .unwrap();
            service
                .authorize_query(&mut runtime, boot.pid, [id])
                .unwrap();
            let object = service
                .open_udp_dns(boot.pid, dns_open(ticket(publication, id), 0))
                .unwrap();
            match cause {
                0 => service.stop_dhcp(id, 1004).unwrap(),
                1 => service.network.set_link(id, false).unwrap(),
                _ => service.advance(publication.lease().expires_at).unwrap(),
            }
            let status = service.dns_binding_status(boot.pid, object).unwrap();
            match (cause, status.reason) {
                (0, DnsBindingReason::Unavailable(_))
                | (1, DnsBindingReason::Blocked(2))
                | (2, DnsBindingReason::Unavailable(_)) => {}
                other => panic!("wrong locked DNS revocation status: {other:?}"),
            }
            assert_eq!(status.retirement, DnsBindingRetirement::Closed);
            assert_eq!(service.send(object, b"denied"), Err(Errno::Stale));
        }
    });
}

struct RuntimeSockets(Service<'static>);
impl crate::user_runtime::DeviceIo for RuntimeSockets {
    fn sockets(&mut self) -> Option<&mut dyn crate::user_runtime::SocketServices> {
        Some(&mut self.0)
    }
    fn read(&mut self, _: u64, _: &mut [u8]) -> crate::user_runtime::IoResult {
        crate::user_runtime::IoResult::Failed {
            completed: 0,
            error: Errno::BadHandle,
        }
    }
    fn write(&mut self, _: u64, _: &[u8]) -> crate::user_runtime::IoResult {
        crate::user_runtime::IoResult::Failed {
            completed: 0,
            error: Errno::BadHandle,
        }
    }
}

fn runtime_socket_call(
    runtime: &mut TestRuntime,
    boot: Boot,
    io: &mut RuntimeSockets,
    operation: u64,
    words: [u64; 8],
) -> crate::user_runtime::SysResult {
    use crate::user_runtime::Call;
    const TEST_STACK: u64 = crate::user_runtime::USER_END - 4 * 4096;
    let mut bytes = [0; 64];
    for (index, value) in words.into_iter().enumerate() {
        bytes[index * 8..index * 8 + 8].copy_from_slice(&value.to_le_bytes());
    }
    runtime
        .write_user_for_test(boot.pid, TEST_STACK, &bytes)
        .unwrap();
    runtime.syscall(
        Call {
            number: 49,
            args: [operation, TEST_STACK, 64],
        },
        io,
    )
}

#[test]
fn dns_bound_open_and_status_cross_runtime_into_real_service_and_revoke_on_stop() {
    on_stack(|| {
        let (service, mut runtime, boot, id) = setup();
        let mut io = RuntimeSockets(service);
        let publication = bound(&mut io.0, &mut runtime, boot, id);
        io.0.authorize(&mut runtime, boot.pid, dns_policy(id))
            .unwrap();
        io.0.authorize_query(&mut runtime, boot.pid, [id]).unwrap();
        runtime.dispatch().unwrap();

        let identity = ticket(publication, id);
        let packed = identity.interface_index() | (3 << 16) | (1 << 18) | ((9000u64) << 32);
        let token = runtime_socket_call(
            &mut runtime,
            boot,
            &mut io,
            10,
            [
                1,
                packed,
                identity.words()[0],
                identity.words()[1],
                identity.words()[2],
                identity.words()[3],
                0,
                0,
            ],
        )
        .abi();
        assert!(
            token > 0,
            "Runtime op10 should return an owned socket handle"
        );

        let output = crate::user_runtime::USER_END - 4 * 4096 + 256;
        let status_result = runtime_socket_call(
            &mut runtime,
            boot,
            &mut io,
            11,
            [
                1,
                token as u64,
                output,
                DNS_BINDING_STATUS_BYTES as u64,
                0,
                0,
                0,
                0,
            ],
        );
        assert_eq!(status_result, crate::user_runtime::SysResult::Return(128));
        let mut status = [0; DNS_BINDING_STATUS_BYTES];
        runtime.read_user(boot.pid, output, &mut status).unwrap();
        assert_eq!(word_at(&status, 0), 1);
        assert_eq!(word_at(&status, 8), 128);
        assert_eq!(word_at(&status, 16), identity.interface_index());
        for (index, word) in identity.words().into_iter().enumerate() {
            assert_eq!(word_at(&status, 24 + index * 8), word);
        }
        assert_eq!(word_at(&status, 56), 1, "active publication state");
        assert_eq!(word_at(&status, 72), 1, "active retirement state");
        assert_eq!(word_at(&status, 88), 0, "selected primary DNS slot");
        assert_eq!(&status[96..100], &[10, 0, 0, 53]);
        assert_eq!(&status[100..], &[0; 28], "reserved bytes are zero");

        io.0.stop_dhcp(id, 1004).unwrap();
        assert_eq!(
            runtime_socket_call(
                &mut runtime,
                boot,
                &mut io,
                11,
                [
                    1,
                    token as u64,
                    output,
                    DNS_BINDING_STATUS_BYTES as u64,
                    0,
                    0,
                    0,
                    0
                ],
            ),
            crate::user_runtime::SysResult::Return(128)
        );
        runtime.read_user(boot.pid, output, &mut status).unwrap();
        assert_eq!(
            word_at(&status, 56),
            2,
            "withdrawal status remains observable"
        );
        assert_eq!(word_at(&status, 72), 3, "revoked UDP handle is closed");
        let payload = crate::user_runtime::USER_END - 4 * 4096 + 512;
        runtime
            .write_user_for_test(boot.pid, payload, b"x")
            .unwrap();
        assert_eq!(
            runtime_socket_call(
                &mut runtime,
                boot,
                &mut io,
                1,
                [token as u64, payload, 1, 0, 0, 0, 0, 0],
            ),
            crate::user_runtime::SysResult::Error(Errno::Stale),
            "publication withdrawal makes the original handle unusable"
        );
    });
}
