use super::*;
use crate::memory::*;
use crate::network::dhcp::{Config, Progress, Status};
use crate::network::{InterfaceConfig, Mac};
use crate::task_runtime::policy::Bandwidth;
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
    DnsExpectation, DnsIdentity, DnsQuery, DnsQueryState, DNS_CONFIG_BYTES,
};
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
