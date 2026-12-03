use super::*;
use crate::memory::*;
use crate::network::dhcp::{Config, Progress};
use crate::network::{InterfaceConfig, Mac};
use crate::task_runtime::policy::Bandwidth;
use crate::user_runtime::{Boot, Spawn, USER_BASE};
use std::{collections::BTreeMap, vec, vec::Vec};
#[path = "tcp_retirement.rs"]
mod tcp_retirement;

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
#[test]
fn dns_publication_applied_lease_only_and_stable_reads_keep_identity() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        assert_eq!(
            service.dns_snapshot(id),
            DnsSnapshot::Unavailable(DnsUnavailable::Disabled)
        );
        let publication = bound(&mut service, &mut runtime, boot, id);
        assert_eq!(publication.interface(), id);
        assert_eq!(
            publication.lease().dns,
            [Some(Ipv4([10, 0, 0, 53])), Some(Ipv4([10, 0, 0, 54]))]
        );
        assert_eq!(publication.lease().expires_at, 40_002);
        for _ in 0..8 {
            assert_eq!(ready(&mut service, id), publication);
        }
        assert_eq!(service.validate_dns(publication), DnsValidation::Current);
        assert_eq!(
            service.stats().actors,
            0,
            "trusted publication must not create a user grant"
        );
    });
}
#[test]
fn dns_publication_same_address_dns_and_expiry_changes_revoke_old_tickets() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        let first = bound(&mut service, &mut runtime, boot, id);
        let socket = service.network.bind_udp(id, 9000).unwrap();
        let second = renew(&mut service, &mut runtime, boot, id, 55);
        assert_eq!(first.lease().address, second.lease().address);
        assert_ne!(first.lease().dns, second.lease().dns);
        assert!(
            second.generation() > first.generation(),
            "same address DNS renewal must change identity"
        );
        assert_eq!(service.validate_dns(first), DnsValidation::Stale);
        assert!(
            service.network.udp_endpoint(socket).is_ok(),
            "same address renewal must preserve original socket"
        );
        let third = renew(&mut service, &mut runtime, boot, id, 55);
        assert_eq!(second.lease().dns, third.lease().dns);
        assert_ne!(second.lease().expires_at, third.lease().expires_at);
        assert!(
            third.generation() > second.generation(),
            "same DNS new lease must change identity"
        );
        let fourth = renew(&mut service, &mut runtime, boot, id, 53);
        assert_eq!(first.lease().dns, fourth.lease().dns);
        assert_eq!(
            service.validate_dns(first),
            DnsValidation::Stale,
            "A B A DNS must not revive old ticket"
        );
    });
}
#[test]
fn dns_publication_stop_expiry_and_negative_ack_withdraw_before_next_query() {
    on_stack(|| {
        for loss in [Loss::Stopped, Loss::Expired, Loss::NegativeAcknowledgement] {
            let (mut service, mut runtime, boot, id) = setup();
            let publication = bound(&mut service, &mut runtime, boot, id);
            match loss {
                Loss::Stopped => {
                    service.stop_dhcp(id, 1004).unwrap();
                }
                Loss::Expired => {
                    service.advance(publication.lease().expires_at).unwrap();
                }
                Loss::NegativeAcknowledgement => {
                    let now = publication.lease().rebind_at;
                    service.poll_dhcp(id, now).unwrap();
                    let xid = match service.dhcp_status(id).unwrap() {
                        Status::Active(state) => state.transaction_id,
                        _ => panic!("DHCP disabled"),
                    };
                    transmit(&mut service, &mut runtime, boot, id);
                    ingest(&mut service, &mut runtime, boot, id, now + 1, (6, xid, 53));
                }
                _ => unreachable!(),
            }
            let expected = if loss == Loss::Stopped {
                DnsUnavailable::Disabled
            } else {
                DnsUnavailable::Lost(loss)
            };
            let entry = service.dns_publications.entries[id.slot].unwrap();
            assert_eq!(
                entry.observed,
                Observed::Unavailable(expected),
                "mutation hook must withdraw without a DNS read"
            );
            assert!(service.dns_publications.generations[id.slot] > publication.generation());
            assert_eq!(
                service.validate_dns(publication),
                DnsValidation::Unavailable(expected)
            );
        }
    });
}
#[test]
fn dns_publication_generation_exhaustion_is_permanent_and_fail_closed() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        let publication = bound(&mut service, &mut runtime, boot, id);
        service.dns_publications.generations[id.slot] = u64::MAX;
        service.stop_dhcp(id, 1004).unwrap();
        assert_eq!(
            service.dns_snapshot(id),
            DnsSnapshot::Blocked(DnsBlocked::GenerationExhausted),
            "generation exhaustion must remain blocked"
        );
        assert_eq!(
            service.validate_dns(publication),
            DnsValidation::Blocked(DnsBlocked::GenerationExhausted)
        );
        service.advance(2000).unwrap();
        assert_eq!(
            service.dns_snapshot(id),
            DnsSnapshot::Blocked(DnsBlocked::GenerationExhausted)
        );
        assert_eq!(service.dns_publications.generations[id.slot], u64::MAX);
    });
}
#[test]
fn dns_publication_complete_interface_and_service_identity_reject_foreign_copies() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        let publication = bound(&mut service, &mut runtime, boot, id);
        let (mut other, _, _, other_id) = setup();
        assert_eq!(
            other.validate_dns(publication),
            DnsValidation::ForeignService,
            "foreign Service must reject before observing interfaces"
        );
        assert_eq!(
            service.dns_snapshot(other_id),
            DnsSnapshot::Blocked(DnsBlocked::Interface(Error::StaleInterface))
        );
        let invalid = InterfaceId {
            slot: usize::MAX,
            ..id
        };
        assert_eq!(
            service.dns_snapshot(invalid),
            DnsSnapshot::Blocked(DnsBlocked::Interface(Error::StaleInterface))
        );
        // Rehouse the exact same Network, not a replacement stack or Runtime.
        let Service { network, .. } = service;
        let mut service = Service::new(network).unwrap();
        assert_eq!(
            service.validate_dns(publication),
            DnsValidation::ForeignService
        );
        assert_eq!(
            service.dns_snapshot(id),
            DnsSnapshot::Blocked(DnsBlocked::ClockBeforeLease)
        );
        service.advance(1003).unwrap();
        let publication = ready(&mut service, id);
        service.network.remove_interface(id).unwrap();
        let new = service
            .network
            .add_interface(InterfaceConfig::ethernet_unconfigured(MAC, 1500).unwrap())
            .unwrap();
        assert_eq!(new.slot, id.slot);
        assert_ne!(new, id);
        assert_eq!(
            service.validate_dns(publication),
            DnsValidation::Blocked(DnsBlocked::Interface(Error::StaleInterface))
        );
        assert_eq!(
            service.dns_snapshot(new),
            DnsSnapshot::Unavailable(DnsUnavailable::Disabled)
        );
        assert_eq!(
            service.validate_dns(publication),
            DnsValidation::Blocked(DnsBlocked::Interface(Error::StaleInterface))
        );
    });
}
#[test]
fn dns_publication_blocked_candidate_never_replaces_old_applied_dns() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        probing(&mut service, &mut runtime, boot, id);
        for metric in 0..crate::network::ROUTES {
            service
                .network
                .add_route(crate::network::Route {
                    interface: id,
                    network: Ipv4([0; 4]),
                    prefix: 0,
                    gateway: Some(Ipv4([10, 0, 0, 1])),
                    metric: metric as u16,
                })
                .unwrap();
        }
        assert_eq!(
            service.poll_dhcp(id, 1003),
            Ok(Progress::ApplyBlocked(Error::RouteFull))
        );
        assert_eq!(
            service.dns_snapshot(id),
            DnsSnapshot::Blocked(DnsBlocked::CandidateNotApplied)
        );
        assert_eq!(service.network.config(id).unwrap().address(), Ipv4([0; 4]));
    });
}
#[test]
fn dns_publication_refreshes_renewal_at_ingress_without_a_read() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        let old = bound(&mut service, &mut runtime, boot, id);
        let now = old.lease().rebind_at;
        service.poll_dhcp(id, now).unwrap();
        transmit(&mut service, &mut runtime, boot, id);
        let xid = match service.dhcp_status(id).unwrap() {
            Status::Active(s) => s.transaction_id,
            _ => panic!("DHCP disabled"),
        };
        ingest(&mut service, &mut runtime, boot, id, now + 1, (5, xid, 55));
        let entry = service.dns_publications.entries[id.slot].unwrap();
        assert!(
            matches!(entry.observed,Observed::Ready(lease) if lease.dns[0]==Some(Ipv4([10,0,0,55]))),
            "ingress must refresh already published identity"
        );
        assert!(service.dns_publications.generations[id.slot] > old.generation());
    });
}
#[test]
fn dns_publication_fixed_storage_cost_is_reported() {
    std::println!(
        "DNS_PUBLICATION_STORAGE publisher_bytes={} entry_bytes={} ticket_bytes={} interfaces={}",
        core::mem::size_of::<Publisher>(),
        core::mem::size_of::<Entry>(),
        core::mem::size_of::<DnsPublication>(),
        INTERFACES
    );
    assert!(core::mem::size_of::<Publisher>() <= 1024);
}
#[test]
fn dns_publication_valid_old_lease_survives_blocked_candidate_with_explicit_state() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        let old = bound(&mut service, &mut runtime, boot, id);
        let duplicate = crate::network::Route {
            interface: id,
            network: Ipv4([0; 4]),
            prefix: 0,
            gateway: Some(Ipv4([10, 0, 0, 2])),
            metric: 100,
        };
        service.network.add_route(duplicate).unwrap();
        let now = old.lease().rebind_at;
        service.poll_dhcp(id, now).unwrap();
        transmit(&mut service, &mut runtime, boot, id);
        let xid = match service.dhcp_status(id).unwrap() {
            Status::Active(s) => s.transaction_id,
            _ => panic!("DHCP disabled"),
        };
        let mut frame = reply(5, xid, 55);
        let mut at = 42 + 240;
        while frame[at] != 3 {
            at += 2 + frame[at + 1] as usize;
        }
        frame[at + 5] = 2;
        service.advance(now + 1).unwrap();
        let owner = runtime.io_owner(boot.pid).unwrap();
        assert!(matches!(
            service
                .ingest(&mut runtime, owner, id, &frame, &mut credit())
                .unwrap(),
            Ingest::Processed {
                result: Ok(crate::network::Receive::Dhcp(_)),
                ..
            }
        ));
        assert_eq!(
            service.dns_snapshot(id),
            DnsSnapshot::Ready {
                publication: old,
                update: DnsUpdate::CandidateBlocked
            },
            "blocked candidate must retain old applied DNS only"
        );
        assert_eq!(service.validate_dns(old), DnsValidation::Current);
        service.network.remove_route(duplicate).unwrap();
        assert!(matches!(
            service.poll_dhcp(id, now + 2),
            Ok(Progress::Bound(_))
        ));
        assert_eq!(service.validate_dns(old), DnsValidation::Stale);
        assert_eq!(
            ready(&mut service, id).lease().dns[0],
            Some(Ipv4([10, 0, 0, 55]))
        );
    });
}
#[test]
fn dns_publication_no_servers_and_link_loss_do_not_create_fallback_dns() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        let old = bound(&mut service, &mut runtime, boot, id);
        service.network.set_link(id, false).unwrap();
        assert_eq!(
            service.dns_snapshot(id),
            DnsSnapshot::Blocked(DnsBlocked::LinkDown)
        );
        service.network.set_link(id, true).unwrap();
        let restored = ready(&mut service, id);
        assert_eq!(restored.lease(), old.lease());
        assert!(restored.generation() > old.generation());
        assert_eq!(service.validate_dns(old), DnsValidation::Stale);
        let now = old.lease().rebind_at;
        service.poll_dhcp(id, now).unwrap();
        transmit(&mut service, &mut runtime, boot, id);
        let xid = match service.dhcp_status(id).unwrap() {
            Status::Active(s) => s.transaction_id,
            _ => panic!("DHCP disabled"),
        };
        ingest(&mut service, &mut runtime, boot, id, now + 1, (5, xid, 0));
        assert_eq!(
            service.dns_snapshot(id),
            DnsSnapshot::Unavailable(DnsUnavailable::NoServers)
        );
        assert_eq!(
            service.validate_dns(restored),
            DnsValidation::Unavailable(DnsUnavailable::NoServers)
        );
    });
}
#[test]
fn dns_publication_read_does_not_grant_query_dhcp_socket_or_network_budget() {
    on_stack(|| {
        let (mut service, mut runtime, boot, id) = setup();
        bound(&mut service, &mut runtime, boot, id);
        let totals = runtime.io_totals();
        let mut query = [0; crate::user_runtime::sockets::QUERY_BYTES];
        let mut dhcp = [0; crate::user_runtime::sockets::DHCP_CONTROL_BYTES];
        assert_eq!(
            service.query_snapshot(boot.pid, &mut query),
            Err(Errno::Permission)
        );
        assert_eq!(
            service.control_dhcp(
                boot.pid,
                crate::user_runtime::sockets::DhcpAction::Status,
                &mut dhcp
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
        assert_eq!(runtime.io_totals(), totals);
        let owner = runtime.io_owner(boot.pid).unwrap();
        let frame = reply(2, XID, 53);
        assert!(service
            .ingest(&mut runtime, owner, id, &frame, &mut Budget::new(0, 0, 0))
            .is_err());
        assert_eq!(
            runtime.io_totals(),
            totals,
            "publication must not bypass original packet budget"
        );
    });
}

#[path = "../echo/dhcp_tests.rs"]
mod echo_dhcp_tests;
