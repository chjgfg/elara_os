//! Real service clock, worker admission, control DAD and two user protocols.
use super::*;
use crate::network::{
    ipv6::{
        addressing::{SlaacRetirement6, SlaacState6},
        nd, wire as wire6,
    },
    AddressState6, Receive,
};
use crate::network_runtime::sockets::{
    slaac::{DataUse, Failure, Intent, Progress},
    PolicySet, WireCharge, WireError,
};
use crate::user_runtime::{Echo6Open, SocketAddress6, Udp6Open};
use core::matches;
#[path = "managed_tests/mod.rs"]
mod managed_tests;

const LINK: Ipv6 = Ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
const GLOBAL: Ipv6 = Ipv6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 17]);
const ROUTER: Mac = Mac([2, 0, 0, 0, 0, 99]);
fn credit() -> Budget {
    Budget::new(100_000, 100_000, 100)
}
fn echo() -> Echo6Open {
    Echo6Open {
        peer: GLOBAL.0,
        read: true,
        write: true,
    }
}
fn udp(port: u16) -> Udp6Open {
    Udp6Open {
        local_port: port,
        peer: SocketAddress6 {
            ipv6: GLOBAL.0,
            port: 5000,
        },
        read: true,
        write: true,
    }
}
struct Host {
    service: Box<Service<'static>>,
    r: TestRuntime,
    owner: IoOwner,
    i: InterfaceId,
    caller: Pid,
    observer: Pid,
}
impl Host {
    fn new() -> Self {
        let mut n = Network::new().unwrap();
        let i = n
            .add_interface(
                InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, 1]), Ipv4([10, 0, 0, 1]), 24, 1500)
                    .unwrap(),
            )
            .unwrap();
        n.configure_ipv6(i, Ipv6Config::new(LINK, 64, None).unwrap(), 0, 0)
            .unwrap();
        let mut service = boxed(n);
        let mut r = runtime(1_000_000);
        let worker = spawn(&mut r, 100_000).pid;
        let owner = r.io_owner(worker).unwrap();
        let caller = spawn(&mut r, 100_000).pid;
        service
            .authorize_policies(
                &mut r,
                caller,
                PolicySet::pair(
                    Policy::echo6(i, GLOBAL, 128, [true; 2]).unwrap(),
                    Policy::udp6(i, [4000, 4001], GLOBAL, 128, [5000; 2], [true; 2]).unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
        service.set_ipv6_router_discovery(i, true).unwrap();
        Self {
            service,
            r,
            owner,
            i,
            caller,
            observer: caller,
        }
    }
    fn start(&mut self, src: &mut seed::Service<Words>) -> Report {
        self.service.start_ipv6_slaac(
            &mut self.r,
            self.owner,
            self.i,
            17u64.to_be_bytes(),
            SeedReader {
                identity: src.identity(),
                descriptor: src.descriptor(),
                read: |obj, output: &mut [u8]| entropy::read(src, obj, output),
            },
        )
    }
    fn poll(&mut self, now: u64) -> Progress {
        self.service.advance(now).unwrap();
        self.service
            .poll_ipv6_slaac(&self.r, self.owner, self.i, Intent::ActivatePreferred)
            .unwrap()
    }
    fn accept(&mut self, target: Ipv6) {
        let tx = self
            .service
            .transmit_owned(&mut self.r, self.owner, self.i, &mut credit(), |frame| {
                assert_eq!(frame.len(), 78);
                assert_eq!(&frame[22..38], &[0; 16]);
                assert_eq!(frame[54], 135);
                assert_eq!(&frame[62..78], &target.0);
                TransmitStatus::<()>::Accepted
            })
            .unwrap();
        assert!(matches!(tx.attribution,WireCharge::Control{owner,..} if owner==self.owner));
        assert!(matches!(tx.outcome, Transmit::Accepted { charged: 78, .. }));
    }
    fn control(&mut self) {
        self.service.poll_ipv6_dad(self.i).unwrap();
        self.accept(LINK);
        self.service.poll_ipv6_dad(self.i).unwrap();
        self.service.advance(1000).unwrap();
        assert_eq!(
            self.service.poll_ipv6_dad(self.i).unwrap().state,
            AddressState6::Preferred
        );
    }
    fn ingest(&mut self, frame: &[u8], expected: Receive) {
        let result = self
            .service
            .ingest(&mut self.r, self.owner, self.i, frame, &mut credit())
            .unwrap();
        assert!(
            matches!(result, Ingest::Processed{result:Ok(actual),charged} if actual==expected && charged==frame.len() as u64),
            "{result:?}"
        );
    }
    fn advertise(&mut self) {
        let mut router = LINK;
        router.0[15] = 99;
        let mut f = [0u8; 110];
        f[..6].copy_from_slice(&Ipv6::ALL_NODES.multicast_mac().0);
        f[6..12].copy_from_slice(&ROUTER.0);
        f[12..22].copy_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0, 0, 56, 58, 255]);
        f[22..38].copy_from_slice(&router.0);
        f[38..54].copy_from_slice(&Ipv6::ALL_NODES.0);
        f[54] = 134;
        f[61] = 60;
        f[70..74].copy_from_slice(&[3, 4, 64, 0xc0]);
        f[77] = 12;
        f[81] = 8;
        f[86..94].copy_from_slice(&GLOBAL.0[..8]);
        f[102..104].copy_from_slice(&[1, 1]);
        f[104..].copy_from_slice(&ROUTER.0);
        let sum = wire6::transport_checksum(router, Ipv6::ALL_NODES, 58, &f[54..]);
        f[56..58].copy_from_slice(&sum.to_be_bytes());
        self.ingest(&f, Receive::RouterAdvertisement);
    }
    fn acquire(&mut self) {
        self.control();
        let mut src = source(ready(0), true);
        assert_eq!(
            self.start(&mut src).outcome,
            Outcome::SlaacStarted {
                initial_delay_ms: 0
            }
        );
        self.advertise();
        self.poll(1000);
        self.accept(GLOBAL);
        self.poll(1000);
        assert_eq!(self.poll(2000).data, DataUse::Activated);
    }
}

#[test]
fn ipv6_status_observes_dad_lifetimes_router_prefix_and_nud_without_polling() {
    let mut h = Host::new();
    h.service
        .authorize_query(&mut h.r, h.caller, [h.i])
        .unwrap();
    h.service
        .authorize_ipv6_query(&mut h.r, h.caller, h.i)
        .unwrap();
    // A full 30001-bin width clears the NUD rejection remainder while
    // scaling to zero for the independent DAD delay draw.
    let mut src = source(ready(30_001), true);
    let installed = sample(
        &mut h.service,
        &mut h.r,
        h.owner,
        h.i,
        Request::Enable(Parameters::new(30_000, 1000).unwrap()),
        &mut src,
    );
    assert!(
        matches!(installed.outcome, Outcome::Installed { .. }),
        "{installed:?}"
    );
    h.control();
    assert!(matches!(
        h.start(&mut src).outcome,
        Outcome::SlaacStarted { .. }
    ));
    h.advertise();
    let read = |h: &mut Host| {
        let mut b = [0xa5; 1024];
        let before = h.r.io_totals();
        h.service.query_ipv6(h.caller, 1, &mut b).unwrap();
        assert_eq!(h.r.io_totals(), before);
        b
    };
    let word = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
    let b = read(&mut h);
    assert_eq!(&b[32..36], &[1, 1, 1, 4]);
    assert_eq!(&b[37..42], &[8, 0, 1, 1, 1], "IPV6_QUERY_TABLES");
    assert_eq!(&b[160..176], &GLOBAL.0);
    assert_eq!(word(&b, 176), 1);
    assert_eq!(&b[208..212], &[1, 0, 1, 1], "IPV6_QUERY_DAD");
    assert_eq!(read(&mut h), b);
    h.poll(1000);
    assert_eq!(read(&mut h)[208], 2);
    h.accept(GLOBAL);
    h.poll(1000);
    assert_eq!(word(&read(&mut h), 184), 2000);
    h.poll(2000);
    let b = read(&mut h);
    assert_eq!(b[35], 5);
    assert_eq!(&b[208..212], &[5, 1, 1, 1], "IPV6_QUERY_ACTIVE");
    assert_eq!(
        [192, 200, 240, 304].map(|at| word(&b, at)),
        [9000, 13000, 61000, 13000],
        "IPV6_QUERY_LIFETIMES"
    );
    let mut router = LINK;
    router.0[15] = 99;
    assert_eq!(&b[224..240], &router.0);
    assert_eq!(&b[288..296], &GLOBAL.0[..8]);
    assert_eq!(b[313], 64);
    assert_eq!(&b[416..432], &router.0);
    assert_eq!(&b[432..434], &[3, 1], "IPV6_QUERY_NUD");
    assert_eq!(&b[448..454], &ROUTER.0);
    h.service.advance(9000).unwrap();
    let b = read(&mut h);
    assert_eq!((b[35], b[209]), (6, 1));
    h.service.advance(13000).unwrap();
    let b = read(&mut h);
    assert_eq!(
        (b[35], b[36], word(&b, 56)),
        (9, 1, 1),
        "IPV6_QUERY_RETIRED"
    );
    assert_eq!(&b[64..80], &GLOBAL.0);
    assert_eq!(&b[160..224], &[0; 64]);
    assert_eq!(&b[39..41], &[1, 0], "IPV6_QUERY_ROUTE_SURVIVES");
    assert_eq!(&b[288..416], &[0; 128]);
    h.service.advance(61000).unwrap();
    assert_eq!(read(&mut h)[39], 0);
}

#[test]
fn worker_jitter_owner_and_handoff_gate_activation() {
    let mut h = Host::new();
    let mut src = source(ready(u64::MAX), true);
    assert_eq!(
        h.start(&mut src).outcome,
        Outcome::Network(Error::AddressTentative)
    );
    h.control();
    let mut denied = source(ready(0), false);
    assert!(matches!(
        h.start(&mut denied).outcome,
        Outcome::Failed { .. }
    ));
    let (_, _, foreign, _) = fixture(10000);
    let worker = h.owner;
    h.owner = foreign;
    assert_eq!(
        h.start(&mut src).outcome,
        Outcome::Denied(ServiceIoError::StaleOwner)
    );
    h.owner = worker;
    assert_eq!(
        h.start(&mut src),
        Report {
            outcome: Outcome::SlaacStarted {
                initial_delay_ms: 1000
            },
            charged: 176,
            completed: 56,
            reads: 1
        }
    );
    assert_eq!(
        h.start(&mut src).outcome,
        Outcome::Network(Error::TransportInUse)
    );
    assert_eq!(src.stats().words, 1);
    h.advertise();
    assert!(matches!(
        h.poll(1999).candidate.state,
        SlaacState6::Tentative {
            dad: AddressState6::ProbeNeeded { not_before: 2000 },
            ..
        }
    ));
    h.service.advance(2000).unwrap();
    assert_eq!(
        h.service
            .poll_ipv6_slaac(&h.r, foreign, h.i, Intent::ActivatePreferred),
        Err(Failure::Owner(ServiceIoError::StaleOwner))
    );
    assert_eq!(
        h.service
            .transmit_owned(
                &mut h.r,
                worker,
                h.i,
                &mut credit(),
                |_| -> TransmitStatus<()> { panic!("stale worker queued DAD") }
            )
            .unwrap_err(),
        WireError::Network(Error::WouldBlock)
    );
    assert!(matches!(
        h.poll(2000).candidate.state,
        SlaacState6::Tentative {
            dad: AddressState6::ProbeQueued,
            ..
        }
    ));
    let tx = h
        .service
        .transmit_owned(&mut h.r, worker, h.i, &mut credit(), |_| {
            TransmitStatus::<()>::Backpressured
        })
        .unwrap();
    assert!(matches!(tx.outcome, Transmit::Backpressured { .. }));
    assert_eq!(h.poll(5000).data, DataUse::Inactive);
    assert_eq!(h.service.open_echo6(h.caller, echo()), Err(Errno::Io));
    assert_eq!(h.service.open_udp6(h.caller, udp(4000)), Err(Errno::Io));
    h.accept(GLOBAL);
    h.poll(5000);
    assert_eq!(h.poll(5999).data, DataUse::Inactive);
    h.service.advance(6000).unwrap();
    let ready = h
        .service
        .poll_ipv6_slaac(&h.r, worker, h.i, Intent::CandidateOnly)
        .unwrap();
    assert!(matches!(
        ready.candidate.state,
        SlaacState6::CandidatePreferred(_)
    ));
    assert_eq!(ready.data, DataUse::Inactive);
    assert_eq!(h.service.open_echo6(h.caller, echo()), Err(Errno::Io));
    assert_eq!(h.poll(6000).data, DataUse::Activated);
    assert!(h.service.open_echo6(h.caller, echo()).is_ok());
}

#[test]
fn deprecated_existing_echo_and_udp_retain_owner_until_valid_expiry() {
    use super::super::echo6_service_tests::{abi, put, select, Actual};
    use std::vec;
    let mut h = Host::new();
    h.acquire();
    // A Service description alone has no Runtime handle and is correctly
    // billed as Unreferenced. Open both through the real syscall 49 instead.
    select(&mut h.r, h.caller);
    let fixture = h.r.grant(h.caller, u64::MAX, true, false).unwrap();
    let hi = u64::from_be_bytes(GLOBAL.0[..8].try_into().unwrap());
    let lo = u64::from_be_bytes(GLOBAL.0[8..].try_into().unwrap());
    let (echo_fd, udp_fd) = {
        let mut io = Actual {
            service: &mut h.service,
            bytes: Vec::new(),
        };
        let a = abi(&mut h.r, &mut io, fixture, 0, [10, 0, hi, lo, 3, 0, 0, 0]);
        let b = abi(
            &mut h.r,
            &mut io,
            fixture,
            0,
            [5, 4000, hi, lo, 3, 0, 5000, 0],
        );
        assert!(a.abi() > 0 && b.abi() > 0, "{a:?} {b:?}");
        (a.abi() as u64, b.abi() as u64)
    };
    let caller = h.r.io_owner(h.caller).unwrap();
    let p = h.poll(9000);
    assert_eq!(p.data, DataUse::Retained);
    assert!(matches!(
        p.candidate.state,
        SlaacState6::CandidateDeprecated(_)
    ));
    assert_eq!(h.service.open_udp6(h.caller, udp(4001)), Err(Errno::Io));
    {
        let mut io = Actual {
            service: &mut h.service,
            bytes: Vec::new(),
        };
        put(
            &mut h.r,
            &mut io,
            fixture,
            STACK_BASE + 512,
            vec![0, 0, 1, 0],
        );
        assert_eq!(
            abi(
                &mut h.r,
                &mut io,
                fixture,
                1,
                [echo_fd, STACK_BASE + 512, 4, 0, 0, 0, 0, 0]
            ),
            SysResult::Return(4)
        );
        assert_eq!(
            abi(
                &mut h.r,
                &mut io,
                fixture,
                1,
                [udp_fd, STACK_BASE + 512, 3, 0, 0, 0, 0, 0]
            ),
            SysResult::Return(3)
        );
    }
    let mut objects = [0; 2];
    for (slot, (protocol, expected)) in [(58, SocketIoKind::Echo), (17, SocketIoKind::Datagram)]
        .into_iter()
        .enumerate()
    {
        let tx = h
            .service
            .transmit_owned(&mut h.r, h.owner, h.i, &mut credit(), |frame| {
                assert_eq!(&frame[22..38], &GLOBAL.0);
                assert_eq!(frame[20], protocol);
                TransmitStatus::<()>::Accepted
            })
            .unwrap();
        let WireCharge::Creator {
            owner,
            object,
            kind,
        } = tx.attribution
        else {
            panic!("SLAAC_CREATOR {:?}", tx.attribution)
        };
        assert_eq!((owner, kind), (caller, expected));
        assert_eq!(
            h.r.socket_io_owner(h.service.key(), object, kind, h.caller),
            Ok(SocketIoOwner::Creator(caller))
        );
        objects[slot] = object;
    }
    let [echo_id, udp_id] = objects;
    assert_ne!(echo_id, udp_id);
    let p = h.poll(13_000);
    assert_eq!(p.data, DataUse::Inactive);
    assert!(matches!(
        p.candidate.state,
        SlaacState6::Retired {
            reason: SlaacRetirement6::ValidLifetimeExpired,
            ..
        }
    ));
    h.advertise();
    h.poll(13_000);
    h.accept(GLOBAL);
    h.poll(13_000);
    assert_eq!(h.poll(14_000).data, DataUse::Activated);
    assert_eq!(h.service.receive(echo_id, &mut [0; 4]), Err(Errno::Stale));
    assert_eq!(h.service.send(udp_id, b"stale"), Err(Errno::BadHandle));
    let mut io = Actual {
        service: &mut h.service,
        bytes: Vec::new(),
    };
    for fd in [echo_fd, udp_fd] {
        assert_eq!(
            h.r.syscall(
                Call {
                    number: 8,
                    args: [fd, 0, 0]
                },
                &mut io
            ),
            SysResult::Return(0)
        );
    }
    assert_eq!(h.service.stats().references, 0);
    let next = h.service.open_echo6(h.caller, echo()).unwrap();
    assert_ne!(next, echo_id);
    let next_udp = h.service.open_udp6(h.caller, udp(4000)).unwrap();
    assert_ne!(next_udp, udp_id);
    assert_eq!(
        h.service.stop_ipv6_slaac(h.i).unwrap().state,
        SlaacState6::Disabled
    );
    assert_eq!(h.service.send(next, &[0, 0, 1, 0]), Err(Errno::Stale));
    assert_eq!(h.service.send(next_udp, b"off"), Err(Errno::BadHandle));
}

#[test]
fn duplicate_never_activates_and_link_cycle_requires_fresh_dad() {
    let mut h = Host::new();
    h.control();
    let mut src = source(ready(0), true);
    assert!(matches!(
        h.start(&mut src).outcome,
        Outcome::SlaacStarted { .. }
    ));
    h.advertise();
    h.poll(1000);
    h.accept(GLOBAL);
    h.poll(1000);
    let packet = nd::solicitation(Ipv6::UNSPECIFIED, GLOBAL, ROUTER);
    let mut frame = [0; 78];
    frame[..6].copy_from_slice(&GLOBAL.solicited_node().multicast_mac().0);
    frame[6..12].copy_from_slice(&ROUTER.0);
    frame[12..14].copy_from_slice(&[0x86, 0xdd]);
    frame[14..].copy_from_slice(packet.as_bytes());
    h.ingest(&frame, Receive::DuplicateAddress);
    h.advertise();
    let duplicate = h.poll(2000);
    assert_eq!(duplicate.data, DataUse::Inactive);
    assert!(matches!(
        duplicate.candidate.state,
        SlaacState6::Duplicate(_)
    ));
    assert_eq!(h.service.open_echo6(h.caller, echo()), Err(Errno::Io));
    h.service.set_link(h.i, false).unwrap();
    h.service.set_link(h.i, true).unwrap();
    assert_eq!(
        h.poll(2000).candidate.state,
        SlaacState6::AwaitingControlAddress
    );
    h.service.poll_ipv6_dad(h.i).unwrap();
    h.accept(LINK);
    h.service.poll_ipv6_dad(h.i).unwrap();
    h.service.advance(3000).unwrap();
    h.service.poll_ipv6_dad(h.i).unwrap();
    assert!(matches!(
        h.poll(3000).candidate.state,
        SlaacState6::Retired {
            reason: SlaacRetirement6::LinkCycle,
            ..
        }
    ));
    h.advertise();
    h.poll(3000);
    h.accept(GLOBAL);
    h.poll(3000);
    assert_eq!(h.poll(4000).data, DataUse::Activated);
}
