use super::*;
use crate::network::ipv6::nud::{Mode, Parameters, RESAMPLE_MS};
use crate::network::{Ipv6, Ipv6Config};
use crate::network_runtime::sockets::nud_entropy::{
    Outcome, PacketError, Report, Request, SeedReader, MAX_SAMPLES, SAMPLE_PACKET_BYTES,
};
use crate::user_runtime::{
    entropy::{self, seed},
    ServiceIo, ServiceIoError,
};
use core::matches;

#[path = "../slaac/tests.rs"]
mod slaac_tests;

struct Words {
    word: seed::WordResult,
}
impl seed::Provider for Words {
    fn descriptor(&self) -> seed::Descriptor {
        seed::Descriptor {
            source: seed::Source::CpuRdseed,
            quality: seed::Quality::HardwareSeed,
            supported: true,
            virtualized: true,
        }
    }
    fn try_word(&mut self) -> Result<seed::WordResult, seed::Error> {
        Ok(self.word)
    }
}
fn source(word: seed::WordResult, approved: bool) -> seed::Service<Words> {
    let mut s = seed::Service::new(Words { word }).unwrap();
    if approved {
        s.approve(seed::Approval::TrustCpuRdseed).unwrap();
    }
    s
}
#[inline(never)]
fn boxed(n: Network) -> Box<Service<'static>> {
    Box::new(Service::new(n).unwrap())
}
fn fixture(burst: u64) -> (Box<Service<'static>>, TestRuntime, IoOwner, InterfaceId) {
    fixture_mode(burst, Mode::ResolutionOnly)
}
fn fixture_mode(
    burst: u64,
    mode: Mode,
) -> (Box<Service<'static>>, TestRuntime, IoOwner, InterfaceId) {
    let mut r = runtime(100_000);
    let pid = spawn(&mut r, burst).pid;
    let owner = r.io_owner(pid).unwrap();
    let mut n = Network::new().unwrap();
    let i = n
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, 1]), Ipv4([10, 0, 0, 1]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    n.configure_ipv6(
        i,
        Ipv6Config::new(
            Ipv6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            64,
            None,
        )
        .unwrap(),
        0,
        0,
    )
    .unwrap();
    n.set_ipv6_neighbor_detection(i, mode, 0).unwrap();
    (boxed(n), r, owner, i)
}
fn sample(
    s: &mut Service<'_>,
    r: &mut TestRuntime,
    o: IoOwner,
    i: InterfaceId,
    request: Request,
    src: &mut seed::Service<Words>,
) -> Report {
    s.sample_ipv6_neighbor_timers(
        r,
        o,
        i,
        request,
        SeedReader {
            identity: src.identity(),
            descriptor: src.descriptor(),
            read: |object, output: &mut [u8]| entropy::read(src, object, output),
        },
    )
}
fn ready(word: u64) -> seed::WordResult {
    seed::WordResult::Ready(word.to_le_bytes())
}

fn discover(
    s: &mut Service<'_>,
    r: &mut TestRuntime,
    o: IoOwner,
    i: InterfaceId,
    src: &mut seed::Service<Words>,
) -> Report {
    s.poll_ipv6_router_discovery(
        r,
        o,
        i,
        SeedReader {
            identity: src.identity(),
            descriptor: src.descriptor(),
            read: |object, output: &mut [u8]| entropy::read(src, object, output),
        },
    )
}

fn discovery_fixture(burst: u64) -> (Box<Service<'static>>, TestRuntime, IoOwner, InterfaceId) {
    use crate::network::ipv6::rs::RouterSolicitation6::{AwaitingAddress, Disabled};
    let (mut s, mut r, o, i) = fixture(burst);
    let mut src = source(ready(0), true);
    assert_eq!(
        discover(&mut s, &mut r, o, i, &mut src).outcome,
        Outcome::Solicitation(Disabled)
    );
    s.set_ipv6_router_discovery(i, true).unwrap();
    s.poll_ipv6_dad(i).unwrap();
    let tx = s
        .transmit_owned(&mut r, o, i, &mut Budget::new(0, 78, 1), |bytes| {
            assert_eq!(bytes[54], 135);
            TransmitStatus::<()>::Accepted
        })
        .unwrap();
    assert!(matches!(tx.outcome, Transmit::Accepted { charged: 78, .. }));
    s.poll_ipv6_dad(i).unwrap();
    assert_eq!(
        discover(&mut s, &mut r, o, i, &mut src).outcome,
        Outcome::Solicitation(AwaitingAddress)
    );
    assert_eq!(src.stats().words, 0);
    s.advance(1000).unwrap();
    s.poll_ipv6_dad(i).unwrap();
    (s, r, o, i)
}

#[test]
fn router_worker_samples_only_new_intervals_and_charges_original_control_owner() {
    use crate::network::{
        egress::ControlOrigin,
        ipv6::rs::RouterSolicitation6::{Queued, Waiting},
    };
    use crate::network_runtime::sockets::{WireCharge, WireControl};
    let (mut s, mut r, o, i) = discovery_fixture(10000);
    let (_, _, foreign, other) = fixture(10000);
    let mut src = source(ready(u64::MAX), true);
    let report = discover(&mut s, &mut r, o, i, &mut src);
    assert_eq!(
        report,
        Report {
            outcome: Outcome::Solicitation(Waiting {
                accepted: 0,
                retry_at: 2000
            }),
            charged: 176,
            completed: 56,
            reads: 1
        },
        "RS_SERVICE_SAMPLE"
    );
    s.advance(2000).unwrap();
    assert_eq!(
        discover(&mut s, &mut r, foreign, i, &mut src).outcome,
        Outcome::Denied(ServiceIoError::StaleOwner),
        "RS_OWNER_BEFORE_QUEUE"
    );
    assert_eq!(
        discover(&mut s, &mut r, o, other, &mut src).outcome,
        Outcome::Network(Error::StaleInterface)
    );
    let queued = Report {
        outcome: Outcome::Solicitation(Queued { accepted: 0 }),
        charged: 0,
        completed: 0,
        reads: 0,
    };
    assert_eq!(discover(&mut s, &mut r, o, i, &mut src), queued);
    let mut budget = Budget::new(0, 70, 1);
    let blocked = s
        .transmit_owned(&mut r, o, i, &mut budget, |_| {
            TransmitStatus::<()>::Backpressured
        })
        .unwrap();
    assert!(matches!(blocked.outcome, Transmit::Backpressured { .. }));
    s.advance(9000).unwrap();
    assert_eq!(discover(&mut s, &mut r, o, i, &mut src), queued);
    assert_eq!(src.stats().words, 1);
    let sent = s
        .transmit_owned(&mut r, o, i, &mut budget, |bytes| {
            assert_eq!(bytes[54], 133);
            TransmitStatus::<()>::Accepted
        })
        .unwrap();
    assert_eq!(
        sent.attribution,
        WireCharge::Control {
            reason: WireControl::Protocol(ControlOrigin::Icmp6 { kind: 133 }),
            owner: o
        }
    );
    assert!(matches!(
        sent.outcome,
        Transmit::Accepted { charged: 70, .. }
    ));
    s.advance(9010).unwrap();
    assert_eq!(
        discover(&mut s, &mut r, o, i, &mut src).outcome,
        Outcome::Solicitation(Waiting {
            accepted: 1,
            retry_at: 13410
        }),
        "RS_SERVICE_ACCEPTED"
    );
    assert_eq!(src.stats().words, 2);
    s.advance(13410).unwrap();
    assert_eq!(
        discover(&mut s, &mut r, o, i, &mut src).outcome,
        Outcome::Solicitation(Queued { accepted: 1 })
    );
    assert_eq!(s.set_ipv6_router_discovery(i, false), Ok(1));
    assert_eq!(s.stats().sockets, 0);
}

#[test]
fn router_worker_wait_and_unapproved_source_do_not_invent_a_deadline() {
    use crate::network::ipv6::rs::RouterSolicitation6::Waiting;
    for burst in [176, 10000] {
        let (mut s, mut r, o, i) = discovery_fixture(burst);
        let mut src = source(ready(0), false);
        let report = discover(&mut s, &mut r, o, i, &mut src);
        if burst == 176 {
            assert!(matches!(report.outcome, Outcome::Wait { .. }));
            assert_eq!((report.charged, report.reads), (0, 0));
        } else {
            assert_eq!(
                report.outcome,
                Outcome::Failed {
                    error: Errno::Permission,
                    completed: 0
                }
            );
            assert_eq!((report.charged, report.reads), (176, 1));
            s.advance(8000).unwrap();
            let mut approved = source(ready(u64::MAX), true);
            assert_eq!(
                discover(&mut s, &mut r, o, i, &mut approved).outcome,
                Outcome::Solicitation(Waiting {
                    accepted: 0,
                    retry_at: 9000
                }),
                "RS_NO_SOURCE_FALLBACK"
            );
        }
        assert_eq!(src.stats().attempts, 0);
        s.set_link(i, false).unwrap();
        assert_eq!(
            discover(&mut s, &mut r, o, i, &mut src).outcome,
            Outcome::Network(Error::LinkDown)
        );
    }
}

#[test]
fn original_seed_packet_zero_and_periodic_refresh_pay_original_runtime_owner() {
    let (mut s, mut r, o, i) = fixture(10_000);
    let mut src = source(ready(0), true);
    let request = Request::Enable(Parameters::new(1, 1000).unwrap());
    let report = sample(&mut s, &mut r, o, i, request, &mut src);
    let Outcome::Installed {
        timers,
        identity,
        virtualized,
    } = report.outcome
    else {
        panic!("{report:?}")
    };
    assert!(virtualized);
    assert_eq!(identity, src.identity());
    assert_eq!(timers.reachable_ms(), 1);
    assert_eq!(
        (report.charged, report.completed, report.reads),
        (176, 56, 1)
    );
    assert_eq!(
        sample(&mut s, &mut r, o, i, Request::Refresh, &mut src).outcome,
        Outcome::Current
    );
    assert_eq!(
        src.stats().words,
        1,
        "current timer must not consume another seed"
    );
    s.advance(RESAMPLE_MS).unwrap();
    let refresh = sample(&mut s, &mut r, o, i, Request::Refresh, &mut src);
    assert!(matches!(refresh.outcome, Outcome::Installed { .. }));
    assert_eq!(
        (refresh.charged, refresh.completed, refresh.reads),
        (176, 56, 1)
    );
    assert_eq!(src.stats().words, 2);
    assert!(matches!(
        r.service_io(o, 10_000 - 352, || ((), 0)),
        ServiceIo::Complete { .. }
    ));
    assert!(matches!(
        r.service_io::<()>(o, 1, || panic!("full reservation must be debited")),
        ServiceIo::Wait { .. }
    ));
}

#[test]
fn missing_approval_unavailable_and_rejection_exhaustion_never_install_defaults() {
    for (word, approved, outcome, attempts, words, reads) in [
        (
            ready(u64::MAX),
            false,
            Outcome::Failed {
                error: Errno::Permission,
                completed: 0,
            },
            0,
            0,
            1,
        ),
        (
            seed::WordResult::Retry,
            true,
            Outcome::Failed {
                error: Errno::Again,
                completed: 0,
            },
            16,
            0,
            1,
        ),
        (ready(0), true, Outcome::RejectedSamples, 4, 4, MAX_SAMPLES),
    ] {
        let (mut s, mut r, o, i) = fixture(10_000);
        let mut src = source(word, approved);
        let report = sample(
            &mut s,
            &mut r,
            o,
            i,
            Request::Enable(Parameters::new(2, 1000).unwrap()),
            &mut src,
        );
        assert_eq!(report.outcome, outcome);
        assert_eq!(report.reads, reads);
        assert_eq!(report.charged, 176 * u64::from(reads));
        assert_eq!(src.stats(), seed::Stats { attempts, words });
        assert_eq!(s.ipv6_neighbor_timers(i), Ok(Mode::ResolutionOnly));
    }
}

#[test]
fn runtime_wait_denied_and_foreign_owner_precede_source_reads() {
    for burst in [175u64, 176] {
        let (mut s, mut r, o, i) = fixture(burst);
        if burst == 176 {
            assert!(matches!(
                r.service_io(o, 1, || ((), 0)),
                ServiceIo::Complete { .. }
            ));
        }
        let mut src = source(ready(u64::MAX), true);
        let report = sample(
            &mut s,
            &mut r,
            o,
            i,
            Request::Enable(Parameters::new(30_000, 1000).unwrap()),
            &mut src,
        );
        if burst == 175 {
            assert!(matches!(
                report.outcome,
                Outcome::Denied(ServiceIoError::Admission(_))
            ));
        } else {
            assert!(matches!(report.outcome, Outcome::Wait { .. }));
        }
        assert_eq!((report.charged, report.completed, report.reads), (0, 0, 0));
        assert_eq!(src.stats().attempts, 0);
    }
    let (mut s, mut r, _, i) = fixture(10_000);
    let (_, _, foreign, _) = fixture(10_000);
    let mut src = source(ready(u64::MAX), true);
    assert_eq!(
        sample(
            &mut s,
            &mut r,
            foreign,
            i,
            Request::Enable(Parameters::new(30_000, 1000).unwrap()),
            &mut src
        )
        .outcome,
        Outcome::Denied(ServiceIoError::StaleOwner)
    );
    assert_eq!(src.stats().attempts, 0);
}

#[test]
fn every_seed_header_field_and_identity_is_checked_before_installation() {
    for at in [0usize, 4, 6, 8, 10, 12, 16, 24, 32, 40, 42, 47] {
        let (mut s, mut r, o, i) = fixture(10_000);
        let mut src = source(ready(u64::MAX), true);
        let reader = SeedReader {
            identity: src.identity(),
            descriptor: src.descriptor(),
            read: |object, output: &mut [u8]| {
                let result = entropy::read(&mut src, object, output);
                output[at] ^= 0x80;
                result
            },
        };
        let report = s.sample_ipv6_neighbor_timers(
            &mut r,
            o,
            i,
            Request::Enable(Parameters::new(30_000, 1000).unwrap()),
            reader,
        );
        let error = match at {
            8 | 10 | 12 => PacketError::Source,
            16 | 24 | 32 => PacketError::Identity,
            _ => PacketError::Header,
        };
        assert_eq!(report.outcome, Outcome::InvalidPacket(error), "field {at}");
        assert_eq!(
            (report.charged, report.completed, report.reads),
            (176, 56, 1)
        );
        assert_eq!(s.ipv6_neighbor_timers(i), Ok(Mode::ResolutionOnly));
    }
}

#[test]
fn short_partial_and_overreporting_backends_are_typed_and_bounded() {
    for (result, outcome, completed) in [
        (
            IoResult::Complete(55),
            Outcome::InvalidPacket(PacketError::Length { reported: 55 }),
            55,
        ),
        (
            IoResult::Complete(usize::MAX),
            Outcome::InvalidPacket(PacketError::Length {
                reported: usize::MAX,
            }),
            0,
        ),
        (
            IoResult::Failed {
                completed: 7,
                error: Errno::Io,
            },
            Outcome::Failed {
                completed: 7,
                error: Errno::Io,
            },
            7,
        ),
        (
            IoResult::Failed {
                completed: 57,
                error: Errno::Io,
            },
            Outcome::InvalidPacket(PacketError::Length { reported: 57 }),
            0,
        ),
    ] {
        let (mut s, mut r, o, i) = fixture(10_000);
        let src = source(ready(u64::MAX), true);
        let reader = SeedReader {
            identity: src.identity(),
            descriptor: src.descriptor(),
            read: |_, _: &mut [u8]| result,
        };
        let report = s.sample_ipv6_neighbor_timers(
            &mut r,
            o,
            i,
            Request::Enable(Parameters::new(30_000, 1000).unwrap()),
            reader,
        );
        assert_eq!(report.outcome, outcome);
        assert_eq!(
            (report.charged, report.completed, report.reads),
            (176, completed, 1)
        );
        assert_eq!(s.ipv6_neighbor_timers(i), Ok(Mode::ResolutionOnly));
    }
    assert_eq!(SAMPLE_PACKET_BYTES, 56);
}

#[test]
fn compatibility_and_current_modes_are_not_silently_migrated_or_charged() {
    let (mut s, mut r, o, i) = fixture(10_000);
    let mut src = source(ready(u64::MAX), true);
    assert_eq!(
        sample(&mut s, &mut r, o, i, Request::Refresh, &mut src).outcome,
        Outcome::ResolutionOnly
    );
    let (mut s, mut r, o, i) = fixture_mode(
        10_000,
        Mode::Detect(crate::network::ipv6::nud::Timers::new(30_000, 1000).unwrap()),
    );
    assert_eq!(
        sample(&mut s, &mut r, o, i, Request::Refresh, &mut src).outcome,
        Outcome::CallerProvided
    );
    assert_eq!(
        sample(
            &mut s,
            &mut r,
            o,
            i,
            Request::Enable(Parameters::new(30_000, 1000).unwrap()),
            &mut src
        )
        .outcome,
        Outcome::Network(Error::TransportInUse)
    );
    assert_eq!(src.stats().attempts, 0);
}

#[test]
fn rejection_requires_a_fresh_word_and_mid_sample_wait_keeps_original_charge() {
    for burst in [176u64, 10_000] {
        let (mut s, mut r, o, i) = fixture(burst);
        let mut src = source(ready(0), true);
        let mut reads = 0;
        let reader = SeedReader {
            identity: src.identity(),
            descriptor: src.descriptor(),
            read: |object, output: &mut [u8]| {
                reads += 1;
                let result = entropy::read(&mut src, object, output);
                if reads == 2 {
                    output[48..56].copy_from_slice(&u64::MAX.to_le_bytes());
                }
                result
            },
        };
        let report = s.sample_ipv6_neighbor_timers(
            &mut r,
            o,
            i,
            Request::Enable(Parameters::new(2, 1000).unwrap()),
            reader,
        );
        if burst == 176 {
            assert!(matches!(report.outcome, Outcome::Wait { .. }));
            assert_eq!(
                (report.charged, report.completed, report.reads),
                (176, 56, 1)
            );
            assert_eq!(s.ipv6_neighbor_timers(i), Ok(Mode::ResolutionOnly));
            assert_eq!(reads, 1, "Wait must never call the source");
        } else {
            assert!(matches!(report.outcome, Outcome::Installed { .. }));
            assert_eq!(
                (report.charged, report.completed, report.reads),
                (352, 112, 2)
            );
            assert_eq!(
                reads, 2,
                "modulo rejection must consume a fresh approved packet"
            );
        }
    }
}

#[test]
fn unsupported_invalid_identity_and_down_link_have_no_source_side_effects() {
    for kind in 0..3 {
        let (mut s, mut r, o, i) = fixture(10_000);
        let src = source(ready(u64::MAX), true);
        let mut identity = src.identity();
        let mut descriptor = src.descriptor();
        let expected = match kind {
            0 => {
                descriptor.supported = false;
                Outcome::Unsupported
            }
            1 => {
                identity.generation = 0;
                Outcome::InvalidPacket(PacketError::Identity)
            }
            _ => {
                s.set_link(i, false).unwrap();
                Outcome::Network(Error::LinkDown)
            }
        };
        let reader = SeedReader {
            identity,
            descriptor,
            read: |_, _: &mut [u8]| panic!("preflight must precede source I/O"),
        };
        let report = s.sample_ipv6_neighbor_timers(
            &mut r,
            o,
            i,
            Request::Enable(Parameters::new(30_000, 1000).unwrap()),
            reader,
        );
        assert_eq!(
            report,
            Report {
                outcome: expected,
                charged: 0,
                completed: 0,
                reads: 0
            }
        );
    }
}
