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
