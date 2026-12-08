use super::*;
use crate::timekeeping::{ClockDomain, ClockQuality, TickRate, TimeService, UtcTimestamp};
use core::{assert, assert_eq};

fn policy() -> TlsTimePolicy {
    TlsTimePolicy {
        uncertainty_ns: 1_000_000_000,
        drift_ppm: 100,
        valid_for_ticks: 100,
        provenance: [7; 32],
    }
}
#[test]
fn no_clock_source_is_implicitly_trusted_and_other_service_cannot_approve() {
    for source in [ClockSource::Rtc, ClockSource::External, ClockSource::Manual] {
        let domain = ClockDomain::new(TickRate::new(10, 1).unwrap()).unwrap();
        let (mut service, control, _) = TimeService::bootstrap(&domain).unwrap();
        let (_, foreign, _) = TimeService::bootstrap(&domain).unwrap();
        assert_eq!(
            service.tls_time(domain.sample(0), u64::MAX),
            Err(TlsTimeError::Clock(ClockError::Uninitialized))
        );
        service
            .initialize(
                domain.sample(0),
                UtcTimestamp::from_unix_seconds(100).unwrap(),
                source,
                &control,
            )
            .unwrap();
        assert_eq!(
            service.tls_time(domain.sample(0), u64::MAX),
            Err(TlsTimeError::Unapproved)
        );
        assert_eq!(
            service.approve_tls_time(domain.sample(0), policy(), &foreign),
            Err(TlsTimeError::Unauthorized)
        );
        service
            .approve_tls_time(domain.sample(0), policy(), &control)
            .unwrap();
        let reading = service.tls_time(domain.sample(0), u64::MAX).unwrap();
        assert!(reading.instance > 0 && reading.generation == 1);
        assert_eq!(reading.provenance, [7; 32]);
        // The ordinary clock's quality is not relabelled as authenticated.
        assert_eq!(
            service.read(domain.sample(0)).unwrap().quality,
            match source {
                ClockSource::Rtc => ClockQuality::RtcUnverified,
                ClockSource::External => ClockQuality::ExternalUnverified,
                ClockSource::Manual => ClockQuality::ManuallySet,
            }
        );
    }
}
#[test]
fn expiry_uses_monotonic_domain_and_exact_exclusive_deadline() {
    let domain = ClockDomain::new(TickRate::new(10, 1).unwrap()).unwrap();
    let other = ClockDomain::new(TickRate::new(10, 1).unwrap()).unwrap();
    let (mut service, control, _) = TimeService::bootstrap(&domain).unwrap();
    service
        .initialize(
            domain.sample(5),
            UtcTimestamp::from_unix_seconds(100).unwrap(),
            ClockSource::External,
            &control,
        )
        .unwrap();
    service
        .approve_tls_time(domain.sample(5), policy(), &control)
        .unwrap();
    assert_eq!(
        service.tls_time(other.sample(6), u64::MAX),
        Err(TlsTimeError::Clock(ClockError::WrongClock))
    );
    assert_eq!(
        service.tls_time(domain.sample(4), u64::MAX),
        Err(TlsTimeError::Clock(ClockError::Reversed))
    );
    assert_eq!(
        service
            .tls_time(domain.sample(104), u64::MAX)
            .unwrap()
            .expires_ticks,
        105
    );
    assert_eq!(
        service.tls_time(domain.sample(105), u64::MAX),
        Err(TlsTimeError::Expired)
    );
    assert_eq!(
        service.tls_time(domain.sample(106), u64::MAX),
        Err(TlsTimeError::Expired)
    );
    service
        .approve_tls_time(domain.sample(106), policy(), &control)
        .unwrap();
    assert_eq!(
        service
            .tls_time(domain.sample(106), u64::MAX)
            .unwrap()
            .generation,
        2
    );
}
#[test]
fn corrections_revoke_even_same_value_and_unauthorized_changes_do_not() {
    let domain = ClockDomain::new(TickRate::new(10, 1).unwrap()).unwrap();
    let (mut service, control, _) = TimeService::bootstrap(&domain).unwrap();
    let (_, foreign, _) = TimeService::bootstrap(&domain).unwrap();
    let utc = UtcTimestamp::from_unix_seconds(100).unwrap();
    service
        .initialize(domain.sample(0), utc, ClockSource::Manual, &control)
        .unwrap();
    service
        .approve_tls_time(domain.sample(0), policy(), &control)
        .unwrap();
    assert!(service
        .set(domain.sample(0), utc, 0, ClockSource::Manual, &foreign)
        .is_err());
    assert!(service
        .set(
            domain.sample(0),
            utc,
            1_000_000_000,
            ClockSource::Manual,
            &control
        )
        .is_err());
    assert_eq!(
        service.revoke_tls_time(&foreign),
        Err(TlsTimeError::Unauthorized)
    );
    assert!(service.tls_time(domain.sample(0), u64::MAX).is_ok());
    service.set_offset(480, &control).unwrap();
    assert!(service.tls_time(domain.sample(0), u64::MAX).is_ok());
    service
        .set(domain.sample(0), utc, 0, ClockSource::Manual, &control)
        .unwrap();
    assert_eq!(
        service.tls_time(domain.sample(0), u64::MAX),
        Err(TlsTimeError::Unapproved)
    );
    service
        .approve_tls_time(domain.sample(0), policy(), &control)
        .unwrap();
    service.revoke_tls_time(&control).unwrap();
    assert_eq!(
        service.tls_time(domain.sample(0), u64::MAX),
        Err(TlsTimeError::Unapproved)
    );
}
#[test]
fn fractional_drift_is_rounded_up_and_certificates_cover_whole_interval() {
    let domain = ClockDomain::new(TickRate::new(3, 1).unwrap()).unwrap();
    let (mut service, control, _) = TimeService::bootstrap(&domain).unwrap();
    service
        .initialize(
            domain.sample(0),
            UtcTimestamp::from_unix_seconds(-1).unwrap(),
            ClockSource::External,
            &control,
        )
        .unwrap();
    let mut p = policy();
    p.drift_ppm = 1;
    service
        .approve_tls_time(domain.sample(0), p, &control)
        .unwrap();
    let expected = 1_000_000_000 + 334 + 333_333_334;
    assert_eq!(
        service.tls_time(domain.sample(1), expected - 1),
        Err(TlsTimeError::Uncertain)
    );
    let reading = service.tls_time(domain.sample(1), expected).unwrap();
    assert_eq!(reading.uncertainty_ns, expected);
    assert_eq!((reading.earliest_second, reading.latest_second), (-3, 1));
    assert!(reading.contains_validity(-3, 1));
    assert!(!reading.contains_validity(-2, 1));
    assert!(!reading.contains_validity(-3, 0));
    assert!(!reading.contains_validity(1, -3));
}
#[test]
fn invalid_policy_and_overflow_preserve_prior_assertion() {
    let domain = ClockDomain::new(TickRate::new(10, 1).unwrap()).unwrap();
    let (mut service, control, _) = TimeService::bootstrap(&domain).unwrap();
    service
        .initialize(
            domain.sample(0),
            UtcTimestamp::from_unix_seconds(100).unwrap(),
            ClockSource::Rtc,
            &control,
        )
        .unwrap();
    service
        .approve_tls_time(domain.sample(0), policy(), &control)
        .unwrap();
    for mode in 0..5 {
        let mut p = policy();
        match mode {
            0 => p.valid_for_ticks = 0,
            1 => p.valid_for_ticks = 864001,
            2 => p.uncertainty_ns = 999_999_999,
            3 => p.drift_ppm = 1_000_001,
            _ => p.provenance = [0; 32],
        }
        assert_eq!(
            service.approve_tls_time(domain.sample(0), p, &control),
            Err(TlsTimeError::InvalidPolicy)
        );
        assert_eq!(
            service
                .tls_time(domain.sample(0), u64::MAX)
                .unwrap()
                .generation,
            1
        );
    }
    let mut p = policy();
    p.uncertainty_ns = u64::MAX;
    service
        .approve_tls_time(domain.sample(0), p, &control)
        .unwrap();
    assert_eq!(
        service.tls_time(domain.sample(0), u64::MAX),
        Err(TlsTimeError::Overflow)
    );
}
#[test]
fn calendar_limits_are_not_saturated_into_trusted_times() {
    let domain = ClockDomain::new(TickRate::new(10, 1).unwrap()).unwrap();
    for seconds in [MIN_UNIX_SECONDS, MAX_UNIX_SECONDS] {
        let (mut service, control, _) = TimeService::bootstrap(&domain).unwrap();
        service
            .initialize(
                domain.sample(0),
                UtcTimestamp::from_unix_seconds(seconds).unwrap(),
                ClockSource::Manual,
                &control,
            )
            .unwrap();
        service
            .approve_tls_time(domain.sample(0), policy(), &control)
            .unwrap();
        assert_eq!(
            service.tls_time(domain.sample(0), u64::MAX),
            Err(TlsTimeError::Overflow)
        );
    }
}
