use super::*;
use crate::timekeeping::{ClockDomain, ClockQuality, RequestDisposition, TickRate};
use core::{assert, assert_eq};
use std::vec::Vec;

// Independently produced with Python cryptography 50.0.2 Ed25519, deterministic
// test-only seeds 07/08, nonce 09. These keys never authorize production time.
const KEY: &str = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
const PACKET: &str = concat!(
    "524f55474854494d7c0100000700000040000000440000006400000064000000a800000040010000",
    "53494700564552004e4f4e43504154485352455043455254494e4458",
    "e1c1d0aaaf8bcf88264302cb87bcc853877d18f320f5f3c0c57c0c2bca2eb4339d493ade05e0cf416578ae985b0376013a3e25a06f7af89cef3c6235f43a6a05",
    "0b0000800909090909090909090909090909090909090909090909090909090909090909",
    "03000000040000000c000000524144494d494450524f4f54010000009600000000000000",
    "ab41fb038f2e3417d9b9b6e93e2bcdd0e364e306e5a14b1f070764f209f46144",
    "02000000400000005349470044454c45",
    "44b33186c2a73d97ecc96a112f695cee96bbc48d2870290f80abab944e43bfbc0273fd91e60885acf828fd435ab2d14556fac231d8a83c58a8ada5ae87e79203",
    "0300000020000000280000005055424b4d494e544d415854",
    "1398f62c6d1a457c51ba6a4b5f3dbd2f69fca93216218dc8997e416bd17d93ca",
    "6400000000000000c80000000000000000000000");
fn bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}
fn policy() -> AuthenticatedPolicy {
    AuthenticatedPolicy {
        public_key: bytes(KEY).try_into().unwrap(),
        max_radius_seconds: 5,
        max_round_trip_ns: 2_000_000_000,
        drift_ppm: 100,
        valid_for_ticks: 100,
    }
}
fn domain() -> ClockDomain {
    ClockDomain::new(TickRate::new(100, 1).unwrap()).unwrap()
}

#[test]
fn authenticated_clock_bootstraps_without_trusting_rtc_and_expires() {
    let d = domain();
    let (mut service, control, _) = TimeService::bootstrap(&d).unwrap();
    assert_eq!(
        service
            .begin_authenticated_time(d.sample(10), [9; 32], policy(), &control)
            .unwrap()
            .0,
        RequestDisposition::New
    );
    service
        .complete_authenticated_time(d.sample(20), &bytes(PACKET), &control)
        .unwrap();
    let reading = service.tls_time(d.sample(20), 5_000_000_000).unwrap();
    assert_eq!(reading.source, ClockSource::External);
    assert_eq!(reading.utc_seconds, 150);
    assert_eq!(reading.uncertainty_ns, 1_130_012_002);
    assert_eq!((reading.earliest_second, reading.latest_second), (148, 152));
    assert_eq!(
        service.read(d.sample(20)).unwrap().quality,
        ClockQuality::ExternalUnverified
    );
    assert_eq!(
        service.complete_authenticated_time(d.sample(21), &bytes(PACKET), &control),
        Err(AuthenticatedTimeError::NoRequest)
    );
    assert_eq!(
        service.begin_authenticated_time(d.sample(21), [9; 32], policy(), &control),
        Err(AuthenticatedTimeError::NonceReuse)
    );
    assert_eq!(
        service.tls_time(d.sample(120), u64::MAX),
        Err(TlsTimeError::Expired)
    );
}

#[test]
fn foreign_authority_clock_nonce_replay_and_delay_cannot_install_time() {
    let d = domain();
    let foreign_domain = domain();
    let (mut service, control, _) = TimeService::bootstrap(&d).unwrap();
    let (_, foreign, _) = TimeService::bootstrap(&d).unwrap();
    assert_eq!(
        service.begin_authenticated_time(d.sample(10), [9; 32], policy(), &foreign),
        Err(AuthenticatedTimeError::Unauthorized)
    );
    service
        .begin_authenticated_time(d.sample(10), [9; 32], policy(), &control)
        .unwrap();
    assert_eq!(
        service.complete_authenticated_time(foreign_domain.sample(20), &bytes(PACKET), &control),
        Err(AuthenticatedTimeError::Clock(ClockError::WrongClock))
    );
    assert_eq!(
        service.complete_authenticated_time(d.sample(20), &bytes(PACKET), &foreign),
        Err(AuthenticatedTimeError::Unauthorized)
    );
    assert_eq!(
        service.complete_authenticated_time(d.sample(210), &bytes(PACKET), &control),
        Err(AuthenticatedTimeError::Protocol(
            elara_roughtime::Error::Uncertain
        ))
    );
    assert_eq!(
        service.read(d.sample(210)),
        Err(super::super::ServiceError::Clock(ClockError::Uninitialized))
    );
    service
        .begin_authenticated_time(d.sample(211), [10; 32], policy(), &control)
        .unwrap();
    assert_eq!(
        service.complete_authenticated_time(d.sample(212), &bytes(PACKET), &control),
        Err(AuthenticatedTimeError::Protocol(
            elara_roughtime::Error::NonceMismatch
        ))
    );
}

#[test]
fn failure_is_atomic_and_cannot_extend_previous_approval() {
    let d = domain();
    let (mut service, control, _) = TimeService::bootstrap(&d).unwrap();
    service
        .begin_authenticated_time(d.sample(10), [9; 32], policy(), &control)
        .unwrap();
    service
        .complete_authenticated_time(d.sample(20), &bytes(PACKET), &control)
        .unwrap();
    let before = service.tls_time(d.sample(21), u64::MAX).unwrap();
    service
        .begin_authenticated_time(d.sample(21), [10; 32], policy(), &control)
        .unwrap();
    assert!(service
        .complete_authenticated_time(d.sample(21), &bytes(PACKET), &control)
        .is_err());
    assert_eq!(service.tls_time(d.sample(21), u64::MAX).unwrap(), before);
    assert_eq!(
        service.tls_time(d.sample(120), u64::MAX),
        Err(TlsTimeError::Expired)
    );
}

#[test]
fn same_value_clock_correction_revokes_authenticated_tls_time() {
    let d = domain();
    let (mut service, control, _) = TimeService::bootstrap(&d).unwrap();
    service
        .begin_authenticated_time(d.sample(10), [9; 32], policy(), &control)
        .unwrap();
    service
        .complete_authenticated_time(d.sample(20), &bytes(PACKET), &control)
        .unwrap();
    let old = service.read(d.sample(20)).unwrap();
    service
        .set(d.sample(20), old.utc, old.nanosecond, old.source, &control)
        .unwrap();
    assert_eq!(
        service.tls_time(d.sample(20), u64::MAX),
        Err(TlsTimeError::Unapproved)
    );
}

#[test]
fn invalid_policy_has_no_request_or_clock_side_effects() {
    let d = domain();
    let (mut service, control, _) = TimeService::bootstrap(&d).unwrap();
    for bad in [
        AuthenticatedPolicy {
            valid_for_ticks: 0,
            ..policy()
        },
        AuthenticatedPolicy {
            valid_for_ticks: 8_640_001,
            ..policy()
        },
        AuthenticatedPolicy {
            max_round_trip_ns: 0,
            ..policy()
        },
        AuthenticatedPolicy {
            drift_ppm: 1_000_000,
            ..policy()
        },
    ] {
        assert_eq!(
            service.begin_authenticated_time(d.sample(10), [9; 32], bad, &control),
            Err(AuthenticatedTimeError::InvalidPolicy)
        );
    }
    assert_eq!(
        service.complete_authenticated_time(d.sample(10), &bytes(PACKET), &control),
        Err(AuthenticatedTimeError::NoRequest)
    );
}

#[test]
fn request_interval_round_trip_is_widened_by_slow_clock_drift() {
    let d = domain();
    let (mut service, control, _) = TimeService::bootstrap(&d).unwrap();
    let slow = AuthenticatedPolicy {
        max_round_trip_ns: 120_012_001,
        ..policy()
    };
    service
        .begin_authenticated_time(d.sample(10), [9; 32], slow, &control)
        .unwrap();
    assert_eq!(
        service.complete_authenticated_time(d.sample(20), &bytes(PACKET), &control),
        Err(AuthenticatedTimeError::Protocol(
            elara_roughtime::Error::Uncertain
        ))
    );
    assert_eq!(
        service.read(d.sample(20)),
        Err(super::super::ServiceError::Clock(ClockError::Uninitialized))
    );
}
