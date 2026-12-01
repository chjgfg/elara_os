use elara_os::timekeeping::*;
use std::matches;

fn timestamp(s: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_seconds(s).unwrap()
}
fn setup(rate: TickRate) -> (ClockDomain, TimeService, ClockControl, RtcWritePermit) {
    let domain = ClockDomain::new(rate).unwrap();
    let (service, control, permit) = TimeService::bootstrap(&domain).unwrap();
    (domain, service, control, permit)
}

#[test]
#[allow(clippy::manual_is_multiple_of)] // Independent ordinal reference, not production helpers.
fn calendar_matches_independent_ordinal_reference_for_every_day() {
    // Reference advances an ordinal one day at a time, independently of the
    // production March-based 400-year decomposition. Includes both endpoints.
    let mut expected = MIN_UNIX_SECONDS;
    for year in 1..=9999 {
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let lengths = [
            31,
            if leap { 29 } else { 28 },
            31,
            30,
            31,
            30,
            31,
            31,
            30,
            31,
            30,
            31,
        ];
        for (month, length) in lengths.into_iter().enumerate() {
            for day in 1..=length {
                let date = UtcDateTime::new(year, month as u8 + 1, day, 0, 0, 0).unwrap();
                assert_eq!(date.to_timestamp().unwrap(), timestamp(expected));
                assert_eq!(UtcDateTime::from_timestamp(timestamp(expected)), date);
                let last = UtcDateTime::new(year, month as u8 + 1, day, 23, 59, 59).unwrap();
                assert_eq!(last.to_timestamp().unwrap(), timestamp(expected + 86_399));
                assert_eq!(
                    UtcDateTime::from_timestamp(timestamp(expected + 86_399)),
                    last
                );
                expected += 86_400;
            }
        }
    }
    assert_eq!(expected - 1, MAX_UNIX_SECONDS);
}

#[test]
fn checked_arithmetic_and_calendar_reject_invalid_or_overflowing_inputs() {
    assert_eq!(
        Seconds(i64::MAX).checked_multiply(2),
        Err(CalendarError::Overflow)
    );
    assert_eq!(
        Seconds(i64::MIN).checked_multiply(-1),
        Err(CalendarError::Overflow)
    );
    assert_eq!(
        Seconds(i64::MAX).checked_add(Seconds(1)),
        Err(CalendarError::Overflow)
    );
    assert_eq!(
        timestamp(1).checked_add(Seconds(i64::MAX)),
        Err(CalendarError::Overflow)
    );
    assert_eq!(
        timestamp(0).checked_sub(Seconds(i64::MIN)),
        Err(CalendarError::Overflow)
    );
    assert_eq!(
        timestamp(MIN_UNIX_SECONDS).checked_sub(Seconds(1)),
        Err(CalendarError::Range)
    );
    assert!(UtcDateTime::new(0, 1, 1, 0, 0, 0).is_err());
    for date in [
        (2024, 0, 1, 0, 0, 0),
        (2024, 13, 1, 0, 0, 0),
        (2024, 4, 31, 0, 0, 0),
        (2024, 1, 0, 0, 0, 0),
        (2024, 1, 1, 24, 0, 0),
        (2024, 1, 1, 0, 60, 0),
        (2024, 1, 1, 0, 0, 60),
    ] {
        assert!(UtcDateTime::new(date.0, date.1, date.2, date.3, date.4, date.5).is_err());
    }
}

#[test]
fn clock_preserves_fractions_and_rejects_foreign_or_reversed_samples() {
    assert_eq!(TickRate::new(0, 1), Err(ClockError::InvalidFrequency));
    assert_eq!(TickRate::new(1, 0), Err(ClockError::InvalidFrequency));
    let (d, mut s, c, _) = setup(TickRate::new(3, 1).unwrap());
    s.initialize(d.sample(0), timestamp(-1), ClockSource::Rtc, &c)
        .unwrap();
    for t in 1..=300 {
        let reading = s.read(d.sample(t)).unwrap();
        assert_eq!(reading.utc.unix_seconds(), -1 + (t / 3) as i64);
        assert_eq!(reading.nanosecond, ((t % 3) * 1_000_000_000 / 3) as u32);
    }
    let other = ClockDomain::new(TickRate::new(3, 1).unwrap()).unwrap();
    assert_eq!(
        s.read(other.sample(301)),
        Err(ServiceError::Clock(ClockError::WrongClock))
    );
    assert_eq!(
        s.read(d.sample(299)),
        Err(ServiceError::Clock(ClockError::Reversed))
    );
    assert_eq!(s.read(d.sample(300)).unwrap().utc, timestamp(99));
}

#[test]
fn clock_extreme_rates_ranges_and_failed_updates_are_atomic() {
    let (d, mut s, c, _) = setup(TickRate::new(1, u32::MAX).unwrap());
    s.initialize(d.sample(0), timestamp(0), ClockSource::Rtc, &c)
        .unwrap();
    assert_eq!(
        s.read(d.sample(u64::MAX)),
        Err(ServiceError::Clock(ClockError::Overflow))
    );
    assert_eq!(s.read(d.sample(0)).unwrap().utc, timestamp(0));
    let (d, mut s, c, _) = setup(TickRate::new(1, 1).unwrap());
    assert_eq!(
        s.read(d.sample(0)),
        Err(ServiceError::Clock(ClockError::Uninitialized))
    );
    s.initialize(
        d.sample(0),
        timestamp(MAX_UNIX_SECONDS),
        ClockSource::Rtc,
        &c,
    )
    .unwrap();
    assert_eq!(
        s.read(d.sample(1)),
        Err(ServiceError::Clock(ClockError::Calendar(
            CalendarError::Range
        )))
    );
    assert_eq!(
        s.set(
            d.sample(0),
            timestamp(0),
            1_000_000_000,
            ClockSource::Manual,
            &c
        ),
        Err(ServiceError::Clock(ClockError::InvalidNanosecond))
    );
    assert_eq!(
        s.read(d.sample(0)).unwrap().utc,
        timestamp(MAX_UNIX_SECONDS)
    );
    assert_eq!(
        s.initialize(d.sample(0), timestamp(0), ClockSource::Manual, &c),
        Err(ServiceError::Clock(ClockError::AlreadyInitialized))
    );
    assert_eq!(TickRate::new(u32::MAX, 1).unwrap().resolution_ns(), 1);
    assert_eq!(
        TickRate::new(1, u32::MAX).unwrap().resolution_ns(),
        u64::from(u32::MAX) * 1_000_000_000
    );
}

#[test]
fn control_is_instance_bound_and_offset_does_not_change_utc_or_correction() {
    let (d, mut s, c, permit) = setup(TickRate::new(1, 1).unwrap());
    let (_, _, foreign, foreign_permit) = setup(TickRate::new(1, 1).unwrap());
    assert_eq!(
        s.initialize(d.sample(0), timestamp(0), ClockSource::Rtc, &foreign),
        Err(ServiceError::Unauthorized)
    );
    s.initialize(d.sample(0), timestamp(0), ClockSource::Rtc, &c)
        .unwrap();
    assert_eq!(
        s.set(d.sample(1), timestamp(42), 0, ClockSource::Manual, &foreign),
        Err(ServiceError::Unauthorized)
    );
    assert_eq!(s.set_offset(480, &foreign), Err(ServiceError::Unauthorized));
    assert_eq!(
        s.authorize_rtc(&foreign_permit),
        Err(ServiceError::Unauthorized)
    );
    assert_eq!(s.authorize_rtc(&permit), Ok(()));
    for value in [840, -840, 480, -300, 0] {
        s.set_offset(value, &c).unwrap();
        let r = s.read(d.sample(1)).unwrap();
        assert_eq!(r.utc, timestamp(1));
        assert_eq!(r.source, ClockSource::Rtc);
        assert_eq!(r.quality, ClockQuality::RtcUnverified);
        assert_eq!(r.correction, Correction::None);
    }
    assert_eq!(s.set_offset(841, &c), Err(ServiceError::OffsetRange));
    assert_eq!(s.offset(), 0);
    for (seq, second, ns, source) in [
        (1, 1_000_000, 7, ClockSource::Manual),
        (2, -1, 999_999_999, ClockSource::External),
    ] {
        let correction = s
            .set(d.sample(1), timestamp(second), ns, source, &c)
            .unwrap();
        assert!(matches!(correction, Correction::Applied { sequence, .. } if sequence == seq));
        let r = s.read(d.sample(1)).unwrap();
        assert_eq!(
            (r.utc, r.nanosecond, r.source, r.correction),
            (timestamp(second), ns, source, correction)
        );
    }
    assert_eq!(s.read(d.sample(2)).unwrap().utc, timestamp(0));
}

#[test]
fn strict_parser_offsets_and_output_capacity_are_bounded() {
    for text in [
        "2024-01-01t00:00:00Z",
        "2024-01-01T00:00:00z",
        "2024-01-01T00:00:60Z",
        "2024-01-01T00:00:00-00:00",
        "2024-01-01T00:00:00+14:01",
        "2024-01-01T00:00:00+08:60",
        "2024-01-01T00:00:00Z ",
        "0001-01-01T00:00:00+00:01",
        "9999-12-31T23:59:59-00:01",
        "2024-01-01T00:00:00.1Z",
        "2024-01-01T00:00:00+１２:00",
    ] {
        assert!(parse_iso8601(text).is_err(), "{text}");
    }
    let mut buf = [0; 32];
    for offset in [-840, -1, 0, 1, 840] {
        let n = format_iso8601(timestamp(0), offset, &mut buf).unwrap();
        let (actual, actual_offset) =
            parse_iso8601(std::str::from_utf8(&buf[..n]).unwrap()).unwrap();
        assert_eq!((actual, actual_offset), (timestamp(0), offset));
    }
    assert_eq!(
        format_iso8601(timestamp(0), 0, &mut [0; 19]),
        Err(FormatError::Buffer)
    );
    assert_eq!(
        format_iso8601(timestamp(0), 841, &mut buf),
        Err(FormatError::Invalid)
    );
    assert!(format_iso8601(timestamp(MIN_UNIX_SECONDS), -1, &mut buf).is_err());
    assert!(format_iso8601(timestamp(MAX_UNIX_SECONDS), 1, &mut buf).is_err());
    let n = format_unix(timestamp(-1), &mut buf).unwrap();
    assert_eq!(&buf[..n], b"-1");
}
