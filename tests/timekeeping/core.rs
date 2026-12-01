use super::*;

#[test]
fn calendar_vectors_and_boundaries() {
    for (date, unix) in [
        (UtcDateTime::new(1970, 1, 1, 0, 0, 0).unwrap(), 0),
        (
            UtcDateTime::new(2000, 2, 29, 12, 34, 56).unwrap(),
            951_827_696,
        ),
        (
            UtcDateTime::new(2024, 12, 31, 23, 59, 59).unwrap(),
            1_735_689_599,
        ),
        (
            UtcDateTime::new(1, 1, 1, 0, 0, 0).unwrap(),
            MIN_UNIX_SECONDS,
        ),
        (
            UtcDateTime::new(9999, 12, 31, 23, 59, 59).unwrap(),
            MAX_UNIX_SECONDS,
        ),
    ] {
        assert_eq!(date.to_timestamp().unwrap().unix_seconds(), unix);
        assert_eq!(
            UtcDateTime::from_timestamp(UtcTimestamp::from_unix_seconds(unix).unwrap()),
            date
        );
    }
    assert!(UtcDateTime::new(1900, 2, 29, 0, 0, 0).is_err());
    assert!(UtcDateTime::new(2000, 2, 29, 0, 0, 0).is_ok());
    assert!(UtcDateTime::new(2100, 2, 29, 0, 0, 0).is_err());
    assert_eq!(
        UtcDateTime::from_timestamp(UtcTimestamp::from_unix_seconds(-1).unwrap()),
        UtcDateTime::new(1969, 12, 31, 23, 59, 59).unwrap()
    );
    assert!(UtcTimestamp::from_unix_seconds(i64::MAX).is_err());
    assert!(UtcTimestamp::from_unix_seconds(MAX_UNIX_SECONDS)
        .unwrap()
        .checked_add(Seconds(1))
        .is_err());
}
#[test]
fn sample_units_fraction_clock_identity_and_wall_adjustment_are_independent() {
    let domain = ClockDomain::new(TickRate::new(3, 1).unwrap()).unwrap();
    let mut c = WallClock::new(&domain);
    let base = UtcTimestamp::from_unix_seconds(0).unwrap();
    let s = |ticks| domain.sample(ticks);
    assert_eq!(c.read(s(0)), Err(ClockError::Uninitialized));
    c.initialize(s(0), base, ClockSource::Manual, 1).unwrap();
    for t in 1..=3 {
        c.read(s(t)).unwrap();
    }
    assert_eq!(c.read(s(3)).unwrap().utc.unix_seconds(), 1);
    let other = ClockDomain::new(TickRate::new(3, 1).unwrap()).unwrap();
    assert_eq!(c.read(other.sample(4)), Err(ClockError::WrongClock));
    assert_eq!(c.read(s(2)), Err(ClockError::Reversed));
    c.set(
        s(3),
        UtcTimestamp::from_unix_seconds(10_000_000).unwrap(),
        0,
        ClockSource::Manual,
        1,
    )
    .unwrap();
    assert_eq!(c.read(s(4)).unwrap().utc.unix_seconds(), 10_000_000);
}
#[test]
fn strict_format_and_offset_keep_epoch() {
    let (t, off) = parse_iso8601("2024-01-01T08:00:00+08:00").unwrap();
    assert_eq!(off, 480);
    assert_eq!(t.unix_seconds(), 1_704_067_200);
    let mut a = [0; 32];
    let n = format_iso8601(t, 0, &mut a).unwrap();
    assert_eq!(&a[..n], b"2024-01-01T00:00:00Z");
    let n = format_iso8601(t, 480, &mut a).unwrap();
    assert_eq!(&a[..n], b"2024-01-01T08:00:00+08:00");
    assert!(parse_iso8601("2023-02-29T00:00:00Z").is_err());
    assert!(parse_iso8601("2024-01-01T00:00:00").is_err());
}
#[test]
fn rtc_bcd_binary_12_24_and_century() {
    let d = UtcDateTime::new(2042, 12, 31, 23, 59, 58).unwrap();
    for mode in [
        RtcMode::Bcd24,
        RtcMode::Binary24,
        RtcMode::Bcd12,
        RtcMode::Binary12,
    ] {
        let f = encode_rtc(d, mode).unwrap();
        assert_eq!(decode_rtc(f, CenturyPolicy::Register(0x32)), Ok(d));
    }
    let mut f = encode_rtc(d, RtcMode::Bcd24).unwrap();
    f.century = None;
    assert_eq!(
        decode_rtc(f, CenturyPolicy::Register(0x32)),
        Err(RtcError::MissingCentury)
    );
    f.status_b |= 0x80;
    assert_eq!(
        decode_rtc(f, CenturyPolicy::Pivot(2042)),
        Err(RtcError::UpdateInProgress)
    );
}
