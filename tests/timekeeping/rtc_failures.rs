use super::{service, Fake};
use elara_os::device::rtc::{read, write_authorized, RtcBus};
use elara_os::timekeeping::*;

struct Bus {
    inner: Fake,
    reads: usize,
    a_reads: usize,
    second_reads: usize,
    unavailable: bool,
    uip_once: bool,
    rollover_once: bool,
    corrupt_readback: bool,
}
impl Bus {
    fn new() -> Self {
        Self {
            inner: Fake::new(),
            reads: 0,
            a_reads: 0,
            second_reads: 0,
            unavailable: false,
            uip_once: false,
            rollover_once: false,
            corrupt_readback: false,
        }
    }
}
impl RtcBus for Bus {
    fn read(&mut self, r: u8) -> Result<u8, RtcError> {
        self.reads += 1;
        if self.unavailable {
            return Err(RtcError::Io);
        }
        if r == 0x0a {
            self.a_reads += 1;
            if self.uip_once && self.a_reads == 2 {
                return Ok(0x80);
            }
        }
        if r == 0 {
            self.second_reads += 1;
            if self.rollover_once && self.second_reads == 1 {
                return Ok(0x59);
            }
        }
        if r == 9 && self.corrupt_readback && self.inner.writes >= 10 {
            return Ok(0x43);
        }
        self.inner.read(r)
    }
    fn write(&mut self, r: u8, value: u8) -> Result<(), RtcError> {
        self.inner.write(r, value)
    }
}

#[test]
fn rtc_codec_all_hours_modes_century_and_invalid_fields() {
    for hour in 0..24 {
        for mode in [
            RtcMode::Bcd12,
            RtcMode::Bcd24,
            RtcMode::Binary12,
            RtcMode::Binary24,
        ] {
            let date = UtcDateTime::new(2000, 2, 29, hour, 59, 58).unwrap();
            assert_eq!(
                decode_rtc(
                    encode_rtc(date, mode).unwrap(),
                    CenturyPolicy::Register(0x32)
                ),
                Ok(date)
            );
        }
    }
    for (year, expected) in [(49, 2049), (50, 1950), (0, 2000), (99, 1999)] {
        let mut fields = encode_rtc(
            UtcDateTime::new(2000, 1, 1, 0, 0, 0).unwrap(),
            RtcMode::Binary24,
        )
        .unwrap();
        fields.year = year;
        fields.century = None;
        assert_eq!(
            decode_rtc(fields, CenturyPolicy::Pivot(2000)).unwrap().year,
            expected
        );
        assert_eq!(
            decode_rtc(fields, CenturyPolicy::Pivot(50)),
            Err(RtcError::InvalidPolicy)
        );
    }
    let f = encode_rtc(
        UtcDateTime::new(2000, 1, 1, 0, 0, 0).unwrap(),
        RtcMode::Bcd24,
    )
    .unwrap();
    assert_eq!(
        decode_rtc(
            RtcFields { second: 0x6a, ..f },
            CenturyPolicy::Register(0x32)
        ),
        Err(RtcError::InvalidBcd)
    );
    assert_eq!(
        decode_rtc(RtcFields { hour: 0x80, ..f }, CenturyPolicy::Register(0x32)),
        Err(RtcError::InvalidTime)
    );
    assert_eq!(
        decode_rtc(
            RtcFields {
                hour: 0,
                status_b: 0,
                ..f
            },
            CenturyPolicy::Register(0x32)
        ),
        Err(RtcError::InvalidTime)
    );
    assert_eq!(
        decode_rtc(
            RtcFields {
                month: 2,
                day: 0x30,
                ..f
            },
            CenturyPolicy::Register(0x32)
        ),
        Err(RtcError::InvalidDate)
    );
    assert_eq!(
        decode_rtc(
            RtcFields { century: None, ..f },
            CenturyPolicy::Register(0x32)
        ),
        Err(RtcError::MissingCentury)
    );
}

#[test]
fn rtc_retries_uip_after_snapshot_rollover_and_io_are_bounded() {
    let mut b = Bus::new();
    b.uip_once = true;
    assert!(read(&mut b, CenturyPolicy::Register(0x32)).is_ok());
    assert_eq!(b.second_reads, 4);
    let mut b = Bus::new();
    b.rollover_once = true;
    assert_eq!(
        read(&mut b, CenturyPolicy::Register(0x32)).unwrap().second,
        0
    );
    assert_eq!(b.second_reads, 4);
    let mut b = Bus::new();
    b.unavailable = true;
    assert_eq!(
        read(&mut b, CenturyPolicy::Register(0x32)),
        Err(RtcError::RetryExhausted(RtcRetryReason::Io))
    );
    assert_eq!(b.reads, 16);
    assert_eq!(
        read(&mut b, CenturyPolicy::Register(0x0b)),
        Err(RtcError::InvalidPolicy)
    );
    assert_eq!(b.reads, 16);
}

#[test]
fn rtc_write_each_failure_restores_control_or_reports_unknown_state() {
    let (s, _, permit) = service();
    let target = UtcDateTime::new(2042, 12, 31, 23, 59, 58).unwrap();
    for failure in 1..=10 {
        let mut f = Fake::new();
        f.r[0x0b] = 0x72;
        f.fail_at = Some(failure);
        let result = write_authorized(&mut f, target, CenturyPolicy::Register(0x32), &s, &permit);
        if failure == 10 {
            assert_eq!(result, Err(RtcError::ControlRestoreFailed));
        } else {
            assert_eq!(result, Err(RtcError::PartialWrite));
            assert_eq!(f.r[0x0b], 0x72, "restore failed at write {failure}");
        }
    }
}

#[test]
fn rtc_write_preserves_numeric_mode_and_detects_failed_readback() {
    let (s, _, permit) = service();
    for mode in [
        RtcMode::Bcd12,
        RtcMode::Bcd24,
        RtcMode::Binary12,
        RtcMode::Binary24,
    ] {
        let mut f = Fake::new();
        let initial = encode_rtc(UtcDateTime::new(2024, 1, 1, 12, 0, 0).unwrap(), mode).unwrap();
        f.r[4] = initial.hour;
        f.r[9] = initial.year;
        f.r[0x32] = initial.century.unwrap();
        f.r[0x0b] = initial.status_b | 0x40;
        let date = UtcDateTime::new(1970, 1, 1, 0, 0, 0).unwrap();
        assert_eq!(
            write_authorized(&mut f, date, CenturyPolicy::Register(0x32), &s, &permit),
            Ok(date)
        );
        assert_eq!(f.r[0x0b], initial.status_b | 0x40);
        assert_eq!(f.r[6], 5);
    }
    let mut b = Bus::new();
    b.corrupt_readback = true;
    let date = UtcDateTime::new(2042, 1, 1, 0, 0, 0).unwrap();
    assert_eq!(
        write_authorized(&mut b, date, CenturyPolicy::Register(0x32), &s, &permit),
        Err(RtcError::PartialWrite)
    );
    assert_eq!(b.inner.r[0x0b], 2);
    let mut f = Fake::new();
    assert_eq!(
        write_authorized(&mut f, date, CenturyPolicy::Pivot(2000), &s, &permit),
        Err(RtcError::MissingCentury)
    );
    assert_eq!(f.writes, 0);
}
