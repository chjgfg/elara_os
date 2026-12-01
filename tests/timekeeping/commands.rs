use elara_os::timekeeping::*;

struct Device {
    date: UtcDateTime,
    reads: usize,
    writes: usize,
    fail: bool,
}
impl CommandRtc for Device {
    fn read(&mut self) -> Result<UtcDateTime, RtcError> {
        self.reads += 1;
        if self.fail {
            Err(RtcError::Io)
        } else {
            Ok(self.date)
        }
    }
    fn write(
        &mut self,
        date: UtcDateTime,
        service: &TimeService,
        permit: &RtcWritePermit,
    ) -> Result<UtcDateTime, RtcError> {
        service
            .authorize_rtc(permit)
            .map_err(|_| RtcError::Unauthorized)?;
        self.writes += 1;
        if self.fail {
            return Err(RtcError::PartialWrite);
        }
        self.date = date;
        Ok(date)
    }
}

#[test]
fn commands_keep_wall_settings_rtc_and_capabilities_separate() {
    let d = ClockDomain::new(TickRate::new(3, 1).unwrap()).unwrap();
    let (mut s, c, p) = TimeService::bootstrap(&d).unwrap();
    let date = UtcDateTime::new(2000, 1, 1, 0, 0, 0).unwrap();
    let mut rtc = Device {
        date,
        reads: 0,
        writes: 0,
        fail: false,
    };
    s.initialize(
        d.sample(0),
        date.to_timestamp().unwrap(),
        ClockSource::Rtc,
        &c,
    )
    .unwrap();
    for input in [
        "set 2030-01-01T00:00:00Z",
        "offset 480",
        "rtc-write 2030-01-01T00:00:00Z",
    ] {
        assert_eq!(
            execute_command(
                &mut s,
                d.sample(0),
                &mut rtc,
                CommandAuthority::ReadOnly,
                input
            )
            .err(),
            Some(CommandError::Unauthorized)
        );
    }
    assert_eq!((rtc.reads, rtc.writes), (0, 0));
    assert_eq!(
        execute_command(
            &mut s,
            d.sample(0),
            &mut rtc,
            CommandAuthority::RtcWrite(&p),
            "set 2030-01-01T00:00:00Z"
        )
        .err(),
        Some(CommandError::Unauthorized)
    );
    assert_eq!(
        execute_command(
            &mut s,
            d.sample(0),
            &mut rtc,
            CommandAuthority::Control(&c),
            "rtc-write 2030-01-01T00:00:00Z"
        )
        .err(),
        Some(CommandError::Unauthorized)
    );
    execute_command(
        &mut s,
        d.sample(0),
        &mut rtc,
        CommandAuthority::Control(&c),
        "offset 480",
    )
    .unwrap();
    assert_eq!(
        execute_command(
            &mut s,
            d.sample(0),
            &mut rtc,
            CommandAuthority::ReadOnly,
            "local"
        )
        .unwrap()
        .as_str(),
        "2000-01-01T08:00:00+08:00"
    );
    assert_eq!(
        execute_command(
            &mut s,
            d.sample(0),
            &mut rtc,
            CommandAuthority::ReadOnly,
            "utc"
        )
        .unwrap()
        .as_str(),
        "2000-01-01T00:00:00Z"
    );
    let result = execute_command(
        &mut s,
        d.sample(1),
        &mut rtc,
        CommandAuthority::Control(&c),
        "set 2030-01-01T00:00:00Z",
    )
    .unwrap();
    assert!(result.as_str().contains("old_nanosecond: 333333333"));
    assert_eq!((rtc.reads, rtc.writes, rtc.date), (0, 0, date));
    let before = s.read(d.sample(1)).unwrap();
    let result = execute_command(
        &mut s,
        d.sample(1),
        &mut rtc,
        CommandAuthority::RtcWrite(&p),
        "rtc-write 2042-12-31T23:59:58Z",
    )
    .unwrap();
    assert!(result.as_str().starts_with("rtc_written old="));
    assert_eq!((rtc.reads, rtc.writes), (1, 1));
    assert_eq!(s.read(d.sample(1)).unwrap(), before);
    let status = execute_command(
        &mut s,
        d.sample(1),
        &mut rtc,
        CommandAuthority::ReadOnly,
        "status",
    )
    .unwrap();
    assert!(status.as_str().contains("quality=ManuallySet"));
    assert!(status.as_str().contains("correction=Applied"));
}

#[test]
fn commands_reject_bad_syntax_and_expose_hardware_failure() {
    let d = ClockDomain::new(TickRate::new(1, 1).unwrap()).unwrap();
    let (mut s, c, p) = TimeService::bootstrap(&d).unwrap();
    s.initialize(
        d.sample(0),
        UtcTimestamp::from_unix_seconds(-1).unwrap(),
        ClockSource::Manual,
        &c,
    )
    .unwrap();
    let mut rtc = Device {
        date: UtcDateTime::new(2000, 1, 1, 0, 0, 0).unwrap(),
        reads: 0,
        writes: 0,
        fail: true,
    };
    assert_eq!(
        execute_command(
            &mut s,
            d.sample(0),
            &mut rtc,
            CommandAuthority::ReadOnly,
            "unix"
        )
        .unwrap()
        .as_str(),
        "unix_seconds=-1 nanosecond=0"
    );
    for input in [
        "",
        "now",
        "utc ",
        "set 2023-02-29T00:00:00Z",
        "set 2024-01-01T00:00:00+00:00",
        "offset 99999",
        "offset 1 2",
        "日期",
        &"x".repeat(97),
    ] {
        assert_eq!(
            execute_command(
                &mut s,
                d.sample(0),
                &mut rtc,
                CommandAuthority::Control(&c),
                input
            )
            .err(),
            Some(CommandError::Syntax),
            "{input}"
        );
    }
    assert_eq!(
        execute_command(
            &mut s,
            d.sample(0),
            &mut rtc,
            CommandAuthority::ReadOnly,
            "rtc-read"
        )
        .err(),
        Some(CommandError::Rtc(RtcError::Io))
    );
    assert_eq!(
        execute_command(
            &mut s,
            d.sample(0),
            &mut rtc,
            CommandAuthority::RtcWrite(&p),
            "rtc-write 2030-01-01T00:00:00Z"
        )
        .err(),
        Some(CommandError::Rtc(RtcError::Io))
    );
    assert_eq!(rtc.writes, 0);
}
