use elara_os::device::rtc::{read, write_authorized, RtcBus};
use elara_os::timekeeping::{CenturyPolicy, RtcError};
use elara_os::timekeeping::{ClockDomain, TickRate, TimeService};
mod boundaries;
mod commands;
mod rtc_failures;
fn service() -> (
    TimeService,
    elara_os::timekeeping::ClockControl,
    elara_os::timekeeping::RtcWritePermit,
) {
    let domain = ClockDomain::new(TickRate::new(1, 1).unwrap()).unwrap();
    TimeService::bootstrap(&domain).unwrap()
}
struct Fake {
    r: [u8; 128],
    writes: usize,
    fail_at: Option<usize>,
    fail_again: Option<usize>,
}
impl Fake {
    fn new() -> Self {
        let mut r = [0; 128];
        r[0] = 0;
        r[2] = 0;
        r[4] = 0;
        r[7] = 1;
        r[8] = 1;
        r[9] = 0x24;
        r[0x32] = 0x20;
        r[0x0b] = 2;
        r[0x0d] = 0x80;
        Self {
            r,
            writes: 0,
            fail_at: None,
            fail_again: None,
        }
    }
}
impl RtcBus for Fake {
    fn read(&mut self, n: u8) -> Result<u8, RtcError> {
        Ok(self.r[n as usize])
    }
    fn write(&mut self, n: u8, v: u8) -> Result<(), RtcError> {
        self.writes += 1;
        if self.fail_at == Some(self.writes) || self.fail_again == Some(self.writes) {
            return Err(RtcError::Io);
        }
        self.r[n as usize] = v;
        Ok(())
    }
}
#[test]
fn read_and_authorized_roundtrip_use_explicit_century() {
    let mut f = Fake::new();
    assert_eq!(
        read(&mut f, CenturyPolicy::Register(0x32)).unwrap().year,
        2024
    );
    let d = elara_os::timekeeping::UtcDateTime::new(2042, 12, 31, 23, 59, 59).unwrap();
    let (svc, _control, permit) = service();
    assert_eq!(
        write_authorized(&mut f, d, CenturyPolicy::Register(0x32), &svc, &permit),
        Ok(d)
    );
    assert_eq!(read(&mut f, CenturyPolicy::Register(0x32)), Ok(d));
}
#[test]
fn denied_and_partial_write_are_typed() {
    let mut f = Fake::new();
    let d = elara_os::timekeeping::UtcDateTime::new(2042, 1, 1, 0, 0, 0).unwrap();
    let (svc, _, permit) = service();
    let (other, _, foreign) = service();
    assert_eq!(other.authorize_rtc(&foreign), Ok(()));
    assert_eq!(
        svc.authorize_rtc(&foreign),
        Err(elara_os::timekeeping::ServiceError::Unauthorized)
    );
    f.fail_at = Some(3);
    assert_eq!(
        write_authorized(&mut f, d, CenturyPolicy::Register(0x32), &svc, &permit),
        Err(RtcError::PartialWrite)
    );
    assert_eq!(f.r[0x0b] & 0x80, 0);
}

#[test]
fn write_refuses_foreign_permit_before_bus_mutation_and_reports_restore_failure() {
    let mut f = Fake::new();
    let date = elara_os::timekeeping::UtcDateTime::new(2042, 1, 1, 0, 0, 0).unwrap();
    let (svc, _, permit) = service();
    let (_, _, foreign) = service();
    assert_eq!(
        write_authorized(&mut f, date, CenturyPolicy::Register(0x32), &svc, &foreign),
        Err(RtcError::Unauthorized)
    );
    assert_eq!(f.writes, 0);
    f.fail_at = Some(2);
    f.fail_again = Some(3);
    assert_eq!(
        write_authorized(&mut f, date, CenturyPolicy::Register(0x32), &svc, &permit),
        Err(RtcError::ControlRestoreFailed)
    );
}

struct Flapping {
    inner: Fake,
    second_reads: usize,
}
impl RtcBus for Flapping {
    fn read(&mut self, n: u8) -> Result<u8, RtcError> {
        if n == 0 {
            self.second_reads += 1;
            return Ok((self.second_reads % 2) as u8);
        }
        self.inner.read(n)
    }
    fn write(&mut self, n: u8, v: u8) -> Result<(), RtcError> {
        self.inner.write(n, v)
    }
}

#[test]
fn rtc_snapshot_retries_are_bounded_and_battery_failure_is_explicit() {
    let mut f = Flapping {
        inner: Fake::new(),
        second_reads: 0,
    };
    assert_eq!(
        read(&mut f, CenturyPolicy::Register(0x32)),
        Err(RtcError::RetryExhausted(
            elara_os::timekeeping::RtcRetryReason::Unstable
        ))
    );
    assert_eq!(f.second_reads, 16);
    let mut dead = Fake::new();
    dead.r[0x0d] = 0;
    assert_eq!(
        read(&mut dead, CenturyPolicy::Register(0x32)),
        Err(RtcError::InvalidBattery)
    );
    dead.r[0x0d] = 0x80;
    dead.r[0x0a] = 0x80;
    assert_eq!(
        read(&mut dead, CenturyPolicy::Register(0x32)),
        Err(RtcError::RetryExhausted(
            elara_os::timekeeping::RtcRetryReason::UpdateInProgress
        ))
    );
}
