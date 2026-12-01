//! Bounded MC146818-compatible CMOS transaction policy; bus I/O belongs to baremetal.
use crate::timekeeping::{decode_rtc, encode_rtc, CenturyPolicy, RtcError, RtcFields, UtcDateTime};
use crate::timekeeping::{CommandRtc, RtcRetryReason, RtcWritePermit, Seconds, TimeService};
pub trait RtcBus {
    fn read(&mut self, register: u8) -> Result<u8, RtcError>;
    fn write(&mut self, register: u8, value: u8) -> Result<(), RtcError>;
}
pub struct RtcCommandAdapter<'a, B> {
    pub bus: &'a mut B,
    pub policy: CenturyPolicy,
}
impl<B: RtcBus> CommandRtc for RtcCommandAdapter<'_, B> {
    fn read(&mut self) -> Result<UtcDateTime, RtcError> {
        read(self.bus, self.policy)
    }
    fn write(
        &mut self,
        date: UtcDateTime,
        service: &TimeService,
        permit: &RtcWritePermit,
    ) -> Result<UtcDateTime, RtcError> {
        write_authorized(self.bus, date, self.policy, service, permit)
    }
}
const RETRIES: usize = 8;
fn validate_policy(policy: CenturyPolicy) -> Result<(), RtcError> {
    match policy {
        CenturyPolicy::Register(r) if (0x0e..=0x7f).contains(&r) => Ok(()),
        CenturyPolicy::Pivot(p) if (51..=9949).contains(&p) => Ok(()),
        _ => Err(RtcError::InvalidPolicy),
    }
}
fn snapshot<B: RtcBus>(bus: &mut B, century: Option<u8>) -> Result<RtcFields, RtcError> {
    let status_a = bus.read(0x0a)?;
    let status_b = bus.read(0x0b)?;
    let fields = RtcFields {
        second: bus.read(0x00)?,
        minute: bus.read(0x02)?,
        hour: bus.read(0x04)?,
        day: bus.read(0x07)?,
        month: bus.read(0x08)?,
        year: bus.read(0x09)?,
        century: match century {
            Some(r) => Some(bus.read(r)?),
            None => None,
        },
        status_b,
        status_d: bus.read(0x0d)?,
    };
    if status_a & 0x80 != 0 || bus.read(0x0a)? & 0x80 != 0 {
        return Err(RtcError::UpdateInProgress);
    }
    Ok(fields)
}
pub fn read<B: RtcBus>(bus: &mut B, policy: CenturyPolicy) -> Result<UtcDateTime, RtcError> {
    validate_policy(policy)?;
    let century = match policy {
        CenturyPolicy::Register(r) => Some(r),
        CenturyPolicy::Pivot(_) => None,
    };
    let mut last = RtcRetryReason::Unstable;
    for _ in 0..RETRIES {
        match (snapshot(bus, century), snapshot(bus, century)) {
            (Ok(a), Ok(b)) if a == b => return decode_rtc(b, policy),
            (Err(RtcError::UpdateInProgress), _) | (_, Err(RtcError::UpdateInProgress)) => {
                last = RtcRetryReason::UpdateInProgress
            }
            (Err(_), _) | (_, Err(_)) => last = RtcRetryReason::Io,
            (Ok(_), Ok(_)) => last = RtcRetryReason::Unstable,
        }
    }
    Err(RtcError::RetryExhausted(last))
}
/// Caller must supply explicit authority. Errors after the first register write report partial state.
pub fn write_authorized<B: RtcBus>(
    bus: &mut B,
    date: UtcDateTime,
    policy: CenturyPolicy,
    service: &crate::timekeeping::TimeService,
    permit: &crate::timekeeping::RtcWritePermit,
) -> Result<UtcDateTime, RtcError> {
    service
        .authorize_rtc(permit)
        .map_err(|_| RtcError::Unauthorized)?;
    date.to_timestamp().map_err(|_| RtcError::InvalidDate)?;
    validate_policy(policy)?;
    let century = match policy {
        CenturyPolicy::Register(r) => r,
        CenturyPolicy::Pivot(_) => return Err(RtcError::MissingCentury),
    };
    let old_b = bus.read(0x0b).map_err(|_| RtcError::Io)?;
    read(bus, policy)?;
    let target = encode_rtc(
        date,
        if old_b & 4 != 0 {
            if old_b & 2 != 0 {
                crate::timekeeping::RtcMode::Binary24
            } else {
                crate::timekeeping::RtcMode::Binary12
            }
        } else if old_b & 2 != 0 {
            crate::timekeeping::RtcMode::Bcd24
        } else {
            crate::timekeeping::RtcMode::Bcd12
        },
    )?;
    if bus.write(0x0b, old_b | 0x80).is_err() {
        return if bus.write(0x0b, old_b).is_err() {
            Err(RtcError::ControlRestoreFailed)
        } else {
            Err(RtcError::PartialWrite)
        };
    }
    let writes = [
        (0x00, target.second),
        (0x02, target.minute),
        (0x04, target.hour),
        // CMOS uses Sunday=1. Day-of-week is 1..7 in both numeric modes.
        (
            0x06,
            (date
                .to_timestamp()
                .map_err(|_| RtcError::PartialWrite)?
                .unix_seconds()
                .div_euclid(86400)
                + 4)
            .rem_euclid(7) as u8
                + 1,
        ),
        (0x07, target.day),
        (0x08, target.month),
        (0x09, target.year),
        (century, target.century.unwrap()),
    ];
    for (r, v) in writes {
        if bus.write(r, v).is_err() {
            if bus.write(0x0b, old_b).is_err() {
                return Err(RtcError::ControlRestoreFailed);
            }
            return Err(RtcError::PartialWrite);
        }
    }
    if bus.write(0x0b, old_b).is_err() {
        return Err(RtcError::ControlRestoreFailed);
    }
    let actual = read(bus, policy).map_err(|_| RtcError::PartialWrite)?;
    let next_second = date
        .to_timestamp()
        .ok()
        .and_then(|t| t.checked_add(Seconds(1)).ok());
    if actual != date
        && Some(actual.to_timestamp().map_err(|_| RtcError::PartialWrite)?) != next_second
    {
        return Err(RtcError::PartialWrite);
    }
    Ok(actual)
}
