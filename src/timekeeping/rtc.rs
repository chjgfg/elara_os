use super::{CalendarError, UtcDateTime};
use core::matches;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtcError {
    InvalidBcd,
    InvalidTime,
    InvalidDate,
    MissingCentury,
    UnsupportedYear,
    UpdateInProgress,
    Unstable,
    Io,
    PartialWrite,
    Unauthorized,
    ControlRestoreFailed,
    InvalidPolicy,
    InvalidBattery,
    RetryExhausted(RtcRetryReason),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtcRetryReason {
    UpdateInProgress,
    Unstable,
    Io,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtcMode {
    Bcd24,
    Binary24,
    Bcd12,
    Binary12,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CenturyPolicy {
    Register(u8),
    Pivot(u16),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcFields {
    pub second: u8,
    pub minute: u8,
    pub hour: u8,
    pub day: u8,
    pub month: u8,
    pub year: u8,
    pub century: Option<u8>,
    pub status_b: u8,
    pub status_d: u8,
}
fn decode_num(v: u8, bcd: bool) -> Result<u8, RtcError> {
    if !bcd {
        return Ok(v);
    }
    let lo = v & 15;
    let hi = v >> 4;
    if lo > 9 || hi > 9 {
        return Err(RtcError::InvalidBcd);
    }
    Ok(hi * 10 + lo)
}
fn encode_num(v: u8, bcd: bool) -> u8 {
    if bcd {
        ((v / 10) << 4) | (v % 10)
    } else {
        v
    }
}
pub fn decode_rtc(f: RtcFields, policy: CenturyPolicy) -> Result<UtcDateTime, RtcError> {
    if f.status_b & 0x80 != 0 {
        return Err(RtcError::UpdateInProgress);
    }
    if f.status_d & 0x80 == 0 {
        return Err(RtcError::InvalidBattery);
    }
    let binary = f.status_b & 4 != 0;
    let mode = if binary {
        if f.status_b & 2 != 0 {
            RtcMode::Binary24
        } else {
            RtcMode::Binary12
        }
    } else if f.status_b & 2 != 0 {
        RtcMode::Bcd24
    } else {
        RtcMode::Bcd12
    };
    let sec = decode_num(f.second, !binary)?;
    let min = decode_num(f.minute, !binary)?;
    let pm = f.hour & 0x80 != 0;
    let mut hour = decode_num(f.hour & 0x7f, !binary)?;
    if matches!(mode, RtcMode::Bcd12 | RtcMode::Binary12) {
        if !(1..=12).contains(&hour) {
            return Err(RtcError::InvalidTime);
        }
        hour = hour % 12 + if pm { 12 } else { 0 }
    } else if pm || hour > 23 {
        return Err(RtcError::InvalidTime);
    }
    let day = decode_num(f.day, !binary)?;
    let month = decode_num(f.month, !binary)?;
    let year = decode_num(f.year, !binary)?;
    if year > 99 {
        return Err(RtcError::InvalidDate);
    }
    let full = match policy {
        CenturyPolicy::Register(r) => {
            if !(0x0e..=0x7f).contains(&r) {
                return Err(RtcError::InvalidPolicy);
            }
            let c = decode_num(f.century.ok_or(RtcError::MissingCentury)?, !binary)?;
            u16::from(c) * 100 + u16::from(year)
        }
        CenturyPolicy::Pivot(p) => {
            if !(51..=9949).contains(&p) {
                return Err(RtcError::InvalidPolicy);
            }
            // One unambiguous 100-year interval [pivot-50, pivot+49].
            let start = p - 50;
            start + (u16::from(year) + 100 - start % 100) % 100
        }
    };
    UtcDateTime::new(full, month, day, hour, min, sec).map_err(|e| match e {
        CalendarError::InvalidDate => RtcError::InvalidDate,
        _ => RtcError::UnsupportedYear,
    })
}
pub fn encode_rtc(d: UtcDateTime, mode: RtcMode) -> Result<RtcFields, RtcError> {
    d.to_timestamp().map_err(|_| RtcError::InvalidDate)?;
    let binary = matches!(mode, RtcMode::Binary12 | RtcMode::Binary24);
    let twelve = matches!(mode, RtcMode::Bcd12 | RtcMode::Binary12);
    let h = if twelve {
        let pm = d.hour >= 12;
        encode_num(
            if d.hour.is_multiple_of(12) {
                12
            } else {
                d.hour % 12
            },
            !binary,
        ) | if pm { 0x80 } else { 0 }
    } else {
        encode_num(d.hour, !binary)
    };
    Ok(RtcFields {
        second: encode_num(d.second, !binary),
        minute: encode_num(d.minute, !binary),
        hour: h,
        day: encode_num(d.day, !binary),
        month: encode_num(d.month, !binary),
        year: encode_num((d.year % 100) as u8, !binary),
        century: Some(encode_num((d.year / 100) as u8, !binary)),
        status_b: if binary { 4 } else { 0 } | if twelve { 0 } else { 2 },
        status_d: 0x80,
    })
}
