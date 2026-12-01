pub const MIN_UNIX_SECONDS: i64 = -62_135_596_800; // 0001-01-01T00:00:00Z
pub const MAX_UNIX_SECONDS: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z
const DAY: i64 = 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CalendarError {
    Range,
    InvalidDate,
    Overflow,
}
/// Signed duration in seconds, distinct from tick counts and Unix timestamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seconds(pub i64);
impl Seconds {
    pub fn checked_multiply(self, n: i64) -> Result<Self, CalendarError> {
        self.0
            .checked_mul(n)
            .map(Self)
            .ok_or(CalendarError::Overflow)
    }
    pub fn checked_add(self, other: Self) -> Result<Self, CalendarError> {
        self.0
            .checked_add(other.0)
            .map(Self)
            .ok_or(CalendarError::Overflow)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct UtcTimestamp(i64);
impl UtcTimestamp {
    pub fn from_unix_seconds(seconds: i64) -> Result<Self, CalendarError> {
        if !(MIN_UNIX_SECONDS..=MAX_UNIX_SECONDS).contains(&seconds) {
            return Err(CalendarError::Range);
        }
        Ok(Self(seconds))
    }
    pub const fn unix_seconds(self) -> i64 {
        self.0
    }
    pub fn checked_add(self, seconds: Seconds) -> Result<Self, CalendarError> {
        Self::from_unix_seconds(
            self.0
                .checked_add(seconds.0)
                .ok_or(CalendarError::Overflow)?,
        )
    }
    pub fn checked_sub(self, seconds: Seconds) -> Result<Self, CalendarError> {
        Self::from_unix_seconds(
            self.0
                .checked_sub(seconds.0)
                .ok_or(CalendarError::Overflow)?,
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UtcDateTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}
impl UtcDateTime {
    pub fn new(
        year: u16,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    ) -> Result<Self, CalendarError> {
        if !(1..=9999).contains(&year)
            || !(1..=12).contains(&month)
            || day == 0
            || day > days_in_month(year, month)
            || hour > 23
            || minute > 59
            || second > 59
        {
            return Err(CalendarError::InvalidDate);
        }
        Ok(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
        })
    }
    pub fn to_timestamp(self) -> Result<UtcTimestamp, CalendarError> {
        Self::new(
            self.year,
            self.month,
            self.day,
            self.hour,
            self.minute,
            self.second,
        )?;
        let y = i64::from(self.year) - i64::from(self.month <= 2);
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let mp = i64::from(self.month) + if self.month > 2 { -3 } else { 9 };
        let doy = (153 * mp + 2) / 5 + i64::from(self.day) - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146097 + doe - 719468;
        let seconds = days
            .checked_mul(DAY)
            .and_then(|n| {
                n.checked_add(
                    i64::from(self.hour) * 3600
                        + i64::from(self.minute) * 60
                        + i64::from(self.second),
                )
            })
            .ok_or(CalendarError::Overflow)?;
        UtcTimestamp::from_unix_seconds(seconds)
    }
    pub fn from_timestamp(ts: UtcTimestamp) -> Self {
        let z = ts.0.div_euclid(DAY) + 719468;
        let era = z.div_euclid(146097);
        let doe = z - era * 146097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let mut y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = mp + if mp < 10 { 3 } else { -9 };
        y += i64::from(month <= 2);
        let sod = ts.0.rem_euclid(DAY);
        Self {
            year: y as u16,
            month: month as u8,
            day: day as u8,
            hour: (sod / 3600) as u8,
            minute: ((sod % 3600) / 60) as u8,
            second: (sod % 60) as u8,
        }
    }
}
pub const fn is_leap_year(year: u16) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}
pub const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}
