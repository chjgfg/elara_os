use super::{CalendarError, Seconds, UtcDateTime, UtcTimestamp};
use core::fmt::Write;
use core::write;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormatError {
    Invalid,
    TooLong,
    Range(CalendarError),
    Buffer,
}
struct Buffer<'a> {
    out: &'a mut [u8],
    len: usize,
}
impl Write for Buffer<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.len.checked_add(s.len()).ok_or(core::fmt::Error)?;
        if end > self.out.len() {
            return Err(core::fmt::Error);
        }
        self.out[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}
pub fn format_iso8601(
    ts: UtcTimestamp,
    offset_minutes: i16,
    out: &mut [u8],
) -> Result<usize, FormatError> {
    if !(-840..=840).contains(&offset_minutes) {
        return Err(FormatError::Invalid);
    }
    let shifted = ts
        .checked_add(Seconds(i64::from(offset_minutes) * 60))
        .map_err(FormatError::Range)?;
    let d = UtcDateTime::from_timestamp(shifted);
    let mut b = Buffer { out, len: 0 };
    let result = if offset_minutes == 0 {
        write!(
            &mut b,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            d.year, d.month, d.day, d.hour, d.minute, d.second
        )
    } else {
        write!(
            &mut b,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}{:02}:{:02}",
            d.year,
            d.month,
            d.day,
            d.hour,
            d.minute,
            d.second,
            if offset_minutes < 0 { '-' } else { '+' },
            offset_minutes.unsigned_abs() / 60,
            offset_minutes.unsigned_abs() % 60
        )
    };
    result.map_err(|_| FormatError::Buffer)?;
    Ok(b.len)
}
pub fn format_unix(ts: UtcTimestamp, out: &mut [u8]) -> Result<usize, FormatError> {
    let mut b = Buffer { out, len: 0 };
    write!(&mut b, "{}", ts.unix_seconds()).map_err(|_| FormatError::Buffer)?;
    Ok(b.len)
}
pub fn parse_iso8601(s: &str) -> Result<(UtcTimestamp, i16), FormatError> {
    if s.len() > 25 {
        return Err(FormatError::TooLong);
    }
    let b = s.as_bytes();
    if b.len() != 20 && b.len() != 25 {
        return Err(FormatError::Invalid);
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return Err(FormatError::Invalid);
    }
    let num = |a: usize, z: usize| -> Result<u32, FormatError> {
        let mut n = 0;
        for c in &b[a..z] {
            if !c.is_ascii_digit() {
                return Err(FormatError::Invalid);
            }
            n = n * 10 + u32::from(*c - b'0')
        }
        Ok(n)
    };
    let offset = if b.len() == 20 {
        if b[19] != b'Z' {
            return Err(FormatError::Invalid);
        }
        0
    } else {
        if (b[19] != b'+' && b[19] != b'-') || b[22] != b':' {
            return Err(FormatError::Invalid);
        }
        let minutes = num(23, 25)?;
        if minutes > 59 {
            return Err(FormatError::Invalid);
        }
        let v = (num(20, 22)? as i16) * 60 + minutes as i16;
        if v > 840 || (b[19] == b'-' && v == 0) {
            return Err(FormatError::Invalid);
        }
        if b[19] == b'-' {
            -v
        } else {
            v
        }
    };
    let dt = UtcDateTime::new(
        num(0, 4)? as u16,
        num(5, 7)? as u8,
        num(8, 10)? as u8,
        num(11, 13)? as u8,
        num(14, 16)? as u8,
        num(17, 19)? as u8,
    )
    .map_err(FormatError::Range)?;
    let ts = dt
        .to_timestamp()
        .map_err(FormatError::Range)?
        .checked_sub(Seconds(i64::from(offset) * 60))
        .map_err(FormatError::Range)?;
    Ok((ts, offset))
}
