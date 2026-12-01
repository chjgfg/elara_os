use super::{
    format_iso8601, parse_iso8601, ClockControl, ClockSource, MonotonicSample, RtcError,
    RtcWritePermit, ServiceError, TimeService, UtcDateTime,
};
use core::fmt::Write;
use core::write;

/// Kernel composition supplies capabilities out of band, never from command text.
pub enum CommandAuthority<'a> {
    ReadOnly,
    Control(&'a ClockControl),
    RtcWrite(&'a RtcWritePermit),
}
pub trait CommandRtc {
    fn read(&mut self) -> Result<UtcDateTime, RtcError>;
    fn write(
        &mut self,
        date: UtcDateTime,
        service: &TimeService,
        permit: &RtcWritePermit,
    ) -> Result<UtcDateTime, RtcError>;
}
#[derive(Debug, PartialEq, Eq)]
pub enum CommandError {
    Syntax,
    Unauthorized,
    Clock(ServiceError),
    Rtc(RtcError),
    Output,
}
impl From<ServiceError> for CommandError {
    fn from(e: ServiceError) -> Self {
        Self::Clock(e)
    }
}
pub struct CommandOutput {
    bytes: [u8; 1024],
    len: usize,
}
impl CommandOutput {
    pub fn as_str(&self) -> &str {
        // Only fmt::Write strings and ASCII formatters populate the buffer.
        core::str::from_utf8(&self.bytes[..self.len]).expect("whole UTF-8 formatter strings")
    }
}
impl Write for CommandOutput {
    fn write_str(&mut self, value: &str) -> core::fmt::Result {
        let end = self.len.checked_add(value.len()).ok_or(core::fmt::Error)?;
        if end > self.bytes.len() {
            return Err(core::fmt::Error);
        }
        self.bytes[self.len..end].copy_from_slice(value.as_bytes());
        self.len = end;
        Ok(())
    }
}
pub fn execute_command<R: CommandRtc>(
    service: &mut TimeService,
    sample: MonotonicSample,
    rtc: &mut R,
    authority: CommandAuthority<'_>,
    input: &str,
) -> Result<CommandOutput, CommandError> {
    if input.len() > 96 || !input.is_ascii() {
        return Err(CommandError::Syntax);
    }
    let mut output = CommandOutput {
        bytes: [0; 1024],
        len: 0,
    };
    match input {
        "utc" | "local" | "unix" | "status" => {
            let reading = service.read(sample)?;
            if input == "status" {
                write!(output,"source={:?} quality={:?} resolution_ns={} source_resolution_ns={} correction={:?}",reading.source,reading.quality,reading.resolution_ns,reading.source_resolution_ns,reading.correction).map_err(|_|CommandError::Output)?;
            } else if input == "unix" {
                write!(
                    output,
                    "unix_seconds={} nanosecond={}",
                    reading.utc.unix_seconds(),
                    reading.nanosecond
                )
                .map_err(|_| CommandError::Output)?;
            } else {
                let n = format_iso8601(
                    reading.utc,
                    if input == "local" {
                        service.offset()
                    } else {
                        0
                    },
                    &mut output.bytes,
                )
                .map_err(|_| CommandError::Output)?;
                output.len = n;
            }
        }
        "rtc-read" => {
            let date = rtc.read().map_err(CommandError::Rtc)?;
            let ts = date
                .to_timestamp()
                .map_err(|_| CommandError::Rtc(RtcError::InvalidDate))?;
            output.len =
                format_iso8601(ts, 0, &mut output.bytes).map_err(|_| CommandError::Output)?;
        }
        _ => {
            let (verb, value) = input.split_once(' ').ok_or(CommandError::Syntax)?;
            match verb {
                "set" => {
                    let CommandAuthority::Control(control) = authority else {
                        return Err(CommandError::Unauthorized);
                    };
                    let (utc, offset) = parse_iso8601(value).map_err(|_| CommandError::Syntax)?;
                    if offset != 0 || !value.ends_with('Z') {
                        return Err(CommandError::Syntax);
                    }
                    let correction = service.set(sample, utc, 0, ClockSource::Manual, control)?;
                    write!(output, "{:?}", correction).map_err(|_| CommandError::Output)?;
                }
                "offset" => {
                    let CommandAuthority::Control(control) = authority else {
                        return Err(CommandError::Unauthorized);
                    };
                    let minutes = value.parse::<i16>().map_err(|_| CommandError::Syntax)?;
                    service.set_offset(minutes, control)?;
                    write!(output, "offset_minutes={}", minutes)
                        .map_err(|_| CommandError::Output)?;
                }
                "rtc-write" => {
                    let CommandAuthority::RtcWrite(permit) = authority else {
                        return Err(CommandError::Unauthorized);
                    };
                    service.authorize_rtc(permit)?;
                    let (utc, offset) = parse_iso8601(value).map_err(|_| CommandError::Syntax)?;
                    if offset != 0 || !value.ends_with('Z') {
                        return Err(CommandError::Syntax);
                    }
                    let old = rtc.read().map_err(CommandError::Rtc)?;
                    let actual = rtc
                        .write(UtcDateTime::from_timestamp(utc), service, permit)
                        .map_err(CommandError::Rtc)?;
                    write!(
                        output,
                        "rtc_written old={:?} new={:?} resolution_seconds=1",
                        old, actual
                    )
                    .map_err(|_| CommandError::Output)?;
                }
                _ => return Err(CommandError::Syntax),
            }
        }
    }
    Ok(output)
}
