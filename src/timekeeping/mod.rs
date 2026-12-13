//! UTC wall time and calendar. No host clock is read by this module.
#[cfg(feature = "authenticated-time")]
mod authenticated;
mod calendar;
mod clock;
mod command;
mod format;
mod rtc;
mod service;
mod trust;
#[cfg(feature = "authenticated-time")]
pub use authenticated::{AuthenticatedPolicy, AuthenticatedTimeError, RequestDisposition};

pub use calendar::{
    CalendarError, Seconds, UtcDateTime, UtcTimestamp, MAX_UNIX_SECONDS, MIN_UNIX_SECONDS,
};
pub use clock::{
    ClockDomain, ClockError, ClockQuality, ClockReading, ClockSource, Correction, MonotonicSample,
    TickRate, WallClock,
};
pub use command::{execute_command, CommandAuthority, CommandError, CommandOutput, CommandRtc};
pub use format::{format_iso8601, format_unix, parse_iso8601, FormatError};
pub use rtc::{
    decode_rtc, encode_rtc, CenturyPolicy, RtcError, RtcFields, RtcMode, RtcRetryReason,
};
pub use service::{ClockControl, RtcWritePermit, ServiceError, TimeService};
pub use trust::{TlsTimeError, TlsTimePolicy, TlsTimeReading};

#[cfg(test)]
#[path = "../../tests/timekeeping/core.rs"]
mod tests;
