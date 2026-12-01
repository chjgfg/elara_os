//! Bounded service supervision; the platform lends the existing user Runtime.
mod config;
mod manager;
mod protocol;
pub use config::{
    Config, ConfigError, Definition, Kind, Limits, Ready, Restart, Text, CONFIG_BYTES, SERVICES,
};
pub use manager::{
    Backend, Collection, Domain, Failure, Instance, Manager, Operation, Outcome, Phase, Record,
    StopCause,
};
pub use protocol::{dispatch, Control, ABI, STATUS_BYTES};
#[cfg(test)]
#[path = "../../tests/service_manager/policy.rs"]
mod tests;
