//! Adapter for syscall50; authorization and charging stay in Runtime::transfer.
// Load the shared policy here so every standalone Runtime root gets exactly
// the same service and identity namespace without requiring a new crate root.
#[path = "../../entropy/mod.rs"]
pub mod seed;
use super::{Errno, IoResult};
pub use seed::{cost, HEADER_BYTES};
use seed::{Error, Provider, Service};
pub fn read<P: Provider>(service: &mut Service<P>, object: u64, output: &mut [u8]) -> IoResult {
    match service.read_packet(object, output) {
        Ok(bytes) => IoResult::Complete(bytes),
        Err(error) => IoResult::Failed {
            completed: 0,
            error: match error {
                Error::InvalidLength => Errno::Invalid,
                Error::Unapproved => Errno::Permission,
                Error::Retired | Error::Identity => Errno::Stale,
                Error::Unsupported => Errno::NotImplemented,
                Error::Unavailable => Errno::Again,
                Error::Exhausted => Errno::TooManyFiles,
            },
        },
    }
}
