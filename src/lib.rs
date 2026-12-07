//! ElaraOS modules shared by the real binary and external integration tests.
#![forbid(unsafe_code)]
pub mod command_line;
pub mod config;
pub mod device;
pub mod diagnostics;
pub use user_runtime::entropy::seed as entropy;
pub mod filesystem;
pub mod initialization;
pub mod logging;
pub mod memory;
pub mod network;
pub mod network_runtime;
pub mod permissions;
pub mod script;
pub mod service_manager;
mod sha256;
pub mod shell;
pub mod task_runtime;
pub mod tasks;
mod terminal;
#[cfg(test)]
mod test_support;
pub mod timekeeping;
pub mod user_runtime;
pub mod users;
pub mod virtual_path;
