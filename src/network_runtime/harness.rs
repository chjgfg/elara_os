#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#[path = "../memory/mod.rs"]
pub mod memory;
#[path = "../task_runtime/policy/mod.rs"]
pub mod runtime_policy;
pub mod task_runtime {
    pub use crate::runtime_policy as policy;
}
#[path = "../device/mod.rs"]
pub mod device;
#[path = "../diagnostics/mod.rs"]
pub mod diagnostics;
#[path = "../service_manager/mod.rs"]
pub mod service_manager;
#[path = "../timekeeping/mod.rs"]
pub mod timekeeping;
#[path = "../network/mod.rs"]
pub mod network;
#[path = "../user_runtime/mod.rs"]
pub mod user_runtime;
#[path = "mod.rs"]
pub mod network_runtime;
