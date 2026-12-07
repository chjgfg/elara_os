#![cfg_attr(not(test), no_std)]
#[path = "../task_runtime/policy/mod.rs"]
pub mod runtime_policy;
pub mod task_runtime {
    pub use crate::runtime_policy as policy;
}
#[path = "../diagnostics/mod.rs"]
pub mod diagnostics;
#[path = "../memory/mod.rs"]
pub mod memory;
#[path = "../service_manager/mod.rs"]
pub mod service_manager;
#[path = "mod.rs"]
pub mod user_runtime;
