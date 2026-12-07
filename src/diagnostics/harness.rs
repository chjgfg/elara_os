#![cfg_attr(not(test), no_std)]
#[path = "../task_runtime/policy/mod.rs"]
pub mod runtime_policy;
pub mod task_runtime {
    pub use crate::runtime_policy as policy;
}
#[cfg(test)]
#[path = "../../tests/diagnostics/core.rs"]
mod core_tests;
#[cfg(test)]
#[path = "../../tests/diagnostics/health_progress.rs"]
mod health_progress_tests;
#[path = "mod.rs"]
pub mod diagnostics;
#[path = "../memory/mod.rs"]
pub mod memory;
