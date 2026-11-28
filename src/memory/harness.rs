//! Standalone no_std policy compilation and deterministic test entry point.
#![cfg_attr(not(test), no_std)]
#[path = "../task_runtime/policy/mod.rs"]
pub mod runtime_policy;
pub mod task_runtime {
    pub use crate::runtime_policy as policy;
}
#[path = "mod.rs"]
pub mod memory;
