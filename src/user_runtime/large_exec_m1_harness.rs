//! Host-only acceptance root. It keeps the original policy/memory/runtime modules.
#![cfg_attr(not(test), no_std)]
#[path = "../task_runtime/policy/mod.rs"]
pub mod runtime_policy;
pub mod task_runtime {
    pub use crate::runtime_policy as policy;
}
#[cfg(test)]
mod large_exec_m1_allocator;
#[path = "../memory/mod.rs"]
pub mod memory;
#[path = "../service_manager/mod.rs"]
pub mod service_manager;
#[path = "mod.rs"]
pub mod user_runtime;
#[cfg(test)]
#[global_allocator]
static ALLOCATOR: large_exec_m1_allocator::Measured = large_exec_m1_allocator::Measured;
