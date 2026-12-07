//! Complete shared test root, including the mainline socket test dependencies.
#[path = "../../src/task_runtime/policy/mod.rs"]
pub mod runtime_policy;
pub mod task_runtime {
    pub use crate::runtime_policy as policy;
}
#[path = "../../src/device/mod.rs"]
pub mod device;
#[path = "../../src/diagnostics/mod.rs"]
pub mod diagnostics;
#[path = "../../src/memory/mod.rs"]
pub mod memory;
#[path = "../../src/network/mod.rs"]
pub mod network;
#[path = "../../src/network_runtime/mod.rs"]
pub mod network_runtime;
#[path = "../../src/service_manager/mod.rs"]
pub mod service_manager;
#[path = "../../src/timekeeping/mod.rs"]
pub mod timekeeping;
#[path = "../../src/user_runtime/mod.rs"]
pub mod user_runtime;
