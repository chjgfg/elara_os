//! Cooperative task-runtime scheduling primitives.
#![forbid(unsafe_code)]

mod qos;
mod ready_queue;
mod scheduler;
pub mod policy;

pub use qos::QosClass;
pub use ready_queue::{AdmissionError, Dispatch, ReadyQueue};
pub use scheduler::{
    ExecutionParent, Limits, ParentTask, Runtime, RuntimeError, RuntimeSnapshot, TaskContext,
    TaskIdentity, WorkerLease,
};

#[cfg(test)]
mod scheduler_tests;
#[cfg(test)]
mod tests;
