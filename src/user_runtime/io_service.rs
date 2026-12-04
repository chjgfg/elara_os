//! Trusted synchronous kernel services share the originating process's I/O bucket.
use super::{Error, Pid, ProcessState, Runtime};
use crate::{
    memory::Backend,
    task_runtime::policy::{DeferredIoPermit, IoAdmission, IoCompletion, IoError, TaskKey},
};
use core::matches;

/// Created by the privileged Runtime API, never decoded from a user-supplied ID.
/// It identifies the original process/task, not a user-visible device capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoOwner {
    pid: Pid,
    task: TaskKey,
}
impl IoOwner {
    pub fn task(self) -> TaskKey {
        self.task
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceIoError {
    StaleOwner,
    Admission(IoError),
}
#[derive(Debug, PartialEq, Eq)]
pub enum ServiceIo<T> {
    Complete {
        value: T,
        charged: u64,
        completed: u64,
    },
    Wait {
        until: u64,
    },
    Denied(ServiceIoError),
}
#[derive(Debug, PartialEq, Eq)]
pub struct ServiceIoLease(DeferredIoPermit);
impl ServiceIoLease {
    pub const fn bytes(&self) -> u64 {
        self.0.bytes()
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum ServiceIoStart {
    Admitted(ServiceIoLease),
    Wait { until: u64 },
    Denied(ServiceIoError),
}
impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    Runtime<B, F, V, M, C>
{
    /// Admit under Runtime serialization, then release it for bounded backend I/O.
    /// An admitted operation may finish after owner exit; no new work is allowed.
    pub fn begin_service_io(&mut self, owner: IoOwner, reservation: u64) -> ServiceIoStart {
        if let Err(error) = self.validate_io_owner(owner) {
            return ServiceIoStart::Denied(error);
        }
        match self.io.admit(owner.task, reservation, self.scheduler.now()) {
            IoAdmission::Permit(permit) => match self.io.defer(permit) {
                Ok(proof) => ServiceIoStart::Admitted(ServiceIoLease(proof)),
                Err(error) => ServiceIoStart::Denied(ServiceIoError::Admission(error)),
            },
            IoAdmission::Wait { until } => ServiceIoStart::Wait { until },
            IoAdmission::Denied(error) => ServiceIoStart::Denied(ServiceIoError::Admission(error)),
        }
    }
    pub fn complete_service_io(
        &mut self,
        lease: ServiceIoLease,
        completed: u64,
    ) -> Result<IoCompletion, ServiceIoError> {
        self.io
            .complete_deferred(lease.0, completed)
            .map_err(ServiceIoError::Admission)
    }
    /// Restricted device-owned allocation in this Runtime's original memory pool.
    /// Live task/VMA page tokens, mappings and the backend remain private.
    pub fn dma_memory(&mut self) -> &mut impl crate::memory::DmaMemory {
        &mut self.memory
    }
    /// Privileged service attribution, not permission to grant users raw I/O.
    pub fn io_owner(&self, pid: Pid) -> Result<IoOwner, Error> {
        let p = self.process(pid)?;
        if matches!(
            p.state,
            ProcessState::Zombie { .. } | ProcessState::Executing
        ) {
            return Err(Error::State);
        }
        Ok(IoOwner { pid, task: p.task })
    }
    pub fn validate_io_owner(&self, owner: IoOwner) -> Result<(), ServiceIoError> {
        if self.io_owner(owner.pid).ok() != Some(owner) {
            return Err(ServiceIoError::StaleOwner);
        }
        Ok(())
    }
    /// Execute once under the caller's Runtime serialization lock. Callback must
    /// not unwind after external publication, retain an I/O permit or reenter.
    /// The callback reports actual bytes; failures and partial work retain the
    /// full reservation, exactly like syscall transfer and ManagedBlock.
    pub fn service_io<T>(
        &mut self,
        owner: IoOwner,
        reservation: u64,
        call: impl FnOnce() -> (T, u64),
    ) -> ServiceIo<T> {
        if let Err(error) = self.validate_io_owner(owner) {
            return ServiceIo::Denied(error);
        }
        let permit = match self.io.admit(owner.task, reservation, self.scheduler.now()) {
            IoAdmission::Permit(permit) => permit,
            IoAdmission::Wait { until } => return ServiceIo::Wait { until },
            IoAdmission::Denied(error) => {
                return ServiceIo::Denied(ServiceIoError::Admission(error));
            }
        };
        let (value, completed) = call();
        assert!(completed <= reservation, "service exceeded authorized I/O");
        let completion = self
            .io
            .complete(permit, completed)
            .expect("original shaper");
        ServiceIo::Complete {
            value,
            charged: completion.charged,
            completed: completion.completed,
        }
    }
}
