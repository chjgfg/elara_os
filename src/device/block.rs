use super::{Control, DeviceId, Error, Registry};
use crate::{
    memory::{BackendError, SectorDevice},
    task_runtime::policy::{IoAdmission, IoShaper, TaskKey},
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionMode {
    Interrupt,
    Polled,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Read,
    Write,
    Flush,
}
#[derive(Clone, Copy, Debug)]
pub struct RequestContext {
    pub owner: TaskKey,
    pub now: u64,
}
/// Exclusive, trusted hardware backend. An error may have external side effects;
/// never retry implicitly. Complete(512) proves the whole sector transferred.
pub trait BlockBackend: Control {
    fn sectors(&self) -> u64;
    fn read_only(&self) -> bool;
    fn mode(&self) -> CompletionMode;
    fn transfer(
        &mut self,
        op: Operation,
        sector: u64,
        data: &mut [u8; 512],
    ) -> Result<usize, Error>;
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockCost {
    pub requests: u64,
    pub authorized: u64,
    pub completed: u64,
    pub flushes: u64,
    pub failures: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transfer {
    Complete { bytes: usize, charged: u64 },
    Wait { until: u64 },
    Denied(Error),
    Failed { error: Error, charged: u64 },
}
pub struct ManagedBlock<D: BlockBackend> {
    id: DeviceId,
    backend: D,
    cost: BlockCost,
}
impl<D: BlockBackend> ManagedBlock<D> {
    pub fn new<const N: usize, const R: usize>(
        registry: &Registry<N, R>,
        id: DeviceId,
        backend: D,
    ) -> Result<Self, Error> {
        registry.running(id)?;
        if backend.sectors() == 0 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            id,
            backend,
            cost: BlockCost::default(),
        })
    }
    pub fn cost(&self) -> BlockCost {
        self.cost
    }
    pub fn id(&self) -> DeviceId {
        self.id
    }
    pub fn sectors(&self) -> u64 {
        self.backend.sectors()
    }
    pub fn mode(&self) -> CompletionMode {
        self.backend.mode()
    }
    pub fn stop<const N: usize, const R: usize>(
        &mut self,
        r: &mut Registry<N, R>,
    ) -> Result<super::Quiescence, Error> {
        r.stop(self.id, &mut self.backend)
    }
    fn validate<const N: usize, const R: usize>(
        &self,
        r: &Registry<N, R>,
        op: Operation,
        sector: u64,
    ) -> Result<(), Error> {
        r.running(self.id)?;
        if op != Operation::Flush && sector >= self.backend.sectors() {
            return Err(Error::Capacity);
        }
        if op != Operation::Read && self.backend.read_only() {
            return Err(Error::ReadOnly);
        }
        Ok(())
    }
    /// The caller supplies the existing shared shaper and original TaskKey.
    /// Flush consumes a 512-byte operation charge; failure consumes full charge.
    pub fn execute<const N: usize, const R: usize>(
        &mut self,
        r: &Registry<N, R>,
        shaper: &mut IoShaper,
        context: RequestContext,
        op: Operation,
        sector: u64,
        data: &mut [u8; 512],
    ) -> Transfer {
        if let Err(e) = self.validate(r, op, sector) {
            return Transfer::Denied(e);
        }
        if self.cost.requests == u64::MAX || self.cost.authorized.checked_add(512).is_none() {
            return Transfer::Denied(Error::Capacity);
        }
        let permit = match shaper.admit(context.owner, 512, context.now) {
            IoAdmission::Permit(p) => p,
            IoAdmission::Wait { until } => return Transfer::Wait { until },
            IoAdmission::Denied(_) => return Transfer::Denied(Error::Quota),
        };
        self.cost.requests += 1;
        self.cost.authorized += 512;
        let mut staged = *data;
        let result = self.backend.transfer(op, sector, &mut staged);
        let expected = if op == Operation::Flush { 0 } else { 512 };
        let completed = if result == Ok(expected) {
            expected as u64
        } else {
            0
        };
        shaper
            .complete(permit, completed)
            .expect("exclusive supplied shaper");
        if result == Ok(expected) {
            if op == Operation::Read {
                *data = staged;
            }
            self.cost.completed += completed;
            if op == Operation::Flush {
                self.cost.flushes += 1;
            }
            Transfer::Complete {
                bytes: expected,
                charged: 512,
            }
        } else {
            self.cost.failures += 1;
            Transfer::Failed {
                error: result.err().unwrap_or(Error::Protocol),
                charged: 512,
            }
        }
    }
}
pub struct BlockSession<'a, D: BlockBackend, const N: usize = 32, const R: usize = 64> {
    pub block: &'a mut ManagedBlock<D>,
    pub registry: &'a Registry<N, R>,
    pub shaper: &'a mut IoShaper,
    pub owner: TaskKey,
    pub now: u64,
}
impl<D: BlockBackend, const N: usize, const R: usize> BlockSession<'_, D, N, R> {
    fn call(
        &mut self,
        op: Operation,
        sector: u64,
        data: &mut [u8; 512],
    ) -> Result<(), BackendError> {
        match self.block.execute(
            self.registry,
            self.shaper,
            RequestContext {
                owner: self.owner,
                now: self.now,
            },
            op,
            sector,
            data,
        ) {
            Transfer::Complete { .. } => Ok(()),
            Transfer::Wait { .. } => Err(BackendError::Capacity),
            Transfer::Denied(e) | Transfer::Failed { error: e, .. } => Err(match e {
                Error::Stale => BackendError::Stale,
                Error::Capacity | Error::Quota => BackendError::Capacity,
                _ => BackendError::Io,
            }),
        }
    }
}
impl<D: BlockBackend, const N: usize, const R: usize> SectorDevice for BlockSession<'_, D, N, R> {
    fn sectors(&self) -> u64 {
        self.block.sectors()
    }
    fn read_sector(&mut self, sector: u64, data: &mut [u8; 512]) -> Result<(), BackendError> {
        self.call(Operation::Read, sector, data)
    }
    fn write_sector(&mut self, sector: u64, data: &[u8; 512]) -> Result<(), BackendError> {
        let mut copy = *data;
        self.call(Operation::Write, sector, &mut copy)
    }
    fn flush(&mut self) -> Result<(), BackendError> {
        self.call(Operation::Flush, 0, &mut [0; 512])
    }
}
