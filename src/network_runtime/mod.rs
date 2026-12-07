//! Trusted interface-worker I/O attribution. Not a userspace socket ABI.
use crate::{
    memory::Backend,
    network::{
        Budget, Error, InterfaceId, Network, Receive, RecordedTransmit, TransmitStatus,
        TransmitTracking,
    },
    user_runtime::{IoOwner, Runtime, ServiceIo, ServiceIoError},
};
use core::matches;
mod selection;

#[derive(Debug, PartialEq, Eq)]
pub enum Transmit<E> {
    Accepted {
        tracking: TransmitTracking,
        charged: u64,
    },
    Backpressured {
        charged: u64,
    },
    Rejected {
        error: E,
        charged: u64,
    },
    Wait {
        until: u64,
    },
    Denied(ServiceIoError),
}
#[derive(Debug, PartialEq, Eq)]
pub enum Ingest {
    Processed {
        result: Result<Receive, Error>,
        charged: u64,
    },
    Wait {
        until: u64,
    },
    Denied(ServiceIoError),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    Owner(ServiceIoError),
    Network(Error),
    DnsBinding(crate::user_runtime::Errno),
}
enum Charge {
    NotAttempted,
    Charged(u64),
    Wait(u64),
    Denied(ServiceIoError),
}
/// One synchronous service session uses the actual Runtime and Network supplied
/// by the kernel. All traffic on this interface is attributed to this worker;
/// per-socket/process attribution and userspace rights are a separate layer.
pub struct Session<'a, B: Backend, const F: usize, const V: usize, const M: usize, const C: usize> {
    runtime: &'a mut Runtime<B, F, V, M, C>,
    network: &'a mut Network,
    owner: IoOwner,
    interface: InterfaceId,
}
impl<'a, B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    Session<'a, B, F, V, M, C>
{
    pub fn open(
        runtime: &'a mut Runtime<B, F, V, M, C>,
        network: &'a mut Network,
        owner: IoOwner,
        interface: InterfaceId,
    ) -> Result<Self, OpenError> {
        runtime.validate_io_owner(owner).map_err(OpenError::Owner)?;
        network.config(interface).map_err(OpenError::Network)?;
        Ok(Self {
            runtime,
            network,
            owner,
            interface,
        })
    }
    /// Budget/time/history checks happen before the shared IoShaper admission.
    /// A backend attempt, including backpressure/rejection, costs the full frame.
    /// Wait/Denied never invokes the backend, commits TX or creates history.
    pub fn transmit<E>(
        &mut self,
        budget: &mut Budget,
        now_ms: u64,
        submit: impl FnOnce(&[u8]) -> TransmitStatus<E>,
    ) -> Result<Transmit<E>, Error> {
        let mut charge = Charge::NotAttempted;
        let runtime = &mut *self.runtime;
        let owner = self.owner;
        let result =
            self.network
                .transmit_recorded_with(self.interface, budget, now_ms, |bytes| {
                    match runtime.service_io(owner, bytes.len() as u64, || {
                        let result = submit(bytes);
                        let completed = if matches!(result, TransmitStatus::Accepted) {
                            bytes.len() as u64
                        } else {
                            0
                        };
                        (result, completed)
                    }) {
                        ServiceIo::Complete { value, charged, .. } => {
                            charge = Charge::Charged(charged);
                            value
                        }
                        ServiceIo::Wait { until } => {
                            charge = Charge::Wait(until);
                            TransmitStatus::Backpressured
                        }
                        ServiceIo::Denied(error) => {
                            charge = Charge::Denied(error);
                            TransmitStatus::Backpressured
                        }
                    }
                })?;
        Ok(match (result, charge) {
            (RecordedTransmit::Accepted(tracking), Charge::Charged(charged)) => {
                Transmit::Accepted { tracking, charged }
            }
            (RecordedTransmit::Backpressured, Charge::Charged(charged)) => {
                Transmit::Backpressured { charged }
            }
            (RecordedTransmit::Rejected(error), Charge::Charged(charged)) => {
                Transmit::Rejected { error, charged }
            }
            (RecordedTransmit::Backpressured, Charge::Wait(until)) => Transmit::Wait { until },
            (RecordedTransmit::Backpressured, Charge::Denied(error)) => Transmit::Denied(error),
            _ => unreachable!("recorded backend and admission share one callback"),
        })
    }
    /// Processed transfers ingress ownership even if parsing/filtering rejects.
    /// Wait/Denied retain the caller's frame. Empty malformed input costs one
    /// service byte; actual received/completed bytes remain zero.
    pub fn ingest(
        &mut self,
        bytes: &[u8],
        budget: &mut Budget,
        now_ms: u64,
    ) -> Result<Ingest, Error> {
        self.ingest_attributed(self.owner, bytes, budget, now_ms)
    }
    pub(crate) fn ingest_attributed(
        &mut self,
        owner: IoOwner,
        bytes: &[u8],
        budget: &mut Budget,
        now_ms: u64,
    ) -> Result<Ingest, Error> {
        self.ingest_attributed_observed(owner, bytes, budget, now_ms, |_, _| {})
    }
    /// Report the exact admitted owner only after a real Complete result.
    /// Wait, Denied and network preflight failures never publish a witness.
    pub(crate) fn ingest_attributed_observed(
        &mut self,
        owner: IoOwner,
        bytes: &[u8],
        budget: &mut Budget,
        now_ms: u64,
        on_charge: impl FnOnce(IoOwner, u64),
    ) -> Result<Ingest, Error> {
        self.network
            .preflight_ingest(self.interface, bytes.len(), now_ms, budget)?;
        let network = &mut *self.network;
        let interface = self.interface;
        Ok(
            match self
                .runtime
                .service_io(owner, bytes.len().max(1) as u64, || {
                    let result = network.ingest(interface, bytes, now_ms, budget);
                    (result, bytes.len() as u64)
                }) {
                ServiceIo::Complete { value, charged, .. } => {
                    on_charge(owner, charged);
                    Ingest::Processed {
                        result: value,
                        charged,
                    }
                }
                ServiceIo::Wait { until } => Ingest::Wait { until },
                ServiceIo::Denied(error) => Ingest::Denied(error),
            },
        )
    }
}

#[cfg(test)]
mod tests;

pub mod sockets;
