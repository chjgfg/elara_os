//! Published I/O is never retried. Devices own bounce buffers until completion.
use super::{
    blocking::Pending, Call, DeviceIo, Errno, IoResult, Pid, ProcessState, Runtime, SysResult,
};
use crate::diagnostics::{Stamp, STAMP_COMPARABLE, STAMP_VALID};
use crate::memory::{Access, Backend, SpaceId, PAGE_SIZE};
use crate::task_runtime::policy::{IoAdmission, IoPermit, TaskKey};
use core::{
    matches,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT_SOURCE: AtomicU64 = AtomicU64::new(1);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoTicket {
    source: u64,
    sequence: u64,
}
/// Each hardware endpoint owns its source; tokens cannot alias another endpoint.
pub struct IoSource {
    source: u64,
    sequence: u64,
}
impl Default for IoSource {
    fn default() -> Self {
        Self::new()
    }
}
impl IoSource {
    pub fn new() -> Self {
        Self {
            source: NEXT_SOURCE
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1))
                .expect("I/O namespace exhausted"),
            sequence: 0,
        }
    }
    pub fn issue(&mut self) -> Result<IoTicket, Errno> {
        self.sequence = self.sequence.checked_add(1).ok_or(Errno::Busy)?;
        Ok(IoTicket {
            source: self.source,
            sequence: self.sequence,
        })
    }
    pub fn owns(&self, ticket: IoTicket) -> bool {
        ticket.source == self.source && ticket.sequence != 0 && ticket.sequence <= self.sequence
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoPoll {
    Pending,
    Complete(IoResult),
}
/// A cancel request is not a DMA stop acknowledgement. Poll until Complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoCancel {
    Draining,
    Complete,
}
/// Read-only state of published device requests, including cancelled DMA drains.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticDeviceHealth {
    Idle,
    Pending { requests: u64, oldest: Stamp },
}
pub(super) enum AsyncTransfer {
    Legacy,
    Handled(SysResult),
}
pub(super) struct Deferred {
    task: TaskKey,
    pid: Pid,
    space: SpaceId,
    handle: u64,
    address: u64,
    count: usize,
    input: bool,
    ticket: IoTicket,
    permit: Option<IoPermit>,
    cancelled: bool,
    diagnostic_started: u64,
}
impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    Runtime<B, F, V, M, C>
{
    /// The scheduler clock remains available while all tasks are blocked or draining.
    /// With no retained scheduler key there is no proven clock domain.
    pub fn diagnostic_clock(&self) -> Stamp {
        let task = self
            .threads
            .iter()
            .flatten()
            .map(|thread| thread.task)
            .next()
            .or_else(|| {
                self.deferred
                    .iter()
                    .flatten()
                    .map(|request| request.task)
                    .next()
            })
            .or_else(|| {
                self.processes
                    .iter()
                    .flatten()
                    .map(|process| process.task)
                    .next()
            });
        match task {
            Some(task) => Stamp {
                domain: task.namespace(),
                ticks: self.scheduler.now(),
                flags: STAMP_VALID | STAMP_COMPARABLE,
            },
            None => Stamp::UNKNOWN,
        }
    }
    /// Ages start at publication and are never reset by polling, cancellation,
    /// logging progress or the completion of another request.
    pub fn diagnostic_device_health(&self) -> DiagnosticDeviceHealth {
        match self
            .deferred
            .iter()
            .flatten()
            .min_by_key(|request| request.diagnostic_started)
        {
            Some(request) => DiagnosticDeviceHealth::Pending {
                requests: self.deferred.iter().flatten().count() as u64,
                oldest: Stamp {
                    domain: request.task.namespace(),
                    ticks: request.diagnostic_started,
                    flags: STAMP_VALID | STAMP_COMPARABLE,
                },
            },
            None => DiagnosticDeviceHealth::Idle,
        }
    }
    pub(super) fn diagnostic_deferred(&self, pid: Pid, all: bool) -> u64 {
        self.deferred
            .iter()
            .flatten()
            .filter(|q| all || q.pid == pid)
            .count() as u64
    }
    pub(super) fn start_device_io(
        &mut self,
        pid: Pid,
        call: Call,
        io: &mut impl DeviceIo,
    ) -> AsyncTransfer {
        let handled = |e| AsyncTransfer::Handled(SysResult::Error(e));
        let Ok(p) = self.process(pid) else {
            return handled(Errno::BadHandle);
        };
        let [handle, address, bytes] = call.args;
        let Some(h) = p.handles.iter().flatten().find(|h| h.token == handle) else {
            return handled(Errno::BadHandle);
        };
        let input = call.number == 0;
        if h.kind != super::ipc::Kind::External || !io.supports_async(h.object, input) {
            return AsyncTransfer::Legacy;
        }
        if if input { !h.read } else { !h.write } {
            return handled(Errno::Permission);
        }
        if input {
            if let Err(e) = self.terminal_read(pid, h.object) {
                return handled(e);
            }
        }
        if bytes > 256 {
            return handled(Errno::Invalid);
        }
        if address < super::USER_BASE
            || address
                .checked_add(bytes)
                .is_none_or(|e| e > super::USER_END)
        {
            return handled(Errno::Fault);
        }
        let count = bytes as usize;
        let access = if input { Access::Write } else { Access::Read };
        if self
            .memory
            .check_access(p.space, address, count, access)
            .is_err()
        {
            return handled(Errno::Fault);
        }
        if count == 0 {
            return AsyncTransfer::Handled(SysResult::Return(0));
        }
        let Ok(t) = self.execution(pid) else {
            return handled(Errno::Invalid);
        };
        if self.deferred[t.task.slot()].is_some() {
            return handled(Errno::Busy);
        }
        let mut buffer = [0u8; 256];
        // Pin for the bounded copy only. The device must copy write data into its
        // own kernel/DMA storage before returning; it never receives a user pointer.
        let first = address & !(PAGE_SIZE - 1);
        let last = (address + bytes - 1) & !(PAGE_SIZE - 1);
        if self.memory.pin_access(p.space, first, access).is_err() {
            return handled(Errno::Fault);
        }
        if last != first && self.memory.pin_access(p.space, last, access).is_err() {
            self.memory.unpin(p.space, first).expect("owned pin");
            return handled(Errno::Fault);
        }
        let copied = input
            || self
                .memory
                .read(p.space, address, &mut buffer[..count])
                .is_ok();
        self.memory.unpin(p.space, first).expect("owned pin");
        if last != first {
            self.memory.unpin(p.space, last).expect("owned pin")
        }
        if !copied {
            return handled(Errno::Fault);
        }
        let reservation = io.reservation(h.object, input, count);
        if reservation < bytes {
            return handled(Errno::Invalid);
        }
        let permit = match self.io.admit(p.task, reservation, self.now()) {
            IoAdmission::Permit(p) => p,
            IoAdmission::Wait { .. } => return handled(Errno::Again),
            IoAdmission::Denied(_) => return handled(Errno::Invalid),
        };
        let ticket = match io.start_async(h.object, input, &buffer[..count]) {
            Ok(ticket) => ticket,
            Err(e) => {
                self.io.complete(permit, 0).expect("owned permit");
                return handled(e);
            }
        };
        self.deferred[t.task.slot()] = Some(Deferred {
            task: t.task,
            pid,
            space: p.space,
            handle,
            address,
            count,
            input,
            ticket,
            permit: Some(permit),
            cancelled: false,
            diagnostic_started: self.now(),
        });
        let _ = crate::diagnostics::METRICS.observe_domain(
            crate::diagnostics::Metric::IoQueue,
            t.task.namespace(),
            if t.state == ProcessState::Blocked {
                self.now().saturating_sub(t.diagnostic_wait)
            } else {
                0
            },
        );
        // A retry after bandwidth/device backpressure is already asleep.
        // Do not attempt a second scheduler.sleep on the same task.
        let result = if t.state == ProcessState::Blocked {
            let mut t = t;
            t.pending = Some(Pending::Device);
            self.update_thread(t);
            SysResult::Switch
        } else {
            self.block(pid, Pending::Device)
        };
        if !matches!(result, SysResult::Switch) {
            self.cancel_device_task(t.task);
        }
        AsyncTransfer::Handled(result)
    }
    pub(super) fn cancel_device_task(&mut self, task: TaskKey) {
        if let Some(d) = self.deferred[task.slot()]
            .as_mut()
            .filter(|d| d.task == task)
        {
            d.cancelled = true;
            if let Some(permit) = d.permit.take() {
                self.io.complete(permit, 0).expect("live I/O owner");
            }
        }
    }
    pub(super) fn cancel_device_process(&mut self, pid: Pid) {
        for at in 0..self.deferred.len() {
            if let Some(task) = self.deferred[at]
                .as_ref()
                .filter(|d| d.pid == pid)
                .map(|d| d.task)
            {
                self.cancel_device_task(task);
            }
        }
    }
    /// Called on a device IRQ before dispatch, and while draining cancelled I/O.
    /// Hardware poll must only consume IRQ-published completions, not resubmit.
    pub fn complete_device_io(&mut self, io: &mut impl DeviceIo) -> Result<(), Errno> {
        for at in 0..self.deferred.len() {
            let Some(mut d) = self.deferred[at].take() else {
                continue;
            };
            let thread = self.threads[at].filter(|t| t.task == d.task && t.pid == d.pid);
            let owner = self.process(d.pid).ok().filter(|p| p.space == d.space);
            let waiting = thread.is_some_and(|t| {
                t.state == ProcessState::Blocked && matches!(t.pending, Some(Pending::Device))
            });
            let authorized = owner.is_some_and(|p| {
                p.handles
                    .iter()
                    .flatten()
                    .any(|h| h.token == d.handle && if d.input { h.read } else { h.write })
            });
            let deliver = waiting && authorized && !d.cancelled;
            if !deliver {
                d.cancelled = true;
                if let Some(permit) = d.permit.take() {
                    self.io.complete(permit, 0).expect("live I/O owner");
                }
            }
            let mut buffer = [0u8; 256];
            let progress = if d.cancelled && io.cancel_async(d.ticket) == IoCancel::Complete {
                IoPoll::Complete(IoResult::Failed {
                    completed: 0,
                    error: Errno::Interrupted,
                })
            } else {
                io.poll_async(d.ticket, &mut buffer[..d.count])
            };
            let result = match progress {
                IoPoll::Pending => {
                    self.deferred[at] = Some(d);
                    continue;
                }
                IoPoll::Complete(IoResult::Complete(n)) => Ok(n),
                IoPoll::Complete(IoResult::Failed { completed, error }) => Err((completed, error)),
            };
            let done = match result {
                Ok(n) | Err((n, _)) => n,
            };
            let _ = crate::diagnostics::METRICS.observe_domain(
                crate::diagnostics::Metric::IoComplete,
                d.task.namespace(),
                self.now().saturating_sub(d.diagnostic_started),
            );
            self.diagnostic_record(
                d.pid,
                crate::diagnostics::Kind::Device,
                101,
                [
                    done as u64,
                    u64::from(d.cancelled),
                    self.now().saturating_sub(d.diagnostic_started),
                    0,
                ],
            );
            if done > d.count {
                if let Some(permit) = d.permit.take() {
                    self.io.complete(permit, 0).expect("owned permit");
                }
                if waiting {
                    self.wake_device(at, Err(Errno::Io))?;
                }
                continue;
            }
            if let Some(permit) = d.permit.take() {
                self.io.complete(permit, done as u64).expect("owned permit");
            }
            if waiting && !deliver {
                self.wake_device(at, Err(Errno::BadHandle))?;
                continue;
            }
            if !deliver {
                continue;
            }
            let mut returned = match result {
                Ok(n) => Ok(n as i64),
                Err((0, e)) => Err(e),
                Err((n, _)) => Ok(n as i64),
            };
            if d.input && done != 0 {
                let first = d.address & !(PAGE_SIZE - 1);
                let last = (d.address + done as u64 - 1) & !(PAGE_SIZE - 1);
                if self
                    .memory
                    .check_access(d.space, d.address, done, Access::Write)
                    .is_err()
                    || self
                        .memory
                        .pin_access(d.space, first, Access::Write)
                        .is_err()
                {
                    returned = Err(Errno::Fault);
                } else {
                    let second = first != last;
                    let pin_last =
                        !second || self.memory.pin_access(d.space, last, Access::Write).is_ok();
                    if !pin_last
                        || self
                            .memory
                            .write(d.space, d.address, &buffer[..done])
                            .is_err()
                    {
                        returned = Err(Errno::Fault)
                    }
                    self.memory.unpin(d.space, first).expect("owned pin");
                    if second && pin_last {
                        self.memory.unpin(d.space, last).expect("owned pin");
                    }
                }
            }
            self.wake_device(at, returned)?;
        }
        Ok(())
    }
    fn wake_device(&mut self, at: usize, result: Result<i64, Errno>) -> Result<(), Errno> {
        let mut t = self.threads[at].ok_or(Errno::Invalid)?;
        if !t.suspended {
            self.scheduler.wake(t.task).map_err(|_| Errno::Invalid)?;
        }
        t.state = ProcessState::Live;
        let _ = crate::diagnostics::METRICS.observe_domain(
            crate::diagnostics::Metric::Wait,
            t.task.namespace(),
            self.now().saturating_sub(t.diagnostic_wait),
        );
        t.pending = None;
        t.resume = Some(result.unwrap_or_else(|e| -(e as i64)));
        self.update_thread(t);
        Ok(())
    }
    pub fn pending_device_io(&self) -> usize {
        self.deferred.iter().flatten().count()
    }
}
