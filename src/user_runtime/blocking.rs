//! Interruptible short I/O and absolute sleeps. A wait never retains a user pin.
//! Interrupted requests live in the kernel and restart only after full revalidation.
use super::{Call, DeviceIo, Errno, Pid, ProcessState, Runtime, SysResult};
use crate::memory::Backend;
use core::matches;

#[derive(Clone, Copy)]
pub(super) enum Pending {
    Io(Call),
    Network(Call),
    Diagnostics(Call),
    Device,
    Sleep(u64),
    Child(Pid),
    ChildEvent(Pid, u64),
    Thread(super::Tid),
}

impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    Runtime<B, F, V, M, C>
{
    pub(super) fn block(&mut self, pid: Pid, pending: Pending) -> SysResult {
        let mut p = self.execution(pid).expect("blocking caller");
        if self.scheduler.sleep(p.task).is_err() {
            return SysResult::Error(Errno::Invalid);
        }
        p.state = ProcessState::Blocked;
        p.pending = Some(pending);
        p.diagnostic_wait = self.now();
        p.retry_at = self.scheduler.now().saturating_add(1);
        self.update_thread(p);
        SysResult::Switch
    }

    /// Only the process itself or its direct parent can interrupt its pending call.
    /// Already completed and partial operations are never put on the restart path.
    pub fn interrupt(&mut self, caller: Pid, target: Pid) -> Result<(), Errno> {
        let source = self.process(caller).map_err(|_| Errno::Permission)?;
        let process = self.process(target).map_err(|_| Errno::NotFound)?;
        let mut p = self.execution(target).map_err(|_| Errno::NotFound)?;
        if self.execution(caller).map_err(|_| Errno::Permission)?.state != ProcessState::Live
            || (target != caller && process.parent != Some(source.pid))
        {
            return Err(Errno::Permission);
        }
        let pending = match p.state {
            ProcessState::Blocked => p.pending.ok_or(Errno::Invalid)?,
            ProcessState::Waiting(child) => Pending::Child(child),
            ProcessState::Joining(tid) => Pending::Thread(tid),
            _ => return Err(Errno::Again),
        };
        self.scheduler.wake(p.task).map_err(|_| Errno::Invalid)?;
        let _ = crate::diagnostics::METRICS.observe_domain(
            crate::diagnostics::Metric::Wait,
            p.task.namespace(),
            self.now().saturating_sub(p.diagnostic_wait),
        );
        self.abandon_join(p);
        p.state = ProcessState::Live;
        p.pending = None;
        // A published device operation must never be replayed by restart.
        p.interrupted = if matches!(pending, Pending::Device) {
            self.cancel_device_task(p.task);
            None
        } else {
            Some(pending)
        };
        p.resume = Some(-(Errno::Interrupted as i64));
        self.update_thread(p);
        Ok(())
    }

    /// Called under the Runtime serialization lock before dispatch, including idle.
    /// At most one retry per tick; successful external progress is consumed once.
    pub fn poll_io(&mut self, io: &mut impl DeviceIo) -> Result<(), Errno> {
        self.flush_io(io)?;
        self.complete_device_io(io)?;
        let now = self.now();
        for at in 0..self.threads.len() {
            let Some(mut p) = self.threads[at] else {
                continue;
            };
            if p.suspended || p.state != ProcessState::Blocked || p.retry_at > now {
                continue;
            }
            let result = match p.pending.expect("blocked request") {
                Pending::Io(call) => match self.start_device_io(p.pid, call, io) {
                    super::async_io::AsyncTransfer::Legacy => {
                        super::syscall::transfer(self, p.pid, call, io)
                    }
                    super::async_io::AsyncTransfer::Handled(SysResult::Switch) => continue,
                    super::async_io::AsyncTransfer::Handled(result) => result,
                },
                Pending::Network(call) => super::sockets::retry(self, p.pid, call, io),
                Pending::Diagnostics(call) => super::diagnostics::retry(self, p.pid, call, io),
                Pending::Device => continue,
                Pending::Sleep(deadline) if now >= deadline => SysResult::Return(0),
                Pending::Sleep(_) => continue,
                Pending::Child(_) => unreachable!("child waits use the lifecycle gate"),
                Pending::ChildEvent(child, flags) => match self.child_event(p.pid, child, flags) {
                    Ok(Some(status)) => SysResult::Return(status),
                    Ok(None) => continue,
                    Err(e) => SysResult::Error(e),
                },
                Pending::Thread(_) => unreachable!("thread joins use the lifecycle gate"),
            };
            p.retry_at = now.saturating_add(1);
            if retryable(result) {
                self.update_thread(p);
                continue;
            }
            self.scheduler.wake(p.task).map_err(|_| Errno::Invalid)?;
            let _ = crate::diagnostics::METRICS.observe_domain(
                crate::diagnostics::Metric::Wait,
                p.task.namespace(),
                now.saturating_sub(p.diagnostic_wait),
            );
            p.state = ProcessState::Live;
            p.pending = None;
            p.resume = Some(result.abi());
            self.update_thread(p);
        }
        Ok(())
    }

    fn restart_pending(&mut self, pid: Pid, pending: Pending, io: &mut impl DeviceIo) -> SysResult {
        match pending {
            Pending::Io(call) => {
                if let super::async_io::AsyncTransfer::Handled(result) =
                    self.start_device_io(pid, call, io)
                {
                    return if retryable(result) {
                        self.block(pid, pending)
                    } else {
                        result
                    };
                }
                let result = super::syscall::transfer(self, pid, call, io);
                if retryable(result) {
                    self.block(pid, pending)
                } else {
                    result
                }
            }
            Pending::Network(call) => super::sockets::execute(self, pid, call, io),
            Pending::Diagnostics(call) => super::diagnostics::execute(self, pid, call, io),
            Pending::Device => SysResult::Error(Errno::Interrupted),
            Pending::Sleep(deadline) => {
                if self.now() >= deadline {
                    SysResult::Return(0)
                } else {
                    self.block(pid, pending)
                }
            }
            Pending::Child(child) => match self.wait(pid, child) {
                Ok(super::Wait::Pending) => SysResult::Switch,
                Ok(super::Wait::Exited(exit)) => SysResult::Return(exit.status()),
                Err(_) => SysResult::Error(Errno::NoChild),
            },
            Pending::ChildEvent(child, flags) => match self.child_event(pid, child, flags) {
                Ok(Some(status)) => SysResult::Return(status),
                Ok(None) => self.block(pid, pending),
                Err(e) => SysResult::Error(e),
            },
            Pending::Thread(tid) => match self.join_thread(pid, tid) {
                Ok(super::Wait::Pending) => SysResult::Switch,
                Ok(super::Wait::Exited(exit)) => SysResult::Return(exit.status()),
                Err(e) => SysResult::Error(e),
            },
        }
    }
}

fn retryable(result: SysResult) -> bool {
    matches!(
        result,
        SysResult::Error(Errno::Again)
            | SysResult::Partial {
                completed: 0,
                external: 0,
                error: Errno::Again
            }
    )
}

pub(super) fn execute<
    B: Backend,
    const F: usize,
    const V: usize,
    const M: usize,
    const C: usize,
>(
    r: &mut Runtime<B, F, V, M, C>,
    pid: Pid,
    call: Call,
    io: &mut impl DeviceIo,
) -> SysResult {
    let [a, b, c] = call.args;
    let p = r.process(pid).expect("current process");
    match call.number {
        22 | 23 => r.restart_pending(
            pid,
            Pending::Io(Call {
                number: call.number - 22,
                args: call.args,
            }),
            io,
        ),
        24 if b == 0 && c == 0 => match r
            .lookup(a)
            .map_err(|_| Errno::NotFound)
            .and_then(|target| r.interrupt(pid, target))
        {
            Ok(()) => SysResult::Return(0),
            Err(e) => SysResult::Error(e),
        },
        25 if call.args == [0; 3] => {
            let thread = r.execution(pid).expect("current thread");
            let pending = r.threads[thread.task.slot()]
                .as_mut()
                .expect("caller")
                .interrupted
                .take();
            match pending {
                Some(pending) => r.restart_pending(pid, pending, io),
                None => SysResult::Error(Errno::Invalid),
            }
        }
        26 if b == 0 && c == 0 => r.restart_pending(pid, Pending::Sleep(a), io),
        27 if b == 0 && c == 0 => match a {
            0 => SysResult::Return(p.heap_base.max(super::dload::DSO_END) as i64),
            1 => SysResult::Return(r.tls(pid).expect("current TLS") as i64),
            2 => SysResult::Return(3),
            3 => SysResult::Return(r.dsos[p.task.slot()].map_or(0, |d| d.id) as i64),
            _ => SysResult::Error(Errno::Invalid),
        },
        _ => SysResult::Error(Errno::Invalid),
    }
}
