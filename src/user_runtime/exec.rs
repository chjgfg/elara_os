//! Exec stages before its point of no return. Waiting for another CPU never
//! holds the Runtime lock: dispatch commits after every old context detaches.
use super::{threads::UserThread, Boot, DeviceIo, Errno, Error, Pid, ProcessState, Runtime, Tid};
use crate::memory::{Backend, VmError};
use crate::task_runtime::policy::{StopReason, TaskKey, TASKS};
use core::matches;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecOutcome {
    Replaced(Boot),
    Pending,
}

#[derive(Clone, Copy)]
pub(super) struct PendingExec {
    pub pid: Pid,
    pub staged: Boot,
    caller: TaskKey,
    tid: Tid,
}

impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    Runtime<B, F, V, M, C>
{
    /// Failure before freezing the group leaves every old thread runnable.
    /// Pending success has crossed that boundary: only the new image may run.
    pub fn exec_path(
        &mut self,
        pid: Pid,
        path: &str,
        args: &[&[u8]],
        env: &[&[u8]],
        io: &mut impl DeviceIo,
    ) -> Result<ExecOutcome, Errno> {
        let p = self.process(pid).map_err(super::program::as_errno)?;
        let caller = self.execution(pid).map_err(super::program::as_errno)?;
        if self.current() != Some(pid)
            || caller.state != ProcessState::Live
            || matches!(
                p.state,
                ProcessState::Zombie { .. } | ProcessState::Executing
            )
        {
            return Err(Errno::Permission);
        }
        let staged = self.spawn_path(pid, path, args, env, &[], io)?;
        self.scheduler
            .stop(staged.task, StopReason::Cancelled)
            .expect("staged task");
        let proof = self.scheduler.stopped(staged.task).expect("never selected");
        let preflight = self.memory.check_image_replacement(p.space, &proof);
        // No user can observe or run the temporary process while this lock is
        // held. Retire its service/I/O identity now; the transaction owns RAM.
        self.io.retire(staged.task).expect("staged bandwidth");
        self.processes[staged.task.slot()] = None;
        self.threads[staged.task.slot()] = None;
        io.files().expect("bound file service").forget(staged.pid);
        if let Err(e) = preflight {
            self.discard_exec_image(staged).expect("preflight rollback");
            return Err(super::program::as_errno(Error::Memory(e)));
        }
        let transaction = PendingExec {
            pid,
            staged,
            caller: caller.task,
            tid: caller.tid,
        };
        if self.thread_count(pid).map_err(super::program::as_errno)? == 1 {
            self.memory.activate(None).expect("kernel CR3");
            return match self.exchange_exec_image(transaction) {
                Ok(boot) => {
                    self.memory.activate(Some(boot.space)).expect("new image");
                    self.flush_io(io)?;
                    Ok(ExecOutcome::Replaced(boot))
                }
                Err(e) => {
                    self.discard_exec_image(staged).expect("exec rollback");
                    self.memory.activate(Some(p.space)).expect("old image");
                    Err(super::program::as_errno(Error::Memory(e)))
                }
            };
        }
        // Only infallible operations remain before publishing the transaction.
        // Keep the caller's TaskKey/Tid and its original budget-owner relation.
        self.scheduler
            .sleep(caller.task)
            .expect("running exec caller");
        for at in 0..TASKS {
            if let Some(t) = self.threads[at].filter(|t| t.pid == pid && t.task != caller.task) {
                self.scheduler
                    .stop(t.task, StopReason::Cancelled)
                    .expect("exec sibling");
                self.cancel_device_task(t.task);
                self.abandon_join(t);
                let mut row = t;
                row.state = ProcessState::Zombie {
                    exit: super::Exit::Code(-(Errno::Interrupted as i32)),
                    released: false,
                };
                row.pending = None;
                row.interrupted = None;
                row.resume = None;
                self.threads[at] = Some(row);
            }
        }
        let mut row = caller;
        row.state = ProcessState::Executing;
        row.pending = None;
        row.interrupted = None;
        row.resume = None;
        row.joiner = None;
        self.threads[caller.task.slot()] = Some(row);
        self.processes[p.task.slot()]
            .as_mut()
            .expect("exec process")
            .state = ProcessState::Executing;
        self.execs[p.task.slot()] = Some(transaction);
        Ok(ExecOutcome::Pending)
    }

    fn discard_exec_image(&mut self, staged: Boot) -> Result<(), Error> {
        let proof = self
            .scheduler
            .stopped(staged.task)
            .map_err(|_| Error::Scheduler)?;
        self.memory.destroy(proof)?;
        self.scheduler
            .reap(staged.task)
            .map_err(|_| Error::Scheduler)?;
        Ok(())
    }

    pub(super) fn abort_exec(&mut self, pid: Pid) -> Result<(), Error> {
        let owner = self.process(pid)?.task;
        if let Some(transaction) = self.execs[owner.slot()] {
            self.discard_exec_image(transaction.staged)?;
            self.execs[owner.slot()] = None;
        }
        Ok(())
    }

    fn exchange_exec_image(&mut self, transaction: PendingExec) -> Result<Boot, VmError> {
        let PendingExec {
            pid,
            staged,
            caller,
            tid,
        } = transaction;
        let loader = self.loaders[staged.task.slot()];
        let p = self.process(pid).expect("exec process");
        let proof = self
            .scheduler
            .stopped(staged.task)
            .expect("private staging");
        let space = self.memory.replace_image(p.space, &proof)?;
        self.memory.destroy(proof).expect("inactive old image");
        self.scheduler.reap(staged.task).expect("staging task");
        // The original budget owner may already be stopped. Never revive that
        // key: an existing StoppedTask must not become a proof for a live task.
        for at in 0..TASKS {
            if let Some(t) = self.threads[at].filter(|t| t.pid == pid && t.task != caller) {
                if t.task != p.task {
                    self.scheduler.reap(t.task).expect("detached exec sibling");
                }
                self.threads[at] = None;
            }
        }
        let row = self.processes[p.task.slot()].as_mut().expect("exec owner");
        row.space = space;
        row.entry = staged.entry;
        row.stack = staged.stack;
        row.tls = staged.tls;
        self.loaders[p.task.slot()] = loader;
        self.dsos[p.task.slot()] = None;
        self.signals[p.task.slot()] = self.signals[p.task.slot()].executed();
        row.state = ProcessState::Live;
        row.heap_base = if staged.tls == 0 {
            super::IMAGE_END
        } else {
            super::linker::TLS_POINTER + crate::memory::PAGE_SIZE
        };
        let mut closing = [None; 8];
        for (i, h) in row.handles.iter_mut().enumerate() {
            if h.is_some_and(|h| h.cloexec) {
                closing[i] = h.take();
            }
        }
        for h in closing.into_iter().flatten().filter(|h| h.owned) {
            self.retire_handle(h.object);
        }
        let boot = Boot {
            pid,
            task: caller,
            space,
            entry: staged.entry,
            stack: staged.stack,
            resume: None,
            tls: staged.tls,
            argument: 0,
        };
        self.threads[caller.slot()] = Some(UserThread::new(boot, tid));
        Ok(boot)
    }

    pub(super) fn complete_execs(&mut self) -> Result<(), Error> {
        for at in 0..TASKS {
            let Some(transaction) = self.execs[at] else {
                continue;
            };
            // This gate protects register/stack contexts as well as page tables.
            // Backend inactivity alone does not prove scheduler detachment.
            if (0..16).any(|cpu| self.current_on(cpu) == Some(transaction.pid)) {
                continue;
            }
            match self.exchange_exec_image(transaction) {
                Ok(_) => {
                    self.execs[at] = None;
                    self.scheduler
                        .wake(transaction.caller)
                        .map_err(|_| Error::Scheduler)?;
                }
                Err(VmError::Active | VmError::Pinned | VmError::Busy) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}
