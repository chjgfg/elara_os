//! Exec stages before its point of no return. Waiting for another CPU never
//! holds the Runtime lock: dispatch commits after every old context detaches.
use super::{threads::UserThread, Boot, DeviceIo, Errno, Error, Pid, ProcessState, Runtime, Tid};
use crate::memory::{Backend, SpaceId, VmError};
use crate::task_runtime::policy::{StopReason, TaskKey, TASKS};
use core::matches;

const EXEC_ID_TARGET_OWNER: u32 = 0xffff_0010;
const EXEC_ID_PROCESS_TASK: u32 = 0xffff_0011;
const EXEC_ID_STAGED_OWNER: u32 = 0xffff_0012;
const EXEC_ID_STAGED_TASK: u32 = 0xffff_0013;
const EXEC_ID_CALLER: u32 = 0xffff_0014;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecOutcome {
    Replaced(Boot),
    Pending,
}

#[derive(Clone, Copy)]
pub(super) struct PendingExec {
    pub pid: Pid,
    pub staged: Boot,
    pub(super) target_task: TaskKey,
    pub(super) target_space: SpaceId,
    pub(super) caller: TaskKey,
    pub(super) tid: Tid,
    image: [u8; 32],
}

impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    Runtime<B, F, V, M, C>
{
    fn record_exec_identity_row(&self, phase: u64, id: u32, task: Option<TaskKey>, space: SpaceId) {
        let mut event = crate::diagnostics::Event::new(
            crate::diagnostics::Kind::Task,
            id,
            self.current_cpu() as u16,
        );
        event.severity = crate::diagnostics::Severity::Info;
        event.module = 1;
        event.values = [
            phase,
            space.namespace(),
            space.slot() as u64,
            space.generation(),
        ];
        if let Some(task) = task {
            event.identity = crate::diagnostics::Identity {
                namespace: task.namespace(),
                slot: task.slot() as u32,
                generation: task.generation(),
                pid: 0,
                tid: 0,
            };
            event.clock = crate::diagnostics::Stamp {
                domain: task.namespace(),
                ticks: self.now(),
                flags: crate::diagnostics::STAMP_VALID | crate::diagnostics::STAMP_COMPARABLE,
            };
        } else {
            event.flags |= crate::diagnostics::INCOMPLETE;
        }
        let _ = crate::diagnostics::EVENTS.emit(event);
    }

    fn record_exec_identity_snapshot(
        &self,
        phase: u64,
        process_task: TaskKey,
        caller: TaskKey,
        target_space: SpaceId,
        process_space: SpaceId,
        staged: Boot,
    ) {
        self.record_exec_identity_row(
            phase,
            EXEC_ID_TARGET_OWNER,
            self.memory.owner(target_space).ok(),
            target_space,
        );
        self.record_exec_identity_row(
            phase,
            EXEC_ID_PROCESS_TASK,
            Some(process_task),
            process_space,
        );
        self.record_exec_identity_row(
            phase,
            EXEC_ID_STAGED_OWNER,
            self.memory.owner(staged.space).ok(),
            staged.space,
        );
        self.record_exec_identity_row(phase, EXEC_ID_STAGED_TASK, Some(staged.task), staged.space);
        self.record_exec_identity_row(phase, EXEC_ID_CALLER, Some(caller), process_space);
    }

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
        let target_space = p.space;
        let process_task = p.task;
        self.record_exec_identity_snapshot(
            0,
            process_task,
            caller.task,
            target_space,
            p.space,
            staged,
        );
        let preflight = self.memory.check_image_replacement(target_space, &proof);
        // No user can observe or run the temporary process while this lock is
        // held. Retire its service/I/O identity now; the transaction owns RAM.
        self.io.retire(staged.task).expect("staged bandwidth");
        let image = self.process(staged.pid).expect("staged image").image;
        self.processes[staged.task.slot()] = None;
        self.threads[staged.task.slot()] = None;
        super::program::forget_services(io, staged.pid);
        if let Err(e) = preflight {
            self.discard_exec_image(staged).expect("preflight rollback");
            return Err(super::program::as_errno(Error::Memory(e)));
        }
        let transaction = PendingExec {
            pid,
            staged,
            target_task: process_task,
            target_space,
            caller: caller.task,
            tid: caller.tid,
            image,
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

    pub(super) fn exchange_exec_image(
        &mut self,
        transaction: PendingExec,
    ) -> Result<Boot, VmError> {
        let PendingExec {
            pid,
            staged,
            target_task,
            target_space,
            caller,
            tid,
            image,
        } = transaction;
        let Some(p) = self.processes.get(target_task.slot()).copied().flatten() else {
            return Err(VmError::Invalid);
        };
        self.record_exec_identity_snapshot(1, p.task, caller, target_space, p.space, staged);
        if p.pid != pid
            || p.task != target_task
            || target_task.slot() != p.task.slot()
            || p.space != target_space
            || self.memory.owner(target_space) != Ok(target_task)
            || !self
                .threads
                .get(caller.slot())
                .copied()
                .flatten()
                .is_some_and(|t| {
                    t.task == caller
                        && t.pid == pid
                        && t.tid == tid
                        && matches!(
                            (p.state, t.state),
                            (ProcessState::Live, ProcessState::Live)
                                | (ProcessState::Executing, ProcessState::Executing)
                        )
                })
            || self.memory.owner(staged.space) != Ok(staged.task)
        {
            return Err(VmError::Invalid);
        }
        let proof = self
            .scheduler
            .stopped(staged.task)
            .map_err(|_| VmError::Invalid)?;
        if proof.key() != staged.task {
            return Err(VmError::Invalid);
        }
        let loader = self.loaders[staged.task.slot()];
        let space = self.memory.replace_image(target_space, &proof)?;
        self.memory.destroy(proof).expect("inactive old image");
        self.scheduler.reap(staged.task).expect("staging task");
        // The original budget owner may already be stopped. Never revive that
        // key: an existing StoppedTask must not become a proof for a live task.
        for at in 0..TASKS {
            if let Some(t) = self.threads[at].filter(|t| t.pid == pid && t.task != caller) {
                let owner = crate::diagnostics::Identity {
                    namespace: t.task.namespace(),
                    slot: t.task.slot() as u32,
                    generation: t.task.generation(),
                    pid: pid.raw(),
                    tid: t.tid.raw(),
                };
                let _ = crate::diagnostics::TRACE.revoke(owner);
                let _ = crate::diagnostics::PROFILE.revoke(owner);
                if t.task != p.task {
                    self.scheduler.reap(t.task).expect("detached exec sibling");
                }
                self.threads[at] = None;
            }
        }
        let row = self.processes[p.task.slot()].as_mut().expect("exec owner");
        row.space = space;
        row.image = image;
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
            self.retire_handle(h);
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
        self.diagnostic_record(pid, crate::diagnostics::Kind::Task, 6, [0; 4]);
        Ok(boot)
    }

    pub(super) fn complete_execs(&mut self) -> Result<(), Error> {
        for at in 0..TASKS {
            let Some(transaction) = self.execs[at] else {
                continue;
            };
            if transaction.target_task.slot() != at {
                return Err(Error::Scheduler);
            }
            // This gate protects register/stack contexts as well as page tables.
            // Backend inactivity alone does not prove scheduler detachment.
            // Read the scheduler's raw current key first. current_on() maps
            // through the user-thread table and can turn a missing or
            // replaced row into None, which must not count as detached.
            let mut malformed_mapping = false;
            let mut target_pid_current = false;
            for cpu in 0..16 {
                let Some(key) = self.scheduler.current_on(cpu) else {
                    continue;
                };
                let thread = self
                    .threads
                    .get(key.slot())
                    .copied()
                    .flatten()
                    .filter(|t| t.task == key);
                let Some(thread) = thread else {
                    malformed_mapping = true;
                    continue;
                };
                if thread.pid == transaction.pid {
                    target_pid_current = true;
                }
            }
            if malformed_mapping {
                return Err(Error::Scheduler);
            }
            if target_pid_current {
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
                Err(e) => {
                    let owner = self.process(transaction.pid).map(|process| process.task);
                    if let Ok(owner) = owner {
                        self.record_dispatch_failure(
                            owner,
                            6,
                            super::process::vm_error_code(e),
                            self.current_cpu(),
                        );
                    }
                    return Err(e.into());
                }
            }
        }
        Ok(())
    }
}
