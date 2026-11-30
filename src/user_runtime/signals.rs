//! Process-directed signals, process groups and a single explicitly bound terminal.
//! The platform owns saved machine contexts; users cannot forge sigreturn frames.
use super::{Call, Errno, Exit, Pid, ProcessState, Runtime, SysResult, Tid};
use crate::memory::{Access, Backend};
use core::matches;
const UNMASKABLE: u32 = (1 << 8) | (1 << 18);
#[derive(Clone, Copy)]
pub(super) struct Signals {
    actions: [(u64, u64); 31],
    pending: u32,
    mask: u32,
    active: Option<(Tid, u32)>,
    pub stopped: bool,
    stop_signal: u8,
    stop_reported: bool,
    continued: bool,
}
impl Signals {
    pub fn thread_exited(&mut self, tid: Tid) {
        if let Some((owner, mask)) = self.active {
            if owner == tid {
                self.active = None;
                self.mask = mask;
            }
        }
    }
    pub const EMPTY: Self = Self {
        actions: [(0, 0); 31],
        pending: 0,
        mask: 0,
        active: None,
        stopped: false,
        stop_signal: 0,
        stop_reported: false,
        continued: false,
    };
    pub fn forked(mut self) -> Self {
        self.pending = 0;
        self.active = None;
        self.stopped = false;
        self.continued = false;
        self
    }
    pub fn executed(self) -> Self {
        let mut out = Self::EMPTY;
        out.mask = self.mask;
        out.pending = self.pending;
        for (i, a) in self.actions.into_iter().enumerate() {
            if a.0 == 1 {
                out.actions[i] = a;
            }
        }
        out
    }
    pub fn active(&self) -> bool {
        self.active.is_some()
    }
}
#[derive(Clone, Copy)]
struct ForegroundReturn {
    caller: Pid,
    group: u64,
}
#[derive(Clone, Copy)]
pub(super) struct Terminal {
    owner: Pid,
    session: u64,
    group: u64,
    input: u64,
    returns: [Option<ForegroundReturn>; 16],
    depth: usize,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignalDelivery {
    pub number: u8,
    pub handler: u64,
    pub stack: u64,
}
impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    Runtime<B, F, V, M, C>
{
    pub(super) fn release_terminal(&mut self, pid: Pid) {
        if self.terminal.is_some_and(|t| t.owner == pid) {
            self.terminal = None;
        } else if let Some(t) = self.terminal.as_mut() {
            let mut retained = 0;
            for index in 0..t.depth {
                if t.returns[index].is_some_and(|ticket| ticket.caller != pid) {
                    t.returns[retained] = t.returns[index];
                    retained += 1;
                }
            }
            t.returns[retained..].fill(None);
            t.depth = retained;
        }
    }
    pub fn bind_terminal(&mut self, owner: Pid, input: u64) -> Result<(), Errno> {
        let p = self.process(owner).map_err(super::program::as_errno)?;
        if self.terminal.is_some() {
            return Err(Errno::Busy);
        }
        if !p
            .handles
            .iter()
            .flatten()
            .any(|h| h.object == input && h.read && h.kind == super::ipc::Kind::External)
        {
            return Err(Errno::BadHandle);
        }
        self.terminal = Some(Terminal {
            owner,
            session: p.session,
            group: p.group,
            input,
            returns: [None; 16],
            depth: 0,
        });
        Ok(())
    }
    pub fn terminal_input(&mut self, byte: u8) -> Result<bool, Errno> {
        let Some(t) = self.terminal else {
            return Ok(false);
        };
        let signal = match byte {
            3 => 2,
            26 => 20,
            _ => return Ok(false),
        };
        match self.signal(t.owner, t.group, signal, true) {
            Ok(()) | Err(Errno::NotFound) => Ok(true),
            Err(e) => Err(e),
        }
    }
    pub(super) fn terminal_read(&mut self, pid: Pid, object: u64) -> Result<(), Errno> {
        let p = self.process(pid).map_err(super::program::as_errno)?;
        if self
            .terminal
            .is_some_and(|t| t.input == object && t.session == p.session && t.group != p.group)
        {
            self.queue_signal(pid, 21)?;
            return Err(Errno::Interrupted);
        }
        Ok(())
    }
    pub fn sigaction(
        &mut self,
        pid: Pid,
        number: u64,
        handler: u64,
        restorer: u64,
    ) -> Result<u64, Errno> {
        if number == 0 || number > 31 || number == 9 || number == 19 {
            return Err(Errno::Invalid);
        }
        let p = self.process(pid).map_err(super::program::as_errno)?;
        if handler > 1 {
            for address in [handler, restorer] {
                self.memory
                    .check_access(p.space, address, 1, Access::Execute)
                    .map_err(|_| Errno::Permission)?;
            }
        } else if restorer != 0 {
            return Err(Errno::Invalid);
        }
        let old = self.signals[p.task.slot()].actions[number as usize - 1].0;
        self.signals[p.task.slot()].actions[number as usize - 1] = (handler, restorer);
        Ok(old)
    }
    pub fn signal(
        &mut self,
        caller: Pid,
        target: u64,
        number: u64,
        group: bool,
    ) -> Result<(), Errno> {
        if number > 31 {
            return Err(Errno::Invalid);
        }
        let source = self.process(caller).map_err(|_| Errno::Permission)?;
        let mut targets = [None; 16];
        let mut n = 0;
        for p in self.processes.iter().flatten() {
            if (if group {
                p.group == target
            } else {
                p.pid.raw() == target
            }) && !matches!(p.state, ProcessState::Zombie { .. })
            {
                if p.session != source.session {
                    return Err(Errno::Permission);
                }
                targets[n] = Some(p.pid);
                n += 1;
            }
        }
        if n == 0 {
            return Err(Errno::NotFound);
        }
        for pid in targets.into_iter().flatten() {
            if number != 0 {
                self.queue_signal(pid, number as u8)?;
            }
        }
        Ok(())
    }
    fn pause_group_member(&mut self, pid: Pid, number: u8) -> Result<(), Errno> {
        let p = self.process(pid).map_err(super::program::as_errno)?;
        if self.signals[p.task.slot()].stopped {
            return Ok(());
        }
        for i in 0..self.threads.len() {
            if let Some(mut t) = self.threads[i].filter(|t| {
                t.pid == pid
                    && !matches!(
                        t.state,
                        ProcessState::Zombie { .. } | ProcessState::Executing
                    )
            }) {
                if t.state == ProcessState::Live {
                    self.scheduler.sleep(t.task).map_err(|_| Errno::Invalid)?;
                }
                t.suspended = true;
                self.threads[i] = Some(t);
            }
        }
        let s = &mut self.signals[p.task.slot()];
        s.stopped = true;
        s.stop_signal = number;
        s.stop_reported = false;
        if let Some(parent) = p.parent {
            let _ = self.queue_signal(parent, 17);
        }
        Ok(())
    }
    fn continue_group_member(&mut self, pid: Pid) -> Result<(), Errno> {
        let p = self.process(pid).map_err(super::program::as_errno)?;
        if !self.signals[p.task.slot()].stopped {
            return Ok(());
        }
        for i in 0..self.threads.len() {
            if let Some(mut t) = self.threads[i].filter(|t| t.pid == pid && t.suspended) {
                t.suspended = false;
                if t.state == ProcessState::Live {
                    self.scheduler.wake(t.task).map_err(|_| Errno::Invalid)?;
                }
                self.threads[i] = Some(t);
            }
        }
        self.signals[p.task.slot()].stopped = false;
        self.signals[p.task.slot()].continued = true;
        if let Some(parent) = p.parent {
            let _ = self.queue_signal(parent, 17);
        }
        Ok(())
    }
    fn wake_signal_waiter(&mut self, pid: Pid) -> Result<(), Errno> {
        // A running context will observe the pending signal on its next return.
        if self
            .threads
            .iter()
            .flatten()
            .any(|t| t.pid == pid && !t.suspended && t.state == ProcessState::Live)
        {
            return Ok(());
        }
        let at = self.threads.iter().position(|t| {
            t.is_some_and(|t| {
                t.pid == pid
                    && !t.suspended
                    && matches!(
                        t.state,
                        ProcessState::Blocked | ProcessState::Waiting(_) | ProcessState::Joining(_)
                    )
            })
        });
        if let Some(at) = at {
            let mut t = self.threads[at].expect("waiter");
            let pending = match t.state {
                ProcessState::Blocked => t.pending.expect("request"),
                ProcessState::Waiting(p) => super::blocking::Pending::Child(p),
                ProcessState::Joining(tid) => super::blocking::Pending::Thread(tid),
                _ => unreachable!(),
            };
            self.scheduler.wake(t.task).map_err(|_| Errno::Invalid)?;
            self.abandon_join(t);
            t.state = ProcessState::Live;
            t.interrupted = if matches!(pending, super::blocking::Pending::Device) {
                self.cancel_device_task(t.task);
                None
            } else {
                Some(pending)
            };
            t.pending = None;
            t.resume = Some(-(Errno::Interrupted as i64));
            self.update_thread(t);
        }
        Ok(())
    }
    pub(super) fn queue_signal(&mut self, pid: Pid, number: u8) -> Result<(), Errno> {
        let p = self.process(pid).map_err(super::program::as_errno)?;
        if matches!(p.state, ProcessState::Zombie { .. }) {
            return Err(Errno::NotFound);
        }
        if number == 9 {
            self.exit(pid, Exit::Signal(number))
                .map_err(super::program::as_errno)?;
            return Ok(());
        }
        if number == 18 {
            self.continue_group_member(pid)?;
            self.signals[p.task.slot()].pending &= !((1 << 18) | (1 << 19) | (1 << 20) | (1 << 21));
        }
        if [19, 20, 21, 22].contains(&number) {
            self.signals[p.task.slot()].pending &= !(1 << 17);
        }
        let s = &mut self.signals[p.task.slot()];
        s.pending |= 1u32 << (number - 1);
        self.pump_signals(pid)
    }
    pub(super) fn child_event(
        &mut self,
        parent: Pid,
        child: Pid,
        flags: u64,
    ) -> Result<Option<i64>, Errno> {
        let q = self.process(child).map_err(|_| Errno::NoChild)?;
        if q.parent != Some(parent) {
            return Err(Errno::NoChild);
        }
        let offcpu =
            !(0..crate::task_runtime::policy::TASKS).any(|cpu| self.current_on(cpu) == Some(child));
        let s = &mut self.signals[q.task.slot()];
        if flags & 2 != 0 && s.stopped && !s.stop_reported && offcpu {
            s.stop_reported = true;
            return Ok(Some(0x4_0000_0000 | s.stop_signal as i64));
        }
        if flags & 4 != 0 && s.continued {
            s.continued = false;
            return Ok(Some(0x5_0000_0000));
        }
        if matches!(q.state, ProcessState::Zombie { released: true, .. }) {
            return match self.wait(parent, child).map_err(|_| Errno::NoChild)? {
                super::Wait::Exited(e) => Ok(Some(e.status())),
                super::Wait::Pending => Err(Errno::Again),
            };
        }
        Ok(None)
    }
    fn pump_signals(&mut self, pid: Pid) -> Result<(), Errno> {
        let p = self.process(pid).map_err(super::program::as_errno)?;
        for number in 1u8..=31 {
            let bit = 1u32 << (number - 1);
            let s = self.signals[p.task.slot()];
            if s.pending & bit == 0 || s.mask & bit != 0 {
                continue;
            }
            let handler = s.actions[number as usize - 1].0;
            if handler > 1 {
                self.wake_signal_waiter(pid)?;
                continue;
            }
            self.signals[p.task.slot()].pending &= !bit;
            if handler == 1 || [17, 18, 23, 28].contains(&number) {
                continue;
            }
            if [19, 20, 21, 22].contains(&number) {
                self.pause_group_member(pid, number)?;
                continue;
            }
            self.exit(pid, Exit::Signal(number))
                .map_err(super::program::as_errno)?;
            break;
        }
        Ok(())
    }
    pub fn sigmask(&mut self, pid: Pid, how: u64, mask: u32) -> Result<u32, Errno> {
        let p = self.process(pid).map_err(super::program::as_errno)?;
        let s = &mut self.signals[p.task.slot()];
        let old = s.mask;
        s.mask = match how {
            0 => old | mask,
            1 => old & !mask,
            2 => mask,
            _ => return Err(Errno::Invalid),
        } & !UNMASKABLE;
        self.pump_signals(pid)?;
        Ok(old)
    }
    pub fn prepare_signal(
        &mut self,
        pid: Pid,
        stack: u64,
    ) -> Result<Option<SignalDelivery>, Errno> {
        let p = self.process(pid).map_err(super::program::as_errno)?;
        let s = self.signals[p.task.slot()];
        if s.active.is_some()
            || s.stopped
            || matches!(
                p.state,
                ProcessState::Zombie { .. } | ProcessState::Executing
            )
        {
            return Ok(None);
        }
        let Some(number) = (1u8..=31).find(|n| {
            let bit = 1u32 << (n - 1);
            s.pending & !s.mask & bit != 0 && s.actions[*n as usize - 1].0 > 1
        }) else {
            return Ok(None);
        };
        let (handler, restorer) = s.actions[number as usize - 1];
        let sp = stack
            .checked_sub(128)
            .map(|p| (p & !15).saturating_sub(8))
            .ok_or(Errno::Fault)?;
        if !(super::USER_BASE..super::USER_END).contains(&sp) {
            return Err(Errno::Fault);
        }
        self.memory
            .write(p.space, sp, &restorer.to_le_bytes())
            .map_err(|_| Errno::Fault)?;
        let tid = self.current_tid().ok_or(Errno::Permission)?;
        let row = &mut self.signals[p.task.slot()];
        row.active = Some((tid, row.mask));
        row.mask |= 1u32 << (number - 1);
        row.pending &= !(1u32 << (number - 1));
        Ok(Some(SignalDelivery {
            number,
            handler,
            stack: sp,
        }))
    }
    fn sigreturn(&mut self, pid: Pid) -> Result<(), Errno> {
        let p = self.process(pid).map_err(super::program::as_errno)?;
        let tid = self.current_tid().ok_or(Errno::Permission)?;
        let Some((owner, mask)) = self.signals[p.task.slot()].active else {
            return Err(Errno::Invalid);
        };
        if owner != tid {
            return Err(Errno::Permission);
        }
        self.signals[p.task.slot()].mask = mask;
        self.signals[p.task.slot()].active = None;
        self.pump_signals(pid)
    }
    pub fn setpgid(&mut self, caller: Pid, target: u64, group: u64) -> Result<(), Errno> {
        let p = self.process(caller).map_err(super::program::as_errno)?;
        let q = if target == 0 {
            p
        } else {
            self.process(self.lookup(target).map_err(|_| Errno::NotFound)?)
                .map_err(super::program::as_errno)?
        };
        if (q.pid != caller && q.parent != Some(caller)) || q.session != p.session {
            return Err(Errno::Permission);
        }
        let group = if group == 0 { q.pid.raw() } else { group };
        if group != q.pid.raw()
            && !self
                .processes
                .iter()
                .flatten()
                .any(|v| v.group == group && v.session == p.session)
        {
            return Err(Errno::Permission);
        }
        self.processes[q.task.slot()]
            .as_mut()
            .expect("process")
            .group = group;
        Ok(())
    }
    pub fn foreground(&mut self, caller: Pid, group: u64) -> Result<(), Errno> {
        let p = self.process(caller).map_err(super::program::as_errno)?;
        let t = self.terminal.as_mut().ok_or(Errno::NotImplemented)?;
        if p.session != t.session || matches!(p.state, ProcessState::Zombie { .. }) {
            return Err(Errno::Permission);
        }
        let returning = t.depth.checked_sub(1).and_then(|index| t.returns[index])
            .is_some_and(|ticket| ticket.caller == caller && ticket.group == group && p.group == group);
        if caller != t.owner && p.group != t.group && !returning {
            return Err(Errno::Permission);
        }
        if !self
            .processes
            .iter()
            .flatten()
            .any(|q| q.group == group && q.session == p.session && !matches!(q.state, ProcessState::Zombie { .. }))
        {
            return Err(Errno::NotFound);
        }
        if caller == t.owner {
            // Owner override invalidates all outstanding delegated returns.
            t.returns.fill(None);
            t.depth = 0;
        } else if returning {
            t.depth -= 1;
            t.returns[t.depth] = None;
        } else if group != t.group {
            let slot = t.returns.get_mut(t.depth).ok_or(Errno::Again)?;
            *slot = Some(ForegroundReturn { caller, group: p.group });
            t.depth += 1;
        }
        t.group = group;
        Ok(())
    }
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
) -> SysResult {
    let [a, b, c] = call.args;
    let result = (|| -> Result<i64, Errno> {
        let p = r.process(pid).map_err(super::program::as_errno)?;
        match call.number {
            40 => r.sigaction(pid, a, b, c).map(|n| n as i64),
            41 if c <= 1 => r
                .signal(pid, if a == 0 { p.pid.raw() } else { a }, b, c == 1)
                .map(|()| 0),
            42 if b <= u32::MAX as u64 && c == 0 => r.sigmask(pid, a, b as u32).map(|n| n as i64),
            43 if call.args == [0; 3] => Ok(r.signals[p.task.slot()].pending as i64),
            45 if c == 0 => r.setpgid(pid, a, b).map(|()| 0),
            46 if b == 0 && c == 0 => r.foreground(pid, a).map(|()| 0),
            47 if b <= 7 && c == 0 => {
                let child = r.lookup(a).map_err(|_| Errno::NoChild)?;
                match r.child_event(pid, child, b)? {
                    Some(status) => Ok(status),
                    None if b & 1 != 0 => Err(Errno::Again),
                    None => match r.block(pid, super::blocking::Pending::ChildEvent(child, b)) {
                        SysResult::Switch => Ok(i64::MIN),
                        SysResult::Error(error) => Err(error),
                        _ => unreachable!("blocking child event"),
                    },
                }
            }
            _ => Err(Errno::Invalid),
        }
    })();
    if call.number == 44 && call.args == [0; 3] {
        return match r.sigreturn(pid) {
            Ok(()) => SysResult::SignalReturn,
            Err(e) => SysResult::Error(e),
        };
    }
    match result {
        Ok(i64::MIN) => SysResult::Switch,
        Ok(n) => SysResult::Return(n),
        Err(e) => SysResult::Error(e),
    }
}
