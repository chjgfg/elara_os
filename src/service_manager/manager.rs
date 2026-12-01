use super::{Config, Definition, Kind, Restart, SERVICES};
use crate::task_runtime::policy::{Event, TaskKey, TimerId, TimerWheel};
use crate::user_runtime::{Errno, Exit};
use core::matches;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Domain {
    pub manager: TaskKey,
    pub service: u8,
    pub generation: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Instance {
    pub pid: u64,
    pub task: TaskKey,
    pub domain: Domain,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Collection {
    Live,
    Exiting(Exit),
    Released(Exit),
}
/// A backend must retain ownership until all descendants and external resources drain.
pub trait Backend {
    fn now(&self) -> u64;
    fn identity(&self, pid: u64) -> Result<TaskKey, Errno>;
    fn launch(
        &mut self,
        owner: Instance,
        domain: Domain,
        definition: &Definition,
    ) -> Result<Instance, Errno>;
    fn collect(&mut self, instance: Instance) -> Result<Collection, Errno>;
    fn signal(&mut self, owner: Instance, instance: Instance, force: bool) -> Result<(), Errno>;
}
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Dormant,
    Queued,
    Starting,
    Ready,
    Completed,
    Stopping,
    Backoff,
    Stopped,
    Failed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    None,
    Launch(Errno),
    StartTimeout,
    Dependency,
    Storm,
    Clock,
    Timer,
    Backend(Errno),
    Cancelled,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopCause {
    Manual,
    Dependency,
    System,
    Rollback,
    StartTimeout,
    Exit,
    Restart,
    OwnerLost,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub phase: Phase,
    pub instance: Option<Instance>,
    pub last_exit: Option<Exit>,
    pub failure: Failure,
    pub restarts: u64,
    pub deadline: u64,
    pub generation: u64,
    pub stop: StopCause,
    pub forced: bool,
    pub desired: bool,
    start_failed: bool,
    timer: Option<TimerId>,
    times: [u64; 16],
    count: usize,
}
impl Record {
    const EMPTY: Self = Self {
        phase: Phase::Dormant,
        instance: None,
        last_exit: None,
        failure: Failure::None,
        restarts: 0,
        deadline: 0,
        generation: 0,
        stop: StopCause::Manual,
        forced: false,
        desired: false,
        start_failed: false,
        timer: None,
        times: [0; 16],
        count: 0,
    };
    pub fn available(self) -> bool {
        matches!(self.phase, Phase::Ready | Phase::Completed)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Start(usize),
    Stop(usize),
    Restart(usize),
    StartAll,
    StopAll,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Accepted,
    Unchanged,
    Pending,
    Complete,
    Rejected(Errno),
}
pub struct Manager {
    pub config: Config,
    pub owner: Instance,
    pub records: [Record; SERVICES],
    wheel: TimerWheel,
    sequence: u32,
    events: [u32; SERVICES],
    transaction: u8,
    rollback: bool,
    stopping_all: bool,
    last_tick: u64,
}
impl Manager {
    pub fn new(config: Config, pid: u64, task: TaskKey) -> Self {
        Self {
            config,
            owner: Instance {
                pid,
                task,
                domain: Domain {
                    manager: task,
                    service: u8::MAX,
                    generation: 0,
                },
            },
            records: [Record::EMPTY; SERVICES],
            wheel: TimerWheel::new(),
            sequence: 0,
            events: [0; SERVICES],
            transaction: 0,
            rollback: false,
            stopping_all: false,
            last_tick: 0,
        }
    }
    pub fn timers(&self) -> usize {
        self.wheel.len()
    }
    pub fn idle(&self) -> bool {
        self.records[..self.config.len]
            .iter()
            .all(|r| r.instance.is_none() && r.timer.is_none() && !r.desired)
    }
    fn authorized(&self, pid: u64, b: &impl Backend) -> bool {
        pid == self.owner.pid && b.identity(pid) == Ok(self.owner.task)
    }
    fn cancel(&mut self, i: usize) {
        if let Some(id) = self.records[i].timer.take() {
            let _ = self.wheel.cancel(id);
        }
        self.events[i] = 0;
        self.records[i].deadline = 0;
    }
    fn arm(&mut self, i: usize, now: u64, delay: u64) -> Result<(), Failure> {
        self.cancel(i);
        let deadline = now.checked_add(delay).ok_or(Failure::Clock)?;
        let event = self.sequence.checked_add(1).ok_or(Failure::Timer)?;
        let timer = self
            .wheel
            .schedule(deadline, Event::Signal(event))
            .map_err(|_| Failure::Timer)?;
        self.sequence = event;
        self.events[i] = event;
        self.records[i].timer = Some(timer);
        self.records[i].deadline = deadline;
        Ok(())
    }
    fn closure(&self, mut mask: u8, dependents: bool) -> u8 {
        loop {
            let old = mask;
            for i in 0..self.config.len {
                let d = self.config.definitions[i];
                if dependents {
                    if (d.after | d.requires) & mask != 0 {
                        mask |= 1 << i;
                    }
                } else if mask & (1 << i) != 0 {
                    mask |= d.after | d.requires;
                }
            }
            if old == mask {
                return mask;
            }
        }
    }
    pub fn operate(&mut self, pid: u64, op: Operation, b: &mut impl Backend) -> Outcome {
        if !self.authorized(pid, b) {
            return Outcome::Rejected(Errno::Permission);
        }
        let all = ((1u16 << self.config.len) - 1) as u8;
        let (mask, start, restart) = match op {
            Operation::Start(i) | Operation::Stop(i) | Operation::Restart(i)
                if i >= self.config.len =>
            {
                return Outcome::Rejected(Errno::NotFound)
            }
            Operation::Start(i) => (1 << i, true, false),
            Operation::Stop(i) => (1 << i, false, false),
            Operation::Restart(i) => (1 << i, false, true),
            Operation::StartAll => (all, true, false),
            Operation::StopAll => (all, false, false),
        };
        if start {
            if self.rollback || self.stopping_all || self.transaction != 0 {
                return Outcome::Rejected(Errno::Busy);
            }
            let mask = self.closure(mask, false);
            let mut changed = 0;
            for i in 0..self.config.len {
                if mask & (1 << i) != 0 && !self.records[i].available() {
                    if matches!(
                        self.records[i].phase,
                        Phase::Starting | Phase::Stopping | Phase::Backoff
                    ) {
                        return Outcome::Rejected(Errno::Busy);
                    }
                    changed |= 1 << i;
                }
            }
            if changed == 0 {
                return Outcome::Unchanged;
            }
            for i in 0..self.config.len {
                if changed & (1 << i) != 0 {
                    self.records[i].desired = true;
                    self.records[i].phase = Phase::Queued;
                    self.records[i].failure = Failure::None;
                }
            }
            self.transaction = changed;
            Outcome::Accepted
        } else {
            let mask = self.closure(mask, true);
            // Cancellation never stops services outside this operation's dependency closure.
            if matches!(op, Operation::StopAll) {
                self.stopping_all = true;
            }
            for i in 0..self.config.len {
                if mask & (1 << i) != 0 {
                    self.records[i].desired = restart
                        && (matches!(op, Operation::Restart(target) if target == i)
                            || self.records[i].desired
                            || self.records[i].instance.is_some());
                }
            }
            self.transaction &= !mask;
            let cause = if restart {
                StopCause::Restart
            } else if self.stopping_all {
                StopCause::System
            } else {
                StopCause::Manual
            };
            self.stop_mask(mask, cause, b);
            Outcome::Pending
        }
    }
    fn stop_mask(&mut self, mask: u8, cause: StopCause, b: &mut impl Backend) {
        // Only request a provider's stop after every selected dependent has drained.
        for k in (0..self.config.len).rev() {
            let i = self.config.order[k];
            if mask & (1 << i) == 0 {
                continue;
            }
            if self.records[i].instance.is_none() {
                self.cancel(i);
                self.records[i].phase = if cause == StopCause::Restart && self.records[i].desired {
                    Phase::Queued
                } else {
                    Phase::Stopped
                };
                self.records[i].stop = cause;
                continue;
            }
            if self.records[i].phase == Phase::Stopping {
                continue;
            }
            let blocked = (0..self.config.len).any(|j| {
                j != i
                    && mask & (1 << j) != 0
                    && self.closure(1 << j, false) & (1 << i) != 0
                    && self.records[j].instance.is_some()
            });
            if blocked {
                self.records[i].stop = cause;
                continue;
            }
            self.begin_stop(i, cause, b);
        }
    }
    fn begin_stop(&mut self, i: usize, cause: StopCause, b: &mut impl Backend) {
        self.cancel(i);
        self.records[i].phase = Phase::Stopping;
        self.records[i].stop = cause;
        self.records[i].forced = false;
        let instance = self.records[i].instance.expect("stopping live instance");
        if let Err(e) = b.signal(self.owner, instance, false) {
            self.records[i].failure = Failure::Backend(e);
        }
        if let Err(e) = self.arm(i, b.now(), self.config.definitions[i].stop) {
            self.records[i].failure = e;
            self.records[i].forced = true;
            if let Err(e) = b.signal(self.owner, instance, true) {
                self.records[i].failure = Failure::Backend(e);
            }
        }
    }
    pub fn notify(&mut self, pid: u64, generation: u64, b: &impl Backend) -> Outcome {
        let now = b.now();
        for i in 0..self.config.len {
            let r = self.records[i];
            if let Some(instance) = r.instance {
                if instance.pid == pid
                    && instance.domain.generation == generation
                    && b.identity(pid) == Ok(instance.task)
                    && r.phase == Phase::Starting
                    && now < r.deadline
                    && self.config.definitions[i].kind == Kind::Daemon
                {
                    self.cancel(i);
                    self.records[i].phase = Phase::Ready;
                    // Readiness commits the transaction even if the process faults
                    // before the next supervisor poll observes the Ready phase.
                    if (0..self.config.len)
                        .all(|j| self.transaction & (1 << j) == 0 || self.records[j].available())
                    {
                        self.transaction = 0;
                    }
                    return Outcome::Complete;
                }
            }
        }
        Outcome::Rejected(Errno::Permission)
    }
    fn fail_transaction(&mut self, i: usize, failure: Failure, b: &mut impl Backend) {
        self.records[i].failure = failure;
        self.rollback = true;
        let mask = self.transaction;
        for j in 0..self.config.len {
            if mask & (1 << j) != 0 {
                self.records[j].desired = false;
            }
        }
        self.stop_mask(mask, StopCause::Rollback, b);
        if self.records[i].instance.is_none() {
            self.records[i].phase = Phase::Failed;
        }
    }
    fn schedule_restart(&mut self, i: usize, b: &impl Backend) {
        let now = b.now();
        let d = self.config.definitions[i];
        let r = &mut self.records[i];
        let mut retained = 0;
        for j in 0..r.count {
            if now.saturating_sub(r.times[j]) < d.window {
                r.times[retained] = r.times[j];
                retained += 1;
            }
        }
        r.count = retained;
        if r.count >= d.burst as usize {
            r.failure = Failure::Storm;
            r.phase = Phase::Failed;
            r.desired = false;
            return;
        }
        let delay = d
            .backoff
            .saturating_mul(1u64 << r.count.min(63))
            .min(d.max_backoff);
        r.times[r.count] = now;
        r.count += 1;
        let Some(restarts) = r.restarts.checked_add(1) else {
            r.failure = Failure::Clock;
            r.phase = Phase::Failed;
            r.desired = false;
            return;
        };
        r.restarts = restarts;
        match self.arm(i, now, delay) {
            Ok(()) => self.records[i].phase = Phase::Backoff,
            Err(e) => {
                self.records[i].failure = e;
                self.records[i].phase = Phase::Failed;
                self.records[i].desired = false;
            }
        }
    }
    fn released(&mut self, i: usize, exit: Exit, b: &mut impl Backend) {
        let previous = self.records[i];
        self.cancel(i);
        self.records[i].last_exit = Some(exit);
        self.records[i].instance = None;
        let d = self.config.definitions[i];
        let success = exit == Exit::Code(0);
        let starting = previous.phase == Phase::Starting || previous.start_failed;
        let cause = if previous.phase == Phase::Stopping {
            previous.stop
        } else {
            StopCause::Exit
        };
        if starting && !(d.kind == Kind::Task && success) {
            self.records[i].desired = false;
            self.records[i].phase = Phase::Failed;
            self.fail_transaction(i, Failure::Launch(Errno::Io), b);
            return;
        }
        if d.kind == Kind::Task && success && cause == StopCause::Exit {
            self.records[i].phase = Phase::Completed;
            self.records[i].desired = false;
            return;
        }
        let restart = previous.desired && cause == StopCause::Restart
            || (previous.desired
                && cause == StopCause::Exit
                && (d.restart == Restart::Always || d.restart == Restart::Failure && !success));
        if restart {
            self.schedule_restart(i, b);
        } else {
            self.records[i].desired = false;
            self.records[i].phase = if !success && cause == StopCause::Exit {
                Phase::Failed
            } else {
                Phase::Stopped
            };
        }
    }
    /// Called once per existing Runtime tick/trap. Never advances the Runtime clock.
    pub fn poll(&mut self, b: &mut impl Backend) -> Outcome {
        let now = b.now();
        if now < self.last_tick {
            return Outcome::Rejected(Errno::Invalid);
        }
        self.last_tick = now;
        if !self.authorized(self.owner.pid, b) {
            for r in &mut self.records[..self.config.len] {
                r.desired = false;
            }
            self.stopping_all = true;
            let all = ((1u16 << self.config.len) - 1) as u8;
            self.stop_mask(all, StopCause::OwnerLost, b);
        }
        let due = match self.wheel.advance(now) {
            Ok(d) => d,
            Err(_) => return Outcome::Rejected(Errno::Invalid),
        };
        for event in due.iter() {
            if let Event::Signal(id) = event {
                for i in 0..self.config.len {
                    if self.events[i] == id {
                        self.records[i].timer = None;
                        self.events[i] = 0;
                        self.records[i].deadline = 0;
                        match self.records[i].phase {
                            Phase::Starting => {
                                self.records[i].desired = false;
                                self.records[i].failure = Failure::StartTimeout;
                                self.begin_stop(i, StopCause::StartTimeout, b);
                                self.fail_transaction(i, Failure::StartTimeout, b);
                            }
                            Phase::Stopping => {
                                self.records[i].forced = true;
                                if let Some(instance) = self.records[i].instance {
                                    if let Err(e) = b.signal(self.owner, instance, true) {
                                        self.records[i].failure = Failure::Backend(e);
                                    }
                                }
                            }
                            Phase::Backoff => self.records[i].phase = Phase::Queued,
                            _ => {}
                        }
                    }
                }
            }
        }
        for i in 0..self.config.len {
            if let Some(instance) = self.records[i].instance {
                match b.collect(instance) {
                    Ok(Collection::Released(exit)) => self.released(i, exit, b),
                    Ok(Collection::Exiting(exit)) => {
                        if self.records[i].phase == Phase::Starting
                            && !(self.config.definitions[i].kind == Kind::Task
                                && exit == Exit::Code(0))
                        {
                            self.records[i].start_failed = true;
                        }
                        self.records[i].last_exit = Some(exit);
                        if self.records[i].phase != Phase::Stopping {
                            self.begin_stop(i, StopCause::Exit, b);
                        }
                    }
                    Ok(Collection::Live) => {}
                    Err(e) => self.records[i].failure = Failure::Backend(e),
                }
            }
        }
        // Availability failure revokes all transitive required dependents, not after-only peers.
        let mut revoked = 0u8;
        for _ in 0..self.config.len {
            for i in 0..self.config.len {
                let d = self.config.definitions[i];
                if d.requires != 0
                    && (0..self.config.len).any(|j| {
                        let provider = self.records[j];
                        let completing_task = self.config.definitions[j].kind == Kind::Task
                            && provider.phase == Phase::Stopping
                            && provider.stop == StopCause::Exit
                            && provider.last_exit == Some(Exit::Code(0));
                        d.requires & (1 << j) != 0
                            && (revoked & (1 << j) != 0
                                || !(provider.available()
                                    || completing_task
                                    || matches!(provider.phase, Phase::Queued | Phase::Starting)
                                    || (provider.stop == StopCause::Restart
                                        && provider.desired
                                        && self.records[i].stop == StopCause::Restart)))
                    })
                {
                    revoked |= 1 << i;
                }
            }
        }
        for i in 0..self.config.len {
            if revoked & (1 << i) != 0 && self.records[i].desired {
                self.records[i].desired = false;
                self.records[i].failure = Failure::Dependency;
                if self.transaction & (1 << i) != 0 {
                    self.fail_transaction(i, Failure::Dependency, b);
                }
            }
        }
        let stopping = (0..self.config.len).fold(0, |m, i| {
            if self.records[i].instance.is_some() && !self.records[i].desired {
                m | (1 << i)
            } else {
                m
            }
        });
        if stopping != 0 {
            let cause = if self.stopping_all {
                StopCause::System
            } else if self.rollback {
                StopCause::Rollback
            } else {
                StopCause::Dependency
            };
            self.stop_mask(stopping, cause, b);
        }
        // Restart has desired=true while draining. Resume reverse-order stops too.
        let restarting = (0..self.config.len).fold(0, |m, i| {
            if self.records[i].instance.is_some()
                && self.records[i].stop == StopCause::Restart
                && self.records[i].desired
            {
                m | (1 << i)
            } else {
                m
            }
        });
        if restarting != 0 {
            self.stop_mask(restarting, StopCause::Restart, b);
        }
        for k in 0..self.config.len {
            let i = self.config.order[k];
            if self.records[i].phase != Phase::Queued || !self.records[i].desired {
                continue;
            }
            let d = self.config.definitions[i];
            if (0..self.config.len).any(|j| {
                (d.after | d.requires) & (1 << j) != 0
                    && (if d.requires & (1 << j) != 0 {
                        !self.records[j].available()
                    } else {
                        matches!(self.records[j].phase, Phase::Queued | Phase::Starting)
                    })
            }) {
                continue;
            }
            let generation = match self.records[i].generation.checked_add(1) {
                Some(n) if n as u32 != 0 => n,
                _ => {
                    self.fail_transaction(i, Failure::Clock, b);
                    continue;
                }
            };
            // Reserve deadline/event capacity before creating a process.
            if let Err(e) = self.arm(i, now, d.start) {
                self.fail_transaction(i, e, b);
                continue;
            }
            let domain = Domain {
                manager: self.owner.task,
                service: i as u8,
                generation,
            };
            self.records[i].generation = generation;
            match b.launch(self.owner, domain, &d) {
                Ok(instance) => {
                    self.records[i].instance = Some(instance);
                    self.records[i].phase = Phase::Starting;
                    self.records[i].stop = StopCause::Exit;
                    self.records[i].forced = false;
                    self.records[i].start_failed = false;
                }
                Err(e) => {
                    self.cancel(i);
                    self.records[i].phase = Phase::Failed;
                    self.fail_transaction(i, Failure::Launch(e), b);
                }
            }
        }
        if self.transaction != 0
            && (0..self.config.len)
                .all(|i| self.transaction & (1 << i) == 0 || self.records[i].available())
        {
            self.transaction = 0;
        }
        if self.rollback
            && (0..self.config.len)
                .all(|i| self.transaction & (1 << i) == 0 || self.records[i].instance.is_none())
        {
            self.transaction = 0;
            self.rollback = false;
        }
        if self.stopping_all && self.idle() {
            self.stopping_all = false;
            return Outcome::Complete;
        }
        Outcome::Pending
    }
}
