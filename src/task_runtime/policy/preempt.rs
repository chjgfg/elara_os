use super::{LOCKS, TASKS};
use core::matches;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskKey {
    namespace: u64,
    slot: u8,
    generation: u32,
}
impl TaskKey {
    pub const fn slot(self) -> usize {
        self.slot as usize
    }
    /// Read-only stable identity; does not permit construction of a key.
    pub const fn namespace(self) -> u64 {
        self.namespace
    }
    pub const fn generation(self) -> u32 {
        self.generation
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    Exited,
    Cancelled,
    BudgetExceeded,
    BlockingExceeded,
    DeadlineMiss,
    OutOfMemory,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Ready,
    Running,
    Waiting(u8),
    Sleeping,
    PeriodWait,
    Stopped(StopReason),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScheduleError {
    Full,
    Stale,
    Invalid,
    ClockExhausted,
    Admission,
    RecursiveLock,
    Deadlock,
    NotOwner,
    Busy,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Realtime {
    pub budget: u64,
    pub period: u64,
    pub blocking: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dispatch {
    Run(TaskKey),
    Idle,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockResult {
    Acquired,
    Blocked { owner: TaskKey },
}
/// Constructed only after the scheduler no longer selects this stopped context.
#[derive(Debug)]
pub struct StoppedTask {
    key: TaskKey,
}
impl StoppedTask {
    pub const fn key(&self) -> TaskKey {
        self.key
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    deadline: u64,
    priority: u8,
}
#[derive(Clone, Copy)]
struct Task {
    key: TaskKey,
    parent: Option<TaskKey>,
    execution_owner: Option<TaskKey>,
    base: u8,
    rank: Rank,
    sponsor: Option<TaskKey>,
    state: State,
    reservation: Option<Realtime>,
    remaining: u64,
    blocking_remaining: u64,
    deadline: u64,
    release: u64,
}
pub struct Scheduler {
    namespace: u64,
    tasks: [Option<Task>; TASKS],
    generations: [u32; TASKS],
    owners: [Option<TaskKey>; LOCKS],
    current: [Option<TaskKey>; 16],
    now: u64,
    cursor: usize,
}
impl Default for Scheduler {
    fn default() -> Self {
        Self::new()
    }
}
impl Scheduler {
    pub fn new() -> Self {
        Self {
            namespace: super::namespace(),
            tasks: [None; TASKS],
            generations: [0; TASKS],
            owners: [None; LOCKS],
            current: [None; 16],
            now: 0,
            cursor: TASKS - 1,
        }
    }
    pub const fn now(&self) -> u64 {
        self.now
    }
    pub const fn current(&self) -> Option<TaskKey> {
        self.current[0]
    }
    pub fn current_on(&self, cpu: usize) -> Option<TaskKey> {
        self.current.get(cpu).copied().flatten()
    }
    /// Called only after this CPU is physically in the kernel and has detached CR3.
    pub fn detach(&mut self, cpu: usize) -> Result<(), ScheduleError> {
        let slot = self.current.get_mut(cpu).ok_or(ScheduleError::Invalid)?;
        if let Some(key) = slot.take() {
            if let Ok(t) = self.task_mut(key) {
                if t.state == State::Running {
                    t.state = State::Ready;
                }
            }
        }
        Ok(())
    }
    fn task(&self, key: TaskKey) -> Result<&Task, ScheduleError> {
        self.tasks
            .get(key.slot())
            .and_then(Option::as_ref)
            .filter(|t| t.key == key)
            .ok_or(ScheduleError::Stale)
    }
    fn task_mut(&mut self, key: TaskKey) -> Result<&mut Task, ScheduleError> {
        self.tasks
            .get_mut(key.slot())
            .and_then(Option::as_mut)
            .filter(|t| t.key == key)
            .ok_or(ScheduleError::Stale)
    }
    pub fn state(&self, key: TaskKey) -> Result<State, ScheduleError> {
        Ok(self.task(key)?.state)
    }
    pub fn priority(&self, key: TaskKey) -> Result<u8, ScheduleError> {
        Ok(self.task(key)?.rank.priority)
    }
    pub fn remaining(&self, key: TaskKey) -> Result<u64, ScheduleError> {
        let task = self.task(key)?;
        Ok(self.task(task.execution_owner.unwrap_or(key))?.remaining)
    }
    pub fn blocking_remaining(&self, key: TaskKey) -> Result<u64, ScheduleError> {
        Ok(self.task(key)?.blocking_remaining)
    }
    fn utilization(rt: Realtime) -> Result<u64, ScheduleError> {
        let cost = rt
            .budget
            .checked_add(rt.blocking)
            .ok_or(ScheduleError::Invalid)?;
        if rt.budget == 0 || rt.period == 0 || cost > rt.period || rt.period > u32::MAX as u64 {
            return Err(ScheduleError::Invalid);
        }
        Ok(((cost as u128 * 1_000_000).div_ceil(rt.period as u128)) as u64)
    }
    /// EDF; conservative (WCET + declared blocking)/period admission, 20% system reserve.
    /// Budgets are contracts, not independently measured production-hardware WCETs.
    pub fn spawn(
        &mut self,
        priority: u8,
        parent: Option<TaskKey>,
        rt: Option<Realtime>,
    ) -> Result<TaskKey, ScheduleError> {
        if let Some(p) = parent {
            if matches!(self.task(p)?.state, State::Stopped(_)) {
                return Err(ScheduleError::Stale);
            }
        }
        let mut utilization = if let Some(r) = rt {
            Self::utilization(r)?
        } else {
            0
        };
        for t in self.tasks.iter().flatten() {
            if !matches!(t.state, State::Stopped(_))
                || self.tasks.iter().flatten().any(|member| {
                    member.execution_owner == Some(t.key)
                        && !matches!(member.state, State::Stopped(_))
                })
            {
                if let Some(r) = t.reservation {
                    utilization += Self::utilization(r)?;
                }
            }
        }
        if utilization > 800_000 {
            return Err(ScheduleError::Admission);
        }
        let slot = self
            .tasks
            .iter()
            .enumerate()
            .position(|(i, t)| t.is_none() && self.generations[i] < u32::MAX)
            .ok_or(ScheduleError::Full)?;
        let deadline = if let Some(r) = rt {
            self.now
                .checked_add(r.period)
                .ok_or(ScheduleError::ClockExhausted)?
        } else {
            u64::MAX
        };
        self.generations[slot] += 1;
        let key = TaskKey {
            namespace: self.namespace,
            slot: slot as u8,
            generation: self.generations[slot],
        };
        self.tasks[slot] = Some(Task {
            key,
            parent,
            execution_owner: None,
            base: priority,
            rank: Rank { deadline, priority },
            sponsor: rt.map(|_| key),
            state: State::Ready,
            reservation: rt,
            remaining: rt.map_or(0, |r| r.budget),
            blocking_remaining: rt.map_or(0, |r| r.blocking),
            deadline,
            release: deadline,
        });
        self.recompute();
        Ok(key)
    }
    /// A separately scheduled context in an existing execution-budget group.
    /// The owner keeps the single admission reservation even after its initial
    /// context exits. Each running CPU charges that same execution counter.
    pub fn spawn_member(
        &mut self,
        owner: TaskKey,
        caller: TaskKey,
    ) -> Result<TaskKey, ScheduleError> {
        let budget = *self.task(owner)?;
        let source = *self.task(caller)?;
        if budget.execution_owner.is_some()
            || (caller != owner && source.execution_owner != Some(owner))
        {
            return Err(ScheduleError::Invalid);
        }
        let key = self.spawn(budget.base, Some(caller), None)?;
        self.task_mut(key)?.execution_owner = Some(owner);
        self.recompute();
        Ok(key)
    }
    fn stop_execution_group(
        &mut self,
        owner: TaskKey,
        reason: StopReason,
    ) -> Result<(), ScheduleError> {
        for at in 0..TASKS {
            if let Some(t) = self.tasks[at] {
                if t.key == owner || t.execution_owner == Some(owner) {
                    self.stop(t.key, reason)?;
                }
            }
        }
        Ok(())
    }
    fn recompute(&mut self) {
        for t in self.tasks.iter_mut().flatten() {
            let active = t.reservation.is_some() && t.remaining > 0;
            t.rank = Rank {
                deadline: if active { t.deadline } else { u64::MAX },
                priority: t.base,
            };
            t.sponsor = if active { Some(t.key) } else { None };
        }
        let groups = self.tasks;
        for t in self.tasks.iter_mut().flatten() {
            if let Some(owner) = t.execution_owner {
                let budget = groups[owner.slot()]
                    .filter(|o| o.key == owner)
                    .expect("live execution owner");
                t.rank = budget.rank;
                t.sponsor = budget.sponsor;
            }
        }
        for _ in 0..TASKS {
            let snapshot = self.tasks;
            let mut changed = false;
            for donor in snapshot.iter().flatten() {
                if let State::Waiting(lock) = donor.state {
                    if donor.reservation.is_some() && donor.remaining == 0 {
                        continue;
                    }
                    if let Some(owner) = self.owners[lock as usize] {
                        if let Ok(t) = self.task_mut(owner) {
                            if donor.rank < t.rank {
                                t.rank = donor.rank;
                                t.sponsor = donor.sponsor;
                                changed = true;
                            }
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }
    }
    pub fn dispatch(&mut self) -> Dispatch {
        self.dispatch_on(0).expect("CPU zero")
    }
    pub fn dispatch_on(&mut self, cpu: usize) -> Result<Dispatch, ScheduleError> {
        self.detach(cpu)?;
        self.recompute();
        let mut best: Option<Task> = None;
        for step in 1..=TASKS {
            if let Some(t) = self.tasks[(self.cursor + step) % TASKS] {
                if t.state != State::Ready
                    || self.current.contains(&Some(t.key))
                    || (t.reservation.is_some() && t.remaining == 0 && t.sponsor.is_none())
                {
                    continue;
                }
                if best.is_none_or(|b| t.rank < b.rank) {
                    best = Some(t);
                }
            }
        }
        match best {
            Some(t) => {
                self.current[cpu] = Some(t.key);
                self.cursor = t.key.slot();
                self.tasks[t.key.slot()]
                    .as_mut()
                    .expect("selected task")
                    .state = State::Running;
                Ok(Dispatch::Run(t.key))
            }
            None => {
                self.current[cpu] = None;
                Ok(Dispatch::Idle)
            }
        }
    }
    /// Called by the hardware timer even when interrupted code never yields.
    pub fn advance_tick(&mut self) -> Result<(), ScheduleError> {
        self.now = self
            .now
            .checked_add(1)
            .ok_or(ScheduleError::ClockExhausted)?;
        for key in self.current.into_iter().flatten() {
            if self.task(key).is_ok_and(|t| t.state == State::Running) {
                if let Some(sponsor) = self.task(key)?.sponsor {
                    if sponsor == key || self.task(key)?.execution_owner == Some(sponsor) {
                        let charged = self.task_mut(sponsor)?;
                        charged.remaining = charged.remaining.saturating_sub(1);
                        if charged.remaining == 0 {
                            self.stop_execution_group(sponsor, StopReason::BudgetExceeded)?;
                        }
                    } else {
                        let charged = self.task_mut(sponsor)?;
                        charged.blocking_remaining = charged.blocking_remaining.saturating_sub(1);
                        if charged.blocking_remaining == 0 {
                            self.stop_execution_group(sponsor, StopReason::BlockingExceeded)?;
                        }
                    }
                }
            }
        }
        for i in 0..TASKS {
            if let Some(t) = self.tasks[i] {
                if matches!(t.state, State::Stopped(_)) {
                    if t.reservation.is_some()
                        && self.now >= t.deadline
                        && self.tasks.iter().flatten().any(|member| {
                            member.execution_owner == Some(t.key)
                                && !matches!(member.state, State::Stopped(_))
                        })
                    {
                        self.stop_execution_group(t.key, StopReason::DeadlineMiss)?;
                    }
                    continue;
                }
                if t.reservation.is_some() && self.now >= t.deadline && t.state != State::PeriodWait
                {
                    self.stop_execution_group(t.key, StopReason::DeadlineMiss)?;
                } else if t.state == State::PeriodWait && self.now >= t.release {
                    let rt = t.reservation.expect("period wait is realtime");
                    let deadline = t
                        .release
                        .checked_add(rt.period)
                        .ok_or(ScheduleError::ClockExhausted)?;
                    let row = self.tasks[i].as_mut().expect("existing task");
                    row.deadline = deadline;
                    row.release = deadline;
                    row.remaining = rt.budget;
                    row.blocking_remaining = rt.blocking;
                    row.state = State::Ready;
                }
            }
        }
        Ok(())
    }
    pub fn tick(&mut self) -> Result<Dispatch, ScheduleError> {
        self.advance_tick()?;
        Ok(self.dispatch())
    }
    pub fn complete_period(&mut self, key: TaskKey) -> Result<(), ScheduleError> {
        if self.owners.contains(&Some(key)) {
            return Err(ScheduleError::Busy);
        }
        let t = self.task_mut(key)?;
        if t.reservation.is_none() || !matches!(t.state, State::Running | State::Ready) {
            return Err(ScheduleError::Invalid);
        }
        t.state = State::PeriodWait;
        self.recompute();
        Ok(())
    }
    pub fn sleep(&mut self, key: TaskKey) -> Result<(), ScheduleError> {
        let t = self.task_mut(key)?;
        if !matches!(t.state, State::Ready | State::Running) {
            return Err(ScheduleError::Invalid);
        }
        t.state = State::Sleeping;
        Ok(())
    }
    pub fn wake(&mut self, key: TaskKey) -> Result<(), ScheduleError> {
        let t = self.task_mut(key)?;
        if t.state != State::Sleeping {
            return Err(ScheduleError::Invalid);
        }
        t.state = State::Ready;
        Ok(())
    }
    pub fn lock(&mut self, key: TaskKey, lock: u8) -> Result<LockResult, ScheduleError> {
        if lock as usize >= LOCKS || !matches!(self.task(key)?.state, State::Running | State::Ready)
        {
            return Err(ScheduleError::Invalid);
        }
        let Some(owner) = self.owners[lock as usize] else {
            self.owners[lock as usize] = Some(key);
            return Ok(LockResult::Acquired);
        };
        if owner == key {
            return Err(ScheduleError::RecursiveLock);
        }
        let mut cursor = owner;
        for _ in 0..TASKS {
            if cursor == key {
                return Err(ScheduleError::Deadlock);
            }
            let State::Waiting(next) = self.task(cursor)?.state else {
                break;
            };
            cursor = self.owners[next as usize].ok_or(ScheduleError::Invalid)?;
        }
        self.task_mut(key)?.state = State::Waiting(lock);
        self.recompute();
        Ok(LockResult::Blocked { owner })
    }
    pub fn unlock(&mut self, key: TaskKey, lock: u8) -> Result<(), ScheduleError> {
        self.task(key)?;
        if lock as usize >= LOCKS {
            return Err(ScheduleError::Invalid);
        }
        if self.owners[lock as usize] != Some(key) {
            return Err(ScheduleError::NotOwner);
        }
        self.owners[lock as usize] = None;
        self.recompute();
        let next = self
            .tasks
            .iter()
            .flatten()
            .filter(|t| t.state == State::Waiting(lock))
            .min_by_key(|t| t.rank)
            .map(|t| t.key);
        if let Some(waiter) = next {
            self.owners[lock as usize] = Some(waiter);
            self.task_mut(waiter)?.state = State::Ready;
        }
        self.recompute();
        Ok(())
    }
    pub fn stop(&mut self, key: TaskKey, reason: StopReason) -> Result<(), ScheduleError> {
        let t = self.task_mut(key)?;
        if matches!(t.state, State::Stopped(_)) {
            return Ok(());
        }
        t.state = State::Stopped(reason);
        for lock in 0..LOCKS {
            if self.owners[lock] == Some(key) {
                self.unlock(key, lock as u8)?;
            }
        }
        self.recompute();
        Ok(())
    }
    pub fn stop_tree(&mut self, key: TaskKey, reason: StopReason) -> Result<usize, ScheduleError> {
        self.task(key)?;
        let mut selected = [false; TASKS];
        selected[key.slot()] = true;
        for _ in 0..TASKS {
            for t in self.tasks.iter().flatten() {
                if t.parent
                    .is_some_and(|p| self.task(p).is_ok() && selected[p.slot()])
                {
                    selected[t.key.slot()] = true;
                }
            }
        }
        let mut count = 0;
        for (i, chosen) in selected.into_iter().enumerate() {
            if chosen {
                if let Some(t) = self.tasks[i] {
                    self.stop(t.key, reason)?;
                    count += 1;
                }
            }
        }
        Ok(count)
    }
    pub fn reap(&mut self, key: TaskKey) -> Result<StoppedTask, ScheduleError> {
        if self
            .tasks
            .iter()
            .flatten()
            .any(|t| t.execution_owner == Some(key))
        {
            return Err(ScheduleError::Busy);
        }
        let proof = self.stopped(key)?;
        self.tasks[key.slot()] = None;
        Ok(proof)
    }
    /// Off-CPU proof without removing the observable terminal status.
    pub fn stopped(&self, key: TaskKey) -> Result<StoppedTask, ScheduleError> {
        self.context_stopped(key)?;
        for t in self
            .tasks
            .iter()
            .flatten()
            .filter(|t| t.execution_owner == Some(key))
        {
            self.context_stopped(t.key)?;
        }
        Ok(StoppedTask { key })
    }
    /// Only proves this context detached; it cannot authorize shared-space
    /// destruction. stopped() additionally proves every group member stopped.
    pub fn context_stopped(&self, key: TaskKey) -> Result<(), ScheduleError> {
        if self.current.contains(&Some(key)) || !matches!(self.task(key)?.state, State::Stopped(_))
        {
            return Err(ScheduleError::Busy);
        }
        Ok(())
    }
}
