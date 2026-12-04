//! Bounded control plane. Try-gates never wait for an interrupted owner.
use super::{buffer::Gate, Event, Identity, Severity, STAMP_VALID, TASK_VALID};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlError {
    Busy,
    Stale,
    Permission,
    Invalid,
    Exhausted,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceDecision {
    Inactive,
    Filtered,
    Sampled,
    Accepted { session: u64 },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Filter {
    pub kinds: u64,
    pub id: u32,
    pub module: u16,
    pub cpu: u16,
    pub minimum: Severity,
    pub identity: Identity,
    pub identity_enabled: bool,
    pub time_enabled: bool,
    pub domain: u64,
    pub begin: u64,
    pub end: u64,
    pub sample_every: u32,
}
impl Filter {
    pub const ALL: Self = Self {
        kinds: 0xffff,
        id: u32::MAX,
        module: u16::MAX,
        cpu: u16::MAX,
        minimum: Severity::Trace,
        identity: Identity::UNKNOWN,
        identity_enabled: false,
        time_enabled: false,
        domain: 0,
        begin: 0,
        end: u64::MAX,
        sample_every: 1,
    };
    pub fn validate(&self) -> Result<(), ControlError> {
        if self.kinds == 0
            || self.kinds & !0xffff != 0
            || self.sample_every == 0
            || self.time_enabled && (self.domain == 0 || self.begin > self.end)
            || self.identity_enabled
                && (self.identity.namespace == 0
                    || self.identity.generation == 0
                    || self.identity.pid == 0)
        {
            Err(ControlError::Invalid)
        } else {
            Ok(())
        }
    }
    pub fn matches(&self, event: &Event) -> bool {
        self.kinds & event.kind.mask() != 0
            && (self.id == u32::MAX || self.id == event.id)
            && (self.module == u16::MAX || self.module == event.module)
            && (self.cpu == u16::MAX || self.cpu == event.cpu)
            && event.severity >= self.minimum
            && (!self.identity_enabled
                || event.flags & TASK_VALID != 0 && self.identity == event.identity)
            && (!self.time_enabled
                || event.clock.flags & STAMP_VALID != 0
                    && event.clock.domain == self.domain
                    && event.clock.ticks >= self.begin
                    && event.clock.ticks <= self.end)
    }
    fn words(self) -> [u64; 11] {
        [
            self.kinds,
            u64::from(self.module)
                | (u64::from(self.cpu) << 16)
                | ((self.minimum as u64) << 32)
                | (u64::from(self.identity_enabled) << 40)
                | (u64::from(self.time_enabled) << 41),
            self.identity.namespace,
            u64::from(self.identity.slot) | (u64::from(self.identity.generation) << 32),
            self.identity.pid,
            self.identity.tid,
            self.domain,
            self.begin,
            self.end,
            u64::from(self.sample_every),
            u64::from(self.id),
        ]
    }
    fn from_words(w: [u64; 11]) -> Self {
        let minimum = match (w[1] >> 32) & 255 {
            0 => Severity::Trace,
            1 => Severity::Debug,
            2 => Severity::Info,
            3 => Severity::Warning,
            4 => Severity::Error,
            _ => Severity::Fatal,
        };
        Self {
            kinds: w[0],
            id: w[10] as u32,
            module: w[1] as u16,
            cpu: (w[1] >> 16) as u16,
            minimum,
            identity: Identity {
                namespace: w[2],
                slot: w[3] as u32,
                generation: (w[3] >> 32) as u32,
                pid: w[4],
                tid: w[5],
            },
            identity_enabled: w[1] & (1 << 40) != 0,
            time_enabled: w[1] & (1 << 41) != 0,
            domain: w[6],
            begin: w[7],
            end: w[8],
            sample_every: w[9] as u32,
        }
    }
}
fn owner_words(o: Identity) -> [u64; 4] {
    [
        o.namespace,
        u64::from(o.slot) | (u64::from(o.generation) << 32),
        o.pid,
        o.tid,
    ]
}
fn owner_read(w: &[AtomicU64; 4]) -> Identity {
    let w = core::array::from_fn::<_, 4, _>(|i| w[i].load(Ordering::Relaxed));
    Identity {
        namespace: w[0],
        slot: w[1] as u32,
        generation: (w[1] >> 32) as u32,
        pid: w[2],
        tid: w[3],
    }
}
fn owner_write(w: &[AtomicU64; 4], owner: Identity) {
    for (a, v) in w.iter().zip(owner_words(owner)) {
        a.store(v, Ordering::Relaxed);
    }
}
// An observed session may be stopped while its control gate is held. A later
// start publishes a distinct, non-reused generation, so a stale revoker cannot
// deactivate that replacement even if it observed the replacement's owner.
fn revoke_generation(
    active_generation: &AtomicU64,
    owner_words: &[AtomicU64; 4],
    owner: Identity,
    generation: u64,
) -> bool {
    generation != 0
        && owner_read(owner_words) == owner
        && active_generation
            .compare_exchange(generation, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
}
fn valid_owner(owner: Identity) -> Result<(), ControlError> {
    if owner.namespace == 0 || owner.generation == 0 || owner.pid == 0 {
        Err(ControlError::Invalid)
    } else {
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceStatus {
    pub active: bool,
    pub generation: u64,
    pub owner: Identity,
    pub filter: Filter,
    pub seen: u64,
    pub accepted: u64,
    pub filtered: u64,
    pub sampled: u64,
    pub contention: u64,
    pub exhausted: bool,
}
pub struct TraceControl {
    gate: AtomicBool,
    active_generation: AtomicU64,
    generation: AtomicU64,
    owner: [AtomicU64; 4],
    filter: [AtomicU64; 11],
    seen: AtomicU64,
    accepted: AtomicU64,
    filtered: AtomicU64,
    sampled: AtomicU64,
    contention: AtomicU64,
    exhausted: AtomicBool,
}
impl Default for TraceControl {
    fn default() -> Self {
        Self::new()
    }
}
impl TraceControl {
    pub const fn new() -> Self {
        Self {
            gate: AtomicBool::new(false),
            active_generation: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            owner: [const { AtomicU64::new(0) }; 4],
            filter: [const { AtomicU64::new(0) }; 11],
            seen: AtomicU64::new(0),
            accepted: AtomicU64::new(0),
            filtered: AtomicU64::new(0),
            sampled: AtomicU64::new(0),
            contention: AtomicU64::new(0),
            exhausted: AtomicBool::new(false),
        }
    }
    fn lock(&self) -> Result<Gate<'_>, ControlError> {
        Gate::take(&self.gate).map_err(|_| {
            self.contention.fetch_add(1, Ordering::Relaxed);
            ControlError::Busy
        })
    }
    fn filter(&self) -> Filter {
        Filter::from_words(core::array::from_fn(|i| {
            self.filter[i].load(Ordering::Relaxed)
        }))
    }
    pub fn active(&self) -> bool {
        self.active_generation.load(Ordering::Acquire) != 0
    }
    pub fn start(&self, owner: Identity, filter: Filter) -> Result<u64, ControlError> {
        valid_owner(owner)?;
        filter.validate()?;
        let _gate = self.lock()?;
        if self.active_generation.load(Ordering::Acquire) != 0 {
            return Err(ControlError::Busy);
        }
        let generation = self
            .generation
            .load(Ordering::Relaxed)
            .checked_add(1)
            .ok_or(ControlError::Exhausted)?;
        owner_write(&self.owner, owner);
        for (a, v) in self.filter.iter().zip(filter.words()) {
            a.store(v, Ordering::Relaxed);
        }
        for c in [
            &self.seen,
            &self.accepted,
            &self.filtered,
            &self.sampled,
            &self.contention,
        ] {
            c.store(0, Ordering::Relaxed);
        }
        self.exhausted.store(false, Ordering::Relaxed);
        self.generation.store(generation, Ordering::Relaxed);
        self.active_generation.store(generation, Ordering::Release);
        Ok(generation)
    }
    pub fn stop(&self, owner: Identity, generation: u64) -> Result<(), ControlError> {
        let _gate = self.lock()?;
        if self.generation.load(Ordering::Relaxed) != generation {
            return Err(ControlError::Stale);
        }
        if owner_read(&self.owner) != owner {
            return Err(ControlError::Permission);
        }
        self.active_generation.store(0, Ordering::Release);
        Ok(())
    }
    pub fn revoke(&self, owner: Identity) -> Result<bool, ControlError> {
        let generation = self.active_generation.load(Ordering::Acquire);
        Ok(revoke_generation(
            &self.active_generation,
            &self.owner,
            owner,
            generation,
        ))
    }
    /// A target exit stops only the exact active session it observed.
    /// No gate acquisition: an interrupted controller cannot block teardown.
    pub fn revoke_target(&self, target: Identity) -> bool {
        let generation = self.active_generation.load(Ordering::Acquire);
        let filter = self.filter();
        generation != 0
            && filter.identity_enabled
            && filter.identity == target
            && self
                .active_generation
                .compare_exchange(generation, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
    }
    pub fn status(&self) -> Result<TraceStatus, ControlError> {
        let _gate = self.lock()?;
        Ok(TraceStatus {
            active: self.active_generation.load(Ordering::Acquire) != 0,
            generation: self.generation.load(Ordering::Relaxed),
            owner: owner_read(&self.owner),
            filter: self.filter(),
            seen: self.seen.load(Ordering::Relaxed),
            accepted: self.accepted.load(Ordering::Relaxed),
            filtered: self.filtered.load(Ordering::Relaxed),
            sampled: self.sampled.load(Ordering::Relaxed),
            contention: self.contention.load(Ordering::Relaxed),
            exhausted: self.exhausted.load(Ordering::Relaxed),
        })
    }
    /// Filter and deterministic thinning; never claims causal order across CPUs.
    pub fn select(&self, event: &Event) -> Result<TraceDecision, ControlError> {
        if !self.active() {
            return Ok(TraceDecision::Inactive);
        }
        let _gate = self.lock()?;
        if self.active_generation.load(Ordering::Acquire) == 0 {
            return Ok(TraceDecision::Inactive);
        }
        let count = self.seen.load(Ordering::Relaxed);
        let Some(next) = count.checked_add(1) else {
            self.active_generation.store(0, Ordering::Release);
            self.exhausted.store(true, Ordering::Release);
            return Err(ControlError::Exhausted);
        };
        self.seen.store(next, Ordering::Relaxed);
        let filter = self.filter();
        if !filter.matches(event) {
            self.filtered.fetch_add(1, Ordering::Relaxed);
            return Ok(TraceDecision::Filtered);
        }
        if !count.is_multiple_of(u64::from(filter.sample_every)) {
            self.sampled.fetch_add(1, Ordering::Relaxed);
            return Ok(TraceDecision::Sampled);
        }
        self.accepted.fetch_add(1, Ordering::Relaxed);
        Ok(TraceDecision::Accepted {
            session: self.generation.load(Ordering::Relaxed),
        })
    }
    pub fn accepts(&self, event: &Event) -> Result<bool, ControlError> {
        Ok(core::matches!(
            self.select(event)?,
            TraceDecision::Accepted { .. }
        ))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileStatus {
    pub active: bool,
    pub generation: u64,
    pub owner: Identity,
    pub every: u32,
    pub seen: u64,
    pub accepted: u64,
    pub contention: u64,
    pub exhausted: bool,
}
pub struct ProfileControl {
    gate: AtomicBool,
    active_generation: AtomicU64,
    generation: AtomicU64,
    owner: [AtomicU64; 4],
    every: AtomicU64,
    seen: [AtomicU64; 16],
    accepted: AtomicU64,
    contention: AtomicU64,
    exhausted: AtomicBool,
}
impl Default for ProfileControl {
    fn default() -> Self {
        Self::new()
    }
}
impl ProfileControl {
    pub fn session_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
    pub const fn new() -> Self {
        Self {
            gate: AtomicBool::new(false),
            active_generation: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            owner: [const { AtomicU64::new(0) }; 4],
            every: AtomicU64::new(1),
            seen: [const { AtomicU64::new(0) }; 16],
            accepted: AtomicU64::new(0),
            contention: AtomicU64::new(0),
            exhausted: AtomicBool::new(false),
        }
    }
    fn lock(&self) -> Result<Gate<'_>, ControlError> {
        Gate::take(&self.gate).map_err(|_| {
            self.contention.fetch_add(1, Ordering::Relaxed);
            ControlError::Busy
        })
    }
    pub fn active(&self) -> bool {
        self.active_generation.load(Ordering::Acquire) != 0
    }
    pub fn start(&self, owner: Identity, every: u32) -> Result<u64, ControlError> {
        valid_owner(owner)?;
        if every == 0 || every > 1_000_000 {
            return Err(ControlError::Invalid);
        }
        let _gate = self.lock()?;
        if self.active_generation.load(Ordering::Acquire) != 0 {
            return Err(ControlError::Busy);
        }
        let generation = self
            .generation
            .load(Ordering::Relaxed)
            .checked_add(1)
            .ok_or(ControlError::Exhausted)?;
        owner_write(&self.owner, owner);
        self.every.store(u64::from(every), Ordering::Relaxed);
        for c in &self.seen {
            c.store(0, Ordering::Relaxed);
        }
        self.accepted.store(0, Ordering::Relaxed);
        self.contention.store(0, Ordering::Relaxed);
        self.exhausted.store(false, Ordering::Relaxed);
        self.generation.store(generation, Ordering::Relaxed);
        self.active_generation.store(generation, Ordering::Release);
        Ok(generation)
    }
    pub fn stop(&self, owner: Identity, generation: u64) -> Result<(), ControlError> {
        let _gate = self.lock()?;
        if self.generation.load(Ordering::Relaxed) != generation {
            return Err(ControlError::Stale);
        }
        if owner_read(&self.owner) != owner {
            return Err(ControlError::Permission);
        }
        self.active_generation.store(0, Ordering::Release);
        Ok(())
    }
    pub fn revoke(&self, owner: Identity) -> Result<bool, ControlError> {
        let generation = self.active_generation.load(Ordering::Acquire);
        Ok(revoke_generation(
            &self.active_generation,
            &self.owner,
            owner,
            generation,
        ))
    }
    pub fn status(&self) -> Result<ProfileStatus, ControlError> {
        let _gate = self.lock()?;
        Ok(ProfileStatus {
            active: self.active_generation.load(Ordering::Acquire) != 0,
            generation: self.generation.load(Ordering::Relaxed),
            owner: owner_read(&self.owner),
            every: self.every.load(Ordering::Relaxed) as u32,
            seen: self
                .seen
                .iter()
                .fold(0u64, |sum, n| sum.saturating_add(n.load(Ordering::Relaxed))),
            accepted: self.accepted.load(Ordering::Relaxed),
            contention: self.contention.load(Ordering::Relaxed),
            exhausted: self.exhausted.load(Ordering::Relaxed),
        })
    }
    pub fn sample_due(&self, cpu: u16) -> bool {
        if !super::enabled() || !self.active() {
            return false;
        }
        let Some(seen) = self.seen.get(cpu as usize) else {
            return false;
        };
        let Ok(_gate) = self.lock() else {
            return false;
        };
        if self.active_generation.load(Ordering::Acquire) == 0 {
            return false;
        }
        let count = seen.load(Ordering::Relaxed);
        let Some(next) = count.checked_add(1) else {
            self.active_generation.store(0, Ordering::Release);
            self.exhausted.store(true, Ordering::Release);
            return false;
        };
        seen.store(next, Ordering::Relaxed);
        if !count.is_multiple_of(self.every.load(Ordering::Relaxed)) {
            return false;
        }
        if self.accepted.fetch_add(1, Ordering::Relaxed) == u64::MAX {
            self.exhausted.store(true, Ordering::Release);
            self.active_generation.store(0, Ordering::Release);
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::{
        revoke_generation, ControlError, Filter, Gate, Identity, Ordering, ProfileControl,
        TraceControl,
    };
    use std::{assert, assert_eq, assert_ne};

    const OWNER: Identity = Identity {
        namespace: 3,
        slot: 2,
        generation: 7,
        pid: 11,
        tid: 13,
    };
    const FOREIGN: Identity = Identity { tid: 17, ..OWNER };

    #[test]
    fn target_revoke_is_nonblocking_and_requires_the_complete_identity() {
        let control = TraceControl::new();
        let filter = Filter {
            identity: FOREIGN,
            identity_enabled: true,
            ..Filter::ALL
        };
        let generation = control.start(OWNER, filter).unwrap();
        let gate = Gate::take(&control.gate).unwrap();
        for changed in [
            Identity {
                namespace: FOREIGN.namespace + 1,
                ..FOREIGN
            },
            Identity {
                slot: FOREIGN.slot + 1,
                ..FOREIGN
            },
            Identity {
                generation: FOREIGN.generation + 1,
                ..FOREIGN
            },
            Identity {
                pid: FOREIGN.pid + 1,
                ..FOREIGN
            },
            Identity {
                tid: FOREIGN.tid + 1,
                ..FOREIGN
            },
        ] {
            assert!(!control.revoke_target(changed));
            assert_eq!(
                control.active_generation.load(Ordering::Acquire),
                generation
            );
        }
        assert!(control.revoke_target(FOREIGN));
        assert!(!control.active());
        assert!(!control.revoke_target(FOREIGN));
        assert_eq!(control.contention.load(Ordering::Relaxed), 0);
        drop(gate);
        control.start(OWNER, Filter::ALL).unwrap();
        assert!(
            !control.revoke_target(FOREIGN),
            "an unfiltered session has no target lease"
        );
        assert!(control.active());
    }

    #[test]
    fn old_target_exit_preserves_each_replacement_identity_component() {
        let control = TraceControl::new();
        let old = Filter {
            identity: FOREIGN,
            identity_enabled: true,
            ..Filter::ALL
        };
        let mut last = control.start(OWNER, old).unwrap();
        assert!(control.revoke_target(FOREIGN));
        for replacement in [
            Identity {
                namespace: FOREIGN.namespace + 1,
                ..FOREIGN
            },
            Identity {
                slot: FOREIGN.slot + 1,
                ..FOREIGN
            },
            Identity {
                generation: FOREIGN.generation + 1,
                ..FOREIGN
            },
            Identity {
                pid: FOREIGN.pid + 1,
                ..FOREIGN
            },
            Identity {
                tid: FOREIGN.tid + 1,
                ..FOREIGN
            },
        ] {
            let generation = control
                .start(
                    OWNER,
                    Filter {
                        identity: replacement,
                        ..old
                    },
                )
                .unwrap();
            assert!(generation > last);
            assert!(
                !control.revoke_target(FOREIGN),
                "a retired target stopped its replacement"
            );
            let status = control.status().unwrap();
            assert!(status.active);
            assert_eq!(
                (status.generation, status.filter.identity),
                (generation, replacement)
            );
            assert!(control.revoke_target(replacement));
            last = generation;
        }
    }

    #[test]
    fn trace_revoke_bypasses_busy_gate_and_preserves_foreign_owner() {
        let control = TraceControl::new();
        control.start(OWNER, Filter::ALL).unwrap();
        let gate = Gate::take(&control.gate).unwrap();
        assert_eq!(control.revoke(OWNER), Ok(true));
        assert!(!control.active());
        assert_eq!(control.revoke(OWNER), Ok(false));
        assert_eq!(control.contention.load(Ordering::Relaxed), 0);
        drop(gate);
        assert!(!control.status().unwrap().active);
        control.start(OWNER, Filter::ALL).unwrap();
        let gate = Gate::take(&control.gate).unwrap();
        assert_eq!(control.revoke(FOREIGN), Ok(false));
        assert!(control.active());
        drop(gate);
        assert_eq!(control.revoke(OWNER), Ok(true));
    }

    #[test]
    fn profile_revoke_bypasses_busy_gate_and_preserves_foreign_owner() {
        let control = ProfileControl::new();
        control.start(OWNER, 1).unwrap();
        let gate = Gate::take(&control.gate).unwrap();
        assert_eq!(control.revoke(OWNER), Ok(true));
        assert!(!control.active());
        assert_eq!(control.revoke(OWNER), Ok(false));
        assert_eq!(control.contention.load(Ordering::Relaxed), 0);
        drop(gate);
        assert!(!control.status().unwrap().active);
        control.start(OWNER, 1).unwrap();
        let gate = Gate::take(&control.gate).unwrap();
        assert_eq!(control.revoke(FOREIGN), Ok(false));
        assert!(control.active());
        drop(gate);
        assert_eq!(control.revoke(OWNER), Ok(true));
    }

    #[test]
    fn trace_stale_revoker_cannot_stop_replacement_session() {
        let control = TraceControl::new();
        let stale_generation = control.start(OWNER, Filter::ALL).unwrap();
        assert_eq!(control.revoke(OWNER), Ok(true));
        let current_generation = control.start(OWNER, Filter::ALL).unwrap();
        assert_ne!(stale_generation, current_generation);
        assert!(!revoke_generation(
            &control.active_generation,
            &control.owner,
            OWNER,
            stale_generation,
        ));
        assert!(control.active());
        assert_eq!(control.status().unwrap().generation, current_generation);
        assert_eq!(control.revoke(OWNER), Ok(true));
    }

    #[test]
    fn profile_stale_revoker_cannot_stop_replacement_session() {
        let control = ProfileControl::new();
        let stale_generation = control.start(OWNER, 1).unwrap();
        assert_eq!(control.revoke(OWNER), Ok(true));
        let current_generation = control.start(OWNER, 2).unwrap();
        assert_ne!(stale_generation, current_generation);
        assert!(!revoke_generation(
            &control.active_generation,
            &control.owner,
            OWNER,
            stale_generation,
        ));
        assert!(control.active());
        assert_eq!(control.status().unwrap().generation, current_generation);
        assert_eq!(control.revoke(OWNER), Ok(true));
    }

    #[test]
    fn trace_profile_generation_exhaustion_never_reuses_revocation_key() {
        let trace = TraceControl::new();
        trace.generation.store(u64::MAX - 1, Ordering::Relaxed);
        assert_eq!(trace.start(OWNER, Filter::ALL), Ok(u64::MAX));
        assert_eq!(trace.revoke(OWNER), Ok(true));
        assert_eq!(
            trace.start(OWNER, Filter::ALL),
            Err(ControlError::Exhausted)
        );
        assert!(!trace.active());
        let profile = ProfileControl::new();
        profile.generation.store(u64::MAX - 1, Ordering::Relaxed);
        assert_eq!(profile.start(OWNER, 1), Ok(u64::MAX));
        assert_eq!(profile.revoke(OWNER), Ok(true));
        assert_eq!(profile.start(OWNER, 1), Err(ControlError::Exhausted));
        assert!(!profile.active());
    }
}
