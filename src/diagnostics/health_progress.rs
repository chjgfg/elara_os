//! Bounded per-channel backlog age; observation time is not a device completion clock.
use super::{buffer::Gate, Cursor, RecordError, Stamp, STAMP_VALID};
use core::sync::atomic::{fence, AtomicBool, AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrainHealthError {
    Cpu,
    Busy,
    ClockUnavailable,
    ClockDomain,
    ClockReversed,
    InvalidGeneration,
    InvalidCursor,
    Exhausted,
    ProgressUnavailable,
    Recorder(RecordError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrainChannel {
    pub generation: u64,
    pub earliest: u64,
    pub latest: u64,
    pub cursor: Cursor,
}
impl DrainChannel {
    fn backlog(self, cpu: usize) -> Result<u64, DrainHealthError> {
        if self.generation == 0 {
            return Err(DrainHealthError::InvalidGeneration);
        }
        if self.cursor.generation > self.generation {
            return Err(DrainHealthError::InvalidGeneration);
        }
        if self.cursor.generation == 0 && self.cursor.sequence != 0 {
            return Err(DrainHealthError::InvalidCursor);
        }
        let next = self
            .latest
            .checked_add(1)
            .ok_or(DrainHealthError::Exhausted)?;
        if self.earliest == 0 || self.earliest > next || self.cursor.cpu as usize != cpu {
            return Err(DrainHealthError::InvalidCursor);
        }
        // A cleared ring must not inherit a large sequence from its old generation.
        let cursor = if self.cursor.generation == self.generation {
            self.cursor.sequence.max(self.earliest)
        } else {
            self.earliest
        };
        next.checked_sub(cursor)
            .ok_or(DrainHealthError::InvalidCursor)
    }
}

struct Progress {
    version: AtomicU64,
    generation: AtomicU64,
    candidate_tick: AtomicU64,
    unavailable: AtomicBool,
}
impl Progress {
    const fn new() -> Self {
        Self {
            version: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            candidate_tick: AtomicU64::new(0),
            unavailable: AtomicBool::new(false),
        }
    }
    fn confirm(&self, generation: u64, candidate_tick: u64) -> Result<(), DrainHealthError> {
        let result = self.publish(generation, candidate_tick);
        if result.is_err() {
            // A successful append with an unrecorded progress stamp is incomplete,
            // never evidence of a definite stall. A later confirmed append repairs it.
            self.unavailable.store(true, Ordering::Release);
        }
        result
    }
    fn publish(&self, generation: u64, candidate_tick: u64) -> Result<(), DrainHealthError> {
        if generation == 0 {
            return Err(DrainHealthError::InvalidGeneration);
        }
        let version = self.version.load(Ordering::Acquire);
        if version & 1 != 0 {
            return Err(DrainHealthError::Busy);
        }
        let published = version.checked_add(2).ok_or(DrainHealthError::Exhausted)?;
        self.version
            .compare_exchange(version, version + 1, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| DrainHealthError::Busy)?;
        let old_generation = self.generation.load(Ordering::Relaxed);
        let old_tick = self.candidate_tick.load(Ordering::Relaxed);
        let result = if old_generation > generation {
            Err(DrainHealthError::InvalidGeneration)
        } else if old_generation != 0 && candidate_tick < old_tick {
            Err(DrainHealthError::ClockReversed)
        } else {
            self.generation.store(generation, Ordering::Relaxed);
            self.candidate_tick.store(candidate_tick, Ordering::Relaxed);
            self.unavailable.store(false, Ordering::Relaxed);
            Ok(())
        };
        self.version.store(published, Ordering::Release);
        result
    }
    fn snapshot(&self) -> Result<(u64, u64), DrainHealthError> {
        if self.unavailable.load(Ordering::Acquire) {
            return Err(DrainHealthError::ProgressUnavailable);
        }
        let version = self.version.load(Ordering::Acquire);
        if version & 1 != 0 {
            return Err(DrainHealthError::Busy);
        }
        let generation = self.generation.load(Ordering::Relaxed);
        let candidate_tick = self.candidate_tick.load(Ordering::Relaxed);
        fence(Ordering::Acquire);
        if self.version.load(Ordering::Relaxed) != version {
            return Err(DrainHealthError::Busy);
        }
        if self.unavailable.load(Ordering::Acquire) {
            return Err(DrainHealthError::ProgressUnavailable);
        }
        Ok((generation, candidate_tick))
    }
}

#[derive(Clone, Copy)]
struct Pending {
    generation: u64,
    since: u64,
    active: bool,
}
struct Channel {
    progress: Progress,
    generation: AtomicU64,
    since: AtomicU64,
    active: AtomicBool,
}
impl Channel {
    const fn new() -> Self {
        Self {
            progress: Progress::new(),
            generation: AtomicU64::new(0),
            since: AtomicU64::new(0),
            active: AtomicBool::new(false),
        }
    }
}

/// One observation gate, one bounded publication attempt per successful append.
/// No allocations, waiting, Runtime callbacks, or second resource ledger.
pub struct DrainHealth<const C: usize> {
    gate: AtomicBool,
    domain: AtomicU64,
    previous: AtomicU64,
    channels: [Channel; C],
}
impl<const C: usize> Default for DrainHealth<C> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const C: usize> DrainHealth<C> {
    pub const fn new() -> Self {
        Self {
            gate: AtomicBool::new(false),
            domain: AtomicU64::new(0),
            previous: AtomicU64::new(0),
            channels: [const { Channel::new() }; C],
        }
    }
    /// Call only after write, flush and ledger confirmation. The tick belongs to
    /// that append's candidate/admission observation, not its exact completion.
    pub fn confirmed(
        &self,
        cpu: usize,
        generation: u64,
        candidate_tick: u64,
    ) -> Result<(), DrainHealthError> {
        self.channels
            .get(cpu)
            .ok_or(DrainHealthError::Cpu)?
            .progress
            .confirm(generation, candidate_tick)
    }
    pub fn observe(
        &self,
        stamp: Stamp,
        input: [DrainChannel; C],
    ) -> Result<(u64, Stamp), DrainHealthError> {
        if stamp.flags & STAMP_VALID == 0 || stamp.domain == 0 {
            return Err(DrainHealthError::ClockUnavailable);
        }
        let _gate = Gate::take(&self.gate).map_err(|_| DrainHealthError::Busy)?;
        let domain = self.domain.load(Ordering::Relaxed);
        if domain != 0 && domain != stamp.domain {
            return Err(DrainHealthError::ClockDomain);
        }
        if domain != 0 && stamp.ticks < self.previous.load(Ordering::Relaxed) {
            return Err(DrainHealthError::ClockReversed);
        }
        let mut pending = [Pending {
            generation: 0,
            since: 0,
            active: false,
        }; C];
        let mut backlog = 0u64;
        let mut oldest = Stamp::UNKNOWN;
        for (cpu, (channel, observation)) in self.channels.iter().zip(input).enumerate() {
            let depth = observation.backlog(cpu)?;
            backlog = backlog
                .checked_add(depth)
                .ok_or(DrainHealthError::Exhausted)?;
            let mut state = Pending {
                generation: observation.generation,
                since: channel.since.load(Ordering::Relaxed),
                active: depth != 0,
            };
            if depth != 0 {
                if !channel.active.load(Ordering::Relaxed)
                    || channel.generation.load(Ordering::Relaxed) != observation.generation
                {
                    state.since = stamp.ticks;
                }
                let (generation, candidate_tick) = channel.progress.snapshot()?;
                if generation > observation.generation {
                    return Err(DrainHealthError::InvalidGeneration);
                }
                if generation == observation.generation {
                    if candidate_tick > stamp.ticks {
                        return Err(DrainHealthError::ClockReversed);
                    }
                    state.since = state.since.max(candidate_tick);
                }
                if oldest.flags & STAMP_VALID == 0 || state.since < oldest.ticks {
                    oldest = Stamp {
                        ticks: state.since,
                        ..stamp
                    };
                }
            }
            pending[cpu] = state;
        }
        // Invalid/incomplete input above never partially advances the baseline.
        for (channel, state) in self.channels.iter().zip(pending) {
            channel
                .generation
                .store(state.generation, Ordering::Relaxed);
            channel.since.store(state.since, Ordering::Relaxed);
            channel.active.store(state.active, Ordering::Relaxed);
        }
        self.domain.store(stamp.domain, Ordering::Relaxed);
        self.previous.store(stamp.ticks, Ordering::Relaxed);
        Ok((backlog, oldest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::assert_eq;

    #[test]
    fn missed_confirmation_is_typed_unavailable_until_a_confirmed_repair() {
        let health = DrainHealth::<1>::new();
        health.channels[0]
            .progress
            .version
            .store(1, Ordering::Relaxed);
        assert_eq!(health.confirmed(0, 1, 0), Err(DrainHealthError::Busy));
        health.channels[0]
            .progress
            .version
            .store(2, Ordering::Relaxed);
        assert_eq!(
            health.channels[0].progress.snapshot(),
            Err(DrainHealthError::ProgressUnavailable)
        );
        health.confirmed(0, 1, 0).unwrap();
        assert_eq!(health.channels[0].progress.snapshot(), Ok((1, 0)));
    }

    #[test]
    fn progress_and_observation_use_distinct_nonblocking_gates() {
        let health = DrainHealth::<1>::new();
        let _held = Gate::take(&health.gate).unwrap();
        assert_eq!(health.confirmed(0, 1, 0), Ok(()));
        assert_eq!(health.channels[0].progress.snapshot(), Ok((1, 0)));
    }

    #[test]
    fn partial_publication_and_version_exhaustion_fail_closed() {
        let health = DrainHealth::<1>::new();
        health.channels[0]
            .progress
            .version
            .store(1, Ordering::Relaxed);
        assert_eq!(
            health.channels[0].progress.snapshot(),
            Err(DrainHealthError::Busy)
        );
        health.channels[0]
            .progress
            .version
            .store(u64::MAX - 1, Ordering::Relaxed);
        assert_eq!(health.confirmed(0, 1, 0), Err(DrainHealthError::Exhausted));
        assert_eq!(
            health.channels[0].progress.snapshot(),
            Err(DrainHealthError::ProgressUnavailable)
        );
    }
}
