//! Per-CPU bounded try gates serialize readers and writers, never spin.
//! An IRQ interrupting its CPU's writer loses one event with Contention.
//! Atomic word backing additionally keeps safe Rust free of interior pointers.
use super::{
    Event, FormatError, Kind, Severity, TraceDecision, BOOT_VALID, BUILD_VALID, EVENT_BYTES,
};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
const WORDS: usize = EVENT_BYTES / 8;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cursor {
    pub cpu: u16,
    pub generation: u64,
    pub sequence: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    Disabled,
    Cpu,
    Capacity,
    Busy,
    Frozen,
    Exhausted,
    Stale { generation: u64 },
    Unpublished,
    Corrupt(FormatError),
    InvalidCursor,
    InvalidMetadata,
    Filtered,
    Sampled,
}
// Fixed-size no-allocation return value; boxing would require a kernel heap.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Read {
    Record { event: Event, next: Cursor },
    Gap { missed: u64, next: Cursor },
    End { next: Cursor },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Loss {
    Filtered = 0,
    Sampled = 1,
    Overwritten = 2,
    Capacity = 3,
    Contention = 4,
    Backend = 5,
    Encoding = 6,
    Frozen = 7,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LossCounters {
    pub filtered: u64,
    pub sampled: u64,
    pub overwritten: u64,
    pub capacity: u64,
    pub contention: u64,
    pub backend: u64,
    pub encoding: u64,
    pub frozen: u64,
    pub overflow: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferStatus {
    pub generation: u64,
    pub earliest: u64,
    pub latest: u64,
    pub capacity: usize,
    pub used: usize,
    pub frozen: bool,
    pub losses: LossCounters,
}
pub(crate) struct Gate<'a>(&'a AtomicBool);
impl<'a> Gate<'a> {
    pub(crate) fn take(gate: &'a AtomicBool) -> Result<Self, ()> {
        gate.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map(|_| Self(gate))
            .map_err(|_| ())
    }
}
impl Drop for Gate<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
struct Slot {
    published: AtomicU64,
    words: [AtomicU64; WORDS],
}
impl Slot {
    const fn new() -> Self {
        Self {
            published: AtomicU64::new(0),
            words: [const { AtomicU64::new(0) }; WORDS],
        }
    }
}
struct CpuBuffer<const N: usize> {
    gate: AtomicBool,
    generation: AtomicU64,
    next: AtomicU64,
    frozen: AtomicBool,
    losses: [AtomicU64; 8],
    loss_overflow: AtomicBool,
    slots: [Slot; N],
}
impl<const N: usize> CpuBuffer<N> {
    const fn new() -> Self {
        Self {
            gate: AtomicBool::new(false),
            generation: AtomicU64::new(1),
            next: AtomicU64::new(1),
            frozen: AtomicBool::new(false),
            losses: [const { AtomicU64::new(0) }; 8],
            loss_overflow: AtomicBool::new(false),
            slots: [const { Slot::new() }; N],
        }
    }
    fn lost(&self, loss: Loss) {
        if self.losses[loss as usize].fetch_add(1, Ordering::Relaxed) == u64::MAX {
            self.loss_overflow.store(true, Ordering::Relaxed);
        }
    }
    fn lock(&self) -> Result<Gate<'_>, RecordError> {
        Gate::take(&self.gate).map_err(|_| {
            self.lost(Loss::Contention);
            RecordError::Busy
        })
    }
    fn counts(&self) -> LossCounters {
        let a = core::array::from_fn::<_, 8, _>(|i| self.losses[i].load(Ordering::Relaxed));
        LossCounters {
            filtered: a[0],
            sampled: a[1],
            overwritten: a[2],
            capacity: a[3],
            contention: a[4],
            backend: a[5],
            encoding: a[6],
            frozen: a[7],
            overflow: self.loss_overflow.load(Ordering::Relaxed),
        }
    }
}
pub struct Recorder<const CPUS: usize, const N: usize> {
    cpus: [CpuBuffer<N>; CPUS],
    metadata: AtomicU64,
    boot: AtomicU64,
    build: [AtomicU64; 4],
    live_filters: bool,
}
impl<const CPUS: usize, const N: usize> Default for Recorder<CPUS, N> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const CPUS: usize, const N: usize> Recorder<CPUS, N> {
    pub const fn new() -> Self {
        Self {
            cpus: [const { CpuBuffer::new() }; CPUS],
            metadata: AtomicU64::new(0),
            boot: AtomicU64::new(0),
            build: [const { AtomicU64::new(0) }; 4],
            live_filters: false,
        }
    }
    pub const fn with_live_filters() -> Self {
        let mut recorder = Self::new();
        recorder.live_filters = true;
        recorder
    }
    /// One-shot metadata, published before bringing up other CPUs. Zero boot is unknown.
    pub fn set_boot(&self, boot: u64, build: [u8; 32]) -> Result<(), RecordError> {
        self.metadata
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|state| {
                if state == 1 {
                    RecordError::Busy
                } else {
                    RecordError::InvalidMetadata
                }
            })?;
        self.boot.store(boot, Ordering::Relaxed);
        for (word, bytes) in self.build.iter().zip(build.chunks_exact(8)) {
            word.store(
                u64::from_le_bytes(bytes.try_into().expect("build word")),
                Ordering::Relaxed,
            );
        }
        self.metadata.store(2, Ordering::Release);
        Ok(())
    }
    pub const fn cpu_count(&self) -> usize {
        CPUS
    }
    pub fn note_loss(&self, cpu: u16, loss: Loss) -> Result<(), RecordError> {
        let c = self.cpus.get(cpu as usize).ok_or(RecordError::Cpu)?;
        c.lost(loss);
        Ok(())
    }
    pub fn emit(&self, mut event: Event) -> Result<Cursor, RecordError> {
        if self.live_filters && !super::enabled() {
            return Err(RecordError::Disabled);
        }
        let c = self.cpus.get(event.cpu as usize).ok_or(RecordError::Cpu)?;
        if N == 0 {
            c.lost(Loss::Capacity);
            return Err(RecordError::Capacity);
        }
        if self.live_filters {
            let detailed = core::matches!(
                event.kind,
                Kind::Schedule
                    | Kind::Syscall
                    | Kind::Memory
                    | Kind::Irq
                    | Kind::Sample
                    | Kind::Device
                    | Kind::File
                    | Kind::Ipc
            ) && event.severity < Severity::Warning;
            if event.kind == Kind::Sample && super::PROFILE.active() {
                event.session = super::PROFILE.session_generation();
            } else {
                match super::TRACE.select(&event) {
                    Ok(TraceDecision::Accepted { session }) => event.session = session,
                    Ok(TraceDecision::Sampled) if detailed => {
                        c.lost(Loss::Sampled);
                        return Err(RecordError::Sampled);
                    }
                    Err(_) if detailed => {
                        c.lost(Loss::Contention);
                        return Err(RecordError::Busy);
                    }
                    _ if detailed => {
                        c.lost(Loss::Filtered);
                        return Err(RecordError::Filtered);
                    }
                    _ => {}
                }
            }
        }
        if self.metadata.load(Ordering::Acquire) == 2 {
            if event.boot == 0 {
                event.boot = self.boot.load(Ordering::Relaxed);
            }
            if event.boot != 0 {
                event.flags |= BOOT_VALID;
            }
            if event.build == [0; 32] {
                for (bytes, word) in event.build.chunks_exact_mut(8).zip(&self.build) {
                    bytes.copy_from_slice(&word.load(Ordering::Relaxed).to_le_bytes());
                }
            }
            if event.build != [0; 32] {
                event.flags |= BUILD_VALID;
            }
        }
        if let Err(error) = event.validate() {
            c.lost(Loss::Encoding);
            return Err(RecordError::Corrupt(error));
        }
        let _gate = c.lock()?;
        if c.frozen.load(Ordering::Relaxed) {
            c.lost(Loss::Frozen);
            return Err(RecordError::Frozen);
        }
        let sequence = c.next.load(Ordering::Relaxed);
        let next = sequence.checked_add(1).ok_or(RecordError::Exhausted)?;
        event.sequence = sequence;
        event.generation = c.generation.load(Ordering::Relaxed);
        let bytes = event.encode();
        let slot = &c.slots[((sequence - 1) % (N as u64)) as usize];
        slot.published.store(0, Ordering::Release);
        for (word, bytes) in slot.words.iter().zip(bytes.chunks_exact(8)) {
            word.store(
                u64::from_le_bytes(bytes.try_into().expect("word")),
                Ordering::Relaxed,
            );
        }
        // This release is the sole publication gate. Never consume partial words.
        slot.published.store(sequence, Ordering::Release);
        c.next.store(next, Ordering::Relaxed);
        if sequence > N as u64 {
            c.lost(Loss::Overwritten);
        }
        Ok(Cursor {
            cpu: event.cpu,
            generation: event.generation,
            sequence,
        })
    }
    pub fn status(&self, cpu: u16) -> Result<BufferStatus, RecordError> {
        let c = self.cpus.get(cpu as usize).ok_or(RecordError::Cpu)?;
        let _gate = c.lock()?;
        let next = c.next.load(Ordering::Relaxed);
        Ok(BufferStatus {
            generation: c.generation.load(Ordering::Relaxed),
            earliest: next.saturating_sub(N as u64).max(1),
            latest: next - 1,
            capacity: N,
            used: (next - 1).min(N as u64) as usize,
            frozen: c.frozen.load(Ordering::Relaxed),
            losses: c.counts(),
        })
    }
    pub fn read(&self, cursor: Cursor) -> Result<Read, RecordError> {
        let c = self.cpus.get(cursor.cpu as usize).ok_or(RecordError::Cpu)?;
        let _gate = c.lock()?;
        let generation = c.generation.load(Ordering::Relaxed);
        let next = c.next.load(Ordering::Relaxed);
        let earliest = next.saturating_sub(N as u64).max(1);
        if cursor.generation != generation && cursor.generation != 0 {
            return Err(RecordError::Stale { generation });
        }
        if cursor.generation == 0 && cursor.sequence != 0 {
            return Err(RecordError::InvalidCursor);
        }
        let sequence = if cursor.sequence == 0 {
            earliest
        } else {
            cursor.sequence
        };
        let at = Cursor {
            cpu: cursor.cpu,
            generation,
            sequence,
        };
        if sequence < earliest {
            return Ok(Read::Gap {
                missed: earliest - sequence,
                next: Cursor {
                    sequence: earliest,
                    ..at
                },
            });
        }
        if sequence == next {
            return Ok(Read::End { next: at });
        }
        if sequence > next {
            return Err(RecordError::InvalidCursor);
        }
        if N == 0 {
            return Err(RecordError::Capacity);
        }
        let slot = &c.slots[((sequence - 1) % (N as u64)) as usize];
        if slot.published.load(Ordering::Acquire) != sequence {
            return Err(RecordError::Unpublished);
        }
        let mut bytes = [0; EVENT_BYTES];
        for (out, word) in bytes.chunks_exact_mut(8).zip(&slot.words) {
            out.copy_from_slice(&word.load(Ordering::Relaxed).to_le_bytes());
        }
        let event = Event::decode(&bytes).map_err(RecordError::Corrupt)?;
        if event.sequence != sequence || event.generation != generation || event.cpu != cursor.cpu {
            return Err(RecordError::Unpublished);
        }
        Ok(Read::Record {
            event,
            next: Cursor {
                sequence: sequence + 1,
                ..at
            },
        })
    }
    /// Clear preserves loss accounting, increments generation, invalidates all cursors.
    pub fn clear(&self, cpu: u16, expected_generation: u64) -> Result<u64, RecordError> {
        let c = self.cpus.get(cpu as usize).ok_or(RecordError::Cpu)?;
        let _gate = c.lock()?;
        let generation = c.generation.load(Ordering::Relaxed);
        if generation != expected_generation {
            return Err(RecordError::Stale { generation });
        }
        let new = generation.checked_add(1).ok_or(RecordError::Exhausted)?;
        for slot in &c.slots {
            slot.published.store(0, Ordering::Release);
        }
        c.next.store(1, Ordering::Relaxed);
        c.generation.store(new, Ordering::Release);
        Ok(new)
    }
    pub fn freeze(&self, cpu: u16, frozen: bool) -> Result<(), RecordError> {
        let c = self.cpus.get(cpu as usize).ok_or(RecordError::Cpu)?;
        let _gate = c.lock()?;
        c.frozen.store(frozen, Ordering::Release);
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::Kind;
    use core::{assert, assert_eq};
    #[test]
    fn fully_published_record_has_visible_committed_payload() {
        let r = Recorder::<1, 1>::new();
        r.emit(Event::new(Kind::Boot, 1, 0)).unwrap();
        assert!(
            core::matches!(
                r.read(Cursor::default()),
                Ok(Read::Record {
                    event: Event { id: 1, .. },
                    ..
                })
            ),
            "fully published record was not visible"
        );
    }
    #[test]
    fn valid_crc_does_not_allow_slot_generation_aba() {
        let r = Recorder::<1, 1>::new();
        r.emit(Event::new(Kind::Boot, 1, 0)).unwrap();
        let mut forged = Event::new(Kind::Boot, 2, 0);
        forged.sequence = 1;
        forged.generation = 2;
        for (word, bytes) in r.cpus[0].slots[0]
            .words
            .iter()
            .zip(forged.encode().chunks_exact(8))
        {
            word.store(
                u64::from_le_bytes(bytes.try_into().unwrap()),
                Ordering::Relaxed,
            );
        }
        assert_eq!(
            r.read(Cursor::default()),
            Err(RecordError::Unpublished),
            "slot generation ABA accepted"
        );
    }
    #[test]
    fn unpublished_words_are_never_returned() {
        let r = Recorder::<1, 1>::new();
        r.emit(Event::new(Kind::Boot, 1, 0)).unwrap();
        r.cpus[0].slots[0].published.store(0, Ordering::Relaxed);
        assert_eq!(r.read(Cursor::default()), Err(RecordError::Unpublished));
    }
    #[test]
    fn reentrant_irq_is_bounded_and_visible() {
        let r = Recorder::<1, 1>::new();
        let gate = r.cpus[0].lock().unwrap();
        assert_eq!(r.emit(Event::new(Kind::Irq, 1, 0)), Err(RecordError::Busy));
        drop(gate);
        assert_eq!(r.status(0).unwrap().losses.contention, 1);
    }
    #[test]
    fn sequence_and_generation_exhaustion_never_wrap() {
        let r = Recorder::<1, 1>::new();
        r.cpus[0].next.store(u64::MAX, Ordering::Relaxed);
        assert_eq!(
            r.emit(Event::new(Kind::Boot, 1, 0)),
            Err(RecordError::Exhausted)
        );
        r.cpus[0].generation.store(u64::MAX, Ordering::Relaxed);
        assert_eq!(r.clear(0, u64::MAX), Err(RecordError::Exhausted));
    }
}
