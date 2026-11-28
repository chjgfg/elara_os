use super::TaskKey;
const SLOTS: usize = 32;
const CAPACITY: usize = 64;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerId(u64, u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Wake(TaskKey),
    Signal(u32),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerError {
    Full,
    InvalidDeadline,
    ClockReversed,
    Exhausted,
    Missing,
}
#[derive(Clone, Copy)]
struct Entry {
    id: TimerId,
    deadline: u64,
    event: Event,
    next: Option<usize>,
}
pub struct Due {
    events: [Option<Event>; CAPACITY],
    len: usize,
}
impl Due {
    pub fn iter(&self) -> impl Iterator<Item = Event> + '_ {
        self.events[..self.len].iter().flatten().copied()
    }
}
pub struct TimerWheel {
    namespace: u64,
    buckets: [Option<usize>; SLOTS],
    entries: [Option<Entry>; CAPACITY],
    now: u64,
    next: u64,
}
impl Default for TimerWheel {
    fn default() -> Self {
        Self::new()
    }
}
impl TimerWheel {
    pub fn new() -> Self {
        Self {
            namespace: super::namespace(),
            buckets: [None; SLOTS],
            entries: [None; CAPACITY],
            now: 0,
            next: 1,
        }
    }
    pub fn len(&self) -> usize {
        self.entries.iter().flatten().count()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn schedule(&mut self, deadline: u64, event: Event) -> Result<TimerId, TimerError> {
        if deadline <= self.now {
            return Err(TimerError::InvalidDeadline);
        }
        let i = self
            .entries
            .iter()
            .position(Option::is_none)
            .ok_or(TimerError::Full)?;
        let id = TimerId(self.namespace, self.next);
        let next = self.next.checked_add(1).ok_or(TimerError::Exhausted)?;
        let bucket = (deadline % SLOTS as u64) as usize;
        self.entries[i] = Some(Entry {
            id,
            deadline,
            event,
            next: self.buckets[bucket],
        });
        self.buckets[bucket] = Some(i);
        self.next = next;
        Ok(id)
    }
    fn remove(&mut self, index: usize) -> Event {
        let entry = self.entries[index].expect("occupied timer");
        let b = (entry.deadline % SLOTS as u64) as usize;
        let mut cursor = self.buckets[b];
        let mut previous: Option<usize> = None;
        while let Some(i) = cursor {
            let current = self.entries[i].expect("linked timer");
            if i == index {
                if let Some(p) = previous {
                    self.entries[p].as_mut().expect("previous timer").next = current.next;
                } else {
                    self.buckets[b] = current.next;
                }
                break;
            }
            previous = Some(i);
            cursor = current.next;
        }
        self.entries[index] = None;
        entry.event
    }
    pub fn cancel(&mut self, id: TimerId) -> Result<Event, TimerError> {
        let i = self
            .entries
            .iter()
            .position(|e| e.is_some_and(|e| e.id == id))
            .ok_or(TimerError::Missing)?;
        Ok(self.remove(i))
    }
    pub fn cancel_task(&mut self, key: TaskKey) -> usize {
        let mut count = 0;
        for i in 0..CAPACITY {
            if self.entries[i].is_some_and(|e| e.event == Event::Wake(key)) {
                self.remove(i);
                count += 1;
            }
        }
        count
    }
    /// A large jump makes two bounded passes; never loops per elapsed tick.
    pub fn advance(&mut self, now: u64) -> Result<Due, TimerError> {
        if now < self.now {
            return Err(TimerError::ClockReversed);
        }
        let mut due = Due {
            events: [None; CAPACITY],
            len: 0,
        };
        if now - self.now >= SLOTS as u64 {
            for i in 0..CAPACITY {
                if self.entries[i].is_some_and(|e| e.deadline <= now) {
                    due.events[due.len] = Some(self.entries[i].take().expect("due timer").event);
                    due.len += 1;
                }
            }
            self.buckets = [None; SLOTS];
            for i in 0..CAPACITY {
                if let Some(e) = self.entries[i].as_mut() {
                    let bucket = (e.deadline % SLOTS as u64) as usize;
                    e.next = self.buckets[bucket];
                    self.buckets[bucket] = Some(i);
                }
            }
        } else if now > self.now {
            for tick in self.now + 1..=now {
                let mut cursor = self.buckets[(tick % SLOTS as u64) as usize];
                while let Some(i) = cursor {
                    let e = self.entries[i].expect("linked timer");
                    cursor = e.next;
                    if e.deadline <= now {
                        due.events[due.len] = Some(self.remove(i));
                        due.len += 1;
                    }
                }
            }
        }
        self.now = now;
        Ok(due)
    }
}
