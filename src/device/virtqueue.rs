//! Split-ring ownership. Cancellation and timeout require reset, not early reuse.
use super::{instance, DeviceId, Error, Registry, State};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Read,
    Write,
    Flush,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Ticket {
    namespace: u64,
    sequence: u64,
    head: u16,
}
impl Ticket {
    pub const fn head(&self) -> u16 {
        self.head
    }
}
#[derive(Debug)]
pub struct Chain {
    pub ticket: Ticket,
    pub descriptors: [u16; 3],
    pub count: usize,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueState {
    Ready,
    NeedsReset,
}
#[derive(Clone, Copy)]
struct Pending {
    sequence: u64,
    descriptors: [u16; 3],
    count: usize,
    kind: Kind,
    bytes: u32,
    deadline: u64,
}
pub struct Queue<const N: usize> {
    namespace: u64,
    owner: DeviceId,
    sequence: u64,
    used: u16,
    clock: u64,
    state: QueueState,
    free: [bool; N],
    pending: [Option<Pending>; N],
}
impl<const N: usize> Queue<N> {
    pub fn new(owner: DeviceId) -> Result<Self, Error> {
        if N < 4 || N > 32768 || !N.is_power_of_two() {
            return Err(Error::Invalid);
        }
        Ok(Self {
            namespace: instance(),
            owner,
            sequence: 0,
            used: 0,
            clock: 0,
            state: QueueState::Ready,
            free: [true; N],
            pending: [None; N],
        })
    }
    pub fn state(&self) -> QueueState {
        self.state
    }
    pub fn outstanding(&self) -> usize {
        self.pending.iter().flatten().count()
    }
    pub fn used_index(&self) -> u16 {
        self.used
    }
    pub fn validate(&self, ticket: &Ticket) -> Result<(), Error> {
        self.pending(ticket)?;
        if self.state == QueueState::Ready {
            Ok(())
        } else {
            Err(Error::NotRunning)
        }
    }
    pub fn contains_head(&self, head: u32) -> bool {
        self.pending.get(head as usize).is_some_and(Option::is_some)
    }
    pub fn quarantine(&mut self) {
        self.state = QueueState::NeedsReset;
    }
    pub fn submit(
        &mut self,
        kind: Kind,
        bytes: u32,
        now: u64,
        timeout: u64,
    ) -> Result<Chain, Error> {
        if self.state != QueueState::Ready {
            return Err(Error::NotRunning);
        }
        if now < self.clock {
            return Err(Error::ClockReversed);
        }
        if timeout == 0
            || (kind == Kind::Flush && bytes != 0)
            || (kind != Kind::Flush && (bytes == 0 || !bytes.is_multiple_of(512)))
        {
            return Err(Error::Invalid);
        }
        let deadline = now.checked_add(timeout).ok_or(Error::Invalid)?;
        let sequence = self.sequence.checked_add(1).ok_or(Error::Capacity)?;
        let count = if kind == Kind::Flush { 2 } else { 3 };
        let mut descriptors = [0u16; 3];
        let mut next = 0;
        for (i, &free) in self.free.iter().enumerate() {
            if free && next < count {
                descriptors[next] = i as u16;
                next += 1;
            }
        }
        if next != count {
            return Err(Error::Busy);
        }
        for &d in &descriptors[..count] {
            self.free[d as usize] = false;
        }
        let head = descriptors[0];
        self.pending[head as usize] = Some(Pending {
            sequence,
            descriptors,
            count,
            kind,
            bytes,
            deadline,
        });
        self.sequence = sequence;
        self.clock = now;
        Ok(Chain {
            ticket: Ticket {
                namespace: self.namespace,
                sequence,
                head,
            },
            descriptors,
            count,
        })
    }
    fn pending(&self, t: &Ticket) -> Result<Pending, Error> {
        if t.namespace != self.namespace {
            return Err(Error::Stale);
        }
        self.pending
            .get(t.head as usize)
            .copied()
            .flatten()
            .filter(|p| p.sequence == t.sequence)
            .ok_or(Error::Stale)
    }
    /// Validate ring progress, head and exact device-written length before
    /// copying data. A malformed completion quarantines the complete queue.
    pub fn complete(
        &mut self,
        t: &Ticket,
        index: u16,
        head: u32,
        length: u32,
        status: u8,
    ) -> Result<usize, Error> {
        let p = self.pending(t)?;
        if self.state != QueueState::Ready {
            return Err(Error::NotRunning);
        }
        let expected = if p.kind == Kind::Read { p.bytes + 1 } else { 1 };
        let valid_length = if status == 0 {
            length == expected
        } else {
            (1..=expected).contains(&length)
        };
        if index != self.used.wrapping_add(1)
            || head != t.head as u32
            || !valid_length
            || status > 2
        {
            self.state = QueueState::NeedsReset;
            return Err(Error::Protocol);
        }
        self.pending[t.head as usize] = None;
        self.used = index;
        for &d in &p.descriptors[..p.count] {
            self.free[d as usize] = true;
        }
        match status {
            0 => Ok(p.bytes as usize),
            1 => Err(Error::Io),
            _ => Err(Error::Unsupported),
        }
    }
    pub fn cancel(&mut self, t: &Ticket) -> Result<(), Error> {
        self.pending(t)?;
        self.state = QueueState::NeedsReset;
        Ok(())
    }
    pub fn expire(&mut self, t: &Ticket, now: u64) -> Result<bool, Error> {
        let p = self.pending(t)?;
        if now < self.clock {
            return Err(Error::ClockReversed);
        }
        self.clock = now;
        if now >= p.deadline {
            self.state = QueueState::NeedsReset;
            return Ok(true);
        }
        Ok(false)
    }
    pub fn reset<const D: usize, const R: usize>(
        &mut self,
        registry: &Registry<D, R>,
    ) -> Result<(), Error> {
        if registry.info(self.owner)?.state != State::Stopped {
            return Err(Error::Busy);
        }
        self.namespace = instance();
        self.free = [true; N];
        self.pending = [None; N];
        self.used = 0;
        self.state = QueueState::NeedsReset;
        Ok(())
    }
}
