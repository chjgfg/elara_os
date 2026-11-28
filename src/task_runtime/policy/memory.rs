use super::{StoppedTask, TaskKey, TASKS};
pub const PAGE_SIZE: u64 = 4096;
const FRAMES: usize = 256;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryError {
    Invalid,
    Stale,
    Quota,
    Reserved,
    Exhausted,
    GenerationExhausted,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryLimit {
    pub pages: u16,
    pub priority: u8,
    pub killable: bool,
    pub protected: bool,
}
#[derive(Clone, Copy)]
struct Client {
    key: TaskKey,
    limit: MemoryLimit,
    pages: u16,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Frame {
    namespace: u64,
    address: u64,
    index: u16,
    generation: u64,
    owner: TaskKey,
}
impl Frame {
    pub const fn address(&self) -> u64 {
        self.address
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum Allocation {
    Allocated(Frame),
    Evict { victim: TaskKey },
    Denied(MemoryError),
}
pub struct FramePool {
    namespace: u64,
    start: u64,
    count: usize,
    reserve: usize,
    owners: [Option<TaskKey>; FRAMES],
    generations: [u64; FRAMES],
    clients: [Option<Client>; TASKS],
}
impl FramePool {
    pub fn new(start: u64, count: usize, reserve: usize) -> Result<Self, MemoryError> {
        if !start.is_multiple_of(PAGE_SIZE)
            || count == 0
            || count > FRAMES
            || reserve > count
            || start.checked_add(count as u64 * PAGE_SIZE).is_none()
        {
            return Err(MemoryError::Invalid);
        }
        Ok(Self {
            namespace: super::namespace(),
            start,
            count,
            reserve,
            owners: [None; FRAMES],
            generations: [0; FRAMES],
            clients: [None; TASKS],
        })
    }
    pub fn register(&mut self, key: TaskKey, limit: MemoryLimit) -> Result<(), MemoryError> {
        if limit.pages == 0
            || limit.pages as usize > self.count
            || self.clients[key.slot()].is_some()
        {
            return Err(MemoryError::Invalid);
        }
        self.clients[key.slot()] = Some(Client {
            key,
            limit,
            pages: 0,
        });
        Ok(())
    }
    fn client(&self, key: TaskKey) -> Result<Client, MemoryError> {
        self.clients[key.slot()]
            .filter(|c| c.key == key)
            .ok_or(MemoryError::Stale)
    }
    pub fn used(&self, key: TaskKey) -> Result<u16, MemoryError> {
        Ok(self.client(key)?.pages)
    }
    pub fn free(&self) -> usize {
        self.owners[..self.count]
            .iter()
            .filter(|o| o.is_none())
            .count()
    }
    pub fn allocate(&mut self, key: TaskKey) -> Allocation {
        let client = match self.client(key) {
            Ok(c) => c,
            Err(e) => return Allocation::Denied(e),
        };
        if client.pages >= client.limit.pages {
            return Allocation::Denied(MemoryError::Quota);
        }
        let free = self.free();
        if free == 0 || (!client.limit.protected && free <= self.reserve) {
            let candidate = self
                .clients
                .iter()
                .flatten()
                .filter(|c| {
                    c.pages > 0
                        && c.key != key
                        && c.limit.killable
                        && !c.limit.protected
                        && c.limit.priority > client.limit.priority
                })
                .max_by_key(|c| (c.limit.priority, c.pages))
                .map(|c| c.key);
            return match candidate {
                Some(victim) => Allocation::Evict { victim },
                None => Allocation::Denied(if free == 0 {
                    MemoryError::Exhausted
                } else {
                    MemoryError::Reserved
                }),
            };
        }
        let Some(i) =
            (0..self.count).find(|&i| self.owners[i].is_none() && self.generations[i] < u64::MAX)
        else {
            return Allocation::Denied(MemoryError::GenerationExhausted);
        };
        self.generations[i] += 1;
        self.owners[i] = Some(key);
        self.clients[key.slot()]
            .as_mut()
            .expect("registered owner")
            .pages += 1;
        Allocation::Allocated(Frame {
            namespace: self.namespace,
            address: self.start + i as u64 * PAGE_SIZE,
            index: i as u16,
            generation: self.generations[i],
            owner: key,
        })
    }
    pub fn release(&mut self, frame: Frame) -> Result<(), (MemoryError, Frame)> {
        let i = frame.index as usize;
        if frame.namespace != self.namespace
            || i >= self.count
            || self.owners[i] != Some(frame.owner)
            || self.generations[i] != frame.generation
            || self.client(frame.owner).is_err()
        {
            return Err((MemoryError::Stale, frame));
        }
        self.owners[i] = None;
        self.clients[frame.owner.slot()]
            .as_mut()
            .expect("registered owner")
            .pages -= 1;
        Ok(())
    }
    /// The scheduler token proves the victim has stopped and is no longer selected.
    pub fn reclaim(&mut self, stopped: StoppedTask) -> Result<usize, MemoryError> {
        let key = stopped.key();
        self.client(key)?;
        let mut count = 0;
        for owner in &mut self.owners[..self.count] {
            if *owner == Some(key) {
                *owner = None;
                count += 1;
            }
        }
        self.clients[key.slot()] = None;
        Ok(count)
    }
}
