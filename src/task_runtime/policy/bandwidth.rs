use super::{TaskKey, TASKS};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bandwidth {
    pub bytes: u64,
    pub period: u64,
    pub burst: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoError {
    Invalid,
    Stale,
    ClockReversed,
    Exhausted,
    TooLarge,
}
#[derive(Debug, PartialEq, Eq)]
pub struct IoPermit {
    namespace: u64,
    owner: TaskKey,
    bytes: u64,
    sequence: u64,
}
impl IoPermit {
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }
}
/// Published service work retains its original charge after its owner exits.
/// This non-Clone proof can settle progress once, but cannot authorize new I/O.
#[derive(Debug, PartialEq, Eq)]
pub struct DeferredIoPermit(IoPermit);
impl DeferredIoPermit {
    pub const fn bytes(&self) -> u64 {
        self.0.bytes
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum IoAdmission {
    Permit(IoPermit),
    Wait { until: u64 },
    Denied(IoError),
}
#[derive(Debug, PartialEq, Eq)]
pub struct IoCompletion {
    pub authorized: u64,
    pub completed: u64,
    pub charged: u64,
    pub scope: IoCompletionScope,
}
/// A retired owner's published work still settles globally, never to a new
/// generation that happens to reuse its slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoCompletionScope {
    LiveClient(TaskKey),
    RetiredClient(TaskKey),
}
#[derive(Clone, Copy)]
struct Bucket {
    limit: Bandwidth,
    tokens: u64,
    remainder: u64,
    last: u64,
}
impl Bucket {
    fn new(limit: Bandwidth) -> Result<Self, IoError> {
        if limit.bytes == 0 || limit.period == 0 || limit.burst == 0 {
            return Err(IoError::Invalid);
        }
        Ok(Self {
            limit,
            tokens: limit.burst,
            remainder: 0,
            last: 0,
        })
    }
    fn refresh(&mut self, now: u64) -> Result<(), IoError> {
        let elapsed = now.checked_sub(self.last).ok_or(IoError::ClockReversed)?;
        let credit = elapsed as u128 * self.limit.bytes as u128 + self.remainder as u128;
        let available = self.tokens as u128 + credit / self.limit.period as u128;
        self.tokens = available.min(self.limit.burst as u128) as u64;
        self.remainder = if available >= self.limit.burst as u128 {
            0
        } else {
            (credit % self.limit.period as u128) as u64
        };
        self.last = now;
        Ok(())
    }
    fn wait(&self, bytes: u64) -> Result<u64, IoError> {
        if bytes > self.limit.burst {
            return Err(IoError::TooLarge);
        }
        if self.tokens >= bytes {
            return Ok(0);
        }
        let needed =
            (bytes - self.tokens) as u128 * self.limit.period as u128 - self.remainder as u128;
        u64::try_from(needed.div_ceil(self.limit.bytes as u128)).map_err(|_| IoError::Exhausted)
    }
}
#[derive(Clone, Copy)]
struct Client {
    key: TaskKey,
    bucket: Bucket,
    authorized: u64,
    completed: u64,
}
pub struct IoShaper {
    namespace: u64,
    global: Bucket,
    clients: [Option<Client>; TASKS],
    sequence: u64,
    authorized: u64,
    completed: u64,
    clock: u64,
}
impl IoShaper {
    pub fn registered_tasks(&self) -> usize {
        self.clients.iter().flatten().count()
    }
    pub fn new(global: Bandwidth) -> Result<Self, IoError> {
        Ok(Self {
            namespace: super::namespace(),
            global: Bucket::new(global)?,
            clients: [None; TASKS],
            sequence: 1,
            authorized: 0,
            completed: 0,
            clock: 0,
        })
    }
    pub fn register(&mut self, key: TaskKey, limit: Bandwidth) -> Result<(), IoError> {
        if self.clients[key.slot()].is_some() {
            return Err(IoError::Invalid);
        }
        self.clients[key.slot()] = Some(Client {
            key,
            bucket: Bucket::new(limit)?,
            authorized: 0,
            completed: 0,
        });
        Ok(())
    }
    pub fn retire(&mut self, key: TaskKey) -> Result<(), IoError> {
        self.client(key)?;
        self.clients[key.slot()] = None;
        Ok(())
    }
    fn client(&self, key: TaskKey) -> Result<Client, IoError> {
        self.clients[key.slot()]
            .filter(|c| c.key == key)
            .ok_or(IoError::Stale)
    }
    pub fn admit(&mut self, key: TaskKey, bytes: u64, now: u64) -> IoAdmission {
        match self.try_admit(key, bytes, now) {
            Ok(a) => a,
            Err(e) => IoAdmission::Denied(e),
        }
    }
    fn try_admit(&mut self, key: TaskKey, bytes: u64, now: u64) -> Result<IoAdmission, IoError> {
        if bytes == 0 {
            return Err(IoError::Invalid);
        }
        if now < self.clock {
            return Err(IoError::ClockReversed);
        }
        self.clock = now;
        let mut global = self.global;
        let mut client = self.client(key)?;
        global.refresh(now)?;
        client.bucket.refresh(now)?;
        let wait = global.wait(bytes)?.max(client.bucket.wait(bytes)?);
        if wait > 0 {
            return Ok(IoAdmission::Wait {
                until: now.checked_add(wait).ok_or(IoError::Exhausted)?,
            });
        }
        let next = self.sequence.checked_add(1).ok_or(IoError::Exhausted)?;
        let total = self
            .authorized
            .checked_add(bytes)
            .ok_or(IoError::Exhausted)?;
        client.authorized = client
            .authorized
            .checked_add(bytes)
            .ok_or(IoError::Exhausted)?;
        global.tokens -= bytes;
        client.bucket.tokens -= bytes;
        self.global = global;
        self.clients[key.slot()] = Some(client);
        self.sequence = next;
        self.authorized = total;
        Ok(IoAdmission::Permit(IoPermit {
            namespace: self.namespace,
            owner: key,
            bytes,
            sequence: next - 1,
        }))
    }
    pub fn validate(&self, permit: &IoPermit) -> Result<(), IoError> {
        self.client(permit.owner)?;
        if permit.namespace != self.namespace
            || permit.sequence == 0
            || permit.sequence >= self.sequence
        {
            return Err(IoError::Stale);
        }
        Ok(())
    }
    pub fn defer(&self, permit: IoPermit) -> Result<DeferredIoPermit, IoError> {
        self.validate(&permit)?;
        Ok(DeferredIoPermit(permit))
    }
    /// Settle already admitted work, including after retirement of the client.
    /// Namespace and sequence bind this move-only proof to this shaper.
    pub fn complete_deferred(
        &mut self,
        proof: DeferredIoPermit,
        bytes: u64,
    ) -> Result<IoCompletion, IoError> {
        let permit = proof.0;
        if permit.namespace != self.namespace
            || permit.sequence == 0
            || permit.sequence >= self.sequence
        {
            return Err(IoError::Stale);
        }
        if bytes > permit.bytes {
            return Err(IoError::TooLarge);
        }
        let completed = self
            .completed
            .checked_add(bytes)
            .ok_or(IoError::Exhausted)?;
        let scope = match self.client(permit.owner) {
            Ok(mut client) => {
                client.completed = client
                    .completed
                    .checked_add(bytes)
                    .ok_or(IoError::Exhausted)?;
                self.clients[permit.owner.slot()] = Some(client);
                IoCompletionScope::LiveClient(permit.owner)
            }
            Err(_) => IoCompletionScope::RetiredClient(permit.owner),
        };
        self.completed = completed;
        Ok(IoCompletion {
            authorized: permit.bytes,
            completed: bytes,
            charged: permit.bytes,
            scope,
        })
    }
    /// Failed and partial requests retain the full charge: no replay and no free retry.
    pub fn complete(&mut self, permit: IoPermit, bytes: u64) -> Result<IoCompletion, IoError> {
        self.validate(&permit)?;
        if bytes > permit.bytes {
            return Err(IoError::TooLarge);
        }
        let completed = self
            .completed
            .checked_add(bytes)
            .ok_or(IoError::Exhausted)?;
        let mut client = self.client(permit.owner)?;
        client.completed = client
            .completed
            .checked_add(bytes)
            .ok_or(IoError::Exhausted)?;
        self.clients[permit.owner.slot()] = Some(client);
        self.completed = completed;
        Ok(IoCompletion {
            authorized: permit.bytes,
            completed: bytes,
            charged: permit.bytes,
            scope: IoCompletionScope::LiveClient(permit.owner),
        })
    }
    /// Original per-client accounting, bound to the complete live TaskKey.
    pub fn client_totals(&self, key: TaskKey) -> Result<(u64, u64), IoError> {
        let client = self.client(key)?;
        Ok((client.authorized, client.completed))
    }
    pub const fn totals(&self) -> (u64, u64) {
        (self.authorized, self.completed)
    }
}
