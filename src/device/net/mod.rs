//! One bounded split-ring credit per direction. Hardware, DMA and IRQ accesses
//! stay in the independent baremetal crate. A completion does not release its
//! buffer until the caller consumes it; errors quarantine it until proven reset.
use super::{instance, DeviceId, Error, Registry, State};
use core::matches;

pub const HEADER_BYTES: usize = 12;
pub const FRAME_BYTES: usize = 1514;
pub const BUFFER_BYTES: usize = HEADER_BYTES + FRAME_BYTES;

/// Without segmentation offload the negotiated MTU bounds every L2 payload.
pub fn transmit_bytes(frame: usize, mtu: usize) -> Result<usize, Error> {
    if !(68..=1500).contains(&mtu) || !(14..=mtu + 14).contains(&frame) {
        return Err(Error::Invalid);
    }
    Ok(frame + HEADER_BYTES)
}

/// Each direction consumes its own interrupt epoch. Coalesced queue events
/// permit one completion check, and saturation never aliases an old event.
pub struct InterruptEpoch(u64);
impl InterruptEpoch {
    pub fn new(current: u64) -> Result<Self, Error> {
        if current == u64::MAX {
            return Err(Error::Capacity);
        }
        Ok(Self(current))
    }
    pub fn observe(&mut self, current: u64) -> Result<bool, Error> {
        if current == u64::MAX || current < self.0 {
            return Err(Error::Protocol);
        }
        let changed = current != self.0;
        self.0 = current;
        Ok(changed)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Receive,
    Transmit,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingState {
    Idle,
    Published,
    Completed(usize),
    NeedsReset,
    Retired,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Ticket {
    namespace: u64,
    sequence: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expiry {
    Waiting,
    ResetRequired,
}
pub struct Ring {
    namespace: u64,
    sequence: u64,
    owner: DeviceId,
    direction: Direction,
    state: RingState,
    used: u16,
    clock: u64,
    capacity: usize,
    deadline: u64,
}
impl Ring {
    pub fn new(owner: DeviceId, direction: Direction) -> Self {
        Self {
            namespace: instance(),
            sequence: 0,
            owner,
            direction,
            state: RingState::Idle,
            used: 0,
            clock: 0,
            capacity: 0,
            deadline: 0,
        }
    }
    pub fn state(&self) -> RingState {
        self.state
    }
    pub fn used_index(&self) -> u16 {
        self.used
    }
    pub fn post<const D: usize, const R: usize>(
        &mut self,
        registry: &Registry<D, R>,
        bytes: usize,
        now: u64,
        timeout: u64,
    ) -> Result<Ticket, Error> {
        registry.running(self.owner)?;
        if self.state != RingState::Idle {
            return Err(
                if matches!(self.state, RingState::NeedsReset | RingState::Retired) {
                    Error::NotRunning
                } else {
                    Error::Busy
                },
            );
        }
        if now < self.clock {
            return Err(Error::ClockReversed);
        }
        if !(HEADER_BYTES + 14..=BUFFER_BYTES).contains(&bytes)
            || (self.direction == Direction::Receive && bytes != BUFFER_BYTES)
            || timeout == 0
        {
            return Err(Error::Invalid);
        }
        let deadline = now.checked_add(timeout).ok_or(Error::Invalid)?;
        let sequence = self.sequence.checked_add(1).ok_or(Error::Capacity)?;
        self.sequence = sequence;
        self.clock = now;
        self.capacity = bytes;
        self.deadline = deadline;
        self.state = RingState::Published;
        Ok(Ticket {
            namespace: self.namespace,
            sequence,
        })
    }
    fn validate(&self, ticket: &Ticket) -> Result<(), Error> {
        if ticket.namespace != self.namespace || ticket.sequence != self.sequence {
            return Err(Error::Stale);
        }
        Ok(())
    }
    pub fn complete(
        &mut self,
        ticket: &Ticket,
        index: u16,
        head: u32,
        written: u32,
    ) -> Result<usize, Error> {
        self.validate(ticket)?;
        if self.state != RingState::Published {
            return Err(Error::NotRunning);
        }
        let bytes = written as usize;
        let valid_length = match self.direction {
            Direction::Receive => (HEADER_BYTES + 14..=self.capacity).contains(&bytes),
            Direction::Transmit => bytes == 0,
        };
        if index != self.used.wrapping_add(1) || head != 0 || !valid_length {
            self.state = RingState::NeedsReset;
            return Err(Error::Protocol);
        }
        let frame = match self.direction {
            Direction::Receive => bytes - HEADER_BYTES,
            Direction::Transmit => self.capacity - HEADER_BYTES,
        };
        self.used = index;
        self.state = RingState::Completed(frame);
        Ok(frame)
    }
    pub fn consume(&mut self, ticket: &Ticket) -> Result<usize, Error> {
        self.validate(ticket)?;
        let RingState::Completed(bytes) = self.state else {
            return Err(Error::Busy);
        };
        self.state = RingState::Idle;
        Ok(bytes)
    }
    pub fn cancel(&mut self, ticket: &Ticket) -> Result<(), Error> {
        self.validate(ticket)?;
        if !matches!(self.state, RingState::Published | RingState::Completed(_)) {
            return Err(Error::NotRunning);
        }
        self.state = RingState::NeedsReset;
        Ok(())
    }
    pub fn expire(&mut self, ticket: &Ticket, now: u64) -> Result<Expiry, Error> {
        self.validate(ticket)?;
        if now < self.clock {
            return Err(Error::ClockReversed);
        }
        self.clock = now;
        if self.state == RingState::NeedsReset {
            return Ok(Expiry::ResetRequired);
        }
        if self.state != RingState::Published {
            return Err(Error::NotRunning);
        }
        // An empty RX ring is allowed to wait indefinitely. A TX deadline
        // expiring proves neither device completion nor permission to reclaim.
        if self.direction == Direction::Transmit && now >= self.deadline {
            self.state = RingState::NeedsReset;
            Ok(Expiry::ResetRequired)
        } else {
            Ok(Expiry::Waiting)
        }
    }
    pub fn reset<const D: usize, const R: usize>(
        &mut self,
        registry: &Registry<D, R>,
    ) -> Result<(), Error> {
        if registry.info(self.owner)?.state != State::Stopped {
            return Err(Error::Busy);
        }
        self.namespace = instance();
        self.state = RingState::Retired;
        Ok(())
    }
}

/// Modern single-buffer, non-offloaded header. Checksums remain the protocol
/// core's responsibility; unused hint fields are not required to be zero.
pub fn receive_header(bytes: &[u8; HEADER_BYTES]) -> Result<(), Error> {
    if bytes[0] != 0 || bytes[1] != 0 || u16::from_le_bytes([bytes[10], bytes[11]]) != 1 {
        return Err(Error::Protocol);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
