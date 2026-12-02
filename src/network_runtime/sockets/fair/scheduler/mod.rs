//! Bounded deficit round robin over observations of the original queue.
use crate::network::{egress::EgressCandidate, FRAME_BYTES, QUEUE_DEPTH};

#[derive(Clone, Copy)]
pub(super) struct Observation<K> {
    pub key: K,
    pub candidate: EgressCandidate,
}

#[cfg(test)]
mod tests;
#[derive(Clone, Copy)]
struct Flow<K> {
    key: K,
    deficit: usize,
}
#[derive(Clone, Copy)]
pub(super) struct Drr<K> {
    flows: [Option<Flow<K>>; QUEUE_DEPTH],
    observed: [Option<Observation<K>>; QUEUE_DEPTH],
    cursor: usize,
    turn_open: bool,
}
impl<K: Copy + Eq> Drr<K> {
    pub const fn new() -> Self {
        Self {
            flows: [None; QUEUE_DEPTH],
            observed: [None; QUEUE_DEPTH],
            cursor: 0,
            turn_open: false,
        }
    }
    /// A new owner/key, an empty queue or replacement of all queued datagrams
    /// starts without old credit. Fragment cursor advancement retains its turn.
    pub fn reconcile(&mut self, items: &[Option<Observation<K>>; QUEUE_DEPTH]) {
        let mut retired_turn = false;
        for (slot, flow) in self.flows.iter_mut().enumerate() {
            let Some(old) = *flow else { continue };
            let continuous = items.iter().flatten().any(|new| {
                new.key == old.key
                    && self.observed.iter().flatten().any(|previous| {
                        previous.key == old.key && previous.candidate.same_datagram(new.candidate)
                    })
            });
            if !continuous {
                *flow = None;
                if slot == self.cursor {
                    retired_turn = true;
                }
            }
        }
        if retired_turn {
            self.advance();
        }
        if self.flows.iter().all(Option::is_none) {
            self.cursor = 0;
            self.turn_open = false;
        }
        for item in items.iter().flatten() {
            if !self.flows.iter().flatten().any(|flow| flow.key == item.key) {
                let slot = self
                    .flows
                    .iter()
                    .position(Option::is_none)
                    .expect("at most original queue depth distinct flow keys");
                self.flows[slot] = Some(Flow {
                    key: item.key,
                    deficit: 0,
                });
            }
        }
        self.observed = *items;
    }
    fn advance(&mut self) {
        self.cursor = (self.cursor + 1) % QUEUE_DEPTH;
        self.turn_open = false;
    }
    /// Every frame is <= quantum, so two visits per slot suffice. A flow's
    /// first queued packet is authoritative; unavailable heads cannot be jumped.
    pub fn choose(
        &mut self,
        items: &[Option<Observation<K>>; QUEUE_DEPTH],
        unavailable: &[bool; QUEUE_DEPTH],
    ) -> Option<(usize, usize)> {
        for _ in 0..2 * QUEUE_DEPTH {
            let Some(flow) = &mut self.flows[self.cursor] else {
                self.advance();
                continue;
            };
            let Some(position) = items
                .iter()
                .position(|item| item.is_some_and(|item| item.key == flow.key))
            else {
                self.advance();
                continue;
            };
            if unavailable[position] {
                self.advance();
                continue;
            }
            let cost = items[position]
                .expect("observed candidate")
                .candidate
                .egress()
                .wire_bytes;
            assert!(
                cost <= FRAME_BYTES,
                "wire frame bounded by original frame storage"
            );
            if !self.turn_open {
                flow.deficit += FRAME_BYTES;
                self.turn_open = true;
            }
            if flow.deficit >= cost {
                return Some((self.cursor, position));
            }
            self.advance();
        }
        None
    }
    /// Backpressure and rejection both consume full attempted wire bytes.
    pub fn debit(&mut self, slot: usize, cost: usize) {
        assert_eq!(slot, self.cursor);
        let flow = self.flows[slot].as_mut().expect("selected flow");
        assert!(flow.deficit >= cost, "selected frame covered by deficit");
        flow.deficit -= cost;
    }
    /// Unadmitted flows cannot bank repeated quanta while sleeping or denied.
    pub fn block(&mut self, slot: usize) {
        self.flows[slot].as_mut().expect("selected flow").deficit = 0;
        self.advance();
    }
}
