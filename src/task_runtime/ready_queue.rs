use super::QosClass;
use std::num::NonZeroUsize;

#[derive(Debug, PartialEq, Eq)]
pub enum AdmissionError<T> {
    Full(T),
    InteractiveReserved(T),
    AllocationFailed(T),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Dispatch<T> {
    Idle,
    Ready { qos: QosClass, task: T },
}

pub struct ReadyQueue<T> {
    pending: Vec<(QosClass, T)>,
    capacity: NonZeroUsize,
}

impl<T> ReadyQueue<T> {
    /// Capacity includes one slot reserved for Interactive work.
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self {
            pending: Vec::new(),
            capacity,
        }
    }

    pub fn queued(&self) -> usize {
        self.pending.len()
    }

    /// Rejection returns ownership of the original task without queuing it.
    pub fn enqueue(&mut self, qos: QosClass, task: T) -> Result<(), AdmissionError<T>> {
        if self.pending.len() >= self.capacity.get() {
            return Err(AdmissionError::Full(task));
        }
        if qos != QosClass::Interactive
            && self
                .pending
                .iter()
                .filter(|(q, _)| *q != QosClass::Interactive)
                .count()
                >= self.capacity.get() - 1
        {
            return Err(AdmissionError::InteractiveReserved(task));
        }
        if self.pending.try_reserve(1).is_err() {
            return Err(AdmissionError::AllocationFailed(task));
        }
        self.pending.push((qos, task));
        Ok(())
    }

    /// Strict QoS ordering, FIFO for equal QoS; O(n) search and removal.
    pub fn dispatch(&mut self) -> Dispatch<T> {
        self.dispatch_eligible(|_| true)
    }

    pub(crate) fn remove_if(&mut self, predicate: impl Fn(&T) -> bool) -> bool {
        if let Some(index) = self.pending.iter().position(|(_, task)| predicate(task)) {
            self.pending.remove(index);
            true
        } else {
            false
        }
    }

    pub(crate) fn dispatch_eligible(&mut self, eligible: impl Fn(QosClass) -> bool) -> Dispatch<T> {
        let Some(next) = self
            .pending
            .iter()
            .enumerate()
            .filter(|(_, (qos, _))| eligible(*qos))
            .min_by_key(|(_, (qos, _))| *qos)
            .map(|(index, _)| index)
        else {
            return Dispatch::Idle;
        };
        let (qos, task) = self.pending.remove(next);
        Dispatch::Ready { qos, task }
    }
}
