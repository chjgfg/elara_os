use super::{AdmissionError, Dispatch, QosClass, ReadyQueue};
use std::num::NonZeroUsize;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::{assert, assert_eq, panic};

fn queue<T>(capacity: usize) -> ReadyQueue<T> {
    ReadyQueue::new(NonZeroUsize::new(capacity).unwrap())
}

#[test]
fn priority_and_fifo() {
    let mut q = queue(8);
    for (qos, task) in [
        (QosClass::Background, "b"),
        (QosClass::Default, "d"),
        (QosClass::Interactive, "i1"),
        (QosClass::Utility, "u"),
        (QosClass::Interactive, "i2"),
        (QosClass::UserInitiated, "ui"),
    ] {
        q.enqueue(qos, task).unwrap();
    }
    for (qos, task) in [
        (QosClass::Interactive, "i1"),
        (QosClass::Interactive, "i2"),
        (QosClass::UserInitiated, "ui"),
        (QosClass::Default, "d"),
        (QosClass::Utility, "u"),
        (QosClass::Background, "b"),
    ] {
        assert_eq!(q.dispatch(), Dispatch::Ready { qos, task });
    }
    assert_eq!(q.queued(), 0);
    assert_eq!(q.dispatch(), Dispatch::Idle);
}

#[test]
fn interactive_reservation_applies_to_every_lower_class() {
    for qos in [
        QosClass::UserInitiated,
        QosClass::Default,
        QosClass::Utility,
        QosClass::Background,
    ] {
        let mut q = queue(2);
        q.enqueue(qos, 1).unwrap();
        assert_eq!(
            q.enqueue(qos, 2),
            Err(AdmissionError::InteractiveReserved(2))
        );
        q.enqueue(QosClass::Interactive, 3).unwrap();
        assert_eq!(q.queued(), 2);
        assert_eq!(
            q.dispatch(),
            Dispatch::Ready {
                qos: QosClass::Interactive,
                task: 3
            }
        );
    }
}

#[test]
fn full_rejection_returns_original_allocation() {
    let mut q = queue(1);
    q.enqueue(QosClass::Interactive, Box::new(1)).unwrap();
    let rejected = Box::new(2);
    let address = std::ptr::from_ref(rejected.as_ref());
    match q.enqueue(QosClass::Interactive, rejected) {
        Err(AdmissionError::Full(task)) => {
            assert_eq!(std::ptr::from_ref(task.as_ref()), address)
        }
        other => panic!("unexpected admission: {other:?}"),
    }
    assert_eq!(q.queued(), 1);
}

#[test]
fn reservation_returns_original_allocation() {
    let mut q = queue(1);
    let rejected = Box::new(2);
    let address = std::ptr::from_ref(rejected.as_ref());
    match q.enqueue(QosClass::Background, rejected) {
        Err(AdmissionError::InteractiveReserved(task)) => {
            assert_eq!(std::ptr::from_ref(task.as_ref()), address)
        }
        other => panic!("unexpected admission: {other:?}"),
    }
    assert_eq!(q.queued(), 0);
}

#[test]
fn dispatch_releases_admission_capacity() {
    let mut q = queue(2);
    q.enqueue(QosClass::Background, 1).unwrap();
    q.enqueue(QosClass::Interactive, 2).unwrap();
    assert_eq!(
        q.dispatch(),
        Dispatch::Ready {
            qos: QosClass::Interactive,
            task: 2
        }
    );
    assert_eq!(
        q.dispatch(),
        Dispatch::Ready {
            qos: QosClass::Background,
            task: 1
        }
    );
    q.enqueue(QosClass::Background, 3).unwrap();
    q.enqueue(QosClass::Interactive, 4).unwrap();
    assert_eq!(q.queued(), 2);
}

#[test]
fn interactive_work_does_not_double_reserve_a_slot() {
    let mut q = queue(3);
    q.enqueue(QosClass::Interactive, 1).unwrap();
    q.enqueue(QosClass::Utility, 2).unwrap();
    q.enqueue(QosClass::Background, 3).unwrap();
    assert_eq!(q.queued(), 3);
}

#[test]
fn maximum_configured_capacity_does_not_overflow() {
    let mut q = queue(usize::MAX);
    assert_eq!(q.dispatch(), Dispatch::<u8>::Idle);
    q.enqueue(QosClass::Background, 1).unwrap();
    assert_eq!(q.queued(), 1);
}

#[test]
fn dropping_queue_drops_each_pending_task_once() {
    #[derive(Debug)]
    struct Task(Arc<AtomicUsize>);
    impl Drop for Task {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let drops = Arc::new(AtomicUsize::new(0));
    let mut q = queue(3);
    q.enqueue(QosClass::Utility, Task(drops.clone())).unwrap();
    q.enqueue(QosClass::Background, Task(drops.clone()))
        .unwrap();
    q.enqueue(QosClass::Interactive, Task(drops.clone()))
        .unwrap();
    let selected = q.dispatch();
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    drop(q);
    assert_eq!(drops.load(Ordering::SeqCst), 2);
    drop(selected);
    assert_eq!(drops.load(Ordering::SeqCst), 3);
    assert!(Arc::strong_count(&drops) == 1);
}
