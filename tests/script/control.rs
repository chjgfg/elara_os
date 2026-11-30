use super::*;
use std::time::Duration;
use std::{assert, assert_eq};
#[test]
fn cancellation_reaches_children_and_grandchildren_without_crossing_to_independent_roots() {
    let root = Control::new();
    let child = Control::child(&root);
    let grandchild = Control::child(&child);
    let independent = Control::new();
    let worker = grandchild.worker().unwrap();
    let other = independent.worker().unwrap();
    root.cancel().unwrap();
    assert!(child.snapshot().unwrap().cancel_requested);
    assert!(grandchild.snapshot().unwrap().cancel_requested);
    assert!(!grandchild.snapshot().unwrap().cancellation_observed);
    assert_eq!(
        worker.checkpoint().unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    assert!(grandchild.snapshot().unwrap().cancellation_observed);
    assert!(other.checkpoint().is_ok());
}
#[test]
fn child_cancellation_does_not_cancel_parent_or_sibling() {
    let root = Control::new();
    let child = Control::child(&root);
    let sibling = Control::child(&root);
    let grandchild = Control::child(&child);
    child.cancel().unwrap();
    assert!(root.worker().unwrap().checkpoint().is_ok());
    assert!(sibling.worker().unwrap().checkpoint().is_ok());
    assert!(grandchild.worker().unwrap().checkpoint().is_err());
}
#[test]
fn parent_cancellation_wakes_a_paused_descendant() {
    let root = Control::new();
    let child = Control::child(&root);
    let worker = child.worker().unwrap();
    child.request_pause().unwrap();
    std::thread::scope(|scope| {
        let handle = scope.spawn(move || worker.checkpoint());
        assert!(child.wait_stopped(Duration::from_secs(1)).unwrap());
        root.cancel().unwrap();
        assert!(!child.wait_stopped(Duration::from_secs(1)).unwrap());
        assert_eq!(
            handle.join().unwrap().unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
    });
    assert_eq!(child.snapshot().unwrap().stopped_workers, 0);
}
#[test]
fn parent_cancellation_interrupts_descendant_sleep() {
    let root = Control::new();
    let child = Control::child(&root);
    let worker = child.worker().unwrap();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let ready = barrier.clone();
    let before = std::time::Instant::now();
    std::thread::scope(|scope| {
        let handle = scope.spawn(move || {
            ready.wait();
            worker.sleep(Duration::from_secs(10))
        });
        barrier.wait();
        root.cancel().unwrap();
        assert!(handle.join().unwrap().is_err());
    });
    assert!(before.elapsed() < Duration::from_secs(2));
}
#[test]
fn local_pipeline_interrupt_keeps_its_existing_non_job_cancel_semantics() {
    let root = Control::new();
    let worker = root.worker().unwrap();
    let interrupt = Interrupt::new();
    let interrupted = worker.with_interrupt(&interrupt);
    interrupt.cancel();
    assert!(interrupted.checkpoint().is_err());
    assert!(worker.checkpoint().is_ok());
    assert!(!root.snapshot().unwrap().cancel_requested);
    assert!(!root.snapshot().unwrap().cancellation_observed);
}

#[test]
fn nested_pipeline_interrupt_keeps_its_ancestors_and_does_not_cancel_independent_work() {
    let control = Control::new();
    let outer = Interrupt::new();
    let inner = Interrupt::new();
    let parent = control.worker().unwrap().with_interrupt(&outer);
    let nested = parent.fork().unwrap().with_interrupt(&inner);
    let independent = control.worker().unwrap();
    outer.cancel();
    assert_eq!(
        nested.checkpoint().unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    assert!(independent.checkpoint().is_ok());
    assert!(!control.snapshot().unwrap().cancel_requested);
}
