use super::{Limits, ParentTask, QosClass, Runtime, RuntimeError};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};
use std::{assert, assert_eq, matches, panic};

fn limited() -> Runtime {
    Runtime::new(Limits {
        workers: 3,
        interactive_reserve: 1,
        quantum: Duration::from_secs(3600),
        grants: [usize::MAX, 1, 1, 1, 1],
    })
    .unwrap()
}
fn await_queued(runtime: &Runtime) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while runtime.snapshot().unwrap().queued == 0 {
        assert!(
            Instant::now() < deadline,
            "worker never entered the scheduling gate"
        );
        std::thread::yield_now();
    }
}
#[test]
fn context_inherits_owner_session_parent_and_cannot_self_promote() {
    let runtime = limited();
    let root = runtime.context(42, QosClass::Interactive).unwrap();
    let child = root.child(QosClass::Utility).unwrap();
    let nested = child.child(QosClass::Interactive).unwrap();
    assert!(runtime.same_instance(&nested.runtime()));
    assert!(!runtime.same_instance(&Runtime::default()));
    assert_eq!(child.identity().uid, 42);
    assert_eq!(child.identity().session, root.identity().session);
    assert_eq!(
        child.identity().parent,
        ParentTask::Task(root.identity().id)
    );
    assert_eq!(
        nested.identity().parent,
        ParentTask::Task(child.identity().id)
    );
    assert_eq!(nested.identity().qos, QosClass::Utility);
    assert!(nested.identity().id > child.identity().id);
}
#[test]
fn lower_workers_share_one_budget_and_interactive_keeps_its_slot() {
    let runtime = limited();
    let utility = runtime.context(1, QosClass::Utility).unwrap();
    let default = runtime.context(1, QosClass::Default).unwrap();
    let a = utility.worker().unwrap();
    let b = default.worker().unwrap();
    assert!(matches!(
        utility.worker(),
        Err(RuntimeError::InteractiveReserved)
    ));
    let foreground = runtime
        .context(1, QosClass::Interactive)
        .unwrap()
        .worker()
        .unwrap();
    assert!(matches!(default.worker(), Err(RuntimeError::WorkerLimit)));
    assert_eq!(runtime.snapshot().unwrap().workers, [1, 0, 1, 1, 0]);
    drop((a, b, foreground));
    assert_eq!(runtime.snapshot().unwrap().workers, [0; 5]);
    assert_eq!(runtime.snapshot().unwrap().rejected_workers, 2);
}
#[test]
fn unwind_returns_worker_capacity_and_live_workers_prevent_retirement() {
    let runtime = limited();
    let context = runtime.context(1, QosClass::Utility).unwrap();
    let lease = context.worker().unwrap();
    assert_eq!(runtime.retire_session(), Err(RuntimeError::Busy));
    assert!(std::panic::catch_unwind(move || {
        let _lease = lease;
        panic!("intentional unwind");
    })
    .is_err());
    assert_eq!(runtime.snapshot().unwrap().workers, [0; 5]);
    assert_eq!(runtime.retire_session().unwrap(), 2);
    assert!(matches!(context.worker(), Err(RuntimeError::StaleSession)));
    assert!(matches!(
        context.child(QosClass::Utility),
        Err(RuntimeError::StaleSession)
    ));
    assert_eq!(
        context.checkpoint(|| Ok(())).unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    let next = runtime.context(2, QosClass::Interactive).unwrap();
    assert_eq!(next.identity().session, 2);
    assert!(next.identity().id > context.identity().id);
}
#[test]
fn exhausted_shared_grants_block_descendants_but_not_foreground_and_cancel_cleanly() {
    let runtime = limited();
    let parent = runtime.context(1, QosClass::Utility).unwrap();
    let child = parent.child(QosClass::Utility).unwrap();
    parent.checkpoint(|| Ok(())).unwrap();
    let cancelled = Arc::new(AtomicBool::new(false));
    std::thread::scope(|scope| {
        let cancel = cancelled.clone();
        let (finished, completion) = mpsc::channel();
        let waiting = scope.spawn(move || {
            let result = child.checkpoint(|| {
                if cancel.load(Ordering::Acquire) {
                    Err(io::ErrorKind::ConnectionAborted.into())
                } else {
                    Ok(())
                }
            });
            finished.send(()).unwrap();
            result
        });
        await_queued(&runtime);
        assert_eq!(
            runtime.snapshot().unwrap().granted[3],
            1,
            "child received a fresh budget instead of sharing it"
        );
        assert_eq!(completion.try_recv(), Err(mpsc::TryRecvError::Empty));
        runtime
            .context(1, QosClass::Interactive)
            .unwrap()
            .checkpoint(|| Ok(()))
            .unwrap();
        assert_eq!(runtime.snapshot().unwrap().granted[0], 1);
        cancelled.store(true, Ordering::Release);
        assert_eq!(
            waiting.join().unwrap().unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
    });
    let snapshot = runtime.snapshot().unwrap();
    assert_eq!(snapshot.queued, 0);
    assert_eq!(snapshot.throttled[3], 1);
    assert_eq!(snapshot.cancelled_waits, 1);
}
#[test]
fn each_class_refills_without_accumulating_unbounded_credit() {
    let runtime = Runtime::new(Limits {
        quantum: Duration::from_millis(2),
        grants: [usize::MAX, 1, 1, 1, 1],
        ..Limits::default()
    })
    .unwrap();
    for qos in QosClass::ALL {
        let context = runtime.context(1, qos).unwrap();
        for _ in 0..3 {
            context.checkpoint(|| Ok(())).unwrap();
        }
        assert_eq!(runtime.snapshot().unwrap().granted[qos as usize], 3);
    }
    assert_eq!(runtime.snapshot().unwrap().queued, 0);
}
#[test]
fn invalid_limits_fail_before_creating_runtime_state() {
    for limits in [
        Limits {
            workers: 0,
            ..Limits::default()
        },
        Limits {
            workers: 257,
            ..Limits::default()
        },
        Limits {
            interactive_reserve: 0,
            ..Limits::default()
        },
        Limits {
            interactive_reserve: 49,
            ..Limits::default()
        },
        Limits {
            quantum: Duration::ZERO,
            ..Limits::default()
        },
        Limits {
            grants: [1, 1, 0, 1, 1],
            ..Limits::default()
        },
    ] {
        assert!(matches!(
            Runtime::new(limits),
            Err(RuntimeError::InvalidLimits)
        ));
    }
}
