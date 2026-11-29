use super::*;
use crate::task_runtime::policy::{Realtime, State, StopReason};

fn sibling(r: &mut TestRuntime, p: Boot) -> Tid {
    r.create_thread(
        p.pid,
        ThreadStart {
            entry: p.entry,
            stack: p.stack - 8,
            tls: STACK_BASE,
            argument: 7,
        },
    )
    .unwrap()
}

#[test]
fn exec_waits_for_scheduler_detach_and_backend_inactivity_before_cloexec_or_reclaim() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch_on(0).unwrap();
    let tid = r.current_tid().unwrap();
    let other = sibling(&mut r, p);
    let mut f = Files::new(p.pid);
    let keep = open(&mut r, p, &mut f, OPEN_READ);
    let close = open(&mut r, p, &mut f, OPEN_READ | OPEN_CLOEXEC);
    let sibling_boot = r.dispatch_on(1).unwrap().unwrap();
    r.enter_cpu(0).unwrap();
    r.tick().unwrap();
    assert_eq!(
        r.exec_path(p.pid, "/bin/prog", &[b"new"], &[], &mut f),
        Ok(ExecOutcome::Pending)
    );
    let costs = r.io_totals();
    assert_eq!(r.stats().spaces, 2);
    assert_eq!(
        r.scheduler.state(sibling_boot.task),
        Ok(State::Stopped(StopReason::Cancelled))
    );
    assert_eq!(r.process(p.pid).unwrap().space, p.space);
    assert_eq!(f.objects.len(), 2, "cloexec closed before commit");
    assert_eq!(r.trap_disposition(), Ok(TrapDisposition::Reschedule));
    let detached = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| r.dispatch_on(0)));
    assert!(detached.is_ok(), "exec freed active scheduler context");
    assert!(detached.unwrap().unwrap().is_none());
    assert_eq!(
        r.process(p.pid).unwrap().space,
        p.space,
        "remote scheduler context not detached"
    );
    r.enter_cpu(1).unwrap();
    assert_eq!(r.trap_disposition(), Ok(TrapDisposition::Reschedule));
    assert_eq!(
        r.exec_path(p.pid, "/bin/prog", &[], &[], &mut f),
        Err(Errno::Permission)
    );
    assert_eq!(f.loads, 1, "late exec performed a second load");
    r.memory.backend().remote.set(Some(p.space));
    assert!(r.dispatch_on(1).unwrap().is_none());
    assert_eq!(
        r.process(p.pid).unwrap().space,
        p.space,
        "remote CR3 still active"
    );
    assert_eq!(r.stats().spaces, 2);
    r.memory.backend().remote.set(None);
    let new = r.dispatch_on(0).unwrap().unwrap();
    assert_eq!(
        (new.pid, new.task, r.current_tid()),
        (p.pid, p.task, Some(tid))
    );
    assert_ne!(new.space, p.space);
    assert_eq!((r.stats().spaces, r.thread_count(p.pid)), (1, Ok(1)));
    assert_eq!(r.lookup_tid(other.raw()), Err(Errno::NotFound));
    assert_eq!(r.io_totals(), costs, "exec replenished the I/O bucket");
    r.flush_io(&mut f).unwrap();
    assert_eq!(f.objects.len(), 1);
    assert_eq!(
        invoke(&mut r, &mut f, 0, [close, STACK_BASE, 1]),
        SysResult::Error(Errno::BadHandle)
    );
    r.tick().unwrap();
    assert_eq!(
        invoke(&mut r, &mut f, 0, [keep, STACK_BASE, 1]),
        SysResult::Return(1)
    );
    r.exit(p.pid, Exit::Code(0)).unwrap();
    r.dispatch_on(0).unwrap();
    r.flush_io(&mut f).unwrap();
    assert_eq!(r.reap_root(p.pid), Ok(Exit::Code(0)));
    assert_eq!(r.stats().physical.free, 128);
    assert!(f.objects.is_empty() && f.actors.is_empty());
}

#[test]
fn nonleader_exec_keeps_tid_and_one_budget_without_reviving_the_retired_owner() {
    let mut r = runtime();
    let p = r
        .spawn(
            &elf(),
            Spawn {
                realtime: Some(Realtime {
                    budget: 8,
                    period: 100,
                    blocking: 0,
                }),
                ..Spawn::default()
            },
        )
        .unwrap();
    r.dispatch_on(0).unwrap();
    let leader = r.current_tid().unwrap();
    let tid = sibling(&mut r, p);
    let old = r.dispatch_on(1).unwrap().unwrap();
    r.tick().unwrap();
    assert_eq!(r.scheduler.remaining(p.task), Ok(6));
    let mut f = Files::new(p.pid);
    assert_eq!(
        r.exec_path(p.pid, "/bin/prog", &[], &[], &mut f),
        Ok(ExecOutcome::Pending)
    );
    assert!(r.dispatch_on(1).unwrap().is_none());
    let new = r.dispatch_on(0).unwrap().unwrap();
    assert_eq!((new.task, r.current_tid()), (old.task, Some(tid)));
    assert_eq!(r.task(p.pid), Ok(p.task));
    assert_eq!(
        r.scheduler.state(p.task),
        Ok(State::Stopped(StopReason::Cancelled))
    );
    assert_eq!(
        r.scheduler.remaining(new.task),
        Ok(6),
        "exec reset the shared C budget"
    );
    assert_eq!(r.lookup_tid(leader.raw()), Err(Errno::NotFound));
    assert_eq!(r.thread_count(p.pid), Ok(1));
    assert!(r.memory.usage(new.space).unwrap().resident > 0);
    // No zombie owner consumes the eight visible context slots after exec.
    let mut children = Vec::new();
    for _ in 0..7 {
        children.push(sibling(&mut r, new));
    }
    assert_eq!(
        r.create_thread(
            p.pid,
            ThreadStart {
                entry: new.entry,
                stack: new.stack - 8,
                tls: 0,
                argument: 0
            }
        ),
        Err(Errno::Again)
    );
    for child in children {
        r.exit_thread(p.pid, child, Exit::Code(1)).unwrap();
    }
    r.dispatch_on(0).unwrap();
    // A second exec from the same nonleader preserves its actual context key.
    r.tick().unwrap();
    let next = r.exec_path(p.pid, "/bin/prog", &[], &[], &mut f).unwrap();
    assert_eq!(next, ExecOutcome::Pending);
    let next = r.dispatch_on(0).unwrap().unwrap();
    assert_eq!((next.task, r.current_tid()), (old.task, Some(tid)));
    r.exit(p.pid, Exit::Code(0)).unwrap();
    r.dispatch_on(0).unwrap();
    r.flush_io(&mut f).unwrap();
    assert_eq!(r.reap_root(p.pid), Ok(Exit::Code(0)));
    assert_eq!(r.stats().physical.free, 128);
    assert!(f.actors.is_empty());
}

#[test]
fn failed_load_and_pinned_preflight_leave_both_threads_and_handles_untouched() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch_on(0).unwrap();
    let tid = sibling(&mut r, p);
    let other = r.dispatch_on(1).unwrap().unwrap();
    let mut f = Files::new(p.pid);
    r.enter_cpu(0).unwrap();
    let _fd = open(&mut r, p, &mut f, OPEN_READ | OPEN_CLOEXEC);
    r.tick().unwrap();
    let before = r.stats();
    f.image[0] = 0;
    assert_eq!(
        r.exec_path(p.pid, "/bin/prog", &[], &[], &mut f),
        Err(Errno::Invalid)
    );
    assert_eq!(r.stats(), before);
    f.image = elf();
    r.tick().unwrap();
    r.memory.pin(p.space, STACK_BASE).unwrap();
    assert_eq!(
        r.exec_path(p.pid, "/bin/prog", &[], &[], &mut f),
        Err(Errno::Invalid)
    );
    r.memory.unpin(p.space, STACK_BASE).unwrap();
    assert_eq!(r.stats(), before);
    assert_eq!(r.scheduler.state(p.task), Ok(State::Running));
    assert_eq!(r.scheduler.state(other.task), Ok(State::Running));
    assert_eq!(r.lookup_tid(tid.raw()), Ok(tid));
    assert_eq!(r.process(p.pid).unwrap().space, p.space);
    assert_eq!(f.objects.len(), 1);
    assert_eq!(f.actors, vec![p.pid.raw()]);
    assert!(r.execs.iter().all(Option::is_none));
}

#[test]
fn group_exit_aborts_a_pending_exec_and_releases_its_private_staging_once() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch_on(0).unwrap();
    sibling(&mut r, p);
    r.dispatch_on(1).unwrap();
    let mut f = Files::new(p.pid);
    assert_eq!(
        r.exec_path(p.pid, "/bin/prog", &[], &[], &mut f),
        Ok(ExecOutcome::Pending)
    );
    let staged = r.execs[p.task.slot()].unwrap().staged;
    assert_eq!(r.stats().spaces, 2);
    r.exit(p.pid, Exit::Code(55)).unwrap();
    assert!(r.execs.iter().all(Option::is_none));
    assert_eq!(
        r.scheduler.state(staged.task),
        Err(crate::task_runtime::policy::ScheduleError::Stale)
    );
    assert_eq!(
        r.stats().spaces,
        1,
        "staging leaked or active old image freed"
    );
    r.dispatch_on(0).unwrap();
    assert_eq!(r.stats().spaces, 1);
    r.dispatch_on(1).unwrap();
    r.flush_io(&mut f).unwrap();
    assert_eq!(r.reap_root(p.pid), Ok(Exit::Code(55)));
    assert_eq!(r.stats().physical.free, 128);
    assert!(f.actors.is_empty());
}

#[test]
fn a_late_pin_defers_commit_and_a_deadline_abort_never_revives_the_old_program() {
    let mut r = runtime();
    let p = r
        .spawn(
            &elf(),
            Spawn {
                realtime: Some(Realtime {
                    budget: 4,
                    period: 5,
                    blocking: 0,
                }),
                ..Spawn::default()
            },
        )
        .unwrap();
    r.dispatch_on(0).unwrap();
    sibling(&mut r, p);
    r.dispatch_on(1).unwrap();
    let mut f = Files::new(p.pid);
    assert_eq!(
        r.exec_path(p.pid, "/bin/prog", &[], &[], &mut f),
        Ok(ExecOutcome::Pending)
    );
    r.memory.write(p.space, STACK_BASE, b"pin").unwrap();
    r.memory.pin(p.space, STACK_BASE).unwrap();
    assert!(r.dispatch_on(0).unwrap().is_none());
    assert!(r.dispatch_on(1).unwrap().is_none());
    assert_eq!(r.stats().spaces, 2);
    assert_eq!(r.process(p.pid).unwrap().space, p.space);
    for _ in 0..5 {
        r.tick().unwrap();
    }
    assert!(r.execs.iter().all(Option::is_none));
    r.dispatch_on(0).unwrap();
    r.flush_io(&mut f).unwrap();
    assert_eq!(
        r.reap_root(p.pid),
        Ok(Exit::Stopped(StopReason::DeadlineMiss))
    );
    assert_eq!(r.stats().physical.free, 128);
}

#[test]
fn unpinning_after_remote_detach_commits_once_without_reloading_the_file() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch_on(0).unwrap();
    let tid = r.current_tid().unwrap();
    sibling(&mut r, p);
    r.dispatch_on(1).unwrap();
    r.enter_cpu(0).unwrap();
    let mut f = Files::new(p.pid);
    assert_eq!(
        r.exec_path(p.pid, "/bin/prog", &[], &[], &mut f),
        Ok(ExecOutcome::Pending)
    );
    r.memory.write(p.space, STACK_BASE, b"pin").unwrap();
    r.memory.pin(p.space, STACK_BASE).unwrap();
    assert!(r.dispatch_on(0).unwrap().is_none());
    assert!(r.dispatch_on(1).unwrap().is_none());
    assert_eq!(r.stats().spaces, 2);
    r.memory.unpin(p.space, STACK_BASE).unwrap();
    let new = r.dispatch_on(0).unwrap().unwrap();
    assert_ne!(new.space, p.space);
    assert_eq!(r.current_tid(), Some(tid));
    assert_eq!(r.stats().spaces, 1);
    r.dispatch_on(0).unwrap();
    assert_eq!(f.loads, 1);
    assert_eq!(r.process(p.pid).unwrap().space, new.space);
    r.exit(p.pid, Exit::Code(0)).unwrap();
    r.dispatch_on(0).unwrap();
    r.flush_io(&mut f).unwrap();
    assert_eq!(r.stats().physical.free, 128);
}

#[test]
fn pressure_on_hidden_staging_stops_its_owner_and_never_reclaims_a_remote_old_context() {
    let mut r = runtime();
    let high = r
        .spawn(
            &elf(),
            Spawn {
                priority: 1,
                ..Spawn::default()
            },
        )
        .unwrap();
    let low = r
        .spawn(
            &elf(),
            Spawn {
                priority: 200,
                ..Spawn::default()
            },
        )
        .unwrap();
    r.dispatch_on(0).unwrap();
    r.dispatch_on(1).unwrap();
    sibling(&mut r, low);
    let mut f = Files::new(low.pid);
    assert_eq!(
        r.exec_path(low.pid, "/bin/prog", &[], &[], &mut f),
        Ok(ExecOutcome::Pending)
    );
    let staged = r.execs[low.task.slot()].unwrap().staged;
    for p in [high, low, staged] {
        for at in [p.entry, USER_END - 4096] {
            r.memory.pin(p.space, at).unwrap();
        }
    }
    r.memory
        .map(
            high.space,
            IMAGE_END,
            1,
            Permissions::WRITE,
            Source::Anonymous,
        )
        .unwrap();
    let run = r
        .memory
        .kernel_allocate(r.stats().physical.free, 1)
        .unwrap();
    r.enter_cpu(0).unwrap();
    let action = r.fault_action(high.pid, IMAGE_END, Access::Write);
    assert!(action.is_ok(), "staging OOM lost owning process");
    let FaultAction::RetryAfterStop { victim, failure } = action.unwrap() else {
        panic!("staging OOM did not stop the group")
    };
    assert_eq!(victim, low.pid);
    assert_eq!(
        failure.error,
        VmError::Evict {
            victim: staged.task
        }
    );
    assert!(r.execs.iter().all(Option::is_none));
    assert_eq!(r.current_on(1), Some(low.pid));
    assert_eq!(
        r.stats().spaces,
        2,
        "active old image reclaimed or staging leaked"
    );
    r.dispatch_on(0).unwrap();
    assert_eq!(r.stats().spaces, 2);
    r.dispatch_on(1).unwrap();
    r.flush_io(&mut f).unwrap();
    assert_eq!(r.stats().spaces, 1);
    assert_eq!(
        r.reap_root(low.pid),
        Ok(Exit::Stopped(StopReason::OutOfMemory))
    );
    r.exit(high.pid, Exit::Code(0)).unwrap();
    r.dispatch_on(0).unwrap();
    r.memory.kernel_release(run).unwrap();
    assert_eq!(r.stats().physical.free, 128);
}
