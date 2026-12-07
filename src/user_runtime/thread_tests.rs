use super::*;
use crate::task_runtime::policy::{Bandwidth, Realtime};

fn start(r: &mut TestRuntime, p: Boot, at: u64) -> ThreadStart {
    let base = IMAGE_END + at * 8192;
    r.memory
        .map(p.space, base, 2, Permissions::WRITE, Source::Anonymous)
        .unwrap();
    ThreadStart {
        entry: p.entry,
        stack: base + 8192 - 8,
        tls: base,
        argument: 0x1234 + at,
    }
}

#[test]
fn same_process_threads_are_selected_on_two_cpus_with_one_space_and_private_tls() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let request = start(&mut r, p, 0);
    r.dispatch_on(0).unwrap();
    let parent = r.current_tid().unwrap();
    let before = r.stats();
    let tid = r.create_thread(p.pid, request).unwrap();
    assert_eq!(
        r.stats(),
        before,
        "thread creation must not create another space or page pool"
    );
    let t = r.dispatch_on(1).unwrap().unwrap();
    assert_eq!(r.current_tid(), Some(tid));
    assert_ne!(tid, parent);
    assert_eq!((t.pid, t.space), (p.pid, p.space));
    assert_ne!(t.task, p.task);
    assert_eq!(
        (t.entry, t.stack, t.tls, t.argument),
        (request.entry, request.stack, request.tls, request.argument)
    );
    assert_eq!(
        (r.current_on(0), r.current_on(1)),
        (Some(p.pid), Some(p.pid))
    );
    r.set_tls(p.pid, request.tls + 8).unwrap();
    r.enter_cpu(0).unwrap();
    assert_eq!(r.tls(p.pid), Ok(p.tls));
    r.enter_cpu(1).unwrap();
    assert_eq!(r.tls(p.pid), Ok(request.tls + 8));
}

#[test]
fn current_thread_returns_task_and_pid_from_the_same_validated_mapping() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let request = start(&mut r, p, 0);
    r.dispatch_on(0).unwrap();
    let parent = r.current_thread().unwrap();
    assert_eq!(parent, (p.task, p.pid));

    r.create_thread(p.pid, request).unwrap();
    let sibling = r.dispatch_on(1).unwrap().unwrap();
    let current = r.current_thread().unwrap();
    assert_eq!(current, (sibling.task, sibling.pid));
    assert_eq!(current.1, parent.1);
}

#[test]
fn siblings_share_capability_revocation_and_the_original_io_bucket() {
    let mut r = runtime();
    let p = r
        .spawn(
            &elf(),
            Spawn {
                bandwidth: Bandwidth {
                    bytes: 10,
                    period: 10,
                    burst: 10,
                },
                ..Spawn::default()
            },
        )
        .unwrap();
    let request = start(&mut r, p, 0);
    let fd = r.grant(p.pid, 1, false, true).unwrap();
    r.dispatch_on(0).unwrap();
    r.create_thread(p.pid, request).unwrap();
    let mut device = io();
    assert_eq!(
        call(&mut r, &mut device, 1, [fd, p.entry, 10]),
        SysResult::Return(10)
    );
    r.dispatch_on(1).unwrap();
    assert_eq!(
        call(&mut r, &mut device, 1, [fd, p.entry, 1]),
        SysResult::Error(Errno::Again)
    );
    assert_eq!((device.writes, r.io_totals()), (1, (10, 10)));
    assert_eq!(
        call(&mut r, &mut device, 8, [fd, 0, 0]),
        SysResult::Return(0)
    );
    r.enter_cpu(0).unwrap();
    assert_eq!(
        call(&mut r, &mut device, 1, [fd, p.entry, 1]),
        SysResult::Error(Errno::BadHandle)
    );
}

#[test]
fn a_remote_stop_turns_late_syscall_and_fault_traps_into_detach_only() {
    for group in [false, true] {
        let mut r = runtime();
        let p = r.spawn(&elf(), Spawn::default()).unwrap();
        let req = start(&mut r, p, 0);
        r.dispatch_on(0).unwrap();
        let tid = r.create_thread(p.pid, req).unwrap();
        r.dispatch_on(1).unwrap();
        assert_eq!(r.trap_disposition(), Ok(TrapDisposition::Handle));
        r.enter_cpu(0).unwrap();
        let status = Exit::Fault {
            address: 0,
            code: 14u64 << 32,
        };
        if group {
            r.exit(p.pid, status).unwrap();
        } else {
            r.exit_thread(p.pid, tid, Exit::Code(-4)).unwrap();
        }
        r.enter_cpu(1).unwrap();
        assert_eq!(r.trap_disposition(), Ok(TrapDisposition::Reschedule));
        assert_eq!(r.stats().spaces, 1, "remote CR3 is still selected");
        assert_eq!(
            call(&mut r, &mut io(), 1, [1, p.entry, 1]),
            SysResult::Error(Errno::Permission)
        );
        r.dispatch_on(1).unwrap();
        if group {
            r.dispatch_on(0).unwrap();
            assert_eq!(r.reap_root(p.pid), Ok(status));
        } else {
            r.enter_cpu(0).unwrap();
            assert_eq!(r.join_thread(p.pid, tid), Ok(Wait::Exited(Exit::Code(-4))));
            assert_eq!(r.trap_disposition(), Ok(TrapDisposition::Handle));
        }
    }
}

#[test]
fn sleeping_one_thread_does_not_block_its_sibling_and_resume_is_thread_local() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let request = start(&mut r, p, 0);
    r.dispatch().unwrap();
    let parent = r.current_tid().unwrap();
    let tid = r.create_thread(p.pid, request).unwrap();
    assert_eq!(call(&mut r, &mut io(), 26, [2, 0, 0]), SysResult::Switch);
    let next = r.dispatch_on(0).unwrap().unwrap();
    assert_ne!(next.task, p.task);
    r.tick().unwrap();
    assert_eq!(r.current_tid(), Some(tid));
    assert_eq!(
        call(&mut r, &mut io(), 10, [0; 3]),
        SysResult::Return(p.pid.raw() as i64)
    );
    r.tick().unwrap();
    r.tick().unwrap();
    r.poll_io(&mut io()).unwrap();
    let next = r.dispatch_on(0).unwrap().unwrap();
    assert_eq!(next.task, p.task);
    assert_eq!((r.current_tid(), next.resume), (Some(parent), Some(0)));
}

#[test]
fn thread_join_waits_for_actual_remote_detach_and_consumes_status_once() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let request = start(&mut r, p, 0);
    r.dispatch_on(0).unwrap();
    let tid = r.create_thread(p.pid, request).unwrap();
    let child = r.dispatch_on(1).unwrap().unwrap();
    r.exit_thread(p.pid, tid, Exit::Code(73)).unwrap();
    r.enter_cpu(0).unwrap();
    assert_eq!(r.join_thread(p.pid, tid), Ok(Wait::Pending));
    assert_eq!(
        r.dispatch_on(0),
        Ok(None),
        "remote context still owns the stack"
    );
    assert_eq!(r.stats().spaces, 1);
    let next = r.dispatch_on(1).unwrap().unwrap();
    assert_eq!(next.task, p.task);
    assert_eq!(next.resume, Some(73));
    assert_eq!(r.lookup_tid(tid.raw()), Err(Errno::NotFound));
    assert_eq!(
        r.scheduler.state(child.task),
        Err(crate::task_runtime::policy::ScheduleError::Stale)
    );
    assert_eq!(r.stats().spaces, 1);
}

#[test]
fn group_exit_reclaims_only_after_all_cpus_leave_the_shared_address_space() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let request = start(&mut r, p, 0);
    r.dispatch_on(0).unwrap();
    r.create_thread(p.pid, request).unwrap();
    r.dispatch_on(1).unwrap();
    r.exit(p.pid, Exit::Code(9)).unwrap();
    r.dispatch_on(0).unwrap();
    assert_eq!(r.stats().spaces, 1);
    assert_eq!(r.reap_root(p.pid), Err(Error::State));
    r.dispatch_on(1).unwrap();
    assert_eq!(r.reap_root(p.pid), Ok(Exit::Code(9)));
    assert_eq!(r.stats().physical.free, 128);
    assert!(r.threads.iter().all(Option::is_none));
    assert_eq!(
        r.spawn(&elf(), Spawn::default()).unwrap().task.slot(),
        p.task.slot()
    );
}

#[test]
fn last_thread_exit_terminates_group_but_leader_exit_alone_keeps_shared_space() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let request = start(&mut r, p, 0);
    r.dispatch_on(0).unwrap();
    let leader = r.current_tid().unwrap();
    let child = r.create_thread(p.pid, request).unwrap();
    r.exit_thread(p.pid, leader, Exit::Code(1)).unwrap();
    let next = r.dispatch_on(0).unwrap().unwrap();
    assert_ne!(next.task, p.task);
    assert_eq!(r.current_tid(), Some(child));
    assert_eq!(r.stats().spaces, 1);
    r.exit_thread(p.pid, child, Exit::Code(6)).unwrap();
    r.dispatch_on(0).unwrap();
    assert_eq!(r.reap_root(p.pid), Ok(Exit::Code(6)));
    assert_eq!(r.stats().physical.free, 128);
}

#[test]
fn join_cycles_competing_joiners_and_foreign_processes_are_rejected() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let req = start(&mut r, p, 0);
    r.dispatch_on(0).unwrap();
    let leader = r.current_tid().unwrap();
    let child = r.create_thread(p.pid, req).unwrap();
    assert_eq!(r.join_thread(p.pid, leader), Err(Errno::Busy));
    assert_eq!(r.join_thread(p.pid, child), Ok(Wait::Pending));
    r.dispatch_on(0).unwrap();
    assert_eq!(r.current_tid(), Some(child));
    assert_eq!(r.join_thread(p.pid, leader), Err(Errno::Busy));
    let q = r.spawn(&elf(), Spawn::default()).unwrap();
    assert_eq!(
        r.exit_thread(q.pid, child, Exit::Code(0)),
        Err(Errno::Permission)
    );
    assert_eq!(r.join_thread(q.pid, child), Err(Errno::Permission));
}

#[test]
fn rejected_start_and_full_table_do_not_create_spaces_or_bypass_group_capacity() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let req = start(&mut r, p, 0);
    r.dispatch_on(0).unwrap();
    let before = r.stats();
    assert_eq!(
        r.create_thread(
            p.pid,
            ThreadStart {
                entry: req.tls,
                ..req
            }
        ),
        Err(Errno::Fault)
    );
    assert_eq!(
        r.create_thread(
            p.pid,
            ThreadStart {
                stack: req.stack - 1,
                ..req
            }
        ),
        Err(Errno::Invalid)
    );
    assert_eq!(
        r.create_thread(
            p.pid,
            ThreadStart {
                tls: USER_END,
                ..req
            }
        ),
        Err(Errno::Fault)
    );
    assert_eq!(r.stats(), before);
    assert_eq!(r.thread_count(p.pid), Ok(1));
    for _ in 1..THREADS_PER_PROCESS {
        r.create_thread(p.pid, req).unwrap();
    }
    assert_eq!(r.create_thread(p.pid, req), Err(Errno::Again));
    assert_eq!(r.stats(), before);
}

#[test]
fn cancelling_a_joiner_releases_its_claim_without_waking_or_reaping_the_target() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let a = start(&mut r, p, 0);
    let b = start(&mut r, p, 1);
    r.dispatch_on(0).unwrap();
    let leader = r.current_tid().unwrap();
    let first = r.create_thread(p.pid, a).unwrap();
    let second = r.create_thread(p.pid, b).unwrap();
    assert_eq!(r.join_thread(p.pid, first), Ok(Wait::Pending));
    r.dispatch_on(1).unwrap();
    assert_eq!(r.current_tid(), Some(first));
    r.dispatch_on(0).unwrap();
    assert_eq!(r.current_tid(), Some(second));
    assert_eq!(r.join_thread(p.pid, first), Err(Errno::Busy));
    r.exit_thread(p.pid, leader, Exit::Code(-4)).unwrap();
    assert_eq!(r.join_thread(p.pid, first), Ok(Wait::Pending));
    assert_eq!(r.dispatch_on(0), Ok(None));
    r.enter_cpu(1).unwrap();
    r.exit_thread(p.pid, first, Exit::Code(33)).unwrap();
    let next = r.dispatch_on(1).unwrap().unwrap();
    assert_eq!((r.current_tid(), next.resume), (Some(second), Some(33)));
    assert_eq!(r.stats().spaces, 1);
}

#[test]
fn thread_syscalls_validate_full_request_and_stale_cross_runtime_ids() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let req = start(&mut r, p, 0);
    r.dispatch_on(0).unwrap();
    let leader = r.current_tid().unwrap();
    assert_eq!(
        call(&mut r, &mut io(), 31, [0; 3]),
        SysResult::Return(leader.raw() as i64)
    );
    assert_eq!(
        call(&mut r, &mut io(), 28, [USER_END - 8, 32, 0]),
        SysResult::Error(Errno::Fault)
    );
    assert_eq!(
        call(&mut r, &mut io(), 28, [req.tls, 31, 0]),
        SysResult::Error(Errno::Invalid)
    );
    let mut bytes = [0; 32];
    for (chunk, word) in
        bytes
            .chunks_exact_mut(8)
            .zip([req.entry, req.stack, req.tls, req.argument])
    {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    r.memory.write(p.space, req.tls, &bytes).unwrap();
    let raw = call(&mut r, &mut io(), 28, [req.tls, 32, 0]).abi();
    assert!(raw > 0);
    let tid = r.lookup_tid(raw as u64).unwrap();
    r.exit_thread(p.pid, tid, Exit::Code(4)).unwrap();
    r.dispatch().unwrap();
    assert_eq!(r.join_thread(p.pid, tid), Ok(Wait::Exited(Exit::Code(4))));
    assert_eq!(
        call(&mut r, &mut io(), 30, [raw as u64, 0, 0]),
        SysResult::Error(Errno::NotFound)
    );
    let mut other = runtime();
    let q = other.spawn(&elf(), Spawn::default()).unwrap();
    other.dispatch().unwrap();
    assert_eq!(other.lookup_tid(leader.raw()), Err(Errno::NotFound));
    assert_eq!(
        other.exit_thread(q.pid, leader, Exit::Code(0)),
        Err(Errno::NotFound)
    );
}

#[test]
fn failed_multi_thread_exec_preserves_siblings_and_fork_keeps_only_calling_tls() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let req = start(&mut r, p, 0);
    r.dispatch_on(0).unwrap();
    r.create_thread(p.pid, req).unwrap();
    assert_eq!(
        r.exec_path(p.pid, "/absent", &[], &[], &mut io()),
        Err(Errno::NotImplemented)
    );
    r.dispatch_on(1).unwrap();
    let child = r.fork(p.pid, &mut io()).unwrap();
    assert_eq!(r.thread_count(child.pid), Ok(1));
    assert_ne!(child.space, p.space);
    assert_eq!(child.tls, req.tls);
}

#[test]
fn reserved_threads_on_two_cpus_spend_one_execution_budget_and_stop_as_one_group() {
    let mut r = runtime();
    let p = r
        .spawn(
            &elf(),
            Spawn {
                realtime: Some(Realtime {
                    budget: 3,
                    period: 10,
                    blocking: 0,
                }),
                ..Spawn::default()
            },
        )
        .unwrap();
    let req = start(&mut r, p, 0);
    r.dispatch_on(0).unwrap();
    r.create_thread(p.pid, req).unwrap();
    let child = r.dispatch_on(1).unwrap().unwrap();
    assert_eq!(r.scheduler.remaining(child.task), Ok(3));
    r.tick().unwrap();
    assert_eq!(r.scheduler.remaining(child.task), Ok(1));
    r.tick().unwrap();
    r.dispatch_on(0).unwrap();
    assert_eq!(r.stats().spaces, 1);
    r.dispatch_on(1).unwrap();
    assert_eq!(
        r.reap_root(p.pid),
        Ok(Exit::Stopped(
            crate::task_runtime::policy::StopReason::BudgetExceeded
        ))
    );
}

#[test]
fn unmapped_detached_scheduler_context_is_quarantined_before_it_can_run_again() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch_on(0).unwrap();
    let key = p.task;
    r.threads[key.slot()] = None;

    assert_eq!(r.dispatch_on(0), Ok(None));
    assert_eq!(
        r.scheduler.state(key),
        Ok(crate::task_runtime::policy::State::Stopped(
            crate::task_runtime::policy::StopReason::Cancelled
        ))
    );
    assert_eq!(r.scheduler.current_on(0), None);
    assert_eq!(r.dispatch_on(0), Ok(None));
    assert_eq!(r.stats().spaces, 1, "unknown resources are not reclaimed");
}

#[test]
fn ready_scheduler_context_without_thread_mapping_is_quarantined_on_selection() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let key = p.task;
    r.threads[key.slot()] = None;

    assert_eq!(r.dispatch_on(0), Ok(None));
    assert_eq!(r.scheduler.current_on(0), None);
    assert_eq!(
        r.scheduler.state(key),
        Ok(crate::task_runtime::policy::State::Stopped(
            crate::task_runtime::policy::StopReason::Cancelled
        ))
    );
    assert_eq!(r.dispatch_on(0), Ok(None));
    assert_eq!(r.stats().spaces, 1, "orphan resources remain unreclaimed");
}

#[test]
fn dispatch_skips_quarantined_orphan_and_runs_next_valid_task() {
    let mut r = runtime();
    let orphan = r.spawn(&elf(), Spawn::default()).unwrap();
    let survivor = r.spawn(&elf(), Spawn::default()).unwrap();
    r.threads[orphan.task.slot()] = None;

    let selected = r.dispatch_on(0).unwrap().unwrap();
    assert_eq!(selected.task, survivor.task);
    assert_eq!(
        r.scheduler.state(orphan.task),
        Ok(crate::task_runtime::policy::State::Stopped(
            crate::task_runtime::policy::StopReason::Cancelled
        ))
    );
    assert_eq!(r.scheduler.current_on(0), Some(survivor.task));
    assert_eq!(r.stats().spaces, 2, "orphan resources remain unreclaimed");
}
