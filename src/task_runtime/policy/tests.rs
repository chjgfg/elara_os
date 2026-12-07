use super::*;
use std::{assert, assert_eq, matches, vec, vec::Vec};
#[test]
fn waking_a_still_selected_context_cannot_publish_it_on_a_second_cpu() {
    let mut s = Scheduler::new();
    let key = spawn(&mut s, 10);
    assert_eq!(s.dispatch_on(0), Ok(Dispatch::Run(key)));
    s.sleep(key).unwrap();
    s.wake(key).unwrap();
    assert_eq!(s.dispatch_on(1), Ok(Dispatch::Idle));
    s.detach(0).unwrap();
    assert_eq!(s.dispatch_on(1), Ok(Dispatch::Run(key)));
}
#[test]
fn execution_group_members_share_admission_and_two_cpu_execution_charge() {
    let mut s = Scheduler::new();
    let owner = s.spawn(10, None, Some(rt(4, 10))).unwrap();
    let member = s.spawn_member(owner, owner).unwrap();
    // Members add no independent 40% reservation. A second 40% owner fits.
    s.spawn(20, None, Some(rt(4, 10))).unwrap();
    assert_eq!(s.dispatch_on(0), Ok(Dispatch::Run(owner)));
    assert_eq!(s.dispatch_on(1), Ok(Dispatch::Run(member)));
    s.advance_tick().unwrap();
    assert_eq!(s.remaining(owner), Ok(2));
    assert_eq!(s.remaining(member), Ok(2));
    s.advance_tick().unwrap();
    assert_eq!(
        s.state(owner),
        Ok(State::Stopped(StopReason::BudgetExceeded))
    );
    assert_eq!(
        s.state(member),
        Ok(State::Stopped(StopReason::BudgetExceeded))
    );
}
#[test]
fn retired_initial_context_keeps_the_single_budget_until_last_member_stops() {
    let mut s = Scheduler::new();
    let owner = s.spawn(10, None, Some(rt(2, 10))).unwrap();
    let member = s.spawn_member(owner, owner).unwrap();
    s.stop(owner, StopReason::Exited).unwrap();
    assert_eq!(
        s.spawn(10, None, Some(rt(7, 10))),
        Err(ScheduleError::Admission),
        "a retired initial context must not remove its live group's reservation"
    );
    assert!(s.stopped(owner).is_err());
    assert!(s.reap(owner).is_err());
    assert_eq!(s.context_stopped(owner), Ok(()));
    assert_eq!(s.dispatch(), Dispatch::Run(member));
    s.advance_tick().unwrap();
    assert_eq!(s.remaining(member), Ok(1));
    s.advance_tick().unwrap();
    assert_eq!(
        s.state(member),
        Ok(State::Stopped(StopReason::BudgetExceeded))
    );
    s.detach(0).unwrap();
    assert!(s.stopped(owner).is_ok());
    assert!(
        s.reap(owner).is_err(),
        "budget identity cannot be recycled before its members"
    );
    s.reap(member).unwrap();
    s.reap(owner).unwrap();
}
#[test]
fn group_deadline_survives_initial_context_exit_and_sleeping_member() {
    let mut s = Scheduler::new();
    let owner = s.spawn(10, None, Some(rt(1, 3))).unwrap();
    let member = s.spawn_member(owner, owner).unwrap();
    s.sleep(member).unwrap();
    s.stop(owner, StopReason::Exited).unwrap();
    for _ in 0..3 {
        s.advance_tick().unwrap();
    }
    assert_eq!(
        s.state(member),
        Ok(State::Stopped(StopReason::DeadlineMiss))
    );
}
#[test]
fn group_creation_validates_owner_namespace_and_caller_membership_before_spawn() {
    let mut s = Scheduler::new();
    let owner = spawn(&mut s, 10);
    let stranger = spawn(&mut s, 10);
    assert_eq!(s.spawn_member(owner, stranger), Err(ScheduleError::Invalid));
    let foreign = spawn(&mut Scheduler::new(), 10);
    assert_eq!(s.spawn_member(foreign, owner), Err(ScheduleError::Stale));
    let member = s.spawn_member(owner, owner).unwrap();
    assert_eq!(s.spawn_member(member, member), Err(ScheduleError::Invalid));
    let member2 = s.spawn_member(owner, member).unwrap();
    assert_eq!(s.priority(member2), s.priority(owner));
}
fn spawn(s: &mut Scheduler, p: u8) -> TaskKey {
    s.spawn(p, None, None).unwrap()
}
fn rt(c: u64, t: u64) -> Realtime {
    Realtime {
        budget: c,
        period: t,
        blocking: 0,
    }
}
fn limit(pages: u16, priority: u8, protected: bool) -> MemoryLimit {
    MemoryLimit {
        pages,
        priority,
        protected,
        killable: !protected,
    }
}
fn bandwidth(bytes: u64, period: u64, burst: u64) -> Bandwidth {
    Bandwidth {
        bytes,
        period,
        burst,
    }
}
fn permit(a: IoAdmission) -> IoPermit {
    match a {
        IoAdmission::Permit(p) => p,
        x => panic!("expected permit: {x:?}"),
    }
}
#[test]
fn tick_rotates_equal_priority_without_a_yield() {
    let mut s = Scheduler::new();
    let a = spawn(&mut s, 10);
    let b = spawn(&mut s, 10);
    assert_eq!(s.dispatch(), Dispatch::Run(a));
    assert_eq!(s.tick(), Ok(Dispatch::Run(b)));
    assert_eq!(s.tick(), Ok(Dispatch::Run(a)));
}
#[test]
fn capacity_rejection_and_generation_reuse_are_explicit() {
    let mut s = Scheduler::new();
    let keys: Vec<_> = (0..TASKS).map(|_| spawn(&mut s, 10)).collect();
    assert_eq!(s.spawn(1, None, None), Err(ScheduleError::Full));
    s.stop(keys[0], StopReason::Exited).unwrap();
    s.reap(keys[0]).unwrap();
    let new = spawn(&mut s, 1);
    assert_ne!(new, keys[0]);
    assert_eq!(s.state(keys[0]), Err(ScheduleError::Stale));
}
#[test]
fn live_and_current_stacks_cannot_be_reaped() {
    let mut s = Scheduler::new();
    let a = spawn(&mut s, 1);
    s.dispatch();
    assert!(matches!(s.reap(a), Err(ScheduleError::Busy)));
    s.stop(a, StopReason::Cancelled).unwrap();
    assert!(matches!(s.reap(a), Err(ScheduleError::Busy)));
    assert_eq!(s.dispatch(), Dispatch::Idle);
    assert_eq!(s.reap(a).unwrap().key(), a);
}
#[test]
fn realtime_admission_counts_existing_reservations_and_blocking() {
    let mut s = Scheduler::new();
    s.spawn(1, None, Some(rt(4, 10))).unwrap();
    s.spawn(2, None, Some(rt(4, 10))).unwrap();
    assert_eq!(
        s.spawn(0, None, Some(rt(1, 100))),
        Err(ScheduleError::Admission)
    );
    assert_eq!(
        Scheduler::new().spawn(
            0,
            None,
            Some(Realtime {
                budget: 4,
                period: 10,
                blocking: 5
            })
        ),
        Err(ScheduleError::Admission)
    );
}
#[test]
fn invalid_or_overflowing_realtime_contracts_do_not_publish_tasks() {
    let mut s = Scheduler::new();
    for r in [
        rt(0, 10),
        rt(1, 0),
        rt(11, 10),
        rt(1, u64::MAX),
        Realtime {
            budget: u64::MAX,
            period: 1,
            blocking: 1,
        },
    ] {
        assert_eq!(s.spawn(0, None, Some(r)), Err(ScheduleError::Invalid));
    }
    assert_eq!(s.dispatch(), Dispatch::Idle);
}
#[test]
fn earliest_deadline_preempts_best_effort_and_later_deadline() {
    let mut s = Scheduler::new();
    spawn(&mut s, 0);
    s.spawn(100, None, Some(rt(1, 20))).unwrap();
    let early = s.spawn(200, None, Some(rt(1, 10))).unwrap();
    assert_eq!(s.dispatch(), Dispatch::Run(early));
}
#[test]
fn realtime_overrun_is_stopped_on_the_budget_tick() {
    let mut s = Scheduler::new();
    let best = spawn(&mut s, 10);
    let a = s.spawn(1, None, Some(rt(2, 10))).unwrap();
    s.dispatch();
    s.tick().unwrap();
    assert_eq!(s.remaining(a), Ok(1));
    assert_eq!(s.tick(), Ok(Dispatch::Run(best)));
    assert_eq!(s.state(a), Ok(State::Stopped(StopReason::BudgetExceeded)));
}
#[test]
fn completed_job_sleeps_to_release_and_is_not_charged_while_waiting() {
    let mut s = Scheduler::new();
    let a = s.spawn(1, None, Some(rt(2, 5))).unwrap();
    s.dispatch();
    s.complete_period(a).unwrap();
    assert_eq!(s.tick(), Ok(Dispatch::Idle));
    assert_eq!(s.remaining(a), Ok(2));
    for _ in 1..5 {
        s.tick().unwrap();
    }
    assert_eq!(s.state(a), Ok(State::Running));
    assert_eq!(s.remaining(a), Ok(2));
}
#[test]
fn sleeping_unfinished_realtime_job_has_a_deadline_fault() {
    let mut s = Scheduler::new();
    let a = s.spawn(1, None, Some(rt(1, 3))).unwrap();
    s.sleep(a).unwrap();
    s.dispatch();
    for _ in 0..3 {
        s.tick().unwrap();
    }
    assert_eq!(s.state(a), Ok(State::Stopped(StopReason::DeadlineMiss)));
}
#[test]
fn donation_runs_low_owner_before_medium_and_reverts_on_unlock() {
    let mut s = Scheduler::new();
    let low = spawn(&mut s, 100);
    let medium = spawn(&mut s, 50);
    let high = spawn(&mut s, 1);
    assert_eq!(s.lock(low, 0), Ok(LockResult::Acquired));
    assert_eq!(s.lock(high, 0), Ok(LockResult::Blocked { owner: low }));
    assert_eq!(s.priority(low), Ok(1));
    assert_eq!(s.dispatch(), Dispatch::Run(low));
    s.unlock(low, 0).unwrap();
    assert_eq!(s.priority(low), Ok(100));
    assert_eq!(s.dispatch(), Dispatch::Run(high));
    s.stop(high, StopReason::Exited).unwrap();
    assert_eq!(s.dispatch(), Dispatch::Run(medium));
}
#[test]
fn donation_is_transitive_and_donor_cancellation_removes_the_entire_chain() {
    let mut s = Scheduler::new();
    let a = spawn(&mut s, 100);
    let b = spawn(&mut s, 80);
    let c = spawn(&mut s, 1);
    s.lock(a, 0).unwrap();
    s.lock(b, 1).unwrap();
    s.lock(b, 0).unwrap();
    s.lock(c, 1).unwrap();
    assert_eq!(s.priority(a), Ok(1));
    assert_eq!(s.priority(b), Ok(1));
    s.stop(c, StopReason::Cancelled).unwrap();
    assert_eq!(s.priority(a), Ok(80));
    assert_eq!(s.priority(b), Ok(80));
}
#[test]
fn multiple_donors_keep_the_next_priority_after_one_cancels() {
    let mut s = Scheduler::new();
    let a = spawn(&mut s, 100);
    let b = spawn(&mut s, 20);
    let c = spawn(&mut s, 1);
    s.lock(a, 0).unwrap();
    s.lock(b, 0).unwrap();
    s.lock(c, 0).unwrap();
    s.stop(c, StopReason::Cancelled).unwrap();
    assert_eq!(s.priority(a), Ok(20));
}
#[test]
fn lock_cycles_recursion_and_non_owner_unlock_are_rejected_before_mutation() {
    let mut s = Scheduler::new();
    let a = spawn(&mut s, 100);
    let b = spawn(&mut s, 1);
    s.lock(a, 0).unwrap();
    s.lock(b, 1).unwrap();
    s.lock(a, 1).unwrap();
    assert_eq!(s.lock(b, 0), Err(ScheduleError::Deadlock));
    assert_eq!(s.lock(b, 1), Err(ScheduleError::RecursiveLock));
    assert_eq!(s.unlock(b, 0), Err(ScheduleError::NotOwner));
    assert_eq!(s.state(b), Ok(State::Ready));
}
#[test]
fn realtime_donation_enforces_declared_blocking_separately_from_execution() {
    let mut s = Scheduler::new();
    let low = spawn(&mut s, 100);
    s.lock(low, 0).unwrap();
    let high = s
        .spawn(
            1,
            None,
            Some(Realtime {
                budget: 2,
                period: 10,
                blocking: 2,
            }),
        )
        .unwrap();
    s.lock(high, 0).unwrap();
    assert_eq!(s.dispatch(), Dispatch::Run(low));
    s.tick().unwrap();
    assert_eq!(s.remaining(high), Ok(2));
    assert_eq!(s.blocking_remaining(high), Ok(1));
    s.tick().unwrap();
    assert_eq!(
        s.state(high),
        Ok(State::Stopped(StopReason::BlockingExceeded))
    );
    assert_eq!(s.priority(low), Ok(100));
}
#[test]
fn owner_exit_hands_lock_to_waiter_and_parent_cancel_stops_descendants() {
    let mut s = Scheduler::new();
    let a = spawn(&mut s, 100);
    let b = s.spawn(1, Some(a), None).unwrap();
    let c = s.spawn(2, Some(b), None).unwrap();
    let independent = spawn(&mut s, 3);
    s.lock(a, 0).unwrap();
    s.lock(independent, 0).unwrap();
    assert_eq!(s.stop_tree(a, StopReason::Cancelled), Ok(3));
    assert_eq!(s.state(c), Ok(State::Stopped(StopReason::Cancelled)));
    assert_eq!(s.state(independent), Ok(State::Ready));
    s.unlock(independent, 0).unwrap();
}
#[test]
fn periodic_completion_cannot_leave_a_mutex_owned() {
    let mut s = Scheduler::new();
    let a = s.spawn(1, None, Some(rt(2, 10))).unwrap();
    s.lock(a, 0).unwrap();
    assert_eq!(s.complete_period(a), Err(ScheduleError::Busy));
}
#[test]
fn wheel_wrap_long_deadline_and_same_bucket_do_not_fire_early() {
    let mut w = TimerWheel::new();
    w.schedule(1, Event::Signal(1)).unwrap();
    w.schedule(33, Event::Signal(33)).unwrap();
    w.schedule(65, Event::Signal(65)).unwrap();
    assert_eq!(
        w.advance(1).unwrap().iter().collect::<Vec<_>>(),
        vec![Event::Signal(1)]
    );
    assert_eq!(w.advance(32).unwrap().iter().count(), 0);
    assert_eq!(
        w.advance(33).unwrap().iter().collect::<Vec<_>>(),
        vec![Event::Signal(33)]
    );
    assert_eq!(
        w.advance(65).unwrap().iter().collect::<Vec<_>>(),
        vec![Event::Signal(65)]
    );
    assert!(w.is_empty());
}
#[test]
fn wheel_cancel_reuse_stale_id_and_exhaustion_do_not_lose_events() {
    let mut w = TimerWheel::new();
    let id = w.schedule(1, Event::Signal(1)).unwrap();
    assert_eq!(w.cancel(id), Ok(Event::Signal(1)));
    let new = w.schedule(1, Event::Signal(2)).unwrap();
    assert_ne!(id, new);
    assert_eq!(w.cancel(id), Err(TimerError::Missing));
    for n in 1..64 {
        w.schedule(n + 1, Event::Signal(n as u32)).unwrap();
    }
    assert_eq!(w.schedule(999, Event::Signal(0)), Err(TimerError::Full));
    assert_eq!(w.advance(u64::MAX).unwrap().iter().count(), 64);
    assert!(w.is_empty());
    assert_eq!(w.advance(0).err(), Some(TimerError::ClockReversed));
}
#[test]
fn cancelled_task_timers_never_wake_a_reused_slot() {
    let mut s = Scheduler::new();
    let a = spawn(&mut s, 1);
    let mut w = TimerWheel::new();
    w.schedule(2, Event::Wake(a)).unwrap();
    assert_eq!(w.cancel_task(a), 1);
    s.stop(a, StopReason::Cancelled).unwrap();
    s.reap(a).unwrap();
    let new = spawn(&mut s, 1);
    assert_ne!(a, new);
    assert_eq!(w.advance(2).unwrap().iter().count(), 0);
    assert_eq!(s.wake(a), Err(ScheduleError::Stale));
}
#[test]
fn wheel_repeated_current_tick_is_empty_even_at_max_clock() {
    let mut w = TimerWheel::new();
    assert_eq!(w.advance(0).unwrap().iter().count(), 0);
    assert_eq!(
        w.schedule(0, Event::Signal(0)),
        Err(TimerError::InvalidDeadline)
    );
    w.advance(u64::MAX).unwrap();
    assert_eq!(w.advance(u64::MAX).unwrap().iter().count(), 0);
}
#[test]
fn physical_pool_rejects_unaligned_overflowing_or_oversized_regions() {
    for args in [
        (1, 4, 0),
        (0, 0, 0),
        (0, 257, 0),
        (0, 2, 3),
        (u64::MAX - 4095, 2, 0),
    ] {
        assert!(matches!(
            FramePool::new(args.0, args.1, args.2),
            Err(MemoryError::Invalid)
        ));
    }
}
#[test]
fn physical_quota_refusal_does_not_consume_a_page_and_release_restores_it() {
    let mut s = Scheduler::new();
    let a = spawn(&mut s, 1);
    let mut p = FramePool::new(0x100000, 4, 1).unwrap();
    p.register(a, limit(1, 1, true)).unwrap();
    let Allocation::Allocated(frame) = p.allocate(a) else {
        panic!()
    };
    assert_eq!(frame.address(), 0x100000);
    assert_eq!(p.allocate(a), Allocation::Denied(MemoryError::Quota));
    assert_eq!(p.free(), 3);
    p.release(frame).unwrap();
    assert_eq!(p.free(), 4);
}
#[test]
fn background_cannot_consume_reserved_physical_pages() {
    let mut s = Scheduler::new();
    let a = spawn(&mut s, 100);
    let b = spawn(&mut s, 1);
    let mut p = FramePool::new(0x100000, 4, 1).unwrap();
    p.register(a, limit(4, 100, false)).unwrap();
    p.register(b, limit(1, 1, true)).unwrap();
    for _ in 0..3 {
        assert!(matches!(p.allocate(a), Allocation::Allocated(_)));
    }
    assert_eq!(p.allocate(a), Allocation::Denied(MemoryError::Reserved));
    assert!(matches!(p.allocate(b), Allocation::Allocated(_)));
    assert_eq!(p.free(), 0);
}
#[test]
fn jetsam_requires_stopped_context_before_reclaim_and_revokes_old_frames() {
    let mut s = Scheduler::new();
    let low = spawn(&mut s, 100);
    let high = spawn(&mut s, 1);
    let mut p = FramePool::new(0x100000, 2, 0).unwrap();
    p.register(low, limit(2, 100, false)).unwrap();
    p.register(high, limit(2, 1, true)).unwrap();
    let Allocation::Allocated(old) = p.allocate(low) else {
        panic!()
    };
    assert!(matches!(p.allocate(low), Allocation::Allocated(_)));
    assert_eq!(p.allocate(high), Allocation::Evict { victim: low });
    assert_eq!(p.free(), 0);
    s.stop(low, StopReason::OutOfMemory).unwrap();
    assert_eq!(p.reclaim(s.reap(low).unwrap()), Ok(2));
    assert!(matches!(p.allocate(high), Allocation::Allocated(_)));
    assert!(matches!(p.release(old), Err((MemoryError::Stale, _))));
    assert_eq!(p.used(high), Ok(1));
}
#[test]
fn protected_owner_is_never_a_jetsam_victim() {
    let mut s = Scheduler::new();
    let a = spawn(&mut s, 100);
    let b = spawn(&mut s, 1);
    let mut p = FramePool::new(0x100000, 1, 0).unwrap();
    p.register(a, limit(1, 100, true)).unwrap();
    p.register(b, limit(1, 1, true)).unwrap();
    p.allocate(a);
    assert_eq!(p.allocate(b), Allocation::Denied(MemoryError::Exhausted));
}
#[test]
fn io_global_bucket_prevents_resetting_budget_with_another_task() {
    let mut s = Scheduler::new();
    let a = spawn(&mut s, 1);
    let b = spawn(&mut s, 1);
    let rate = bandwidth(512, 5, 512);
    let mut io = IoShaper::new(rate).unwrap();
    io.register(a, rate).unwrap();
    io.register(b, rate).unwrap();
    let first = permit(io.admit(a, 512, 0));
    io.complete(first, 512).unwrap();
    assert_eq!(io.admit(b, 512, 0), IoAdmission::Wait { until: 5 });
    assert_eq!(io.admit(b, 512, 4), IoAdmission::Wait { until: 5 });
    assert!(matches!(io.admit(b, 512, 5), IoAdmission::Permit(_)));
}
#[test]
fn io_fractional_refill_and_task_bucket_both_limit_admission() {
    let mut s = Scheduler::new();
    let a = spawn(&mut s, 1);
    let mut io = IoShaper::new(bandwidth(100, 1, 100)).unwrap();
    io.register(a, bandwidth(1, 3, 2)).unwrap();
    let p = permit(io.admit(a, 2, 0));
    io.complete(p, 2).unwrap();
    assert_eq!(io.admit(a, 1, 2), IoAdmission::Wait { until: 3 });
    assert!(matches!(io.admit(a, 1, 3), IoAdmission::Permit(_)));
    assert_eq!(io.admit(a, 1, 5), IoAdmission::Wait { until: 6 });
}
#[test]
fn partial_or_failed_device_io_keeps_full_charge_and_reports_progress() {
    let mut s = Scheduler::new();
    let a = spawn(&mut s, 1);
    let r = bandwidth(512, 10, 512);
    let mut io = IoShaper::new(r).unwrap();
    io.register(a, r).unwrap();
    let p = permit(io.admit(a, 512, 0));
    assert_eq!(
        io.complete(p, 128),
        Ok(IoCompletion {
            authorized: 512,
            completed: 128,
            charged: 512,
            scope: IoCompletionScope::LiveClient(a),
        })
    );
    assert_eq!(io.admit(a, 512, 0), IoAdmission::Wait { until: 10 });
    assert_eq!(io.totals(), (512, 128));
}
#[test]
fn io_invalid_oversized_and_reversed_clock_are_explicit() {
    assert!(matches!(
        IoShaper::new(bandwidth(0, 1, 1)),
        Err(IoError::Invalid)
    ));
    let mut s = Scheduler::new();
    let a = spawn(&mut s, 1);
    let r = bandwidth(1, 3, 2);
    let mut io = IoShaper::new(r).unwrap();
    io.register(a, r).unwrap();
    assert_eq!(io.admit(a, 3, 0), IoAdmission::Denied(IoError::TooLarge));
    assert_eq!(io.admit(a, 0, 0), IoAdmission::Denied(IoError::Invalid));
    assert!(matches!(io.admit(a, 2, 0), IoAdmission::Permit(_)));
    assert_eq!(io.admit(a, 2, 2), IoAdmission::Wait { until: 6 });
    assert_eq!(
        io.admit(a, 1, 1),
        IoAdmission::Denied(IoError::ClockReversed)
    );
}
#[test]
fn retired_io_owner_cannot_spend_an_old_permit_or_reset_global_tokens() {
    let mut s = Scheduler::new();
    let a = spawn(&mut s, 1);
    let r = bandwidth(512, 5, 512);
    let mut io = IoShaper::new(r).unwrap();
    io.register(a, r).unwrap();
    let p = permit(io.admit(a, 512, 0));
    io.retire(a).unwrap();
    assert_eq!(io.validate(&p), Err(IoError::Stale));
    s.stop(a, StopReason::Exited).unwrap();
    s.reap(a).unwrap();
    let b = spawn(&mut s, 1);
    io.register(b, r).unwrap();
    assert_eq!(io.admit(b, 512, 0), IoAdmission::Wait { until: 5 });
}

#[test]
fn io_client_totals_share_global_budget_without_sharing_progress() {
    let mut scheduler = Scheduler::new();
    let a = spawn(&mut scheduler, 1);
    let b = spawn(&mut scheduler, 1);
    let rate = bandwidth(2048, 5, 2048);
    let mut io = IoShaper::new(rate).unwrap();
    io.register(a, rate).unwrap();
    io.register(b, rate).unwrap();
    assert_eq!(io.client_totals(a), Ok((0, 0)));
    assert_eq!(io.client_totals(b), Ok((0, 0)));
    let first = permit(io.admit(a, 512, 0));
    let second = permit(io.admit(b, 768, 0));
    assert_eq!(io.client_totals(a), Ok((512, 0)));
    assert_eq!(io.client_totals(b), Ok((768, 0)));
    assert_eq!(
        io.complete(first, 128).unwrap().scope,
        IoCompletionScope::LiveClient(a)
    );
    assert_eq!(
        io.complete(second, 512).unwrap().scope,
        IoCompletionScope::LiveClient(b)
    );
    assert_eq!(io.client_totals(a), Ok((512, 128)));
    assert_eq!(io.client_totals(b), Ok((768, 512)));
    assert_eq!(io.totals(), (1280, 640));
    assert_eq!(io.admit(a, 1024, 0), IoAdmission::Wait { until: 1 });
    assert_eq!(io.client_totals(a), Ok((512, 128)));
    assert_eq!(io.client_totals(b), Ok((768, 512)));
}

#[test]
fn io_live_deferred_completion_updates_only_its_full_client_identity() {
    let mut scheduler = Scheduler::new();
    let a = spawn(&mut scheduler, 1);
    let b = spawn(&mut scheduler, 1);
    let rate = bandwidth(1024, 1, 1024);
    let mut io = IoShaper::new(rate).unwrap();
    io.register(a, rate).unwrap();
    io.register(b, rate).unwrap();
    let pending = permit(io.admit(a, 512, 0));
    let pending = io.defer(pending).unwrap();
    assert_eq!(io.client_totals(a), Ok((512, 0)));
    let result = io.complete_deferred(pending, 129).unwrap();
    assert_eq!(result.scope, IoCompletionScope::LiveClient(a));
    assert_eq!(
        (result.authorized, result.charged, result.completed),
        (512, 512, 129)
    );
    assert_eq!(io.client_totals(a), Ok((512, 129)));
    assert_eq!(io.client_totals(b), Ok((0, 0)));
    assert_eq!(io.totals(), (512, 129));
}

#[test]
fn io_retired_deferred_completion_never_updates_reused_slot_or_foreign_namespace() {
    for foreign_namespace in [false, true] {
        let mut scheduler = Scheduler::new();
        let old = spawn(&mut scheduler, 1);
        let rate = bandwidth(2048, 1, 2048);
        let mut io = IoShaper::new(rate).unwrap();
        io.register(old, rate).unwrap();
        let pending = permit(io.admit(old, 512, 0));
        let pending = io.defer(pending).unwrap();
        io.retire(old).unwrap();
        assert_eq!(io.client_totals(old), Err(IoError::Stale));
        let replacement = if foreign_namespace {
            spawn(&mut Scheduler::new(), 1)
        } else {
            scheduler.stop(old, StopReason::Exited).unwrap();
            scheduler.reap(old).unwrap();
            spawn(&mut scheduler, 1)
        };
        assert_eq!(replacement.slot(), old.slot());
        if foreign_namespace {
            assert_eq!(replacement.generation(), old.generation());
            assert_ne!(replacement.namespace(), old.namespace());
        } else {
            assert_eq!(replacement.namespace(), old.namespace());
            assert_ne!(replacement.generation(), old.generation());
        }
        io.register(replacement, rate).unwrap();
        let own = permit(io.admit(replacement, 256, 0));
        io.complete(own, 64).unwrap();
        let result = io.complete_deferred(pending, 511).unwrap();
        assert_eq!(result.scope, IoCompletionScope::RetiredClient(old));
        assert_eq!(io.client_totals(old), Err(IoError::Stale));
        assert_eq!(io.client_totals(replacement), Ok((256, 64)));
        assert_eq!(io.totals(), (768, 575));
    }
}

#[test]
fn io_counter_overflow_rejects_admission_before_either_ledger_changes() {
    let mut scheduler = Scheduler::new();
    let a = spawn(&mut scheduler, 1);
    let b = spawn(&mut scheduler, 1);
    let rate = bandwidth(u64::MAX, 1, u64::MAX);
    let mut io = IoShaper::new(rate).unwrap();
    io.register(a, rate).unwrap();
    io.register(b, rate).unwrap();
    let all = permit(io.admit(a, u64::MAX, 0));
    assert_eq!(io.admit(b, 1, 1), IoAdmission::Denied(IoError::Exhausted));
    assert_eq!(io.admit(a, 1, 1), IoAdmission::Denied(IoError::Exhausted));
    assert_eq!(io.client_totals(a), Ok((u64::MAX, 0)));
    assert_eq!(io.client_totals(b), Ok((0, 0)));
    assert_eq!(io.totals(), (u64::MAX, 0));
    assert_eq!(
        io.complete(all, u64::MAX).unwrap().scope,
        IoCompletionScope::LiveClient(a)
    );
    assert_eq!(io.client_totals(a), Ok((u64::MAX, u64::MAX)));
    assert_eq!(io.client_totals(b), Ok((0, 0)));
    assert_eq!(io.totals(), (u64::MAX, u64::MAX));
}

#[test]
fn io_oversized_completion_leaves_global_and_client_ledgers_unchanged() {
    let mut scheduler = Scheduler::new();
    let a = spawn(&mut scheduler, 1);
    let rate = bandwidth(1024, 1, 1024);
    let mut io = IoShaper::new(rate).unwrap();
    io.register(a, rate).unwrap();
    let direct = permit(io.admit(a, 256, 0));
    assert_eq!(io.complete(direct, 257), Err(IoError::TooLarge));
    let deferred = permit(io.admit(a, 512, 0));
    let deferred = io.defer(deferred).unwrap();
    assert_eq!(io.complete_deferred(deferred, 513), Err(IoError::TooLarge));
    assert_eq!(io.client_totals(a), Ok((768, 0)));
    assert_eq!(io.totals(), (768, 0));
}

#[test]
fn foreign_scheduler_keys_and_stop_proofs_are_rejected() {
    let mut a = Scheduler::new();
    let mut b = Scheduler::new();
    let ka = spawn(&mut a, 1);
    let kb = spawn(&mut b, 1);
    assert_eq!(b.state(ka), Err(ScheduleError::Stale));
    assert_eq!(a.stop(kb, StopReason::Exited), Err(ScheduleError::Stale));
    let mut pool = FramePool::new(0x100000, 2, 0).unwrap();
    pool.register(kb, limit(2, 1, true)).unwrap();
    a.stop(ka, StopReason::Exited).unwrap();
    assert_eq!(pool.reclaim(a.reap(ka).unwrap()), Err(MemoryError::Stale));
    assert_eq!(pool.used(kb), Ok(0));
}

#[test]
fn foreign_pool_frame_cannot_release_matching_slot_generation_and_owner() {
    let mut scheduler = Scheduler::new();
    let key = spawn(&mut scheduler, 1);
    let mut a = FramePool::new(0x100000, 2, 0).unwrap();
    let mut b = FramePool::new(0x100000, 2, 0).unwrap();
    a.register(key, limit(2, 1, true)).unwrap();
    b.register(key, limit(2, 1, true)).unwrap();
    let Allocation::Allocated(frame) = a.allocate(key) else {
        panic!()
    };
    let Allocation::Allocated(other) = b.allocate(key) else {
        panic!()
    };
    let (error, frame) = b.release(frame).expect_err("foreign frame accepted");
    assert_eq!(error, MemoryError::Stale);
    assert_eq!(b.used(key), Ok(1));
    a.release(frame).unwrap();
    b.release(other).unwrap();
}

#[test]
fn foreign_shaper_permit_cannot_complete_matching_sequence_and_owner() {
    let mut scheduler = Scheduler::new();
    let key = spawn(&mut scheduler, 1);
    let r = bandwidth(512, 5, 512);
    let mut a = IoShaper::new(r).unwrap();
    let mut b = IoShaper::new(r).unwrap();
    a.register(key, r).unwrap();
    b.register(key, r).unwrap();
    let pa = permit(a.admit(key, 512, 0));
    let pb = permit(b.admit(key, 512, 0));
    assert_eq!(b.validate(&pa), Err(IoError::Stale));
    assert_eq!(b.totals(), (512, 0));
    a.complete(pa, 512).unwrap();
    b.complete(pb, 512).unwrap();
}

#[test]
fn foreign_timer_id_does_not_cancel_same_sequence() {
    let mut a = TimerWheel::new();
    let mut b = TimerWheel::new();
    let id = a.schedule(1, Event::Signal(1)).unwrap();
    b.schedule(1, Event::Signal(2)).unwrap();
    assert_eq!(b.cancel(id), Err(TimerError::Missing));
    assert_eq!(
        b.advance(1).unwrap().iter().collect::<Vec<_>>(),
        vec![Event::Signal(2)]
    );
}

#[test]
fn blocking_donation_preserves_own_wcet_and_resets_next_period() {
    let mut s = Scheduler::new();
    let low = spawn(&mut s, 100);
    s.lock(low, 0).unwrap();
    let high = s
        .spawn(
            1,
            None,
            Some(Realtime {
                budget: 3,
                period: 10,
                blocking: 2,
            }),
        )
        .unwrap();
    s.lock(high, 0).unwrap();
    assert_eq!(s.dispatch(), Dispatch::Run(low));
    s.tick().unwrap();
    assert_eq!(s.remaining(high), Ok(3));
    assert_eq!(s.blocking_remaining(high), Ok(1));
    s.unlock(low, 0).unwrap();
    assert_eq!(s.dispatch(), Dispatch::Run(high));
    s.unlock(high, 0).unwrap();
    s.tick().unwrap();
    assert_eq!(s.remaining(high), Ok(2));
    s.complete_period(high).unwrap();
    while s.now() < 10 {
        s.tick().unwrap();
    }
    assert_eq!(s.remaining(high), Ok(3));
    assert_eq!(s.blocking_remaining(high), Ok(2));
}

#[test]
fn zero_blocking_contract_cannot_spend_unbounded_inherited_time() {
    let mut s = Scheduler::new();
    let low = spawn(&mut s, 100);
    s.lock(low, 0).unwrap();
    let high = s.spawn(1, None, Some(rt(3, 10))).unwrap();
    s.lock(high, 0).unwrap();
    s.dispatch();
    s.tick().unwrap();
    assert_eq!(
        s.state(high),
        Ok(State::Stopped(StopReason::BlockingExceeded))
    );
    assert_eq!(s.remaining(high), Ok(3));
}

#[test]
fn stopped_proof_keeps_terminal_observation_and_never_reclaims_current() {
    let mut s = Scheduler::new();
    let a = spawn(&mut s, 1);
    s.dispatch();
    s.stop(a, StopReason::Exited).unwrap();
    assert!(matches!(s.stopped(a), Err(ScheduleError::Busy)));
    s.dispatch();
    assert_eq!(s.stopped(a).unwrap().key(), a);
    assert_eq!(s.state(a), Ok(State::Stopped(StopReason::Exited)));
}
