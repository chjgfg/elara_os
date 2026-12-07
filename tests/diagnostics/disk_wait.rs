use super::{PollBudget, WaitDecision, EMERGENCY_STATUS_POLLS};

#[test]
fn frozen_clock_secondary_emergency_stops_at_status_poll_limit() {
    let mut budget = PollBudget::for_channel(0x170, true, false);
    // Each call represents one unsuccessful status read (for example BSY).
    // The elapsed clock is deliberately frozen; no wall-clock timeout is used.
    for _ in 1..EMERGENCY_STATUS_POLLS {
        assert_eq!(budget.after_status(0, 500_000), WaitDecision::Continue);
    }
    assert_eq!(
        budget.after_status(0, 500_000),
        WaitDecision::PollLimit,
        "frozen clock escaped the finite emergency status-poll budget"
    );
}

#[test]
fn calibrated_deadline_still_expires_before_emergency_poll_limit() {
    let mut budget = PollBudget::for_channel(0x170, true, false);
    assert_eq!(
        budget.after_status(499_999, 500_000),
        WaitDecision::Continue
    );
    assert_eq!(
        budget.after_status(500_000, 500_000),
        WaitDecision::Deadline
    );
}

#[test]
fn normal_media_and_normal_flush_keep_deadline_only_budget() {
    for (base, quiet, normal_flush) in [(0x1f0, false, false), (0x170, true, true)] {
        let mut budget = PollBudget::for_channel(base, quiet, normal_flush);
        for _ in 0..=EMERGENCY_STATUS_POLLS {
            assert_eq!(budget.after_status(0, 15_000_000), WaitDecision::Continue);
        }
        assert_eq!(
            budget.after_status(15_000_000, 15_000_000),
            WaitDecision::Deadline
        );
    }
}
