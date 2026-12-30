use super::*;

fn mac() -> Mac {
    Mac([2, 0, 0, 0, 0, 2])
}
fn timers() -> Timers {
    Timers::new(30_000, 1000).unwrap()
}
fn neighbor() -> Reachability {
    Reachability::confirmed(mac(), 1000, timers()).unwrap()
}
fn probe() -> Reachability {
    let mut n = neighbor();
    assert_eq!(
        n.for_send(31_000, timers()),
        Ok(SendDecision::Cached { mac: mac() })
    );
    assert_eq!(
        n.poll(36_000, timers()),
        Ok(ProbeAction::Queue { mac: mac() })
    );
    n
}

#[test]
fn reachable_expiry_is_passive_and_first_stale_use_starts_delay() {
    let mut n = neighbor();
    assert_eq!(n.poll(30_999, timers()), Ok(ProbeAction::Idle));
    assert_eq!(n.state(), State::Reachable { until: 31_000 });
    assert_eq!(n.poll(31_000, timers()), Ok(ProbeAction::Idle));
    assert_eq!(n.state(), State::Stale);
    assert_eq!(n.poll(80_000, timers()), Ok(ProbeAction::Idle));
    assert_eq!(n.state(), State::Stale);
    assert_eq!(
        n.for_send(80_000, timers()),
        Ok(SendDecision::Cached { mac: mac() })
    );
    assert_eq!(n.state(), State::Delay { until: 85_000 });
    assert_eq!(
        n.for_send(84_999, timers()),
        Ok(SendDecision::Cached { mac: mac() })
    );
    assert_eq!(n.state(), State::Delay { until: 85_000 });
    assert_eq!(
        n.poll(85_000, timers()),
        Ok(ProbeAction::Queue { mac: mac() })
    );
}

#[test]
fn probe_queue_age_never_consumes_attempt_or_starts_retransmission() {
    let mut n = probe();
    n.queued().unwrap();
    for now in [36_000, 50_000, 1_000_000] {
        assert_eq!(n.poll(now, timers()), Ok(ProbeAction::InFlight));
        assert_eq!(
            n.state(),
            State::Probe {
                accepted: 0,
                phase: ProbePhase::Queued
            }
        );
        assert_eq!(
            n.for_send(now, timers()),
            Ok(SendDecision::Cached { mac: mac() })
        );
    }
    n.accepted().unwrap();
    assert_eq!(
        n.state(),
        State::Probe {
            accepted: 1,
            phase: ProbePhase::Submitted
        }
    );
    assert_eq!(n.poll(1_000_000, timers()), Ok(ProbeAction::InFlight));
    assert_eq!(
        n.state(),
        State::Probe {
            accepted: 1,
            phase: ProbePhase::Waiting {
                retry_at: 1_001_000
            }
        }
    );
    assert_eq!(n.poll(1_000_999, timers()), Ok(ProbeAction::InFlight));
    assert_eq!(
        n.poll(1_001_000, timers()),
        Ok(ProbeAction::Queue { mac: mac() })
    );
}

#[test]
fn three_actual_submissions_and_full_last_interval_are_required_for_failure() {
    let mut n = probe();
    for count in 1..=MAX_UNICAST_PROBES {
        let now = 36_000 + u64::from(count - 1) * 1000;
        n.queued().unwrap();
        n.accepted().unwrap();
        assert_eq!(n.poll(now, timers()), Ok(ProbeAction::InFlight));
        assert_eq!(n.poll(now + 999, timers()), Ok(ProbeAction::InFlight));
        assert_eq!(
            n.for_send(now + 999, timers()),
            Ok(SendDecision::Cached { mac: mac() })
        );
        assert_eq!(
            n.poll(now + 1000, timers()),
            Ok(if count == MAX_UNICAST_PROBES {
                ProbeAction::Unreachable
            } else {
                ProbeAction::Queue { mac: mac() }
            })
        );
    }
    assert_eq!(n.state(), State::Failed);
    assert_eq!(n.for_send(99_000, timers()), Ok(SendDecision::Unreachable));
    assert_eq!(n.poll(99_000, timers()), Ok(ProbeAction::Unreachable));
    assert_eq!(n.queued(), Err(Error::InvalidConfig));
}

#[test]
fn discard_preserves_real_count_and_duplicate_handoffs_cannot_spend_it_twice() {
    let mut n = probe();
    let original = n;
    assert_eq!(n.accepted(), Err(Error::InvalidConfig));
    assert_eq!(n, original);
    n.queued().unwrap();
    n.discarded().unwrap();
    assert_eq!(n, original);
    n.queued().unwrap();
    n.accepted().unwrap();
    let accepted = n;
    assert_eq!(n.accepted(), Err(Error::InvalidConfig));
    assert_eq!(n, accepted);
    assert_eq!(n.discarded(), Err(Error::InvalidConfig));
    assert_eq!(n, accepted);
    n.poll(36_000, timers()).unwrap();
    n.poll(37_000, timers()).unwrap();
    n.queued().unwrap();
    n.discarded().unwrap();
    assert_eq!(
        n.state(),
        State::Probe {
            accepted: 1,
            phase: ProbePhase::Ready
        }
    );
}

#[test]
fn validated_confirmation_cancels_all_old_probe_phases() {
    let mut n = probe();
    let replacement = Mac([2, 0, 0, 0, 0, 3]);
    for phase in [
        ProbePhase::Ready,
        ProbePhase::Queued,
        ProbePhase::Submitted,
        ProbePhase::Waiting { retry_at: 99_999 },
    ] {
        n.state = State::Probe { accepted: 2, phase };
        n.confirm(replacement, 40_000, timers()).unwrap();
        assert_eq!(n.state(), State::Reachable { until: 70_000 });
        assert_eq!(
            n.for_send(40_001, timers()),
            Ok(SendDecision::Cached { mac: replacement })
        );
        let confirmed = n;
        assert_eq!(n.accepted(), Err(Error::InvalidConfig));
        assert_eq!(n, confirmed);
        assert_eq!(n.discarded(), Err(Error::InvalidConfig));
        assert_eq!(n, confirmed);
    }
}

#[test]
fn changed_mac_becomes_stale_not_reachable() {
    let mut n = probe();
    let other = Mac([2, 0, 0, 0, 0, 3]);
    n.mark_stale(other).unwrap();
    assert_eq!(n.state(), State::Stale);
    assert_eq!(n.poll(40_000, timers()), Ok(ProbeAction::Idle));
    assert_eq!(
        n.for_send(40_000, timers()),
        Ok(SendDecision::Cached { mac: other })
    );
    assert_eq!(n.state(), State::Delay { until: 45_000 });
}

#[test]
fn invalid_inputs_and_deadline_overflow_leave_original_state_untouched() {
    assert_eq!(Timers::new(0, 1000), Err(Error::InvalidConfig));
    assert_eq!(Timers::new(1000, 0), Err(Error::InvalidConfig));
    assert_eq!(
        Reachability::confirmed(mac(), u64::MAX, timers()),
        Err(Error::TimeOverflow)
    );
    let mut n = probe();
    let original = n;
    for bad in [Mac([0; 6]), Mac([255; 6]), Mac([1, 0, 0, 0, 0, 1])] {
        assert_eq!(n.confirm(bad, 40_000, timers()), Err(Error::InvalidConfig));
        assert_eq!(n.mark_stale(bad), Err(Error::InvalidConfig));
        assert_eq!(n, original);
    }
    assert_eq!(
        n.confirm(mac(), u64::MAX, timers()),
        Err(Error::TimeOverflow)
    );
    assert_eq!(n, original);
    n.mark_stale(mac()).unwrap();
    let stale = n;
    assert_eq!(n.for_send(u64::MAX, timers()), Err(Error::TimeOverflow));
    assert_eq!(n, stale);
    n = probe();
    n.queued().unwrap();
    n.accepted().unwrap();
    let submitted = n;
    assert_eq!(n.poll(u64::MAX, timers()), Err(Error::TimeOverflow));
    assert_eq!(n, submitted);
}
