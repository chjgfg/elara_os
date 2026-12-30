use super::*;
use crate::network::ipv6::nud::{ProbeAction, ProbePhase, Reachability, SendDecision, State};
use crate::network::Mac;

fn sampled(parameters: Parameters, word: u64, now: u64) -> Timers {
    match parameters.sample(word, now).unwrap() {
        SampleResult::Sampled(timers) => timers,
        SampleResult::Retry => panic!("test word must belong to accepted range"),
    }
}

#[test]
fn integer_bounds_and_zero_word_do_not_invent_a_fallback() {
    for base in [1u32, 2, 3, 30_000, 30_001, MAX_BASE_MS] {
        let p = Parameters::new(base, u32::MAX).unwrap();
        let low = u64::from(base).div_ceil(2);
        let high = u64::from(base) + u64::from(base) / 2;
        let width = high - low + 1;
        let threshold = width.wrapping_neg() % width;
        if threshold > 0 {
            assert_eq!(p.sample(threshold - 1, 0), Ok(SampleResult::Retry));
        }
        let first = threshold.div_ceil(width) * width;
        assert_eq!(sampled(p, first, 10).reachable_ms(), low);
        assert_eq!(sampled(p, first + width - 1, 10).reachable_ms(), high);
        assert_eq!(
            sampled(p, u64::MAX, 10).retransmit_ms(),
            u64::from(u32::MAX)
        );
        // Each residue has exactly this many preimages after rejection.
        let words = (1u128 << 64) - u128::from(threshold);
        assert_eq!(words % u128::from(width), 0);
    }
    let one = sampled(Parameters::new(1, 1).unwrap(), 0, 0);
    assert_eq!(one.reachable_ms(), 1, "zero is a valid full-width word");
    assert_eq!(Parameters::new(0, 1), Err(Error::InvalidConfig));
    assert_eq!(
        Parameters::new(MAX_BASE_MS + 1, 1),
        Err(Error::InvalidConfig)
    );
    assert_eq!(Parameters::new(1, 0), Err(Error::InvalidConfig));
}

#[test]
fn refresh_boundary_and_reverse_clock_fail_before_confirmation_mutates() {
    let p = Parameters::new(30_000, 1000).unwrap();
    let t = sampled(p, u64::MAX, 50);
    assert_eq!(t.sampling_status(49), Err(Error::ClockReversed));
    assert_eq!(
        t.confirmation_interval(50 + RESAMPLE_MS - 1),
        Ok(t.reachable_ms())
    );
    assert_eq!(
        t.sampling_status(50 + RESAMPLE_MS),
        Ok(SamplingStatus::Required { parameters: p })
    );
    let mac = Mac([2, 0, 0, 0, 0, 2]);
    let mut n = Reachability::confirmed(mac, 50, t).unwrap();
    let before = n;
    assert_eq!(
        n.confirm(mac, 50 + RESAMPLE_MS, t),
        Err(Error::NeighborTimersExpired)
    );
    assert_eq!(
        n, before,
        "expired sample cannot refresh an existing confirmation"
    );
    assert_eq!(
        p.sample(u64::MAX, u64::MAX - RESAMPLE_MS + 1),
        Err(Error::TimeOverflow)
    );
    assert_eq!(
        sampled(p, u64::MAX, u64::MAX - RESAMPLE_MS).sampling_status(u64::MAX),
        Ok(SamplingStatus::Required { parameters: p })
    );
}

#[test]
fn advertised_zero_retransmit_and_base_changes_have_distinct_effects() {
    let p = Parameters::new(30_000, 1000).unwrap();
    let t = sampled(p, u64::MAX, 20);
    assert_eq!(t.advertised(0, 0), Ok(t));
    let retransmit = t.advertised(0, 2000).unwrap();
    assert_eq!(retransmit.reachable_ms(), t.reachable_ms());
    assert_eq!(retransmit.retransmit_ms(), 2000);
    assert_eq!(
        retransmit.sampling_status(20),
        Ok(SamplingStatus::Sampled {
            parameters: Parameters::new(30_000, 2000).unwrap(),
            sampled_at: 20,
            refresh_at: 20 + RESAMPLE_MS
        })
    );
    assert_eq!(
        retransmit.confirmation_interval(20 + RESAMPLE_MS),
        Err(Error::NeighborTimersExpired)
    );
    let changed = retransmit.advertised(40_000, 0).unwrap();
    assert_eq!(
        changed.sampling_status(20),
        Ok(SamplingStatus::Required {
            parameters: Parameters::new(40_000, 2000).unwrap()
        })
    );
    assert_eq!(
        changed.confirmation_interval(20),
        Err(Error::NeighborTimersExpired)
    );
    assert_eq!(changed.advertised(0, 0), Ok(changed));
    assert_eq!(t.advertised(MAX_BASE_MS + 1, 0), Err(Error::InvalidConfig));
    let fixture = Timers::new(30_000, 1000).unwrap();
    assert_eq!(fixture.advertised(40_000, 2000), Ok(fixture));
    assert_eq!(
        fixture.sampling_status(u64::MAX),
        Ok(SamplingStatus::CallerProvided)
    );
}

#[test]
fn pending_sampling_does_not_disable_stale_data_or_accepted_probe_timers() {
    let p = Parameters::new(30_000, 1000).unwrap();
    let t = sampled(p, u64::MAX, 0);
    let mac = Mac([2, 0, 0, 0, 0, 2]);
    let mut n = Reachability::stale(mac).unwrap();
    assert_eq!(n.for_send(RESAMPLE_MS, t), Ok(SendDecision::Cached { mac }));
    assert_eq!(
        n.poll(RESAMPLE_MS + 5000, t),
        Ok(ProbeAction::Queue { mac })
    );
    n.queued().unwrap();
    n.accepted().unwrap();
    assert_eq!(n.poll(RESAMPLE_MS + 6000, t), Ok(ProbeAction::InFlight));
    assert_eq!(
        n.state(),
        State::Probe {
            accepted: 1,
            phase: ProbePhase::Waiting {
                retry_at: RESAMPLE_MS + 7000
            }
        }
    );
    assert_eq!(
        n.confirm(mac, RESAMPLE_MS + 6000, t),
        Err(Error::NeighborTimersExpired)
    );
    assert_eq!(
        n.poll(RESAMPLE_MS + 7000, t),
        Ok(ProbeAction::Queue { mac })
    );
}
