use crate::diagnostics::{
    Cursor, DrainChannel, DrainHealth, DrainHealthError, Stamp, STAMP_COMPARABLE, STAMP_VALID,
};
use core::{assert, assert_eq, matches};

fn stamp(ticks: u64) -> Stamp {
    Stamp {
        domain: 7,
        ticks,
        flags: STAMP_VALID | STAMP_COMPARABLE,
    }
}
fn channel(cpu: u16, generation: u64, earliest: u64, latest: u64, sequence: u64) -> DrainChannel {
    DrainChannel {
        generation,
        earliest,
        latest,
        cursor: Cursor {
            cpu,
            generation,
            sequence,
        },
    }
}

#[test]
fn tick_zero_is_a_valid_first_backlog_observation() {
    let health = DrainHealth::<1>::new();
    let pending = [channel(0, 1, 1, 3, 1)];
    assert_eq!(health.observe(stamp(0), pending), Ok((3, stamp(0))));
    assert_eq!(health.observe(stamp(150), pending), Ok((3, stamp(0))));
}

#[test]
fn idle_then_new_backlog_does_not_inherit_boot_or_previous_progress_age() {
    let health = DrainHealth::<1>::new();
    health.confirmed(0, 1, 10).unwrap();
    assert_eq!(
        health.observe(stamp(20), [channel(0, 1, 1, 2, 3)]),
        Ok((0, Stamp::UNKNOWN))
    );
    assert_eq!(
        health.observe(stamp(1000), [channel(0, 1, 1, 3, 3)]),
        Ok((1, stamp(1000)))
    );
    assert_eq!(
        health.observe(stamp(1090), [channel(0, 1, 1, 3, 3)]),
        Ok((1, stamp(1000)))
    );
    assert_eq!(
        health.observe(stamp(1100), [channel(0, 1, 1, 3, 4)]),
        Ok((0, Stamp::UNKNOWN))
    );
    assert_eq!(
        health.observe(stamp(3000), [channel(0, 1, 1, 4, 4)]),
        Ok((1, stamp(3000)))
    );
}

#[test]
fn one_cpu_progress_cannot_hide_another_cpu_stall() {
    let health = DrainHealth::<2>::new();
    let pending = [channel(0, 1, 1, 4, 1), channel(1, 1, 1, 4, 1)];
    assert_eq!(health.observe(stamp(0), pending), Ok((8, stamp(0))));
    health.confirmed(0, 1, 100).unwrap();
    assert_eq!(health.observe(stamp(110), pending), Ok((8, stamp(0))));
    health.confirmed(1, 1, 60).unwrap();
    assert_eq!(health.observe(stamp(120), pending), Ok((8, stamp(60))));
    let cpu1_empty = [pending[0], channel(1, 1, 1, 4, 5)];
    assert_eq!(health.observe(stamp(130), cpu1_empty), Ok((4, stamp(100))));
}

#[test]
fn clear_generation_restarts_age_and_ignores_old_drain_sequence() {
    let health = DrainHealth::<1>::new();
    health
        .observe(stamp(0), [channel(0, 1, 60, 70, 65)])
        .unwrap();
    health.confirmed(0, 1, 100).unwrap();
    let mut cleared = channel(0, 2, 1, 4, 65);
    cleared.cursor.generation = 1;
    assert_eq!(health.observe(stamp(300), [cleared]), Ok((4, stamp(300))));
    cleared.cursor = Cursor {
        cpu: 0,
        generation: 2,
        sequence: 1,
    };
    assert_eq!(health.observe(stamp(450), [cleared]), Ok((4, stamp(300))));
}

#[test]
fn overwritten_gap_cursor_movement_is_not_confirmed_progress() {
    let health = DrainHealth::<1>::new();
    health.observe(stamp(0), [channel(0, 1, 1, 32, 1)]).unwrap();
    // Overwrite and the drainer's Gap branch both move the effective cursor.
    assert_eq!(
        health.observe(stamp(100), [channel(0, 1, 50, 81, 1)]),
        Ok((32, stamp(0)))
    );
    assert_eq!(
        health.observe(stamp(200), [channel(0, 1, 50, 81, 50)]),
        Ok((32, stamp(0)))
    );
}

#[test]
fn failed_attempts_without_confirmation_never_reset_backlog_age() {
    let health = DrainHealth::<1>::new();
    let pending = [channel(0, 1, 1, 4, 1)];
    health.observe(stamp(50), pending).unwrap();
    for tick in [75, 100, 150, 250] {
        assert_eq!(health.observe(stamp(tick), pending), Ok((4, stamp(50))));
    }
    health.confirmed(0, 1, 260).unwrap();
    assert_eq!(health.observe(stamp(270), pending), Ok((4, stamp(260))));
}

#[test]
fn invalid_clock_and_future_confirmation_fail_without_advancing_observation() {
    let health = DrainHealth::<1>::new();
    let pending = [channel(0, 1, 1, 2, 1)];
    health.observe(stamp(10), pending).unwrap();
    assert_eq!(
        health.observe(stamp(9), pending),
        Err(DrainHealthError::ClockReversed)
    );
    assert_eq!(
        health.observe(
            Stamp {
                domain: 8,
                ..stamp(20)
            },
            pending
        ),
        Err(DrainHealthError::ClockDomain)
    );
    assert_eq!(
        health.observe(Stamp::UNKNOWN, pending),
        Err(DrainHealthError::ClockUnavailable)
    );
    health.confirmed(0, 1, 100).unwrap();
    assert_eq!(
        health.observe(stamp(50), pending),
        Err(DrainHealthError::ClockReversed)
    );
    assert_eq!(health.observe(stamp(100), pending), Ok((2, stamp(100))));
}

#[test]
fn rejected_confirmation_is_unavailable_until_valid_progress_repairs_it() {
    let health = DrainHealth::<1>::new();
    let pending = [channel(0, 2, 1, 2, 1)];
    health.confirmed(0, 2, 100).unwrap();
    health.observe(stamp(100), pending).unwrap();
    assert_eq!(
        health.confirmed(0, 1, 101),
        Err(DrainHealthError::InvalidGeneration)
    );
    assert_eq!(
        health.observe(stamp(200), pending),
        Err(DrainHealthError::ProgressUnavailable)
    );
    health.confirmed(0, 2, 210).unwrap();
    assert_eq!(health.observe(stamp(220), pending), Ok((2, stamp(210))));
    assert_eq!(
        health.confirmed(0, 2, 209),
        Err(DrainHealthError::ClockReversed)
    );
    assert_eq!(
        health.observe(stamp(230), pending),
        Err(DrainHealthError::ProgressUnavailable)
    );
}

#[test]
fn invalid_second_channel_cannot_partially_start_first_channel_age() {
    let health = DrainHealth::<2>::new();
    let first = channel(0, 1, 1, 2, 1);
    let mut second = channel(1, 1, 1, 2, 1);
    second.earliest = 0;
    assert_eq!(
        health.observe(stamp(0), [first, second]),
        Err(DrainHealthError::InvalidCursor)
    );
    second.earliest = 1;
    assert_eq!(
        health.observe(stamp(100), [first, second]),
        Ok((4, stamp(100)))
    );
}

#[test]
fn channel_capacity_generation_cpu_and_sequence_errors_are_typed() {
    let health = DrainHealth::<1>::new();
    assert_eq!(health.confirmed(1, 1, 0), Err(DrainHealthError::Cpu));
    assert_eq!(
        health.confirmed(0, 0, 0),
        Err(DrainHealthError::InvalidGeneration)
    );
    assert_eq!(
        health.observe(stamp(0), [channel(0, 0, 1, 2, 1)]),
        Err(DrainHealthError::InvalidGeneration)
    );
    assert_eq!(
        health.observe(stamp(0), [channel(1, 1, 1, 2, 1)]),
        Err(DrainHealthError::InvalidCursor)
    );
    assert_eq!(
        health.observe(stamp(0), [channel(0, 1, 1, 2, 4)]),
        Err(DrainHealthError::InvalidCursor)
    );
    assert!(matches!(
        health.observe(stamp(0), [channel(0, 1, 1, u64::MAX, 1)]),
        Err(DrainHealthError::Exhausted)
    ));
}
