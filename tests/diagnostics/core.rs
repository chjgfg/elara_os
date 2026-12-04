use crate::diagnostics::*;
use crate::task_runtime::policy::{
    Bandwidth, IoAdmission, IoError, IoShaper, Scheduler, StopReason,
};
use std::{assert, assert_eq, assert_ne, matches, panic, sync::Arc, thread, vec, vec::Vec};
fn owner() -> Identity {
    Identity {
        namespace: 3,
        slot: 2,
        generation: 7,
        pid: 11,
        tid: 13,
    }
}
#[test]
fn shared_health_monitor_preserves_streak_and_cooldown() {
    let thresholds = HealthThresholds::DEFAULT;
    let monitor = HealthMonitor::new(thresholds);
    let mut direct = HealthDetector::new(thresholds);
    for tick in 0..120 {
        let input = HealthInput {
            stamp: Stamp {
                domain: 1,
                ticks: tick,
                flags: STAMP_VALID,
            },
            queue_depth: 20,
            total_lost: tick * 10,
            free_pages: 8,
            oldest_request: Stamp {
                domain: 1,
                ticks: 0,
                flags: STAMP_VALID,
            },
        };
        assert_eq!(monitor.check(input), Ok(direct.check(input)));
    }
    std::println!("DIAGNOSTICS_CORE_RESERVED_BYTES {}", reserved_bytes());
}
#[test]
fn deferred_io_is_bound_to_the_admitting_shaper() {
    let mut scheduler = Scheduler::new();
    let owner = scheduler.spawn(1, None, None).unwrap();
    let limit = Bandwidth {
        bytes: 512,
        period: 5,
        burst: 512,
    };
    let mut origin = IoShaper::new(limit).unwrap();
    let mut foreign = IoShaper::new(limit).unwrap();
    origin.register(owner, limit).unwrap();
    foreign.register(owner, limit).unwrap();
    let IoAdmission::Permit(permit) = origin.admit(owner, 512, 0) else {
        panic!("permit")
    };
    let proof = origin.defer(permit).unwrap();
    // Advance the foreign sequence as well: namespace must be the rejecting gate.
    let IoAdmission::Permit(foreign_permit) = foreign.admit(owner, 512, 0) else {
        panic!("foreign permit")
    };
    foreign.complete(foreign_permit, 0).unwrap();
    assert_eq!(
        foreign.complete_deferred(proof, 512),
        Err(IoError::Stale),
        "foreign shaper settled original charge"
    );
    assert_eq!(origin.totals(), (512, 0));
    assert_eq!(foreign.totals(), (512, 0));
}
#[test]
fn deferred_io_survives_retirement_but_cannot_authorize_reused_owner() {
    let mut scheduler = Scheduler::new();
    let old = scheduler.spawn(1, None, None).unwrap();
    let limit = Bandwidth {
        bytes: 512,
        period: 5,
        burst: 512,
    };
    let mut io = IoShaper::new(limit).unwrap();
    io.register(old, limit).unwrap();
    let IoAdmission::Permit(permit) = io.admit(old, 512, 0) else {
        panic!("permit")
    };
    let proof = io.defer(permit).unwrap();
    io.retire(old).unwrap();
    scheduler.stop(old, StopReason::Exited).unwrap();
    scheduler.reap(old).unwrap();
    let new = scheduler.spawn(1, None, None).unwrap();
    assert_eq!(old.slot(), new.slot());
    assert_ne!(old, new);
    io.register(new, limit).unwrap();
    assert_eq!(io.admit(old, 1, 0), IoAdmission::Denied(IoError::Stale));
    assert_eq!(io.admit(new, 512, 0), IoAdmission::Wait { until: 5 });
    let completion = io.complete_deferred(proof, 256).unwrap();
    assert_eq!(
        (
            completion.authorized,
            completion.completed,
            completion.charged
        ),
        (512, 256, 512)
    );
    assert_eq!(io.totals(), (512, 256));
    assert_eq!(io.admit(new, 512, 0), IoAdmission::Wait { until: 5 });
}
#[test]
fn deferred_io_requires_live_owner_when_deferred_and_retains_failed_charge() {
    let mut scheduler = Scheduler::new();
    let owner = scheduler.spawn(1, None, None).unwrap();
    let limit = Bandwidth {
        bytes: 512,
        period: 5,
        burst: 512,
    };
    let mut io = IoShaper::new(limit).unwrap();
    io.register(owner, limit).unwrap();
    let IoAdmission::Permit(permit) = io.admit(owner, 512, 0) else {
        panic!("permit")
    };
    io.retire(owner).unwrap();
    assert_eq!(io.defer(permit), Err(IoError::Stale));
    io.register(owner, limit).unwrap();
    assert_eq!(io.admit(owner, 512, 0), IoAdmission::Wait { until: 5 });
    let IoAdmission::Permit(permit) = io.admit(owner, 512, 5) else {
        panic!("permit")
    };
    let proof = io.defer(permit).unwrap();
    let completion = io.complete_deferred(proof, 0).unwrap();
    assert_eq!(
        (
            completion.authorized,
            completion.completed,
            completion.charged
        ),
        (512, 0, 512)
    );
    assert_eq!(io.totals(), (1024, 0));
    assert_eq!(io.admit(owner, 512, 5), IoAdmission::Wait { until: 10 });
}
#[test]
fn deferred_io_overcompletion_fails_without_refunding_charge() {
    let mut scheduler = Scheduler::new();
    let owner = scheduler.spawn(1, None, None).unwrap();
    let limit = Bandwidth {
        bytes: 512,
        period: 5,
        burst: 512,
    };
    let mut io = IoShaper::new(limit).unwrap();
    io.register(owner, limit).unwrap();
    let IoAdmission::Permit(permit) = io.admit(owner, 512, 0) else {
        panic!("permit")
    };
    let proof = io.defer(permit).unwrap();
    assert_eq!(io.complete_deferred(proof, 513), Err(IoError::TooLarge));
    assert_eq!(io.totals(), (512, 0));
    assert_eq!(io.admit(owner, 512, 0), IoAdmission::Wait { until: 5 });
}
fn event(n: u64, cpu: u16) -> Event {
    let mut e = Event::new(Kind::Syscall, 55, cpu);
    e.flags = TASK_VALID;
    e.identity = owner();
    e.clock = Stamp {
        domain: 9,
        ticks: n,
        flags: STAMP_VALID | STAMP_COMPARABLE,
    };
    e.values = [n, n ^ 0xa5a5, !n, n.rotate_left(9)];
    e.set_text(b"one\nrecord\x1b[31m");
    e
}
#[test]
fn wire_roundtrip_all_fields_and_explicit_little_endian() {
    let mut e = event(0x0102030405060708, 1);
    e.boot = 7;
    e.session = 8;
    e.sequence = 9;
    e.generation = 10;
    e.build = [12; 32];
    let wire = e.encode();
    assert_eq!(wire.len(), 256);
    assert_eq!(&wire[64..72], &[8, 7, 6, 5, 4, 3, 2, 1]);
    assert_eq!(Event::decode(&wire), Ok(e));
    assert_eq!(&wire[144..159], b"one record [31m");
}
#[test]
fn known_crc32c_vector() {
    assert_eq!(crc32c(b"123456789"), 0xe3069283);
}
#[test]
fn wire_rejects_truncation_longer_version_checksum_and_reserved() {
    let e = event(4, 0);
    let wire = e.encode();
    for n in 0..256 {
        assert_eq!(Event::decode(&wire[..n]), Err(FormatError::Length));
    }
    let mut b = wire;
    b[4] = 2;
    assert_eq!(Event::decode(&b), Err(FormatError::Version));
    let mut b = wire;
    b[116] ^= 1;
    assert_eq!(Event::decode(&b), Err(FormatError::Checksum));
    let mut b = wire;
    b[240] = 1;
    let crc = crc32c(&b[..252]);
    b[252..].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(Event::decode(&b), Err(FormatError::Reserved));
    let mut b = wire;
    b[106..108].copy_from_slice(&65u16.to_le_bytes());
    let crc = crc32c(&b[..252]);
    b[252..].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(Event::decode(&b), Err(FormatError::Text));
}
#[test]
fn invalid_identity_clock_and_unknown_flags_are_explicit() {
    let mut e = event(1, 0);
    e.identity.generation = 0;
    assert_eq!(e.validate(), Err(FormatError::Identity));
    e.flags = 0;
    e.clock.domain = 0;
    assert_eq!(e.validate(), Err(FormatError::Clock));
    e.clock = Stamp::UNKNOWN;
    e.flags = 1 << 31;
    assert_eq!(e.validate(), Err(FormatError::Flags));
}
#[test]
fn timer_sample_preserves_real_registers_and_structures_unavailable_stack_reason() {
    let mut sample = Event::new(Kind::Sample, 1, 0);
    sample.flags = SAMPLED
        | ADDRESS_PAYLOAD
        | INCOMPLETE
        | SAMPLE_STACK_UNAVAILABLE
        | SAMPLE_STACK_REASON_IRQ_MAPPING_UNVALIDATED;
    sample.values = [
        0xffff_8000_0000_1234,
        0x7fff_ffff_f000,
        0x7fff_ffff_e000,
        0x202,
    ];
    assert_eq!(Event::decode(&sample.encode()), Ok(sample));
    assert_eq!(sample.values[0], 0xffff_8000_0000_1234);
    assert_ne!(sample.flags & SAMPLE_STACK_UNAVAILABLE, 0);
    assert_eq!(
        sample.flags & SAMPLE_STACK_REASON_MASK,
        SAMPLE_STACK_REASON_IRQ_MAPPING_UNVALIDATED
    );

    let mut missing_reason = sample;
    missing_reason.flags &= !SAMPLE_STACK_REASON_MASK;
    assert_eq!(missing_reason.validate(), Err(FormatError::Flags));
    let mut wrong_kind = sample;
    wrong_kind.kind = Kind::Syscall;
    assert_eq!(wrong_kind.validate(), Err(FormatError::Flags));
    let mut unknown_reason = sample;
    unknown_reason.flags =
        (unknown_reason.flags & !SAMPLE_STACK_REASON_MASK) | (2 << SAMPLE_STACK_REASON_SHIFT);
    assert_eq!(unknown_reason.validate(), Err(FormatError::Flags));
}
#[test]
fn crash_context_roundtrips_an_explicit_stack_unavailable_reason() {
    let mut context = crash::Context::EMPTY;
    assert_ne!(context.flags & crash::STACK_UNAVAILABLE, 0);
    assert_eq!(
        context.flags & crash::STACK_REASON_MASK,
        crash::STACK_REASON_CAPTURE_NOT_ATTEMPTED
    );
    assert_eq!(crash::Context::decode(&context.encode()), Ok(context));

    context.flags = (context.flags & !crash::STACK_REASON_MASK) | (3 << crash::STACK_REASON_SHIFT);
    assert_eq!(
        crash::Context::decode(&context.encode()),
        Err(crash::CapsuleError::Format)
    );
}
#[test]
fn bounded_text_is_sanitized_and_truncation_flagged() {
    let mut e = event(1, 0);
    e.set_text(&[1; 65]);
    assert_eq!(e.text_len, 64);
    assert_eq!(e.text, [b' '; 64]);
    assert_ne!(e.flags & TRUNCATED, 0);
    assert_eq!(Event::decode(&e.encode()), Ok(e));
    e.set_text("中文\u{009b}31m".as_bytes());
    assert_eq!(
        core::str::from_utf8(&e.text[..e.text_len as usize]).unwrap(),
        "中文 31m"
    );
    e.set_text(&[0xff, 0x1b, b'a']);
    assert_eq!(&e.text[..e.text_len as usize], b"? a");
}
#[test]
fn zero_capacity_and_cpu_boundaries_have_distinct_errors() {
    let r = Recorder::<1, 0>::new();
    assert_eq!(r.emit(event(1, 0)), Err(RecordError::Capacity));
    assert_eq!(r.emit(event(1, 1)), Err(RecordError::Cpu));
    assert_eq!(r.status(0).unwrap().losses.capacity, 1);
}
#[test]
fn empty_overwrite_gap_and_cursor_recovery_are_exact() {
    let r = Recorder::<1, 2>::new();
    assert!(matches!(
        r.read(Cursor::default()),
        Ok(Read::End {
            next: Cursor { sequence: 1, .. }
        })
    ));
    let first = r.emit(event(1, 0)).unwrap();
    r.emit(event(2, 0)).unwrap();
    r.emit(event(3, 0)).unwrap();
    let stats = r.status(0).unwrap();
    assert_eq!(
        (stats.earliest, stats.latest, stats.capacity, stats.used),
        (2, 3, 2, 2)
    );
    assert_eq!(stats.losses.overwritten, 1);
    let next = match r.read(first).unwrap() {
        Read::Gap { missed, next } => {
            assert_eq!(missed, 1);
            next
        }
        _ => panic!("overwrite was silent"),
    };
    match r.read(next).unwrap() {
        Read::Record { event, next } => {
            assert_eq!(event.values[0], 2);
            assert_eq!(next.sequence, 3)
        }
        _ => panic!("recovery failed"),
    }
}
#[test]
fn clear_invalidates_old_cursor_and_stale_clear_has_no_effect() {
    let r = Recorder::<1, 2>::new();
    let old = r.emit(event(1, 0)).unwrap();
    assert_eq!(r.clear(0, 1), Ok(2));
    let new = r.emit(event(2, 0)).unwrap();
    assert_eq!(old.sequence, new.sequence);
    assert_eq!(r.read(old), Err(RecordError::Stale { generation: 2 }));
    assert_eq!(r.clear(0, 1), Err(RecordError::Stale { generation: 2 }));
    assert_eq!(r.status(0).unwrap().used, 1);
}
#[test]
fn freeze_preserves_pretrigger_records_and_resume_is_explicit() {
    let r = Recorder::<1, 2>::new();
    let first = r.emit(event(1, 0)).unwrap();
    r.freeze(0, true).unwrap();
    assert_eq!(r.emit(event(2, 0)), Err(RecordError::Frozen));
    assert!(matches!(r.read(first), Ok(Read::Record { .. })));
    assert_eq!(r.status(0).unwrap().losses.frozen, 1);
    r.freeze(0, false).unwrap();
    assert!(r.emit(event(3, 0)).is_ok());
}
#[test]
fn metadata_is_published_once_and_unknown_is_not_valid() {
    let r = Recorder::<1, 1>::new();
    r.set_boot(9, [7; 32]).unwrap();
    let c = r.emit(event(3, 0)).unwrap();
    let Read::Record { event, .. } = r.read(c).unwrap() else {
        panic!("record")
    };
    assert_eq!(event.boot, 9);
    assert_eq!(event.build, [7; 32]);
    assert_eq!(
        event.flags & (BOOT_VALID | BUILD_VALID),
        BOOT_VALID | BUILD_VALID
    );
    assert_eq!(r.set_boot(10, [1; 32]), Err(RecordError::InvalidMetadata));
    let r = Recorder::<1, 1>::new();
    r.set_boot(0, [0; 32]).unwrap();
    let c = r.emit(Event::new(Kind::Boot, 1, 0)).unwrap();
    let Read::Record { event, .. } = r.read(c).unwrap() else {
        panic!("record")
    };
    assert_eq!(event.flags & (BOOT_VALID | BUILD_VALID), 0);
}
#[test]
fn export_import_preserves_complete_semantics_and_individual_gaps() {
    let r = Recorder::<2, 3>::new();
    for cpu in 0..2 {
        for n in 1..=5 {
            r.emit(event(n, cpu)).unwrap();
        }
    }
    let mut exported = Vec::new();
    let mut original = Vec::new();
    for cpu in 0..2 {
        let mut cursor = Cursor {
            cpu,
            ..Cursor::default()
        };
        while let Read::Record { event, next } = r.read(cursor).unwrap() {
            original.push(event);
            exported.extend_from_slice(&event.encode());
            cursor = next;
        }
    }
    let imported: Vec<_> = exported
        .chunks_exact(EVENT_BYTES)
        .map(|b| Event::decode(b).unwrap())
        .collect();
    assert_eq!(original, imported);
    assert_eq!(imported.len(), 6);
    assert_eq!(imported[0].sequence, 3);
}
#[test]
fn dual_cpu_read_write_contention_never_returns_torn_event() {
    let r = Arc::new(Recorder::<2, 8>::new());
    let mut producers = vec![];
    for cpu in 0..2 {
        let r = r.clone();
        producers.push(thread::spawn(move || {
            for n in 1..=2000 {
                let _ = r.emit(event(n, cpu));
            }
        }));
    }
    for _ in 0..4000 {
        for cpu in 0..2 {
            match r.read(Cursor {
                cpu,
                ..Cursor::default()
            }) {
                Ok(Read::Record { event, .. }) => {
                    let n = event.values[0];
                    assert_eq!(event.values, [n, n ^ 0xa5a5, !n, n.rotate_left(9)]);
                    assert_eq!(event.cpu, cpu);
                }
                Ok(Read::End { .. }) | Err(RecordError::Busy) => {}
                other => panic!("unexpected concurrent result {other:?}"),
            }
        }
    }
    for p in producers {
        p.join().unwrap();
    }
    for cpu in 0..2 {
        assert!(r.status(cpu).unwrap().latest > 0);
    }
}
#[test]
fn task_migration_keeps_exact_identity_with_distinct_cpu_sequence() {
    let r = Recorder::<2, 2>::new();
    let a = r.emit(event(1, 0)).unwrap();
    let b = r.emit(event(2, 1)).unwrap();
    let Read::Record { event: a, .. } = r.read(a).unwrap() else {
        panic!("record")
    };
    let Read::Record { event: b, .. } = r.read(b).unwrap() else {
        panic!("record")
    };
    assert_eq!(a.identity, b.identity);
    assert_ne!(a.cpu, b.cpu);
}
#[test]
fn trace_filter_checks_all_dimensions_and_missing_time_never_passes() {
    let mut filter = Filter::ALL;
    filter.kinds = Kind::Syscall.mask();
    filter.id = 55;
    filter.module = 4;
    filter.cpu = 1;
    filter.minimum = Severity::Warning;
    filter.identity = owner();
    filter.identity_enabled = true;
    filter.time_enabled = true;
    filter.domain = 9;
    filter.begin = 10;
    filter.end = 20;
    let mut e = event(15, 1);
    e.module = 4;
    e.severity = Severity::Warning;
    assert!(filter.matches(&e));
    // Both time bounds are inclusive and the stable event ID is also filtered.
    e.clock.ticks = 10;
    assert!(filter.matches(&e));
    e.clock.ticks = 20;
    assert!(filter.matches(&e));
    e.clock.ticks = 15;
    e.id += 1;
    assert!(!filter.matches(&e));
    e.id = 55;
    e.kind = Kind::Memory;
    assert!(!filter.matches(&e));
    e.kind = Kind::Syscall;
    e.module += 1;
    assert!(!filter.matches(&e));
    e.module = 4;
    e.cpu = 0;
    assert!(!filter.matches(&e));
    e.cpu = 1;
    e.severity = Severity::Info;
    assert!(!filter.matches(&e));
    e.severity = Severity::Warning;
    e.identity.generation += 1;
    assert!(!filter.matches(&e));
    e.identity = owner();
    e.clock.flags = 0;
    assert!(!filter.matches(&e));
    e.clock.flags = STAMP_VALID;
    e.clock.domain = 10;
    assert!(!filter.matches(&e));
    e.clock.domain = 9;
    e.clock.ticks = 21;
    assert!(!filter.matches(&e));
}
#[test]
fn trace_filter_rejects_empty_or_unbounded_configuration() {
    let mut filter = Filter::ALL;
    filter.kinds = 0;
    assert_eq!(filter.validate(), Err(ControlError::Invalid));
    filter = Filter::ALL;
    filter.sample_every = 0;
    assert_eq!(filter.validate(), Err(ControlError::Invalid));
    filter = Filter::ALL;
    filter.time_enabled = true;
    filter.domain = 1;
    filter.begin = 20;
    filter.end = 19;
    assert_eq!(filter.validate(), Err(ControlError::Invalid));
    filter = Filter::ALL;
    filter.identity_enabled = true;
    filter.identity.generation = 0;
    assert_eq!(filter.validate(), Err(ControlError::Invalid));
}
#[test]
fn trace_generation_owner_revocation_and_sampling_are_bounded() {
    let trace = TraceControl::new();
    let mut filter = Filter::ALL;
    filter.sample_every = 2;
    let generation = trace.start(owner(), filter).unwrap();
    assert!(trace.accepts(&event(1, 0)).unwrap());
    assert!(!trace.accepts(&event(2, 0)).unwrap());
    let mut wrong = owner();
    wrong.generation += 1;
    assert_eq!(trace.stop(wrong, generation), Err(ControlError::Permission));
    assert!(trace.active());
    assert_eq!(
        trace.stop(owner(), generation + 1),
        Err(ControlError::Stale)
    );
    let status = trace.status().unwrap();
    assert_eq!((status.seen, status.accepted, status.sampled), (2, 1, 1));
    assert_eq!(trace.revoke(wrong), Ok(false));
    assert_eq!(trace.revoke(owner()), Ok(true));
    assert!(!trace.active());
    let next = trace.start(owner(), Filter::ALL).unwrap();
    assert!(next > generation);
}
#[test]
fn profiling_is_actual_irq_stride_per_cpu_and_owner_bound() {
    let p = ProfileControl::new();
    assert!(!p.sample_due(0));
    let generation = p.start(owner(), 3).unwrap();
    for cpu in 0..2 {
        assert!(p.sample_due(cpu));
        assert!(!p.sample_due(cpu));
        assert!(!p.sample_due(cpu));
        assert!(p.sample_due(cpu));
    }
    let status = p.status().unwrap();
    assert_eq!((status.seen, status.accepted, status.every), (8, 4, 3));
    assert!(!p.sample_due(16));
    p.stop(owner(), generation).unwrap();
    assert!(!p.sample_due(0));
}
#[test]
fn histograms_have_units_denominator_and_no_fake_quantile() {
    let metrics = Metrics::new();
    for ticks in [0, 1, 2, 3, 4, 32768, u64::MAX - 32779] {
        metrics.observe_ticks(Metric::Syscall, ticks).unwrap();
    }
    let d = metrics.snapshot(Metric::Syscall).unwrap();
    assert_eq!(d.count, 7);
    assert_eq!(d.buckets.iter().sum::<u64>(), 7);
    assert_eq!(d.buckets[0], 2);
    assert_eq!(d.buckets[1], 2);
    assert_eq!(d.buckets[2], 1);
    assert_eq!(d.buckets[15], 2);
    assert_eq!(Distribution::bucket_upper(0), 1);
    assert_eq!(Distribution::bucket_upper(15), u64::MAX);
    assert_eq!(
        metrics.observe_ticks(Metric::Syscall, 100),
        Err(StatError::Exhausted)
    );
    assert!(metrics.snapshot(Metric::Syscall).unwrap().exhausted);
}
#[test]
fn duration_rejects_missing_domain_change_and_reverse() {
    let m = Metrics::new();
    let a = Stamp {
        domain: 1,
        ticks: 7,
        flags: STAMP_VALID,
    };
    let b = Stamp {
        domain: 1,
        ticks: 4,
        flags: STAMP_VALID,
    };
    assert_eq!(m.observe(Metric::Irq, a, b), Err(StatError::ClockReversed));
    assert_eq!(
        m.observe(Metric::Irq, a, Stamp { domain: 2, ..a }),
        Err(StatError::ClockDomain)
    );
    assert_eq!(
        m.observe(Metric::Irq, a, Stamp::UNKNOWN),
        Err(StatError::ClockUnavailable)
    );
    assert_eq!(m.snapshot(Metric::Irq).unwrap().count, 0);
    m.observe_domain(Metric::Irq, 3, 1).unwrap();
    assert_eq!(
        m.observe_domain(Metric::Irq, 4, 1),
        Err(StatError::ClockDomain)
    );
    assert_eq!(m.snapshot(Metric::Irq).unwrap().clock_domain, 3);
}
#[test]
fn health_requires_persistence_and_cooldown_without_side_effects() {
    let mut h = HealthDetector::new(HealthThresholds::DEFAULT);
    let mut input = HealthInput {
        stamp: Stamp {
            domain: 1,
            ticks: 100,
            flags: STAMP_VALID,
        },
        queue_depth: 9,
        total_lost: 0,
        free_pages: 100,
        oldest_request: Stamp::UNKNOWN,
    };
    assert!(matches!(
        h.check(input),
        HealthResult::Pending { consecutive: 1, .. }
    ));
    input.stamp.ticks += 1;
    assert!(matches!(
        h.check(input),
        HealthResult::Pending { consecutive: 2, .. }
    ));
    input.stamp.ticks += 1;
    assert_eq!(
        h.check(input),
        HealthResult::Alert {
            flags: HEALTH_BACKLOG
        }
    );
    input.stamp.ticks += 1;
    assert_eq!(
        h.check(input),
        HealthResult::Cooldown {
            flags: HEALTH_BACKLOG
        }
    );
    input.queue_depth = 0;
    assert_eq!(h.check(input), HealthResult::Healthy);
}
#[test]
fn health_monitor_reports_loss_pressure_backlog_and_stall_at_thresholds() {
    let thresholds = HealthThresholds {
        queue_depth: 8,
        lost_per_check: 8,
        free_pages: 16,
        stalled_ticks: 100,
        consecutive: 1,
        cooldown_ticks: 10,
    };
    let monitor = HealthMonitor::new(thresholds);
    let input = HealthInput {
        stamp: Stamp {
            domain: 7,
            ticks: 200,
            flags: STAMP_VALID,
        },
        queue_depth: 8,
        total_lost: 8,
        free_pages: 16,
        oldest_request: Stamp {
            domain: 7,
            ticks: 100,
            flags: STAMP_VALID,
        },
    };
    assert_eq!(
        monitor.check(input),
        Ok(HealthResult::Alert {
            flags: HEALTH_BACKLOG | HEALTH_LOSS | HEALTH_PRESSURE | HEALTH_STALLED,
        })
    );
    let during_cooldown = HealthInput {
        stamp: Stamp {
            ticks: 205,
            ..input.stamp
        },
        total_lost: 16,
        oldest_request: Stamp {
            ticks: 105,
            ..input.oldest_request
        },
        ..input
    };
    assert_eq!(
        monitor.check(during_cooldown),
        Ok(HealthResult::Cooldown {
            flags: HEALTH_BACKLOG | HEALTH_LOSS | HEALTH_PRESSURE | HEALTH_STALLED,
        })
    );
    let exact_cooldown_boundary = HealthInput {
        stamp: Stamp {
            ticks: 210,
            ..input.stamp
        },
        queue_depth: 0,
        total_lost: 16,
        free_pages: 17,
        oldest_request: Stamp {
            ticks: 110,
            ..input.oldest_request
        },
    };
    assert_eq!(
        monitor.check(exact_cooldown_boundary),
        Ok(HealthResult::Alert {
            flags: HEALTH_STALLED
        })
    );
    assert_eq!(
        monitor.check(HealthInput {
            stamp: Stamp {
                ticks: 211,
                ..input.stamp
            },
            total_lost: 15,
            queue_depth: 0,
            free_pages: 100,
            oldest_request: Stamp::UNKNOWN,
        }),
        Ok(HealthResult::Unavailable(StatError::Exhausted)),
        "a decreasing cumulative loss count is unavailable, not a healthy reset"
    );
    assert_eq!(
        monitor.check(HealthInput {
            stamp: Stamp {
                ticks: 212,
                ..input.stamp
            },
            total_lost: 16,
            queue_depth: 0,
            free_pages: 100,
            oldest_request: Stamp::UNKNOWN,
        }),
        Ok(HealthResult::Healthy),
        "rejected loss count must not advance its baseline"
    );
}
#[test]
fn health_monitor_rejects_clock_regression_and_domain_change_without_advancing() {
    let monitor = HealthMonitor::new(HealthThresholds {
        consecutive: 1,
        ..HealthThresholds::DEFAULT
    });
    let initial = HealthInput {
        stamp: Stamp {
            domain: 7,
            ticks: 100,
            flags: STAMP_VALID,
        },
        queue_depth: 0,
        total_lost: 0,
        free_pages: 100,
        oldest_request: Stamp::UNKNOWN,
    };
    assert_eq!(monitor.check(initial), Ok(HealthResult::Healthy));
    assert_eq!(
        monitor.check(HealthInput {
            stamp: Stamp {
                ticks: 99,
                ..initial.stamp
            },
            ..initial
        }),
        Ok(HealthResult::Unavailable(StatError::ClockReversed))
    );
    assert_eq!(
        monitor.check(HealthInput {
            stamp: Stamp {
                domain: 8,
                ticks: 101,
                ..initial.stamp
            },
            ..initial
        }),
        Ok(HealthResult::Unavailable(StatError::ClockDomain))
    );
    assert_eq!(
        monitor.check(HealthInput {
            stamp: Stamp {
                ticks: 101,
                ..initial.stamp
            },
            ..initial
        }),
        Ok(HealthResult::Healthy),
        "rejected samples must not advance the accepted clock baseline"
    );
}
