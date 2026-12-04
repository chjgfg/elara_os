#[cfg(test)]
mod tests {
    use super::{collect_events, d, CrashRecord, Event, Kind};
    use std::vec::Vec;

    fn recorder(cpu0: u64, boot: bool, cpu1: u64) -> d::Recorder<2, 32> {
        let events = d::Recorder::new();
        events.set_boot(7, [0x42; 32]).unwrap();
        for sequence in 1..=cpu0 {
            let mut event = Event::new(
                if boot && sequence == 1 {
                    Kind::Boot
                } else {
                    Kind::Health
                },
                1,
                0,
            );
            if event.kind == Kind::Boot {
                event.values = [25516, 128, 4096, 7];
            }
            events.emit(event).unwrap();
        }
        for _ in 0..cpu1 {
            events.emit(Event::new(Kind::Health, 1, 1)).unwrap();
        }
        events
    }

    fn decoded(record: &CrashRecord) -> Vec<Event> {
        record.events[..record.event_count]
            .iter()
            .map(|raw| Event::decode(raw).unwrap())
            .collect()
    }

    fn sequences(record: &CrashRecord, cpu: u16) -> Vec<u64> {
        decoded(record)
            .iter()
            .filter(|event| event.cpu == cpu)
            .map(|event| event.sequence)
            .collect()
    }

    #[test]
    fn retained_boot_keeps_original_bytes_and_each_cpu_share() {
        let events = recorder(18, true, 7);
        let before = [events.status(0).unwrap(), events.status(1).unwrap()];
        let mut record = CrashRecord::EMPTY;
        collect_events(&mut record, &events);
        let kept = decoded(&record);
        assert!(
            kept.iter().any(|event| event.kind == Kind::Boot),
            "original Boot must survive the fatal capsule selection"
        );
        assert_eq!(record.event_count, 8);
        assert_eq!(sequences(&record, 0), [1, 16, 17, 18]);
        assert_eq!(sequences(&record, 1), [4, 5, 6, 7]);
        for event in kept {
            let d::Read::Record {
                event: original, ..
            } = events
                .read(d::Cursor {
                    cpu: event.cpu,
                    generation: event.generation,
                    sequence: event.sequence,
                })
                .unwrap()
            else {
                panic!("original event is unavailable");
            };
            assert_eq!(event.encode(), original.encode());
        }
        assert_eq!(
            [events.status(0).unwrap(), events.status(1).unwrap()],
            before
        );
    }

    #[test]
    fn boot_at_last_readable_ring_boundary_is_preserved() {
        let events = recorder(32, true, 7);
        let mut record = CrashRecord::EMPTY;
        collect_events(&mut record, &events);
        assert_eq!(sequences(&record, 0), [1, 30, 31, 32]);
        assert_eq!(record.event_count, 8);
    }

    #[test]
    fn overwritten_boot_is_not_reemitted_or_fabricated() {
        let events = recorder(33, true, 7);
        let before = events.status(0).unwrap();
        let mut record = CrashRecord::EMPTY;
        collect_events(&mut record, &events);
        assert!(!decoded(&record)
            .iter()
            .any(|event| event.kind == Kind::Boot));
        assert_eq!(sequences(&record, 0), [30, 31, 32, 33]);
        assert_eq!(sequences(&record, 1), [4, 5, 6, 7]);
        assert_eq!(events.status(0).unwrap(), before);
    }

    #[test]
    fn absent_boot_preserves_both_recent_event_shares() {
        let events = recorder(18, false, 7);
        let mut record = CrashRecord::EMPTY;
        collect_events(&mut record, &events);
        assert_eq!(sequences(&record, 0), [15, 16, 17, 18]);
        assert_eq!(sequences(&record, 1), [4, 5, 6, 7]);
    }

    #[test]
    fn recent_boot_never_duplicates_a_sequence() {
        for count in 1..=5 {
            let events = recorder(count, true, 7);
            let mut record = CrashRecord::EMPTY;
            collect_events(&mut record, &events);
            let mut actual = sequences(&record, 0);
            assert_eq!(actual.len() as u64, count.min(4));
            actual.sort_unstable();
            actual.dedup();
            assert_eq!(actual.len() as u64, count.min(4));
            assert_eq!(sequences(&record, 1), [4, 5, 6, 7]);
        }
    }

    #[test]
    fn empty_cpu_zero_does_not_steal_cpu_one_capacity() {
        let events = recorder(0, false, 7);
        let mut record = CrashRecord::EMPTY;
        collect_events(&mut record, &events);
        assert_eq!(record.event_count, 4);
        assert_eq!(sequences(&record, 1), [4, 5, 6, 7]);
    }
}
