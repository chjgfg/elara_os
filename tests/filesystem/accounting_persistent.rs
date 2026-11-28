use super::super::{accounting::HostIo, DataRoot};
use super::*;
use std::{assert, assert_eq, fs, matches};
fn setup() -> DataRoot {
    DataRoot::open(&crate::test_support::marked_root("durable-io")).unwrap()
}
fn snapshot(root: &DataRoot) -> DurableIoSnapshot {
    match root.durable_io.snapshot() {
        DurableIoState::Synchronized(v) => v,
        other => std::panic!("{other:?}"),
    }
}
#[test]
fn accounting_persistent_survives_independent_open_and_counts_exact_transfers() {
    let root = setup();
    root.create_file("/tmp/data").unwrap();
    let before = snapshot(&root);
    root.append_file("/tmp/data", b"abcdef").unwrap();
    assert_eq!(root.read_file("/tmp/data", 32).unwrap(), b"abcdef");
    let after = snapshot(&root);
    assert_eq!(
        after.channels[0].bytes_written - before.channels[0].bytes_written,
        6
    );
    assert_eq!(
        after.channels[0].bytes_read - before.channels[0].bytes_read,
        6
    );
    let other = DataRoot::open(root.root()).unwrap();
    assert_eq!(snapshot(&other).channels[0], after.channels[0]);
    assert_eq!(
        snapshot(&other).channels[9].bytes_read - after.channels[9].bytes_read,
        19
    );
    assert_eq!(other.host_io.snapshot(), PayloadIo::default());
}
#[test]
fn accounting_persistent_independent_families_do_not_overwrite_each_other() {
    let root = setup();
    root.create_file("/tmp/data").unwrap();
    let other = DataRoot::open(root.root()).unwrap();
    let before = snapshot(&root);
    for _ in 0..8 {
        root.append_file("/tmp/data", b"abc").unwrap();
        other.append_file("/tmp/data", b"de").unwrap();
    }
    assert_eq!(
        snapshot(&root).channels[0].bytes_written - before.channels[0].bytes_written,
        40
    );
    assert_eq!(snapshot(&other), snapshot(&root));
}
#[test]
fn accounting_persistent_eof_and_backend_errors_remain_distinct() {
    let root = setup();
    let io = HostIo::persistent(root.durable_io.clone(), 0);
    let before = snapshot(&root);
    assert_eq!(io.meter(io::empty()).read(&mut [0; 1]).unwrap(), 0);
    struct Bad;
    impl Write for Bad {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("backend"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    assert!(io.meter(Bad).write(b"x").is_err());
    let after = snapshot(&root).channels[0];
    assert_eq!(after.read_calls - before.channels[0].read_calls, 1);
    assert_eq!(after.write_errors - before.channels[0].write_errors, 1);
    assert_eq!(after.bytes_written, before.channels[0].bytes_written);
}
#[test]
fn accounting_persistent_corrupt_record_is_not_reset_or_silently_downgraded() {
    let root = setup();
    let path = root.root().join(crate::config::PRIVATE_IO_LEDGER);
    let original = fs::read(&path).unwrap();
    let mut bad = original.clone();
    bad[2] ^= 1;
    fs::write(&path, &bad).unwrap();
    assert!(matches!(
        root.durable_io.snapshot(),
        DurableIoState::Unconfirmed(io::ErrorKind::InvalidData)
    ));
    assert!(DataRoot::open(root.root()).is_err());
    assert_eq!(fs::read(path).unwrap(), bad);
}
#[test]
fn accounting_persistent_accounting_failure_never_changes_completed_transfer_result() {
    let root = setup();
    let io = HostIo::persistent(root.durable_io.clone(), 0);
    struct BreakOnWrite(std::path::PathBuf, Vec<u8>);
    impl Write for BreakOnWrite {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.1.extend_from_slice(bytes);
            fs::write(&self.0, b"damaged")?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut sink = BreakOnWrite(
        root.root().join(crate::config::PRIVATE_IO_LEDGER),
        Vec::new(),
    );
    assert_eq!(io.meter(&mut sink).write(b"delivered").unwrap(), 9);
    assert_eq!(sink.1, b"delivered");
    assert!(matches!(
        root.durable_io.snapshot(),
        DurableIoState::Unconfirmed(_)
    ));
    assert_eq!(io.snapshot().bytes_written, 9);
}
#[test]
fn accounting_persistent_failed_ticket_refuses_transfer_before_touching_backend() {
    let root = setup();
    let io = HostIo::persistent(root.durable_io.clone(), 0);
    fs::write(
        root.root().join(crate::config::PRIVATE_IO_LEDGER),
        b"damaged",
    )
    .unwrap();
    let mut sink = Vec::new();
    assert!(io.meter(&mut sink).write(b"never delivered").is_err());
    assert!(sink.is_empty());
    assert_eq!(io.snapshot(), PayloadIo::default());
}
#[test]
fn accounting_persistent_unclosed_transfer_is_visible_to_an_independent_open() {
    let root = setup();
    root.durable_io.begin(0).unwrap();
    let other = DataRoot::open(root.root()).unwrap();
    match other.durable_io.snapshot() {
        DurableIoState::InFlight(v) => assert_eq!(v.in_flight[0], 1),
        other => std::panic!("{other:?}"),
    }
}
#[test]
fn accounting_persistent_saturates_without_wrapping() {
    let root = setup();
    root.durable_io
        .record(
            0,
            PayloadIo {
                bytes_written: u64::MAX,
                ..PayloadIo::default()
            },
        )
        .unwrap();
    root.durable_io
        .record(
            0,
            PayloadIo {
                bytes_written: 1,
                ..PayloadIo::default()
            },
        )
        .unwrap();
    let stats = snapshot(&root).channels[0];
    assert_eq!(stats.bytes_written, u64::MAX);
    assert_eq!(stats.accuracy, CounterAccuracy::Saturated);
}
#[test]
fn accounting_persistent_fixed_size_never_grows_with_number_of_operations() {
    let root = setup();
    let path = root.root().join(crate::config::PRIVATE_IO_LEDGER);
    for _ in 0..32 {
        root.durable_io
            .record(
                0,
                PayloadIo {
                    read_calls: 1,
                    ..PayloadIo::default()
                },
            )
            .unwrap();
    }
    assert_eq!(fs::metadata(path).unwrap().len(), (2 * SLOT) as u64);
}
#[test]
fn accounting_persistent_each_channel_is_wired_to_same_root_ledger() {
    let root = setup();
    let before = snapshot(&root);
    for meter in [
        &root.host_io,
        &root.block_io,
        &root.log_body_io,
        &root.log_journal_io,
        &root.log_metadata_io,
        &root.transaction_io,
        &root.catalog_io,
        &root.application_version_io,
        &root.lease_io,
    ] {
        meter.meter(io::sink()).write_all(b"abcd").unwrap();
    }
    let after = snapshot(&root);
    for i in 0..9 {
        assert_eq!(
            after.channels[i].bytes_written - before.channels[i].bytes_written,
            4,
            "channel {i}"
        );
    }
}
#[test]
fn accounting_persistent_truncated_slot_is_refused_even_with_one_valid_slot() {
    let root = setup();
    let file = fs::OpenOptions::new()
        .write(true)
        .open(root.root().join(crate::config::PRIVATE_IO_LEDGER))
        .unwrap();
    file.set_len(SLOT as u64).unwrap();
    assert!(matches!(
        root.durable_io.snapshot(),
        DurableIoState::Unconfirmed(io::ErrorKind::InvalidData)
    ));
}
#[test]
fn accounting_persistent_snapshot_does_not_meter_itself_or_grow_counters() {
    let root = setup();
    let before = snapshot(&root);
    for _ in 0..10 {
        assert_eq!(snapshot(&root), before);
    }
}

#[test]
#[ignore = "process exit helper controlled by parent"]
fn accounting_persistent_crash_worker() {
    let path = std::env::var_os("ELARA_CRASH_IO_ROOT").unwrap();
    let root = DataRoot::open(std::path::Path::new(&path)).unwrap();
    if std::env::var_os("ELARA_IO_INIT_ONLY").is_some() {
        return;
    }
    struct Exit;
    impl Write for Exit {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            std::process::exit(23)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    HostIo::persistent(root.durable_io.clone(), 0)
        .meter(Exit)
        .write_all(b"unconfirmed")
        .unwrap();
}
#[test]
fn accounting_persistent_real_process_exit_keeps_unfinished_ticket_after_restart() {
    let root = setup();
    let before = snapshot(&root);
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "filesystem::accounting_persistent::tests::accounting_persistent_crash_worker",
            "--nocapture",
        ])
        .env("ELARA_CRASH_IO_ROOT", root.root())
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(23),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let other = DataRoot::open(root.root()).unwrap();
    match other.durable_io.snapshot() {
        DurableIoState::InFlight(value) => {
            assert_eq!(value.in_flight[0], 1);
            assert_eq!(value.channels[0], before.channels[0]);
        }
        state => std::panic!("{state:?}"),
    }
    std::println!("CRASH_IO_PROCESS_EXIT=23 pending=1 state=InFlight");
}

#[test]
fn accounting_persistent_live_batch_is_inflight_then_exactly_closes_once() {
    let root = setup();
    let io = HostIo::persistent(root.durable_io.clone(), 0);
    let before = snapshot(&root);
    let mut meter = io.meter(Vec::new());
    meter.write_all(b"abc").unwrap();
    meter.write_all(b"de").unwrap();
    match root.durable_io.snapshot() {
        DurableIoState::InFlight(v) => {
            assert_eq!(v.in_flight[0], 1);
            assert_eq!(v.channels[0], before.channels[0]);
        }
        state => std::panic!("{state:?}"),
    }
    drop(meter);
    let after = snapshot(&root);
    assert_eq!(after.sequence - before.sequence, 2);
    assert_eq!(
        after.channels[0].write_calls - before.channels[0].write_calls,
        2
    );
    assert_eq!(
        after.channels[0].bytes_written - before.channels[0].bytes_written,
        5
    );
}
#[test]
fn accounting_persistent_simultaneous_first_process_opens_never_observe_partial_initialization() {
    let path = crate::test_support::marked_root("durable-first-open");
    let mut children = Vec::new();
    for _ in 0..4 {
        children.push(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "filesystem::accounting_persistent::tests::accounting_persistent_crash_worker",
                ])
                .env("ELARA_CRASH_IO_ROOT", &path)
                .env("ELARA_IO_INIT_ONLY", "1")
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
    }
    for child in children {
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "{} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let root = DataRoot::open(&path).unwrap();
    assert_eq!(snapshot(&root).channels[9].bytes_read, 5 * 19);
}

#[test]
fn accounting_persistent_caught_backend_panic_never_closes_unknown_transfer_ticket() {
    struct PanicSink;
    impl Write for PanicSink {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            std::panic!("injected backend panic after unconfirmed work")
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let root = setup();
    let io = HostIo::persistent(root.durable_io.clone(), 0);
    let mut meter = io.meter(PanicSink);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| meter.write(b"unknown")));
    assert!(result.is_err());
    assert!(meter.write(b"cannot resume").is_err());
    drop(meter);
    match root.durable_io.snapshot() {
        DurableIoState::InFlight(v) => {
            assert_eq!(v.in_flight[0], 1);
            assert_eq!(v.channels[0].bytes_written, 0);
        }
        s => std::panic!("{s:?}"),
    }
}

#[test]
fn accounting_persistent_namespace_gate_batches_many_protocol_transfers_once() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    let start = match root.durable_io.snapshot() {
        DurableIoState::InFlight(v) => v,
        s => std::panic!("{s:?}"),
    };
    for _ in 0..40 {
        root.host_io.meter(io::sink()).write_all(b"abc").unwrap();
    }
    let middle = match root.durable_io.snapshot() {
        DurableIoState::InFlight(v) => v,
        s => std::panic!("{s:?}"),
    };
    assert_eq!(middle.sequence, start.sequence);
    assert_eq!(middle.in_flight, [1, 1, 1, 1, 1, 1, 1, 1, 1, 0]);
    drop(guard);
    let after = snapshot(&root);
    assert_eq!(after.sequence - start.sequence, 1);
    assert_eq!(
        after.channels[0].bytes_written - start.channels[0].bytes_written,
        120
    );
    assert_eq!(
        after.channels[0].write_calls - start.channels[0].write_calls,
        40
    );
}
#[test]
fn accounting_persistent_outliving_namespace_batch_refuses_more_backend_io() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    let mut sink = Vec::new();
    let mut meter = root.host_io.meter(&mut sink);
    meter.write_all(b"a").unwrap();
    drop(guard);
    assert!(meter.write_all(b"never").is_err());
    drop(meter);
    assert_eq!(sink, b"a");
    assert!(std::matches!(
        root.durable_io.snapshot(),
        DurableIoState::InFlight(_)
    ));
}
#[test]
fn accounting_persistent_batch_ticket_moved_between_threads_keeps_original_group() {
    let root = setup();
    let guard = root.namespace_guard().unwrap();
    let mut meter = root.host_io.meter(Vec::new());
    meter.write_all(b"a").unwrap();
    std::thread::scope(|scope| {
        scope
            .spawn(move || {
                meter.write_all(b"b").unwrap();
                drop(meter);
            })
            .join()
            .unwrap();
    });
    drop(guard);
    assert_eq!(snapshot(&root).channels[0].bytes_written, 2);
}

#[test]
fn accounting_persistent_namespace_entry_and_recovery_use_one_durable_group() {
    let root = setup();
    drop(root.namespace_guard().unwrap());
    let before = snapshot(&root);
    let direct = root.transaction_io.snapshot();
    drop(root.namespace_guard().unwrap());
    let after = snapshot(&root);
    assert_eq!(after.sequence - before.sequence, 2);
    let measured = root.transaction_io.snapshot();
    assert!(measured.bytes_read > direct.bytes_read);
    assert_eq!(
        after.channels[5].bytes_read - before.channels[5].bytes_read,
        measured.bytes_read - direct.bytes_read
    );
    let before = snapshot(&root);
    root.recover_transactions().unwrap();
    assert_eq!(snapshot(&root).sequence - before.sequence, 2);
}

#[test]
fn accounting_persistent_successful_task_finish_does_not_repeat_namespace_retirement() {
    let root = setup();
    let user = crate::users::Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    };
    let task = root.begin_task_as(&user).unwrap();
    let before = snapshot(&root);
    assert_eq!(
        task.finish().unwrap(),
        super::super::TaskRecovery::default()
    );
    let after = snapshot(&root);
    assert_eq!(after.sequence - before.sequence, 2);
    assert!(root.load_access_catalog().unwrap().tasks.is_empty());
}
