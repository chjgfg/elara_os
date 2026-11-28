use super::fixture;
use crate::filesystem::{vfs, CachePolicy, ResourceKind, ResourceLimits, VirtualMode};
use crate::filesystem::{DataRoot, FileAccess, FileBehavior, FileCreation, FileMode, FsError};
use crate::users::{Account, Identity};
use std::{assert, assert_eq, matches};

fn admin() -> Account {
    Account {
        identity: Identity::Login,
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}

fn assert_durable_delta(
    before: &crate::filesystem::AccountingSnapshot,
    after: &crate::filesystem::AccountingSnapshot,
) {
    use crate::filesystem::{CounterAccuracy, DurableIoState};
    let (DurableIoState::Synchronized(old), DurableIoState::Synchronized(new)) =
        (&before.durable_io, &after.durable_io)
    else {
        std::panic!("completed report must close its own durable group");
    };
    let family = |s: &crate::filesystem::AccountingSnapshot| {
        [
            s.host_payload_io,
            s.block_image_io,
            s.log_body_io,
            s.log_journal_io,
            s.log_metadata_io,
            s.transaction_io,
            s.catalog_io,
            s.application_version_io,
            s.lease_io,
        ]
    };
    assert!(new.sequence > old.sequence);
    assert_eq!(old.in_flight, [0; 10]);
    assert_eq!(new.in_flight, [0; 10]);
    for (i, (a, b)) in family(before).into_iter().zip(family(after)).enumerate() {
        assert_eq!(a.accuracy, CounterAccuracy::Exact);
        assert_eq!(b.accuracy, CounterAccuracy::Exact);
        let delta = crate::filesystem::PayloadIo {
            read_calls: b.read_calls.checked_sub(a.read_calls).unwrap(),
            write_calls: b.write_calls.checked_sub(a.write_calls).unwrap(),
            bytes_read: b.bytes_read.checked_sub(a.bytes_read).unwrap(),
            bytes_written: b.bytes_written.checked_sub(a.bytes_written).unwrap(),
            read_errors: b.read_errors.checked_sub(a.read_errors).unwrap(),
            write_errors: b.write_errors.checked_sub(a.write_errors).unwrap(),
            accuracy: CounterAccuracy::Exact,
        };
        let mut expected = old.channels[i];
        crate::filesystem::accounting_persistent::add(&mut expected, delta);
        assert_eq!(new.channels[i], expected, "durable channel {i}");
    }
    assert_eq!(new.channels[9], old.channels[9]);
}
#[test]
fn accounting_host_paths_count_actual_payload_once_and_reopen_is_separate() {
    let path = fixture();
    let root = DataRoot::open(&path).unwrap();
    let actor = admin();
    root.create_owned_file(
        &actor,
        "/root/value",
        b"abc",
        crate::filesystem::VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    root.append_file_as(&actor, "/root/value", b"xy").unwrap();
    assert_eq!(
        root.read_file_as(&actor, "/root/value", 32).unwrap(),
        b"abcxy"
    );
    let usage = root.accounting_as(&actor).unwrap().host_payload_io;
    assert_eq!(usage.bytes_written, 5);
    assert_eq!(usage.bytes_read, 5);
    assert_eq!(
        DataRoot::open(&path)
            .unwrap()
            .accounting_as(&actor)
            .unwrap()
            .host_payload_io
            .bytes_written,
        0
    );
}

#[test]
fn accounting_host_fd_duplicate_and_write_position_failure_retain_bytes() {
    let path = fixture();
    let root = DataRoot::open(&path).unwrap();
    let actor = admin();
    let mode = FileMode::new(
        FileAccess::ReadWrite,
        FileCreation::Exclusive,
        FileBehavior::Append,
    )
    .unwrap();
    let file = root.open_file("/home/value", mode).unwrap();
    file.fail_append_position();
    assert!(matches!(
        file.write(b"abc"),
        Err(FsError::WritePositionUnconfirmed { bytes: 3, .. })
    ));
    assert_eq!(file.clone().read_at(0, 9).unwrap(), b"abc");
    let usage = root.accounting_as(&actor).unwrap().host_payload_io;
    assert_eq!(usage.bytes_written, 3);
    assert_eq!(usage.bytes_read, 3);
    assert_eq!(usage.write_calls, 1);
    assert_eq!(usage.write_errors, 0);
}

#[test]
fn accounting_host_managed_handles_and_concurrent_family_clones_share_one_counter() {
    let path = fixture();
    let root = DataRoot::open(&path).unwrap();
    let actor = admin();
    root.create_owned_file(
        &actor,
        "/root/value",
        b"abcd",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    let file = root
        .open_file_as(&actor, "/root/value", FileMode::READ)
        .unwrap();
    assert_eq!(file.clone().read_at(0, 2).unwrap(), b"ab");
    let family = root.clone_file_domain().unwrap();
    std::thread::scope(|scope| {
        for _ in 0..4 {
            let file = file.clone();
            scope.spawn(move || {
                for _ in 0..10 {
                    assert_eq!(file.read_at(1, 1).unwrap(), b"b");
                }
            });
        }
    });
    assert_eq!(
        family
            .accounting_as(&actor)
            .unwrap()
            .host_payload_io
            .bytes_read,
        42
    );
    assert_eq!(
        root.accounting_as(&actor)
            .unwrap()
            .host_payload_io
            .bytes_written,
        4
    );
}

#[test]
fn accounting_host_failed_size_and_publication_keep_only_transferred_bytes() {
    let path = fixture();
    let mut root = DataRoot::open(&path).unwrap();
    let actor = admin();
    std::fs::write(path.join("home/legacy"), b"old").unwrap();
    root.transaction_fault = crate::filesystem::types::TransactionFault::PartialStage;
    assert!(root.replace_file("/home/legacy", b"replacement").is_err());
    assert_eq!(
        root.accounting_as(&actor)
            .unwrap()
            .host_payload_io
            .bytes_written,
        3
    );
    assert_eq!(std::fs::read(path.join("home/legacy")).unwrap(), b"old");
    root.create_owned_file(
        &actor,
        "/root/value",
        b"abcd",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    let before = root.accounting_as(&actor).unwrap().host_payload_io;
    assert!(matches!(
        root.read_file_as(&actor, "/root/value", 1),
        Err(FsError::TooLarge(1))
    ));
    let after = root.accounting_as(&actor).unwrap().host_payload_io;
    assert_eq!(after.bytes_read - before.bytes_read, 2);
    assert_eq!(after.bytes_written, 7);
    assert!(matches!(
        root.read_file("/home/legacy", 1),
        Err(FsError::TooLarge(1))
    ));
    assert_eq!(root.accounting_as(&actor).unwrap().host_payload_io, after);
}

#[test]
fn accounting_query_denies_guest_and_does_not_evict_or_count_protocol_metadata_as_payload() {
    let path = fixture();
    let root = DataRoot::open(&path).unwrap();
    let actor = admin();
    root.register_resource_as(
        &actor,
        "/var/cache/count",
        ResourceKind::Cache,
        ResourceLimits {
            bytes: 4,
            objects: 4,
        },
    )
    .unwrap();
    root.create_owned_file(
        &actor,
        "/var/cache/count/value",
        b"keep",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    root.cache_policy_as(&actor, "/var/cache/count", CachePolicy::Pressure)
        .unwrap();
    std::fs::write(path.join("var/cache/count/unknown"), b"unknown").unwrap();
    let before_query = root.catalog_io.snapshot();
    let first = root.accounting_as(&actor).unwrap();
    assert_eq!(first.host_payload_io.bytes_written, 4);
    assert_eq!(first.host_payload_io.bytes_read, 0);
    assert_eq!(
        first.resources[0].usage,
        crate::filesystem::ResourceUsage {
            bytes: 4,
            objects: 2
        }
    );
    let mut sampled_again = root.accounting_as(&actor).unwrap();
    assert_durable_delta(&first, &sampled_again);
    sampled_again.durable_io = first.durable_io.clone();
    assert!(sampled_again.transaction_io.bytes_read > first.transaction_io.bytes_read);
    sampled_again.transaction_io = first.transaction_io;
    let read_bytes = first.catalog_io.bytes_read - before_query.bytes_read;
    let read_calls = first.catalog_io.read_calls - before_query.read_calls;
    assert!(read_bytes > 0 && read_calls > 0);
    let mut expected_catalog = before_query;
    expected_catalog.bytes_read += read_bytes;
    expected_catalog.read_calls += read_calls;
    assert_eq!(first.catalog_io, expected_catalog);
    expected_catalog.bytes_read += read_bytes;
    expected_catalog.read_calls += read_calls;
    assert_eq!(sampled_again.catalog_io, expected_catalog);
    sampled_again.catalog_io = first.catalog_io;
    assert_eq!(sampled_again, first);
    assert_eq!(
        std::fs::read(path.join("var/cache/count/value")).unwrap(),
        b"keep"
    );
    assert_eq!(
        std::fs::read(path.join("var/cache/count/unknown")).unwrap(),
        b"unknown"
    );
    let mut guest = actor.clone();
    guest.uid = 1000;
    let before_denied = root.catalog_io.snapshot();
    assert!(matches!(
        root.accounting_as(&guest),
        Err(FsError::OwnershipDenied)
    ));
    assert_eq!(root.catalog_io.snapshot(), before_denied);
}

#[test]
fn accounting_mounted_shared_pages_union_cow_and_native_io_are_distinct() {
    let path = fixture();
    let root = DataRoot::open(&path).unwrap();
    let actor = admin();
    let credentials = root.credentials_as(&actor).unwrap();
    let volume = vfs::Volume::memory(
        crate::filesystem::FileOwner { uid: 0, gid: 0 },
        vfs::Limits {
            bytes: 65536,
            inodes: 32,
        },
    )
    .unwrap();
    volume
        .create(
            &credentials,
            "/file",
            &[7; 8192],
            VirtualMode::new(0o600).unwrap(),
        )
        .unwrap();
    volume.link(&credentials, "/file", "/alias").unwrap();
    let snapshot = volume.snapshot(&credentials, true).unwrap();
    root.attach_volume_as(&actor, "/mnt/live", volume.clone())
        .unwrap();
    root.attach_volume_as(&actor, "/mnt/frozen", snapshot.clone())
        .unwrap();
    let before = volume.stats().unwrap();
    let report = root.accounting_as(&actor).unwrap();
    assert_eq!(report.mounted.observed_unique_data_bytes, 8192);
    assert_eq!(report.mounted.referenced_data_bytes, 16384);
    assert_eq!(volume.stats().unwrap(), before);
    assert_eq!(root.accounting_as(&actor).unwrap().mounted, report.mounted);
    assert_eq!(
        root.read_file_as(&actor, "/mnt/live/file", 8192)
            .unwrap()
            .len(),
        8192
    );
    let mode = FileMode::new(
        FileAccess::ReadWrite,
        FileCreation::Existing,
        FileBehavior::Preserve,
    )
    .unwrap();
    let file = root.open_file_as(&actor, "/mnt/live/alias", mode).unwrap();
    file.write_at(0, b"x").unwrap();
    let after = root.accounting_as(&actor).unwrap();
    assert_eq!(after.host_payload_io.bytes_read, 0);
    assert_eq!(after.host_payload_io.bytes_written, 0);
    assert_eq!(after.mounted.observed_unique_data_bytes, 12288);
    assert_eq!(after.mounted.referenced_data_bytes, 16384);
    let live = after
        .mounted
        .volumes
        .iter()
        .find(|v| v.mount.path == "/mnt/live")
        .unwrap();
    assert_eq!(live.stats.bytes_read, 8192);
    assert_eq!(live.stats.bytes_written, before.bytes_written + 1);
    assert_eq!(
        snapshot
            .open(
                &credentials,
                "/file",
                FileMode::READ,
                vfs::ShareMode::Shared
            )
            .unwrap()
            .read(1)
            .unwrap(),
        [7]
    );
}

#[test]
fn accounting_shared_query_does_not_turn_private_pages_into_shared_pages() {
    let root = DataRoot::open(&fixture()).unwrap();
    let actor = admin();
    root.mount_memory_as(
        &actor,
        "/mnt/live",
        vfs::Limits {
            bytes: 65536,
            inodes: 32,
        },
    )
    .unwrap();
    root.create_owned_file(
        &actor,
        "/mnt/live/a",
        b"page",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    let before = root.volume_stats_as(&actor, "/mnt/live").unwrap();
    assert_eq!(before.shared_data_pages, 0);
    let report = root.accounting_as(&actor).unwrap();
    let sampled = &report
        .mounted
        .volumes
        .iter()
        .find(|v| v.mount.path == "/mnt/live")
        .unwrap()
        .stats;
    assert_eq!(sampled.shared_data_pages, 0);
    assert_eq!(root.volume_stats_as(&actor, "/mnt/live").unwrap(), before);
    assert_eq!(report.mounted.observed_unique_data_bytes, 4096);
}

#[test]
fn accounting_legacy_fd_and_path_modes_count_payload_not_resize_or_sync() {
    let path = fixture();
    let root = DataRoot::open(&path).unwrap();
    let actor = admin();
    let file = root.open_file("/home/value", FileMode::CREATE).unwrap();
    assert_eq!(file.write(b"abc").unwrap(), 3);
    assert_eq!(file.clone().write_at(1, b"XY").unwrap(), 2);
    file.seek(std::io::SeekFrom::Start(0)).unwrap();
    assert_eq!(file.read(16).unwrap(), b"aXY");
    file.truncate(8).unwrap();
    file.sync_data().unwrap();
    file.sync_all().unwrap();
    root.append_file("/home/value", b"zz").unwrap();
    root.write_file("/home/value", b"new").unwrap();
    assert_eq!(file.read_at(0, 16).unwrap(), b"aXY\0\0\0\0\0zz");
    assert_eq!(root.read_file("/home/value", 16).unwrap(), b"new");
    assert_eq!(
        root.read_file_as(&actor, "/home/value", 16).unwrap(),
        b"new"
    );
    let io = root.accounting_as(&actor).unwrap().host_payload_io;
    assert_eq!(io.bytes_written, 10);
    assert_eq!(io.bytes_read, 19);
}

#[test]
fn accounting_application_group_is_an_overlapping_view_and_hardlinks_count_once() {
    let root = DataRoot::open(&fixture()).unwrap();
    let actor = admin();
    let limits = ResourceLimits {
        bytes: 64,
        objects: 16,
    };
    root.register_resource_as(&actor, "/opt/count", ResourceKind::Application, limits)
        .unwrap();
    root.register_application_location_as(
        &actor,
        "/opt/count",
        "/root/count-data",
        ResourceKind::ApplicationData,
        limits,
    )
    .unwrap();
    root.register_application_location_as(
        &actor,
        "/opt/count",
        "/var/cache/count",
        ResourceKind::Cache,
        limits,
    )
    .unwrap();
    for (path, bytes) in [
        ("/opt/count/file", &b"ab"[..]),
        ("/root/count-data/file", &b"abcd"[..]),
        ("/var/cache/count/file", &b"abc"[..]),
    ] {
        root.create_owned_file(&actor, path, bytes, VirtualMode::new(0o600).unwrap())
            .unwrap();
    }
    root.hardlink_as(&actor, "/opt/count/file", "/opt/count/alias")
        .unwrap();
    let report = root.accounting_as(&actor).unwrap();
    assert_eq!(report.resources.len(), 3);
    let app = report
        .resources
        .iter()
        .find(|r| r.resource.kind == ResourceKind::Application)
        .unwrap();
    assert_eq!(
        app.usage,
        crate::filesystem::ResourceUsage {
            bytes: 2,
            objects: 2
        }
    );
    assert_eq!(report.applications.len(), 1);
    assert_eq!(report.applications[0].resource, app.resource.id);
    assert_eq!(
        report.applications[0].usage.total,
        crate::filesystem::ResourceUsage {
            bytes: 9,
            objects: 6
        }
    );
    assert_eq!(report.host_payload_io.bytes_written, 9);
}

#[test]
fn accounting_mounted_open_orphan_counts_until_release_and_excludes_unmounted_snapshot() {
    let root = DataRoot::open(&fixture()).unwrap();
    let actor = admin();
    let credentials = root.credentials_as(&actor).unwrap();
    let volume = vfs::Volume::memory(
        crate::filesystem::FileOwner { uid: 0, gid: 0 },
        vfs::Limits {
            bytes: 65536,
            inodes: 32,
        },
    )
    .unwrap();
    volume
        .create(
            &credentials,
            "/file",
            &[1; 4096],
            VirtualMode::new(0o600).unwrap(),
        )
        .unwrap();
    let unmounted_snapshot = volume.snapshot(&credentials, true).unwrap();
    root.attach_volume_as(&actor, "/mnt/live", volume.clone())
        .unwrap();
    let file = root
        .open_file_as(&actor, "/mnt/live/file", FileMode::READ)
        .unwrap();
    volume.unlink(&credentials, "/file", false).unwrap();
    assert_eq!(
        root.accounting_as(&actor)
            .unwrap()
            .mounted
            .observed_unique_data_bytes,
        4096
    );
    drop(file);
    assert_eq!(
        root.accounting_as(&actor)
            .unwrap()
            .mounted
            .observed_unique_data_bytes,
        0
    );
    assert_eq!(unmounted_snapshot.stats().unwrap().bytes, 4096);
}

#[test]
fn accounting_block_image_device_bytes_are_separate_and_survive_explicit_reopens() {
    let path = fixture();
    let root = DataRoot::open(&path).unwrap();
    let actor = admin();
    root.mount_memory_as(
        &actor,
        "/mnt/live",
        vfs::Limits {
            bytes: 65536,
            inodes: 32,
        },
    )
    .unwrap();
    root.create_owned_file(
        &actor,
        "/mnt/live/file",
        b"payload",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    root.create_block_image_as(&actor, "/mnt/live", "/root/image", 64, 2)
        .unwrap();
    let created = root.accounting_as(&actor).unwrap();
    assert!(created.block_image_io.bytes_written > 0);
    assert_eq!(created.host_payload_io.bytes_written, 0);
    let family = root.clone_file_domain().unwrap();
    family
        .block_image_stats_as(&actor, "/root/image", 2)
        .unwrap();
    let inspected = root.accounting_as(&actor).unwrap();
    assert!(inspected.block_image_io.bytes_read > created.block_image_io.bytes_read);
    assert_eq!(
        inspected.block_image_io.bytes_written,
        created.block_image_io.bytes_written
    );
    root.load_block_image_as(&actor, "/root/image", "/mnt/reloaded", 2)
        .unwrap();
    root.save_block_image_as(&actor, "/mnt/live", "/root/image", 2)
        .unwrap();
    let saved = root.accounting_as(&actor).unwrap();
    assert!(saved.block_image_io.bytes_read > inspected.block_image_io.bytes_read);
    assert!(saved.block_image_io.bytes_written > inspected.block_image_io.bytes_written);
    assert_eq!(saved.host_payload_io, inspected.host_payload_io);
    assert_eq!(
        DataRoot::open(&path)
            .unwrap()
            .accounting_as(&actor)
            .unwrap()
            .block_image_io,
        crate::filesystem::PayloadIo::default()
    );
}

#[test]
fn accounting_block_validation_counts_reads_before_invalid_image_but_not_refused_requests() {
    let root = DataRoot::open(&fixture()).unwrap();
    let actor = admin();
    root.mount_memory_as(
        &actor,
        "/mnt/live",
        vfs::Limits {
            bytes: 65536,
            inodes: 32,
        },
    )
    .unwrap();
    let before = root.accounting_as(&actor).unwrap();
    assert!(root
        .create_block_image_as(&actor, "/mnt/live", "/root/refused", 0, 2)
        .is_err());
    let mut after_refused = root.accounting_as(&actor).unwrap();
    assert_durable_delta(&before, &after_refused);
    after_refused.durable_io = before.durable_io.clone();
    after_refused.transaction_io = before.transaction_io;
    assert_eq!(after_refused, before);
    root.create_owned_file(
        &actor,
        "/root/broken",
        &[0; 8192],
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    assert!(root
        .block_image_stats_as(&actor, "/root/broken", 2)
        .is_err());
    // The existing eight-slot size gate rejects this before reading headers.
    assert_eq!(
        root.accounting_as(&actor)
            .unwrap()
            .block_image_io
            .bytes_read,
        0
    );
    root.create_owned_file(
        &actor,
        "/root/bad-headers",
        &[0; 32768],
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    assert!(root
        .block_image_stats_as(&actor, "/root/bad-headers", 2)
        .is_err());
    let after = root.accounting_as(&actor).unwrap();
    assert!(after.block_image_io.bytes_read > 0);
    assert_eq!(after.block_image_io.bytes_written, 0);
    assert_eq!(after.block_image_io.read_errors, 0);
    assert_eq!(after.host_payload_io.bytes_written, 40960);
    assert_eq!(after.host_payload_io.bytes_read, 0);
}
