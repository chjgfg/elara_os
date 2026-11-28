//! Command adapters use the same filesystem and authorization in shell/scripts.
use crate::support::{fixture, run, transcript_in};
use elara_os::filesystem::{FsError, WalkOptions};
use elara_os::script::Context;
use elara_os::users;
use elara_os::virtual_path::VirtualPath;
use std::{assert, assert_eq, assert_ne, format, fs, matches, panic};

#[test]
fn sealed_block_store_command_roundtrip_and_wrong_key_stays_unmounted() {
    let (root, user) = fixture();
    let source = "vfs mount /mnt/a 65536 64; printf before > /mnt/a/file; vfs keygen /root/key; vfs keygen /root/wrong; vfs disk-sealed-create /mnt/a /root/sealed /root/key 64 1; printf after > /mnt/a/file; vfs disk-sealed-save /mnt/a /root/sealed /root/key 1; vfs unmount /mnt/a; vfs disk-sealed-load /root/sealed /root/wrong /mnt/denied 1; vfs disk-sealed-load /root/sealed /root/key /mnt/b 1; cat /mnt/b/file; vfs disk-sealed-stat /root/sealed /root/key 1; vfs unmount /mnt/b";
    let report = run(
        &root,
        &user,
        &mut Context::new(VirtualPath::root()),
        &["-c".into(), source.into()],
    )
    .unwrap();
    assert_eq!(report.status, 0, "{report:?}");
    let out = String::from_utf8_lossy(&report.stdout);
    let err = String::from_utf8_lossy(&report.stderr);
    assert!(out.contains("after"), "{out}");
    assert!(out.contains("generation:"), "{out}");
    assert_eq!(err.lines().count(), 1, "{err}");
    assert!(err.contains("Crypto"), "{err}");
    assert!(!root.mounts_as(&user).unwrap().iter().any(|path| path == "/mnt/denied"));
    assert_eq!(
        fs::metadata(root.root().join("root/sealed"))
            .unwrap()
            .len(),
        64 * 4096 * 2
    );
}

#[test]
fn accounting_lease_space_fsstat_is_explicit_exact_and_rejects_extra_arguments() {
    use elara_os::filesystem::{FileMode, OpenLeaseControlSpaceAccounting, VirtualMode};
    let (root, user) = fixture();
    root.create_owned_file(
        &user,
        "/root/lease-space",
        b"live",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    let token = root
        .open_file_as(&user, "/root/lease-space", FileMode::READ)
        .unwrap();
    let OpenLeaseControlSpaceAccounting::Current(space) = root
        .accounting_with_open_lease_controls_as(&user)
        .unwrap()
        .open_lease_control_space
    else {
        panic!("expected selected lease controls")
    };
    assert_eq!(space.rows.held, 1);
    let mut context = Context::new(VirtualPath::root());
    let report = run(
        &root,
        &user,
        &mut context,
        &["-c".into(), "fsstat leases".into()],
    )
    .unwrap();
    assert_eq!(report.status, 0);
    let text = String::from_utf8(report.stdout).unwrap();
    for (label, value) in [
        (
            "open_lease_control_space_scope",
            format!("{:?}", space.scope),
        ),
        ("open_lease_catalog_space", format!("{:?}", space.catalog)),
        (
            "open_lease_container_owner_space",
            format!("{:?}", space.container_owners),
        ),
        ("open_lease_rows", format!("{:?}", space.rows)),
        (
            "open_lease_missing_containers",
            space.missing_containers.to_string(),
        ),
        (
            "open_lease_ownerless_containers",
            space.ownerless_containers.to_string(),
        ),
        (
            "open_lease_payload_space",
            format!("{:?}", space.payload_space),
        ),
        (
            "open_lease_control_space_total",
            format!("{:?}", space.total),
        ),
    ] {
        assert!(text.contains(&format!("{label}: {value}")), "{text}");
    }
    let ordinary = run(&root, &user, &mut context, &["-c".into(), "fsstat".into()]).unwrap();
    assert!(String::from_utf8(ordinary.stdout)
        .unwrap()
        .contains("open_lease_control_space: NotSelected"));
    for command in ["fsstat leases extra", "fsstat leases versions"] {
        let report = run(&root, &user, &mut context, &["-c".into(), command.into()]).unwrap();
        assert_ne!(report.status, 0);
        assert!(report.stdout.is_empty());
    }
    drop(token);
}

#[test]
fn accounting_lease_space_fsstat_invalid_catalog_returns_no_partial_stdout() {
    let (root, user) = fixture();
    root.create_owned_file(
        &user,
        "/root/bad-lease-space-seed",
        b"seed",
        elara_os::filesystem::VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    let logger = elara_os::logging::Logger::open(&root).unwrap();
    let mut tasks = elara_os::tasks::TaskTable::new(16);
    let mut files = elara_os::script::fd::FdSession::new(user.uid).unwrap();
    let mut modules = elara_os::script::modules::SystemModules {
        root: &root,
        user: &user,
        tasks: &mut tasks,
        logger: &logger,
        files: &mut files,
    };
    let path = root.root().join("var/.elara-objects/open.catalog");
    fs::write(&path, b"bad optional open catalog").unwrap();
    let mut context = Context::new(VirtualPath::root());
    let report = elara_os::script::run_with_modules(
        &root,
        &user,
        &mut context,
        &["-c".into(), "fsstat leases".into()],
        &mut modules,
    )
    .unwrap();
    assert_ne!(report.status, 0);
    assert!(report.stdout.is_empty());
    assert_eq!(fs::read(path).unwrap(), b"bad optional open catalog");
}

#[test]
fn accounting_root_grant_fsstat_reports_frozen_provenance_in_all_modes() {
    let (root, user) = fixture();
    let expected = root.accounting_as(&user).unwrap().root_grant_io;
    assert_eq!(
        expected.scope,
        elara_os::filesystem::RootGrantIoScope::DirectOpenRootMarkerValidation
    );
    assert!(expected.io.bytes_read > 0);
    let mut context = Context::new(VirtualPath::root());
    for command in ["fsstat", "fsstat transactions", "fsstat versions"] {
        let report = run(&root, &user, &mut context, &["-c".into(), command.into()]).unwrap();
        assert_eq!(report.status, 0);
        let text = String::from_utf8(report.stdout).unwrap();
        assert_eq!(
            text.lines()
                .filter(|line| line.starts_with("root_grant_io_scope:"))
                .count(),
            1
        );
        assert!(
            text.contains(&format!("root_grant_io_scope: {:?}", expected.scope)),
            "{text}"
        );
        assert!(
            text.contains(&format!("root_grant_io: {:?}", expected.io)),
            "{text}"
        );
    }
    assert_eq!(root.accounting_as(&user).unwrap().root_grant_io, expected);
    let rejected = run(
        &root,
        &user,
        &mut context,
        &["-c".into(), "fsstat extra".into()],
    )
    .unwrap();
    assert_ne!(rejected.status, 0);
    assert!(rejected.stdout.is_empty());
}

#[test]
fn accounting_transaction_space_fsstat_is_explicit_and_rejects_extra_arguments() {
    let (root, user) = fixture();
    let expected = root
        .accounting_with_transaction_controls_as(&user)
        .unwrap()
        .transaction_control_space;
    let elara_os::filesystem::TransactionControlSpaceAccounting::Current(space) = expected else {
        panic!("expected current transaction controls")
    };
    let mut context = Context::new(VirtualPath::root());
    let report = run(
        &root,
        &user,
        &mut context,
        &["-c".into(), "fsstat transactions".into()],
    )
    .unwrap();
    assert_eq!(report.status, 0);
    let text = String::from_utf8(report.stdout).unwrap();
    assert!(
        text.contains(&format!(
            "transaction_control_space_scope: {:?}",
            space.scope
        )),
        "{text}"
    );
    for (label, value) in [
        (
            "transaction_store_owner_space",
            format!("{:?}", space.store_owner),
        ),
        (
            "transaction_replace_owner_space",
            format!("{:?}", space.replace_owner),
        ),
        (
            "transaction_held_namespace_lock_space",
            format!("{:?}", space.held_namespace_lock),
        ),
        (
            "transaction_control_space_total",
            format!("{:?}", space.total),
        ),
    ] {
        assert!(text.contains(&format!("{label}: {value}")), "{text}");
    }
    let ordinary = run(&root, &user, &mut context, &["-c".into(), "fsstat".into()]).unwrap();
    assert!(String::from_utf8(ordinary.stdout)
        .unwrap()
        .contains("transaction_control_space: NotSelected"));
    for command in ["fsstat transactions extra", "fsstat transactions versions"] {
        let rejected = run(&root, &user, &mut context, &["-c".into(), command.into()]).unwrap();
        assert_ne!(rejected.status, 0);
        assert!(rejected.stdout.is_empty());
    }
    let seed = root.root().join("tmp/.elara-transactions/replace.owner");
    assert!(seed.is_file());
    let logger = elara_os::logging::Logger::open(&root).unwrap();
    let mut tasks = elara_os::tasks::TaskTable::new(16);
    let mut files = elara_os::script::fd::FdSession::new(user.uid).unwrap();
    let mut modules = elara_os::script::modules::SystemModules {
        root: &root,
        user: &user,
        tasks: &mut tasks,
        logger: &logger,
        files: &mut files,
    };
    fs::write(&seed, b"bad optional seed").unwrap();
    let rejected = elara_os::script::run_with_modules(
        &root,
        &user,
        &mut context,
        &["-c".into(), "fsstat transactions".into()],
        &mut modules,
    )
    .unwrap();
    assert_ne!(rejected.status, 0);
    assert!(rejected.stdout.is_empty());
    assert_eq!(fs::read(seed).unwrap(), b"bad optional seed");
}

#[test]
fn accounting_version_space_fsstat_is_explicit_exact_and_rejects_extra_arguments() {
    let (root, user) = fixture();
    root.create_directory_as(&user, "/root/source", Default::default())
        .unwrap();
    root.create_owned_file(
        &user,
        "/root/source/value",
        b"version-body",
        elara_os::filesystem::VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    root.install_application_as(
        &user,
        "/root/source",
        "/opt/version-space",
        elara_os::filesystem::ResourceLimits {
            bytes: 8192,
            objects: 32,
        },
    )
    .unwrap();
    root.append_owned_file(&user, "/root/source/value", b"!")
        .unwrap();
    root.upgrade_catalog_as(&user).unwrap();
    root.update_application_as(&user, "/root/source", "/opt/version-space")
        .unwrap();
    let expected = root
        .accounting_with_application_versions_as(&user)
        .unwrap()
        .application_version_space;
    let elara_os::filesystem::ApplicationVersionSpaceAccounting::Registered(space) = expected
    else {
        panic!("expected registered space")
    };
    let mut context = Context::new(VirtualPath::root());
    let report = run(
        &root,
        &user,
        &mut context,
        &["-c".into(), "fsstat versions".into()],
    )
    .unwrap();
    assert_eq!(report.status, 0);
    let text = String::from_utf8(report.stdout).unwrap();
    assert!(
        text.contains("application_version_space_scope: RegisteredApplicationVersionRecords"),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "application_version_space_total: {:?}",
            space.total
        )),
        "{text}"
    );
    for application in space.applications {
        assert!(
            text.contains(&format!("application_version_record_view: {application:?}")),
            "{text}"
        );
    }
    assert!(text.contains("log_space: NotSelected"), "{text}");
    let ordinary = run(&root, &user, &mut context, &["-c".into(), "fsstat".into()]).unwrap();
    assert!(String::from_utf8(ordinary.stdout)
        .unwrap()
        .contains("application_version_space: NotSelected"));
    for command in ["fsstat versions extra", "fsstat versions log 65536 4"] {
        let rejected = run(&root, &user, &mut context, &["-c".into(), command.into()]).unwrap();
        assert_ne!(rejected.status, 0);
        assert!(rejected.stdout.is_empty());
    }
}
#[test]
fn accounting_log_space_fsstat_is_explicit_exact_and_complete_or_error() {
    let (root, user) = fixture();
    let policy = elara_os::filesystem::LogPolicy::default();
    root.initialize_log(policy).unwrap();
    root.append_log(policy, b"first\n").unwrap();
    let elara_os::filesystem::LogSpaceAccounting::CurrentManifest(space) = root
        .accounting_with_log_as(&user, policy)
        .unwrap()
        .log_space
    else {
        panic!("expected managed log space")
    };
    let mut context = Context::new(VirtualPath::root());
    let report = run(
        &root,
        &user,
        &mut context,
        &[
            "-c".into(),
            format!(
                "fsstat log {} {}",
                policy.segment_bytes(),
                policy.archives()
            ),
        ],
    )
    .unwrap();
    assert_eq!(report.status, 0);
    let text = String::from_utf8(report.stdout).unwrap();
    assert!(
        text.contains("log_space_scope: CurrentManifestLogRecords"),
        "{text}"
    );
    for (label, value) in [
        ("log_payload_space", space.payloads),
        ("log_journal_space", space.journals),
        ("log_control_space", space.control),
        ("log_generation_marker_space", space.generation_markers),
        ("log_space_total", space.total),
    ] {
        assert!(text.contains(&format!("{label}: {value:?}")), "{text}");
    }
    assert!(text.contains("log_committed_body_bytes: 6"), "{text}");
    for command in [
        "fsstat log",
        "fsstat log x 1",
        "fsstat log 63 1",
        "fsstat log 18446744073709551616 1",
        "fsstat log 64 1 extra",
        "fsstat log 128 1",
    ] {
        let rejected = run(&root, &user, &mut context, &["-c".into(), command.into()]).unwrap();
        assert_ne!(rejected.status, 0, "{command}");
        assert!(rejected.stdout.is_empty(), "{command}");
    }
    let legacy = run(&root, &user, &mut context, &["-c".into(), "fsstat".into()]).unwrap();
    assert!(String::from_utf8(legacy.stdout)
        .unwrap()
        .contains("log_space: NotSelected"));
}

#[test]
fn accounting_fsstat_script_reports_scopes_and_refuses_shadowing() {
    let (root, user) = fixture();
    let mut context = Context::new(VirtualPath::root());
    let report = run(&root, &user, &mut context, &["-c".into(), "fsstat".into()]).unwrap();
    assert_eq!(report.status, 0);
    let text = String::from_utf8(report.stdout).unwrap();
    assert!(text.contains("host_io_scope: ProcessFamilyPayloadSinceOpen"), "{text}");
    assert!(text.contains("log_body_io_scope: ProcessFamilyLogApiBodySinceOpen"), "{text}");
    assert!(text.contains("log_body_io: PayloadIo {"), "{text}");
    assert!(text.contains("log_journal_io_scope: ProcessFamilyLogJournalSinceOpen"), "{text}");
    assert!(text.contains("log_journal_io: PayloadIo {"), "{text}");
    assert!(
        text.contains("log_metadata_io_scope: ProcessFamilyLogMetadataSinceOpen"),
        "{text}"
    );
    assert!(text.contains("log_metadata_io: PayloadIo {"), "{text}");
    assert!(text.contains("transaction_io_scope: ProcessFamilySharedTransactionSinceOpen"), "{text}");
    assert!(text.contains("transaction_io: PayloadIo {"), "{text}");
    assert!(text.contains("catalog_io_scope: ProcessFamilyNamespaceCatalogSinceOpen"), "{text}");
    assert!(text.contains("catalog_io: PayloadIo {"), "{text}");
    assert!(
        text.contains("application_version_io_scope: ProcessFamilyApplicationVersionSinceOpen"),
        "{text}"
    );
    assert!(
        text.contains("application_version_io: PayloadIo {"),
        "{text}"
    );
    assert!(
        text.contains("lease_io_scope: ProcessFamilyLeaseProtocolSinceOpen"),
        "{text}"
    );
    assert!(text.contains("lease_io: PayloadIo {"), "{text}");
    assert!(
        text.contains("namespace_control_space_scope: CurrentNamespaceControlRecords"),
        "{text}"
    );
    assert!(
        text.contains("namespace_control_total: ProtocolSpace {"),
        "{text}"
    );
    assert!(text.contains("host_payload_space_scope: CurrentCatalogAndFamilyRetainedGenerations"), "{text}");
    assert!(text.contains("mounted_observed_unique_data_bytes: 0"), "{text}");
    let rejected = run(&root, &user, &mut context, &["-c".into(), "fsstat extra".into()]).unwrap();
    assert_ne!(rejected.status, 0);
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("Usage: fsstat"));
    let shadow = run(&root, &user, &mut context, &["-c".into(), "fsstat() { touch /root/shadow; }; fsstat".into()]).unwrap();
    assert_ne!(shadow.status, 0);
    assert!(!root.root().join("root/shadow").exists());
}

#[test]
fn accounting_fsstat_detached_alias_does_not_publish_partial_space_or_io() {
    let (root, user) = fixture();
    root.create_owned_file(&user, "/root/a", b"same", elara_os::filesystem::VirtualMode::new(0o600).unwrap()).unwrap();
    root.hardlink_as(&user, "/root/a", "/root/z").unwrap();
    fs::remove_file(root.root().join("root/z")).unwrap();
    fs::write(root.root().join("root/z"), b"same").unwrap();
    let mut context = Context::new(VirtualPath::root());
    let report = run(&root, &user, &mut context, &["-c".into(), "fsstat".into()]).unwrap();
    assert_ne!(report.status, 0);
    assert!(report.stdout.is_empty());
    assert!(!report.stderr.is_empty());
    assert_eq!(fs::read(root.root().join("root/z")).unwrap(), b"same");
}

#[test]
fn accounting_blocks_fsstat_resolves_relative_images_and_rejects_arity_before_io() {
    let (root, user) = fixture();
    root.mount_memory_as(&user, "/mnt/live", elara_os::filesystem::vfs::Limits { bytes: 65536, inodes: 32 }).unwrap();
    root.create_block_image_as(&user, "/mnt/live", "/root/image", 64, 2).unwrap();
    let mut context = Context::new(VirtualPath::root());
    let report = run(&root, &user, &mut context, &["-c".into(), "cd /root; fsstat blocks image image".into()]).unwrap();
    assert_eq!(report.status, 0);
    let text = String::from_utf8(report.stdout).unwrap();
    assert!(text.contains("block_image_space_scope: ExplicitManagedImageGenerations"), "{text}");
    assert!(text.contains("block_image_cache_scope: TransientInspectionsClosed"), "{text}");
    assert!(text.contains("selected_block_image_total: BlockImageSpace { images: 1, capacity_bytes: 262144,"), "{text}");
    assert_eq!(text.matches("block_image_view: ").count(), 1);
    let before = root.accounting_as(&user).unwrap().block_image_io;
    let many = std::iter::repeat_n("/root/image", 17).collect::<Vec<_>>().join(" ");
    for command in ["fsstat blocks".to_owned(), std::format!("fsstat blocks {many}")] {
        let rejected = run(&root, &user, &mut context, &["-c".into(), command]).unwrap();
        assert_ne!(rejected.status, 0);
        assert!(rejected.stdout.is_empty());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("Usage: fsstat"));
    }
    assert_eq!(root.accounting_as(&user).unwrap().block_image_io, before);
}

#[test]
fn accounting_blocks_fsstat_later_invalid_image_does_not_publish_partial_report() {
    let (root, user) = fixture();
    root.mount_memory_as(&user, "/mnt/live", elara_os::filesystem::vfs::Limits { bytes: 65536, inodes: 32 }).unwrap();
    root.create_block_image_as(&user, "/mnt/live", "/root/image", 64, 2).unwrap();
    root.create_owned_file(&user, "/root/bad", &[0; 32768], elara_os::filesystem::VirtualMode::new(0o600).unwrap()).unwrap();
    let image = fs::read(root.root().join("root/image")).unwrap();
    let before = root.accounting_as(&user).unwrap().block_image_io;
    let mut context = Context::new(VirtualPath::root());
    let report = run(&root, &user, &mut context, &["-c".into(), "fsstat blocks /root/image /root/bad".into()]).unwrap();
    assert_ne!(report.status, 0);
    assert!(report.stdout.is_empty());
    assert!(!report.stderr.is_empty());
    let after = root.accounting_as(&user).unwrap().block_image_io;
    assert!(after.bytes_read > before.bytes_read);
    assert_eq!(after.bytes_written, before.bytes_written);
    assert_eq!(fs::read(root.root().join("root/image")).unwrap(), image);
}

#[test]
fn shell_and_scripts_move_copy_and_inspect_relative_quoted_paths() {
    let (root, _) = fixture();
    let text = transcript_in(&root,
        "cd /root\nsh -c 'printf abc > \"source file\"'\ncp \"source file\" copy\nmv copy moved\nstat moved\nfind .\ndu moved\nsh -c 'cp moved scriptcopy; mv scriptcopy scriptmoved; cat scriptmoved'\nexit\n");
    assert!(
        text.contains("path: /root/moved\nkind: File\nlength: 3\n"),
        "{text}"
    );
    assert!(text.contains("/root/moved\n"));
    assert!(text.contains("logical_file_bytes: 3\nfiles: 1\ndirectories: 0\n"));
    assert!(text.contains("physical_usage: UnavailableOnHostBackend"));
    assert_eq!(
        fs::read(root.root().join("root/source file")).unwrap(),
        b"abc"
    );
    assert_eq!(fs::read(root.root().join("root/moved")).unwrap(), b"abc");
    assert_eq!(
        fs::read(root.root().join("root/scriptmoved")).unwrap(),
        b"abc"
    );
    assert!(!root.root().join("root/copy").exists());
    assert!(!root.root().join("root/scriptcopy").exists());
}

#[test]
fn command_copy_is_independent_and_existing_targets_are_not_overwritten() {
    let (root, user) = fixture();
    root.create_owned_file(&user, "/root/source", b"original", elara_os::filesystem::VirtualMode::new(0o600).unwrap()).unwrap();
    fs::write(root.root().join("root/occupied"), b"keep").unwrap();
    let mut context = Context::new(VirtualPath::root());
    let report = run(&root, &user, &mut context, &["-c".into(),
        "cp /root/source /root/copy; printf changed > /root/source; cp /root/source /root/occupied || echo copy-refused; mv /root/source /root/occupied || echo move-refused".into()]).unwrap();
    assert_eq!(report.status, 0);
    assert_eq!(fs::read(root.root().join("root/copy")).unwrap(), b"original");
    assert_eq!(fs::read(root.root().join("root/occupied")).unwrap(), b"keep");
    assert!(String::from_utf8_lossy(&report.stdout).contains("copy-refused\nmove-refused\n"));
    assert!(root.root().join("root/source").exists());
}

#[test]
fn commands_keep_system_readonly_and_user_authorization_gates() {
    let (root, user) = fixture();
    fs::write(root.root().join("tmp/source"), b"source").unwrap();
    fs::write(root.root().join("root/secret"), b"secret").unwrap();
    users::add_user(&root, &user, "cmdguest", "password").unwrap();
    let text = transcript_in(&root,
        "cp /tmp/source /usr/new\nmv /tmp/source /usr/new\nsu cmdguest\ncp /root/secret /home/cmdguest/leak\nstat /root/secret\nfind /root\ndu /root\nexit\n");
    assert!(text.contains("System directory is read-only"));
    assert!(text.contains("Permission denied"));
    assert!(!root.root().join("usr/new").exists());
    assert!(!root.root().join("home/cmdguest/leak").exists());
    assert_eq!(
        fs::read(root.root().join("root/secret")).unwrap(),
        b"secret"
    );
    // Remove only the forbidden source: the same guest can publish this witness.
    transcript_in(&root, "su cmdguest\ncp /tmp/source /home/cmdguest/leak\nexit\n");
    assert_eq!(fs::read(root.root().join("home/cmdguest/leak")).unwrap(), b"source");
}

#[test]
fn checked_walk_authorizes_before_stat_or_directory_enumeration() {
    let (root, _) = fixture();
    let missing = root.walk_checked("/tmp/not-created", WalkOptions::default(), |path| {
        assert_eq!(path, "/tmp/not-created");
        Err(FsError::AccessDenied("guard rejected before stat".into()))
    });
    assert!(matches!(missing, Err(FsError::AccessDenied(_))));
    // Removing the check reaches the actual lookup and fails for another reason.
    assert!(matches!(
        root.walk("/tmp/not-created", WalkOptions::default()),
        Err(FsError::NotFound)
    ));
    fs::create_dir(root.root().join("tmp/tree")).unwrap();
    fs::write(root.root().join("tmp/tree/blocked"), b"private").unwrap();
    let result = root.usage_checked("/tmp/tree", WalkOptions::default(), |path| {
        if path.ends_with("/blocked") {
            Err(FsError::AccessDenied("blocked child".into()))
        } else {
            Ok(())
        }
    });
    assert!(matches!(result, Err(FsError::AccessDenied(_))));
    assert_eq!(
        root.usage("/tmp/tree", WalkOptions::default())
            .unwrap()
            .logical_file_bytes,
        7
    );
}

#[test]
fn failed_recursive_diagnostics_do_not_publish_a_partial_tree_or_usage() {
    let (root, user) = fixture();
    users::add_user(&root, &user, "treeguest", "password").unwrap();
    fs::write(root.root().join("root/hidden"), b"never-list-this").unwrap();
    let guest = users::load(&root)
        .unwrap()
        .into_iter()
        .find(|u| u.name == "treeguest")
        .unwrap();
    let mut context = Context::new(VirtualPath::root());
    for command in ["find /", "du /"] {
        let report = run(&root, &guest, &mut context, &["-c".into(), command.into()]).unwrap();
        assert_eq!(report.status, 1);
        assert!(report.stdout.is_empty());
        assert!(String::from_utf8_lossy(&report.stderr).contains("Permission denied"));
    }
}

#[test]
fn diagnostic_commands_do_not_create_remove_or_replace_data() {
    let (root, user) = fixture();
    fs::write(root.root().join("tmp/keep"), b"keep").unwrap();
    let mut context = Context::new(VirtualPath::root());
    let report = run(
        &root,
        &user,
        &mut context,
        &[
            "-c".into(),
            "stat /tmp/keep; find /tmp/keep; du /tmp/keep".into(),
        ],
    )
    .unwrap();
    assert_eq!(report.status, 0);
    assert_eq!(fs::read(root.root().join("tmp/keep")).unwrap(), b"keep");
    assert_eq!(root.list("/tmp").unwrap().len(), 1);
}

#[test]
fn new_system_commands_cannot_be_shadowed_by_functions() {
    let (root, user) = fixture();
    let mut context = Context::new(VirtualPath::root());
    for name in ["mv", "cp", "stat", "find", "du"] {
        let text = std::format!("{name}() {{ echo fake; }}; {name}");
        let report = run(&root, &user, &mut context, &["-c".into(), text]).unwrap();
        assert_ne!(report.status, 0);
        assert!(String::from_utf8_lossy(&report.stderr).contains("cannot shadow"));
    }
}

#[test]
fn new_command_arity_errors_do_not_change_data() {
    let (root, user) = fixture();
    fs::write(root.root().join("tmp/source"), b"unchanged").unwrap();
    let mut context = Context::new(VirtualPath::root());
    for command in [
        "cp /tmp/source",
        "mv /tmp/source",
        "stat",
        "find /tmp /root",
        "du /tmp /root",
    ] {
        let report = run(&root, &user, &mut context, &["-c".into(), command.into()]).unwrap();
        assert_eq!(report.status, 1);
        assert!(String::from_utf8_lossy(&report.stderr).contains("Usage:"));
    }
    assert_eq!(
        fs::read(root.root().join("tmp/source")).unwrap(),
        b"unchanged"
    );
}

#[test]
fn accounting_task_space_fsstat_reports_exact_fields_and_registered_selection() {
    use elara_os::filesystem::TaskLeaseSpaceAccounting;
    let (root, user) = fixture();
    let task = root.begin_task_as(&user).unwrap();
    let TaskLeaseSpaceAccounting::Registered(space) = root
        .accounting_with_task_leases_as(&user)
        .unwrap()
        .task_lease_space
    else {
        panic!("tasks not selected")
    };
    let mut context = Context::new(VirtualPath::root());
    for command in ["fsstat tasks", "fsstat registered 65536 4"] {
        let report = run(&root, &user, &mut context, &["-c".into(), command.into()]).unwrap();
        assert_eq!(report.status, 0, "{:?}", report.stderr);
        let text = String::from_utf8(report.stdout).unwrap();
        for (label, value) in [
            ("task_lease_space_scope", format!("{:?}", space.scope)),
            (
                "task_lease_registered_rows",
                space.registered_rows.to_string(),
            ),
            (
                "task_lease_validated_recoverable",
                format!("{:?}", space.validated_recoverable),
            ),
            (
                "task_lease_held_content_unvalidated",
                format!("{:?}", space.held_content_unvalidated),
            ),
            ("task_lease_missing", space.missing.to_string()),
            ("task_lease_unconfirmed", space.unconfirmed.to_string()),
            (
                "task_lease_observed_total",
                format!("{:?}", space.observed_total),
            ),
        ] {
            assert!(text.contains(&format!("{label}: {value}")), "{text}");
        }
        if command.contains("registered") {
            for prefix in [
                "log_space_scope:",
                "application_version_space_scope:",
                "transaction_control_space_scope:",
                "open_lease_control_space_scope:",
            ] {
                assert!(text.contains(prefix), "{text}");
            }
        }
    }
    let report = run(&root, &user, &mut context, &["-c".into(), "fsstat".into()]).unwrap();
    assert!(String::from_utf8(report.stdout)
        .unwrap()
        .contains("task_lease_space: NotSelected"));
    for command in [
        "fsstat tasks extra",
        "fsstat registered",
        "fsstat registered 64 1 extra",
        "fsstat registered nope 1",
        "fsstat registered 63 1",
    ] {
        let report = run(&root, &user, &mut context, &["-c".into(), command.into()]).unwrap();
        assert_ne!(report.status, 0);
        assert!(report.stdout.is_empty());
    }
    task.finish().unwrap();
}

#[test]
fn accounting_registered_space_invalid_optional_catalog_has_no_partial_stdout() {
    let (root, user) = fixture();
    root.create_owned_file(
        &user,
        "/root/registered-seed",
        b"seed",
        elara_os::filesystem::VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    let logger = elara_os::logging::Logger::open(&root).unwrap();
    let mut tasks = elara_os::tasks::TaskTable::new(16);
    let mut files = elara_os::script::fd::FdSession::new(user.uid).unwrap();
    let mut modules = elara_os::script::modules::SystemModules {
        root: &root,
        user: &user,
        tasks: &mut tasks,
        logger: &logger,
        files: &mut files,
    };
    let path = root.root().join("var/.elara-objects/open.catalog");
    fs::write(&path, b"invalid selected catalog").unwrap();
    let report = elara_os::script::run_with_modules(
        &root,
        &user,
        &mut Context::new(VirtualPath::root()),
        &["-c".into(), "fsstat registered 65536 4".into()],
        &mut modules,
    )
    .unwrap();
    assert_ne!(report.status, 0);
    assert!(report.stdout.is_empty());
    assert_eq!(fs::read(path).unwrap(), b"invalid selected catalog");
}
