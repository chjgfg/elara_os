//! Explicit fresh fixture; independent processes must not inherit family counters.
use elara_os::filesystem::DataRoot;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{assert, assert_eq, env, format, fs, panic, vec};

fn run_capture(config: &Path, script: &str) -> (Option<i32>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_elara-host"))
        .arg(config)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("\n{script}\nexit 0\n").as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    (
        output.status.code(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

fn run(config: &Path, script: &str) -> String {
    let (status, text, diagnostics) = run_capture(config, script);
    assert_eq!(status, Some(0), "{text}{diagnostics}");
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    text
}

fn run_rejected(config: &Path, script: &str) -> String {
    let (status, text, diagnostics) = run_capture(config, script);
    assert_eq!(status, Some(0), "{text}{diagnostics}");
    // Rejected commands publish their product diagnostic on stderr. Merge it
    // into this fixture's transcript so assertions can inspect both channels.
    format!("{text}{diagnostics}")
}
fn host_io(text: &str) -> &str {
    text.lines()
        .find_map(|line| line.find("host_payload_io: ").map(|start| &line[start..]))
        .unwrap()
}
fn transaction_control_lines(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| {
            line.starts_with("transaction_control_space_scope:")
                || line.starts_with("transaction_store_owner_space:")
                || line.starts_with("transaction_replace_owner_space:")
                || line.starts_with("transaction_held_namespace_lock_space:")
                || line.starts_with("transaction_control_space_total:")
        })
        .collect()
}
fn block_io(text: &str) -> &str {
    text.lines()
        .find_map(|line| line.find("block_image_io: ").map(|start| &line[start..]))
        .unwrap()
}
fn count(line: &str, field: &str) -> u64 {
    line.split_once(field)
        .unwrap()
        .1
        .split(',')
        .next()
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

fn root_grant_lines(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| {
            line.starts_with("root_grant_io_scope:") || line.starts_with("root_grant_io:")
        })
        .collect()
}

fn open_lease_control_lines(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| line.starts_with("open_lease_"))
        .collect()
}

#[test]
fn accounting_lease_space_cli_observes_another_process_live_lease_without_retirement() {
    use elara_os::filesystem::{FileMode, OpenLeaseControlSpaceAccounting, VirtualMode};
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!(
            "accounting-lease-space-cli-{}-{nonce}",
            std::process::id()
        ));
    assert!(!parent.exists());
    fs::create_dir_all(&parent).unwrap();
    let data = parent.join("data");
    let config = parent.join("fixture.env");
    let configuration = format!("ELARA_DATA_ROOT={}\n", data.display());
    fs::write(&config, &configuration).unwrap();
    fs::write(parent.join("sentinel"), b"outside-lease-space").unwrap();
    let fresh = run(&config, "fsstat leases\nfsstat leases");
    assert!(!fresh.contains("Error:"), "{fresh}");
    let root = DataRoot::open(&data).unwrap();
    let user = elara_os::users::Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    };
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
    assert_eq!(space.total.records, 2);
    let expected = [
        format!("open_lease_control_space_scope: {:?}", space.scope),
        format!("open_lease_catalog_space: {:?}", space.catalog),
        format!(
            "open_lease_container_owner_space: {:?}",
            space.container_owners
        ),
        format!("open_lease_rows: {:?}", space.rows),
        format!(
            "open_lease_missing_containers: {}",
            space.missing_containers
        ),
        format!(
            "open_lease_ownerless_containers: {}",
            space.ownerless_containers
        ),
        format!("open_lease_payload_space: {:?}", space.payload_space),
        format!("open_lease_control_space_total: {:?}", space.total),
    ];
    let catalog_path = data.join("var/.elara-objects/open.catalog");
    let catalog_bytes = fs::read(&catalog_path).unwrap();
    let second = run(&config, "fsstat leases\nfsstat leases");
    assert!(!second.contains("Error:"), "{second}");
    let expected_twice: Vec<&str> = expected
        .iter()
        .chain(expected.iter())
        .map(String::as_str)
        .collect();
    assert_eq!(open_lease_control_lines(&second), expected_twice);
    assert_eq!(fs::read(&catalog_path).unwrap(), catalog_bytes);
    assert_eq!(token.read_at(0, 16).unwrap(), b"live");
    let rejected = run_rejected(&config, "fsstat leases extra\nfsstat");
    assert!(rejected.contains("Usage: fsstat"), "{rejected}");
    assert_eq!(
        open_lease_control_lines(&rejected),
        vec!["open_lease_control_space: NotSelected"]
    );
    drop(token);
    let third = run(&config, "fsstat leases");
    assert!(!third.contains("Error:"), "{third}");
    assert!(
        third.contains("open_lease_rows: OpenLeaseRowCounts { pending: 0, held: 0, retiring: 0 }"),
        "{third}"
    );
    assert!(
        third.contains(
            "open_lease_container_owner_space: ProtocolSpace { records: 0, logical_bytes: 0 }"
        ),
        "{third}"
    );
    assert_eq!(fs::read_to_string(config).unwrap(), configuration);
    assert_eq!(
        fs::read(parent.join("sentinel")).unwrap(),
        b"outside-lease-space"
    );
}

#[test]
fn accounting_root_grant_cli_distinguishes_fresh_owned_and_direct_open() {
    use elara_os::filesystem::{PayloadIo, RootGrantIoScope};
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!(
            "accounting-root-grant-cli-{}-{nonce}",
            std::process::id()
        ));
    assert!(!parent.exists());
    fs::create_dir_all(&parent).unwrap();
    let data = parent.join("data");
    let config = parent.join("fixture.env");
    let configuration = format!("ELARA_DATA_ROOT={}\n", data.display());
    fs::write(&config, &configuration).unwrap();
    fs::write(parent.join("sentinel"), b"outside-root-grant").unwrap();
    let first = run(&config, "fsstat\nfsstat");
    assert!(!first.contains("Error:"), "{first}");
    let root = DataRoot::open(&data).unwrap();
    let admin = elara_os::users::Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    };
    let direct = root.accounting_as(&admin).unwrap().root_grant_io;
    let marker = data.join(".elara-root");
    let marker_bytes = fs::read(&marker).unwrap();
    assert_eq!(
        direct.scope,
        RootGrantIoScope::DirectOpenRootMarkerValidation
    );
    assert_eq!(
        direct.io,
        PayloadIo {
            read_calls: 2,
            bytes_read: marker_bytes.len() as u64,
            ..Default::default()
        }
    );
    let fresh = PayloadIo {
        write_calls: 1,
        bytes_written: marker_bytes.len() as u64,
        ..direct.io
    };
    let scope = format!(
        "root_grant_io_scope: {:?}",
        RootGrantIoScope::PreparedRootMarkerTransfersAndValidation
    );
    let fresh_line = format!("root_grant_io: {fresh:?}");
    assert_eq!(
        root_grant_lines(&first),
        vec![&scope, &fresh_line, &scope, &fresh_line]
    );
    let second = run(&config, "fsstat\nfsstat transactions");
    assert!(!second.contains("Error:"), "{second}");
    let owned = PayloadIo {
        read_calls: 4,
        bytes_read: 2 * marker_bytes.len() as u64,
        ..Default::default()
    };
    let owned_line = format!("root_grant_io: {owned:?}");
    assert_eq!(
        root_grant_lines(&second),
        vec![&scope, &owned_line, &scope, &owned_line]
    );
    drop(root);
    fs::write(&marker, b"bad-root-grant").unwrap();
    let rejected = Command::new(env!("CARGO_BIN_EXE_elara-host"))
        .arg(&config)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(rejected.status.code(), Some(2));
    assert!(String::from_utf8(rejected.stderr)
        .unwrap()
        .contains("Startup refused:"));
    assert!(root_grant_lines(&String::from_utf8(rejected.stdout).unwrap()).is_empty());
    assert_eq!(fs::read(marker).unwrap(), b"bad-root-grant");
    assert_eq!(fs::read_to_string(config).unwrap(), configuration);
    assert_eq!(
        fs::read(parent.join("sentinel")).unwrap(),
        b"outside-root-grant"
    );
}

#[test]
fn accounting_transaction_space_cli_matches_fixed_controls_after_restart() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!(
            "accounting-transaction-space-cli-{}-{nonce}",
            std::process::id()
        ));
    assert!(!parent.exists());
    fs::create_dir_all(&parent).unwrap();
    let data = parent.join("data");
    let config = parent.join("fixture.env");
    let configuration = format!("ELARA_DATA_ROOT={}\n", data.display());
    fs::write(&config, &configuration).unwrap();
    fs::write(parent.join("sentinel"), b"outside-transaction-space").unwrap();
    let first = run(&config, "fsstat transactions");
    assert!(!first.contains("Error:"), "{first}");
    let root = DataRoot::open(&data).unwrap();
    let admin = elara_os::users::Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    };
    let elara_os::filesystem::TransactionControlSpaceAccounting::Current(space) = root
        .accounting_with_transaction_controls_as(&admin)
        .unwrap()
        .transaction_control_space
    else {
        std::panic!("expected transaction control space")
    };
    assert_eq!(space.held_namespace_lock.records, 1);
    assert_eq!(space.held_namespace_lock.logical_bytes, 0);
    drop(root);
    let second = run(&config, "fsstat transactions");
    assert!(!second.contains("Error:"), "{second}");
    let expected = vec![
        format!("transaction_control_space_scope: {:?}", space.scope),
        format!("transaction_store_owner_space: {:?}", space.store_owner),
        format!("transaction_replace_owner_space: {:?}", space.replace_owner),
        format!(
            "transaction_held_namespace_lock_space: {:?}",
            space.held_namespace_lock
        ),
        format!("transaction_control_space_total: {:?}", space.total),
    ];
    assert_eq!(transaction_control_lines(&first), expected);
    assert_eq!(transaction_control_lines(&second), expected);
    let rejected = run_rejected(&config, "fsstat transactions extra");
    assert!(rejected.contains("Usage: fsstat"), "{rejected}");
    assert!(transaction_control_lines(&rejected).is_empty());
    assert!(!rejected.contains("host_payload_space_scope:"));
    assert_eq!(fs::read_to_string(&config).unwrap(), configuration);
    assert_eq!(
        fs::read(parent.join("sentinel")).unwrap(),
        b"outside-transaction-space"
    );
}

#[test]
fn accounting_version_space_cli_persists_across_processes_and_rejects_corruption() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!(
            "accounting-version-space-cli-{}-{nonce}",
            std::process::id()
        ));
    assert!(!parent.exists());
    fs::create_dir_all(&parent).unwrap();
    let data = parent.join("data");
    let config = parent.join("fixture.env");
    let configuration = format!("ELARA_DATA_ROOT={}\n", data.display());
    fs::write(&config, &configuration).unwrap();
    fs::write(parent.join("sentinel"), b"outside-version-space").unwrap();
    elara_os::initialization::prepare(&data).unwrap();
    let root = DataRoot::open(&data).unwrap();
    elara_os::users::ensure_passwd(&root).unwrap();
    let admin = elara_os::users::Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    };
    root.create_directory_as(&admin, "/root/source", Default::default())
        .unwrap();
    root.create_owned_file(
        &admin,
        "/root/source/value",
        b"first",
        elara_os::filesystem::VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    root.install_application_as(
        &admin,
        "/root/source",
        "/opt/version-space",
        elara_os::filesystem::ResourceLimits {
            bytes: 8192,
            objects: 32,
        },
    )
    .unwrap();
    root.append_owned_file(&admin, "/root/source/value", b"-second")
        .unwrap();
    root.upgrade_catalog_as(&admin).unwrap();
    root.update_application_as(&admin, "/root/source", "/opt/version-space")
        .unwrap();
    let elara_os::filesystem::ApplicationVersionSpaceAccounting::Registered(space) = root
        .accounting_with_application_versions_as(&admin)
        .unwrap()
        .application_version_space
    else {
        std::panic!("expected registered version space")
    };
    assert_eq!(space.applications.len(), 1);
    assert_eq!(
        space.applications[0].archive_payloads,
        elara_os::filesystem::ProtocolSpace {
            records: 2,
            logical_bytes: 17
        }
    );
    drop(root);
    for _ in 0..2 {
        let text = run(&config, "fsstat versions");
        assert!(!text.contains("Error:"), "{text}");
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
        assert!(
            text.contains(&format!(
                "application_version_record_view: {:?}",
                space.applications[0]
            )),
            "{text}"
        );
    }
    let payload = data.join("var/.elara-objects").join(format!(
        "app-{}-v1/payload-1",
        space.applications[0].resource.value()
    ));
    assert!(payload.is_file());
    fs::write(&payload, b"corrupt-version-payload").unwrap();
    let rejected = run_rejected(&config, "fsstat versions");
    assert!(rejected.contains("Error:"), "{rejected}");
    assert!(
        !rejected.contains("application_version_space_scope:"),
        "{rejected}"
    );
    assert!(
        !rejected.contains("host_payload_space_scope:"),
        "{rejected}"
    );
    assert_eq!(fs::read(&payload).unwrap(), b"corrupt-version-payload");
    assert_eq!(fs::read_to_string(config).unwrap(), configuration);
    assert_eq!(
        fs::read(parent.join("sentinel")).unwrap(),
        b"outside-version-space"
    );
}

#[test]
fn accounting_log_space_cli_validates_records_in_three_processes() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!(
            "accounting-log-space-cli-{}-{nonce}",
            std::process::id()
        ));
    assert!(!parent.exists());
    fs::create_dir_all(&parent).unwrap();
    let data = parent.join("data");
    let config = parent.join("fixture.env");
    let configuration = format!("ELARA_DATA_ROOT={}\n", data.display());
    fs::write(&config, &configuration).unwrap();
    fs::write(parent.join("sentinel"), b"outside-log-space").unwrap();
    elara_os::initialization::prepare(&data).unwrap();
    let root = DataRoot::open(&data).unwrap();
    elara_os::users::ensure_passwd(&root).unwrap();
    let policy = elara_os::filesystem::LogPolicy::default();
    root.initialize_log(policy).unwrap();
    root.append_log(policy, b"pre-existing persistent body\n")
        .unwrap();
    drop(root);
    let command = format!(
        "fsstat log {} {}",
        policy.segment_bytes(),
        policy.archives()
    );
    for _ in 0..2 {
        let text = run(&config, &command);
        assert!(!text.contains("Error:"), "{text}");
        assert!(
            text.contains("log_space_scope: CurrentManifestLogRecords"),
            "{text}"
        );
        let line = |label: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(label))
                .unwrap()
        };
        let mut records = 0;
        let mut bytes = 0;
        for label in [
            "log_payload_space: ",
            "log_journal_space: ",
            "log_control_space: ",
            "log_generation_marker_space: ",
        ] {
            let value = line(label).trim_end_matches('}').trim();
            records += count(value, "records: ");
            bytes += count(value, "logical_bytes: ");
        }
        assert_eq!(records, 5);
        assert!(bytes > 0);
        assert_eq!(
            line("log_space_total: "),
            format!("ProtocolSpace {{ records: {records}, logical_bytes: {bytes} }}")
        );
        assert_eq!(line("log_active_generation: "), "1");
        assert_eq!(line("log_manifest_pending: "), "false");
        assert_eq!(line("log_maintenance_pending: "), "false");
        assert!(line("log_committed_body_bytes: ").parse::<u64>().unwrap() > 0);
    }
    let rejected = run_rejected(&config, "fsstat log 64 1");
    assert!(rejected.contains("Error:"), "{rejected}");
    assert!(!rejected.contains("log_space_scope:"), "{rejected}");
    assert!(
        !rejected.contains("host_payload_space_scope:"),
        "{rejected}"
    );
    assert_eq!(fs::read_to_string(config).unwrap(), configuration);
    assert_eq!(
        fs::read(parent.join("sentinel")).unwrap(),
        b"outside-log-space"
    );
}

#[test]
fn accounting_namespace_cli_reports_legacy_and_joint_records_across_processes() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!(
            "accounting-namespace-cli-{}-{nonce}",
            std::process::id()
        ));
    assert!(!parent.exists());
    fs::create_dir_all(&parent).unwrap();
    let data = parent.join("data");
    let config = parent.join("fixture.env");
    let configuration = format!("ELARA_DATA_ROOT={}\n", data.display());
    fs::write(&config, &configuration).unwrap();
    fs::write(parent.join("sentinel"), b"outside-namespace").unwrap();
    elara_os::initialization::prepare(&data).unwrap();
    let root = DataRoot::open(&data).unwrap();
    elara_os::users::ensure_passwd(&root).unwrap();
    let admin = elara_os::users::Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    };
    root.create_owned_file(
        &admin,
        "/root/a",
        b"payload",
        elara_os::filesystem::VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    root.hardlink_as(&admin, "/root/a", "/root/z").unwrap();
    root.create_directory_as(&admin, "/tmp/managed", Default::default())
        .unwrap();
    let check = |text: &str| {
        assert!(!text.contains("Error:"), "{text}");
        assert!(
            text.contains("namespace_control_space_scope: CurrentNamespaceControlRecords"),
            "{text}"
        );
        let space = root.accounting_as(&admin).unwrap().namespace_control_space;
        assert_eq!(space.file_markers.records, 1);
        assert_eq!(space.directory_markers.records, 1);
        for (label, value) in [
            ("namespace_catalog_space", space.catalogs),
            ("namespace_file_marker_space", space.file_markers),
            ("namespace_directory_marker_space", space.directory_markers),
            ("namespace_control_total", space.total),
        ] {
            assert!(text.contains(&format!("{label}: {value:?}")), "{text}");
        }
    };
    check(&run(&config, "fsstat"));
    assert_eq!(
        root.accounting_as(&admin)
            .unwrap()
            .namespace_control_space
            .catalogs
            .records,
        3
    );
    root.upgrade_catalog_as(&admin).unwrap();
    check(&run(&config, "fsstat"));
    check(&run(&config, "fsstat"));
    assert_eq!(
        root.accounting_as(&admin)
            .unwrap()
            .namespace_control_space
            .catalogs
            .records,
        2
    );
    assert_eq!(fs::read_to_string(config).unwrap(), configuration);
    assert_eq!(
        fs::read(parent.join("sentinel")).unwrap(),
        b"outside-namespace"
    );
}

#[test]
fn accounting_lease_cli_reports_transfers_and_restart_resets_family() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!(
            "accounting-lease-cli-{}-{nonce}",
            std::process::id()
        ));
    assert!(!parent.exists());
    fs::create_dir_all(&parent).unwrap();
    let data = parent.join("data");
    let config = parent.join("fixture.env");
    let configuration = format!("ELARA_DATA_ROOT={}\n", data.display());
    fs::write(&config, &configuration).unwrap();
    fs::write(parent.join("sentinel"), b"outside-leases").unwrap();
    elara_os::initialization::prepare(&data).unwrap();
    let root = DataRoot::open(&data).unwrap();
    elara_os::users::ensure_passwd(&root).unwrap();
    let admin = elara_os::users::Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    };
    root.create_owned_file(
        &admin,
        "/root/value",
        b"value",
        elara_os::filesystem::VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    // Publish a genuine open catalog and release its token before the CLI starts.
    drop(
        root.open_file_as(&admin, "/root/value", elara_os::filesystem::FileMode::READ)
            .unwrap(),
    );
    drop(root);
    let mut script = String::from("fsstat\n");
    for _ in 0..16 {
        script.push_str("cat /root/value\n");
    }
    script.push_str("fsstat");
    let first = run(&config, &script);
    let restarted = run(&config, "fsstat");
    let baseline = run(&config, "fsstat");
    let views = |output: &str| -> Vec<String> {
        output
            .lines()
            .filter_map(|line| line.strip_prefix("lease_io: ").map(str::to_owned))
            .collect()
    };
    for output in [&first, &restarted, &baseline] {
        assert!(!output.contains("Error:"), "{output}");
        assert!(
            output.contains("lease_io_scope: ProcessFamilyLeaseProtocolSinceOpen"),
            "{output}"
        );
    }
    let samples = views(&first);
    let restarted = views(&restarted);
    let baseline = views(&baseline);
    assert_eq!(samples.len(), 2);
    assert_eq!(restarted.len(), 1);
    assert_eq!(baseline.len(), 1);
    let before = count(&samples[0], "bytes_read: ");
    let after = count(&samples[1], "bytes_read: ");
    assert!(after > before, "{samples:?}");
    assert!(
        count(&restarted[0], "bytes_read: ") < after,
        "{restarted:?} {samples:?}"
    );
    assert_eq!(restarted, baseline);
    assert_eq!(fs::read_to_string(config).unwrap(), configuration);
    assert_eq!(
        fs::read(parent.join("sentinel")).unwrap(),
        b"outside-leases"
    );
    assert_eq!(fs::read(data.join("root/value")).unwrap(), b"value");
}

#[test]
fn accounting_version_cli_queries_archives_and_restart_resets_family() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!(
            "accounting-version-cli-{}-{nonce}",
            std::process::id()
        ));
    assert!(!parent.exists());
    fs::create_dir_all(&parent).unwrap();
    let data = parent.join("data");
    let config = parent.join("fixture.env");
    let configuration = format!("ELARA_DATA_ROOT={}\n", data.display());
    fs::write(&config, &configuration).unwrap();
    fs::write(parent.join("sentinel"), b"outside-versions").unwrap();
    elara_os::initialization::prepare(&data).unwrap();
    let root = DataRoot::open(&data).unwrap();
    elara_os::users::ensure_passwd(&root).unwrap();
    let admin = elara_os::users::Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    };
    root.upgrade_catalog_as(&admin).unwrap();
    for (name, bytes) in [("old", b"before".as_slice()), ("new", b"after".as_slice())] {
        let source = format!("/root/{name}");
        root.create_directory_as(&admin, &source, Default::default())
            .unwrap();
        root.create_owned_file(
            &admin,
            &format!("{source}/value"),
            bytes,
            elara_os::filesystem::VirtualMode::new(0o600).unwrap(),
        )
        .unwrap();
    }
    root.install_application_as(
        &admin,
        "/root/old",
        "/opt/version-cli",
        elara_os::filesystem::ResourceLimits {
            bytes: 4096,
            objects: 16,
        },
    )
    .unwrap();
    root.update_application_as(&admin, "/root/new", "/opt/version-cli")
        .unwrap();
    let id = root
        .resource_info_as(&admin, "/opt/version-cli")
        .unwrap()
        .0
        .id
        .value();
    let ledger = data.join(format!("var/.elara-objects/app-{id}.ledger"));
    let ledger_bytes = fs::read(&ledger).unwrap();
    let mut saved = vec![(ledger, ledger_bytes.clone())];
    for version in [1, 2] {
        for name in ["archive.owner", "manifest", "payload-1"] {
            let path = data.join(format!("var/.elara-objects/app-{id}-v{version}/{name}"));
            let bytes = fs::read(&path).unwrap();
            saved.push((path, bytes));
        }
    }
    drop(root);
    let first = run(&config, "app version /opt/version-cli\nfsstat\nfsstat");
    let restarted = run(&config, "app version /opt/version-cli\nfsstat");
    let baseline = run(&config, "fsstat");
    let views = |output: &str| -> Vec<String> {
        output
            .lines()
            .filter_map(|line| {
                line.strip_prefix("application_version_io: ")
                    .map(str::to_owned)
            })
            .collect()
    };
    for output in [&first, &restarted, &baseline] {
        assert!(!output.contains("Error:"), "{output}");
        assert!(
            output
                .contains("application_version_io_scope: ProcessFamilyApplicationVersionSinceOpen"),
            "{output}"
        );
        assert_eq!(count(host_io(output), "bytes_written: "), 0, "{output}");
    }
    let first_views = views(&first);
    let restart_views = views(&restarted);
    let base_views = views(&baseline);
    assert_eq!(first_views.len(), 2, "{first}");
    assert_eq!(restart_views.len(), 1, "{restarted}");
    assert_eq!(base_views.len(), 1, "{baseline}");
    assert_eq!(first_views[0], restart_views[0], "{first}\n{restarted}");
    assert_eq!(
        count(&restart_views[0], "bytes_read: ") - count(&base_views[0], "bytes_read: "),
        ledger_bytes.len() as u64
    );
    assert!(
        count(&base_views[0], "bytes_read: ") > ledger_bytes.len() as u64,
        "{baseline}"
    );
    assert!(
        count(&first_views[1], "bytes_read: ") > count(&first_views[0], "bytes_read: "),
        "{first}"
    );
    for output in [
        &first_views[0],
        &first_views[1],
        &restart_views[0],
        &base_views[0],
    ] {
        assert_eq!(count(output, "bytes_written: "), 0);
        assert_eq!(count(output, "read_errors: "), 0);
    }
    for (path, bytes) in saved {
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
    assert_eq!(
        fs::read(data.join("opt/version-cli/value")).unwrap(),
        b"after"
    );
    assert_eq!(fs::read(&config).unwrap(), configuration.as_bytes());
    assert_eq!(
        fs::read(parent.join("sentinel")).unwrap(),
        b"outside-versions"
    );
}

#[test]
fn accounting_marker_cli_reads_managed_directory_and_file_and_restart_resets() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!(
            "accounting-marker-cli-{}-{nonce}",
            std::process::id()
        ));
    assert!(!parent.exists());
    fs::create_dir_all(&parent).unwrap();
    let data = parent.join("data");
    let config = parent.join("fixture.env");
    let configuration = format!("ELARA_DATA_ROOT={}\n", data.display());
    fs::write(&config, &configuration).unwrap();
    fs::write(parent.join("sentinel"), b"outside-markers").unwrap();
    elara_os::initialization::prepare(&data).unwrap();
    let root = DataRoot::open(&data).unwrap();
    elara_os::users::ensure_passwd(&root).unwrap();
    let admin = elara_os::users::Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    };
    root.upgrade_catalog_as(&admin).unwrap();
    root.create_directory_as(&admin, "/tmp/markers", Default::default())
        .unwrap();
    root.create_owned_file(
        &admin,
        "/tmp/markers/value",
        b"payload",
        elara_os::filesystem::VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    drop(root);
    let first = run(&config, "cat /tmp/markers/value\nfsstat\nfsstat");
    let restarted = run(&config, "cat /tmp/markers/value\nfsstat");
    let baseline = run(&config, "fsstat");
    for output in [&first, &restarted, &baseline] {
        assert!(!output.contains("Error:"), "{output}");
        assert!(
            output.contains("catalog_io_scope: ProcessFamilyNamespaceCatalogSinceOpen"),
            "{output}"
        );
        assert_eq!(count(host_io(output), "bytes_written: "), 0, "{output}");
        assert_eq!(count(block_io(output), "bytes_written: "), 0, "{output}");
    }
    let views: Vec<_> = first
        .lines()
        .filter_map(|line| line.strip_prefix("catalog_io: "))
        .collect();
    let restart = restarted
        .lines()
        .find_map(|line| line.strip_prefix("catalog_io: "))
        .unwrap();
    let base = baseline
        .lines()
        .find_map(|line| line.strip_prefix("catalog_io: "))
        .unwrap();
    assert_eq!(views.len(), 2, "{first}");
    assert_eq!(views[0], restart, "{first}\n{restarted}");
    assert!(
        count(views[1], "bytes_read: ") > count(views[0], "bytes_read: "),
        "{first}"
    );
    assert!(
        count(restart, "bytes_read: ") > count(base, "bytes_read: "),
        "{restarted}\n{baseline}"
    );
    assert_eq!(
        count(host_io(&restarted), "bytes_read: ") - count(host_io(&baseline), "bytes_read: "),
        7
    );
    assert_eq!(
        fs::read(data.join("tmp/markers/value")).unwrap(),
        b"payload"
    );
    assert_eq!(fs::read(&config).unwrap(), configuration.as_bytes());
    assert_eq!(
        fs::read(parent.join("sentinel")).unwrap(),
        b"outside-markers"
    );
}

#[test]
fn accounting_intent_cli_startup_recovery_counts_bytes_and_restart_resets() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!(
            "accounting-intent-cli-{}-{nonce}",
            std::process::id()
        ));
    assert!(!parent.exists());
    fs::create_dir_all(&parent).unwrap();
    let data = parent.join("data");
    let config = parent.join("fixture.env");
    let configuration = format!("ELARA_DATA_ROOT={}\n", data.display());
    fs::write(&config, &configuration).unwrap();
    fs::write(parent.join("sentinel"), b"outside-intents").unwrap();
    elara_os::initialization::prepare(&data).unwrap();
    let root = DataRoot::open(&data).unwrap();
    elara_os::users::ensure_passwd(&root).unwrap();
    let admin = elara_os::users::Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    };
    root.upgrade_catalog_as(&admin).unwrap();
    drop(root);
    let warm = run(&config, "fsstat");
    assert!(!warm.contains("Error:"), "{warm}");
    // Canonical golden record: the resource was reserved, never registered.
    let bytes = br#"{"magic":"ELARA_APPLICATION_INSTALL_V1","resource":1,"target":"/opt/never-installed","limits":{"bytes":1024,"objects":8}}"#;
    let pending = data.join("var/.elara-objects/install.pending");
    fs::write(&pending, bytes).unwrap();
    let first = run(&config, "fsstat");
    assert!(!first.contains("Error:"), "{first}");
    assert!(!pending.exists());
    assert!(!data.join("opt/never-installed").exists());
    let second = run(&config, "fsstat");
    assert!(!second.contains("Error:"), "{second}");
    let view = |output: &str| -> u64 {
        let line = output
            .lines()
            .find_map(|line| line.strip_prefix("transaction_io: "))
            .unwrap();
        count(line, "bytes_read: ")
    };
    assert_eq!(
        view(&first) - view(&second),
        bytes.len() as u64,
        "{first}\n{second}"
    );
    for output in [&first, &second] {
        assert!(
            output.contains("transaction_io_scope: ProcessFamilySharedTransactionSinceOpen"),
            "{output}"
        );
        assert_eq!(count(host_io(output), "bytes_written: "), 0, "{output}");
        assert_eq!(count(block_io(output), "bytes_written: "), 0, "{output}");
    }
    assert_eq!(fs::read(&config).unwrap(), configuration.as_bytes());
    assert_eq!(
        fs::read(parent.join("sentinel")).unwrap(),
        b"outside-intents"
    );
}

#[test]
fn accounting_catalog_cli_counts_report_reads_and_resets_on_restart() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!(
            "accounting-catalog-cli-{}-{nonce}",
            std::process::id()
        ));
    assert!(!parent.exists());
    fs::create_dir_all(&parent).unwrap();
    let data = parent.join("data");
    let config = parent.join("fixture.env");
    let configuration = format!("ELARA_DATA_ROOT={}\n", data.display());
    fs::write(&config, &configuration).unwrap();
    fs::write(parent.join("sentinel"), b"outside-catalogs").unwrap();
    elara_os::initialization::prepare(&data).unwrap();
    let root = DataRoot::open(&data).unwrap();
    elara_os::users::ensure_passwd(&root).unwrap();
    let admin = elara_os::users::Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    };
    root.upgrade_catalog_as(&admin).unwrap();
    drop(root);
    let first = run(&config, "fsstat\nfsstat");
    assert!(!first.contains("Error:"), "{first}");
    assert!(
        first.contains("catalog_io_scope: ProcessFamilyNamespaceCatalogSinceOpen"),
        "{first}"
    );
    let views: Vec<_> = first
        .lines()
        .filter_map(|line| line.strip_prefix("catalog_io: "))
        .collect();
    assert_eq!(views.len(), 2, "{first}");
    assert!(count(views[0], "bytes_read: ") > 0, "{first}");
    assert!(
        count(views[1], "bytes_read: ") > count(views[0], "bytes_read: "),
        "{first}"
    );
    assert_eq!(count(views[0], "bytes_written: "), 0, "{first}");
    assert_eq!(count(views[1], "bytes_written: "), 0, "{first}");
    let second = run(&config, "fsstat");
    assert!(!second.contains("Error:"), "{second}");
    let restarted = second
        .lines()
        .find_map(|line| line.strip_prefix("catalog_io: "))
        .unwrap();
    assert_eq!(restarted, views[0], "{second}");
    for output in [&first, &second] {
        assert_eq!(count(host_io(output), "bytes_written: "), 0, "{output}");
        assert_eq!(count(block_io(output), "bytes_written: "), 0, "{output}");
    }
    assert_eq!(fs::read(&config).unwrap(), configuration.as_bytes());
    assert_eq!(
        fs::read(parent.join("sentinel")).unwrap(),
        b"outside-catalogs"
    );
}

#[test]
fn accounting_cli_real_fd_process_restart_and_scopes_are_explicit() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!("accounting-cli-{}-{nonce}", std::process::id()));
    assert!(!parent.exists());
    fs::create_dir_all(&parent).unwrap();
    let data = parent.join("data");
    let config = parent.join("fixture.env");
    fs::write(&config, format!("ELARA_DATA_ROOT={}\n", data.display())).unwrap();
    let configuration = fs::read(&config).unwrap();
    fs::write(parent.join("sentinel"), b"outside").unwrap();
    elara_os::initialization::prepare(&data).unwrap();
    let root = DataRoot::open(&data).unwrap();
    elara_os::users::ensure_passwd(&root).unwrap();
    drop(root);
    let first = run(&config, "printf abc > /root/value\nfd open /root/value rw\nfd writeat 0:1 1 XY\nfd readat 0:1 0 16\nfd closeall\nfsstat");
    assert!(!first.contains("Error:"), "{first}");
    assert!(host_io(&first).contains("bytes_written: 5,"), "{first}");
    assert!(first.contains("ProcessFamilyPayloadSinceOpen"), "{first}");
    assert!(
        first.contains("host_physical_usage: NativeAllocated"),
        "{first}"
    );
    assert!(first.contains("block_stores: NotAggregated"), "{first}");
    assert!(
        first.contains("host_catalog_payload: PayloadSpace { generations: 1, logical_bytes: 3 }"),
        "{first}"
    );
    assert!(
        first.contains("CurrentCatalogAndFamilyRetainedGenerations"),
        "{first}"
    );
    assert!(
        first.contains("mount_scope: CurrentMountsSampled"),
        "{first}"
    );
    let second = run(&config, "fsstat");
    assert!(!second.contains("Error:"), "{second}");
    assert!(host_io(&second).contains("bytes_written: 0,"), "{second}");
    assert_eq!(fs::read(data.join("root/value")).unwrap(), b"aXY");
    let third = run(&config, "vfs mount /mnt/block 65536 32\nprintf payload > /mnt/block/file\nvfs disk-create /mnt/block /root/block-image 64 2\nfsstat");
    assert!(!third.contains("Error:"), "{third}");
    assert!(count(block_io(&third), "bytes_written: ") > 0, "{third}");
    assert_eq!(count(host_io(&third), "bytes_written: "), 0, "{third}");
    let fourth = run(&config, "vfs disk-stat /root/block-image 2\nfsstat");
    assert!(!fourth.contains("Error:"), "{fourth}");
    assert!(count(block_io(&fourth), "bytes_read: ") > 0, "{fourth}");
    assert_eq!(count(block_io(&fourth), "bytes_written: "), 0, "{fourth}");
    let fifth = run(&config, "printf old > /root/held\nfd open /root/held rw\nfd dup 0:1\nrm /root/held\nfd readat 0:1 0 3\nfsstat\nfd close 0:1\nfsstat\nfd close 1:1\nfsstat\nfsstat");
    assert!(!fifth.contains("Error:"), "{fifth}");
    let retained: Vec<_> = fifth
        .lines()
        .filter_map(|line| {
            line.split_once("host_family_retained_payload: ")
                .map(|(_, value)| value)
        })
        .collect();
    assert_eq!(
        retained,
        [
            "PayloadSpace { generations: 1, logical_bytes: 3 }",
            "PayloadSpace { generations: 1, logical_bytes: 3 }",
            "PayloadSpace { generations: 0, logical_bytes: 0 }",
            "PayloadSpace { generations: 0, logical_bytes: 0 }",
        ],
        "{fifth}"
    );
    assert_eq!(fs::read(data.join("root/value")).unwrap(), b"aXY");
    assert!(!data.join("root/held").exists());
    assert_eq!(fs::read(&config).unwrap(), configuration);
    assert_eq!(fs::read(parent.join("sentinel")).unwrap(), b"outside");
}

#[test]
fn accounting_blocks_cli_explicit_set_restart_recovery_and_no_partial_report() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!(
            "accounting-blocks-cli-{}-{nonce}",
            std::process::id()
        ));
    assert!(!parent.exists());
    fs::create_dir_all(&parent).unwrap();
    let data = parent.join("data");
    let config = parent.join("fixture.env");
    let configuration = format!("ELARA_DATA_ROOT={}\n", data.display());
    fs::write(&config, &configuration).unwrap();
    fs::write(parent.join("sentinel"), b"outside-blocks").unwrap();
    elara_os::initialization::prepare(&data).unwrap();
    let root = DataRoot::open(&data).unwrap();
    elara_os::users::ensure_passwd(&root).unwrap();
    drop(root);
    let first = run(&config, "vfs mount /mnt/live 65536 32\nprintf payload > /mnt/live/file\nvfs disk-create /mnt/live /root/image 64 2\ncd /root\nfsstat blocks image image");
    assert!(!first.contains("Error:"), "{first}");
    assert!(
        first.contains(
            "selected_block_image_total: BlockImageSpace { images: 1, capacity_bytes: 262144,"
        ),
        "{first}"
    );
    assert!(
        first.contains("block_image_cache_scope: TransientInspectionsClosed"),
        "{first}"
    );
    assert_eq!(first.matches("block_image_view: ").count(), 1);
    assert!(count(block_io(&first), "bytes_read: ") > 0, "{first}");
    assert!(count(block_io(&first), "bytes_written: ") > 0, "{first}");
    let second = run(&config, "fsstat blocks /root/image");
    assert!(!second.contains("Error:"), "{second}");
    assert!(second.contains("capacity_bytes: 262144,"), "{second}");
    assert!(count(block_io(&second), "bytes_read: ") > 0, "{second}");
    assert_eq!(count(block_io(&second), "bytes_written: "), 0, "{second}");
    let mut damaged = fs::read(data.join("root/image")).unwrap();
    damaged[4096] = b'!';
    fs::write(data.join("root/image"), &damaged).unwrap();
    let third = run(&config, "fsstat blocks /root/image");
    assert!(!third.contains("Error:"), "{third}");
    assert!(
        third.contains("RecoveredReadOnly { selected_generation: 1 }"),
        "{third}"
    );
    assert!(
        third.contains("writable_free_bytes: 0, read_only_unclassified_bytes: 253952"),
        "{third}"
    );
    assert_eq!(count(block_io(&third), "bytes_written: "), 0, "{third}");
    let fourth = run_rejected(
        &config,
        "printf bad > /root/bad\nfsstat blocks /root/image /root/bad",
    );
    assert!(fourth.contains("Error:"), "{fourth}");
    assert!(!fourth.contains("selected_block_image_total:"), "{fourth}");
    assert!(!fourth.contains("host_payload_space_scope:"), "{fourth}");
    assert_eq!(fs::read(data.join("root/image")).unwrap(), damaged);
    assert_eq!(fs::read(data.join("root/bad")).unwrap(), b"bad");
    assert_eq!(fs::read(&config).unwrap(), configuration.as_bytes());
    assert_eq!(
        fs::read(parent.join("sentinel")).unwrap(),
        b"outside-blocks"
    );
}

#[test]
fn accounting_logs_cli_shows_log_transfers_and_resets_on_process_restart() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!(
            "accounting-logs-cli-{}-{nonce}",
            std::process::id()
        ));
    assert!(!parent.exists());
    fs::create_dir_all(&parent).unwrap();
    let data = parent.join("data");
    let config = parent.join("fixture.env");
    let configuration = format!("ELARA_DATA_ROOT={}\n", data.display());
    fs::write(&config, &configuration).unwrap();
    fs::write(parent.join("sentinel"), b"outside-logs").unwrap();
    elara_os::initialization::prepare(&data).unwrap();
    let root = DataRoot::open(&data).unwrap();
    elara_os::users::ensure_passwd(&root).unwrap();
    let policy = elara_os::filesystem::LogPolicy::default();
    root.initialize_log(policy).unwrap();
    root.append_log(
        policy,
        b"pre-existing log body survives independent process opens\n",
    )
    .unwrap();
    drop(root);
    let first = run(&config, "fsstat\nlog 1\nfsstat");
    assert!(!first.contains("Error:"), "{first}");
    assert!(
        first.contains("log_body_io_scope: ProcessFamilyLogApiBodySinceOpen"),
        "{first}"
    );
    assert!(
        first.contains("log_journal_io_scope: ProcessFamilyLogJournalSinceOpen"),
        "{first}"
    );
    assert!(
        first.contains("log_metadata_io_scope: ProcessFamilyLogMetadataSinceOpen"),
        "{first}"
    );
    assert!(
        first.contains("transaction_io_scope: ProcessFamilySharedTransactionSinceOpen"),
        "{first}"
    );
    let transaction_views: Vec<_> = first
        .lines()
        .filter_map(|line| line.strip_prefix("transaction_io: "))
        .collect();
    assert_eq!(transaction_views.len(), 2, "{first}");
    assert!(
        count(transaction_views[1], "bytes_read: ") > count(transaction_views[0], "bytes_read: "),
        "{first}"
    );
    let first_views: Vec<_> = first
        .lines()
        .filter_map(|line| line.strip_prefix("log_body_io: "))
        .collect();
    assert_eq!(first_views.len(), 2, "{first}");
    assert!(count(first_views[0], "bytes_read: ") > 0, "{first}");
    assert!(count(first_views[0], "bytes_written: ") > 0, "{first}");
    assert!(
        count(first_views[1], "bytes_read: ") > count(first_views[0], "bytes_read: "),
        "{first}"
    );
    assert!(
        count(first_views[1], "bytes_written: ") > count(first_views[0], "bytes_written: "),
        "{first}"
    );
    let journal_views: Vec<_> = first
        .lines()
        .filter_map(|line| line.strip_prefix("log_journal_io: "))
        .collect();
    assert_eq!(journal_views.len(), 2, "{first}");
    assert!(
        count(journal_views[0], "bytes_read: ") > 0
            && count(journal_views[0], "bytes_written: ") > 0,
        "{first}"
    );
    assert!(
        count(journal_views[1], "bytes_read: ") > count(journal_views[0], "bytes_read: ")
            && count(journal_views[1], "bytes_written: ")
                > count(journal_views[0], "bytes_written: "),
        "{first}"
    );
    let metadata_views: Vec<_> = first
        .lines()
        .filter_map(|line| line.strip_prefix("log_metadata_io: "))
        .collect();
    assert_eq!(metadata_views.len(), 2, "{first}");
    assert!(count(metadata_views[0], "bytes_read: ") > 0, "{first}");
    assert!(count(metadata_views[0], "bytes_written: ") > 0, "{first}");
    assert!(
        count(metadata_views[1], "bytes_read: ") > count(metadata_views[0], "bytes_read: "),
        "{first}"
    );
    assert_eq!(
        count(metadata_views[1], "bytes_written: "),
        count(metadata_views[0], "bytes_written: "),
        "{first}"
    );
    let second = run(&config, "fsstat");
    assert!(!second.contains("Error:"), "{second}");
    let second_metadata = second
        .lines()
        .find_map(|line| line.strip_prefix("log_metadata_io: "))
        .unwrap();
    assert_eq!(
        count(second_metadata, "bytes_read: "),
        count(metadata_views[0], "bytes_read: "),
        "{second}"
    );
    assert_eq!(
        count(second_metadata, "bytes_written: "),
        count(metadata_views[0], "bytes_written: "),
        "{second}"
    );
    let second_view = second
        .lines()
        .find_map(|line| line.strip_prefix("log_body_io: "))
        .unwrap();
    let second_journal = second
        .lines()
        .find_map(|line| line.strip_prefix("log_journal_io: "))
        .unwrap();
    assert_eq!(
        count(second_view, "bytes_written: "),
        count(first_views[0], "bytes_written: "),
        "{second}"
    );
    assert!(
        count(second_view, "bytes_read: ") > count(first_views[0], "bytes_read: "),
        "{second}"
    );
    assert_eq!(
        count(second_journal, "write_calls: "),
        count(journal_views[0], "write_calls: "),
        "{second}"
    );
    assert!(count(second_journal, "bytes_written: ") > 0, "{second}");
    assert!(
        count(second_journal, "bytes_read: ") > count(journal_views[0], "bytes_read: "),
        "{second}"
    );
    for output in [&first, &second] {
        assert_eq!(count(host_io(output), "bytes_written: "), 0, "{output}");
        assert_eq!(count(block_io(output), "bytes_written: "), 0, "{output}");
        assert_eq!(count(block_io(output), "bytes_read: "), 0, "{output}");
    }
    let host_views: Vec<_> = first
        .lines()
        .filter_map(|line| line.strip_prefix("host_payload_io: "))
        .collect();
    assert_eq!(host_views.len(), 2, "{first}");
    assert_eq!(host_views[0], host_views[1], "{first}");
    assert_eq!(
        count(host_io(&second), "bytes_read: "),
        count(host_views[0], "bytes_read: "),
        "{second}"
    );
    assert_eq!(fs::read(&config).unwrap(), configuration.as_bytes());
    assert_eq!(fs::read(parent.join("sentinel")).unwrap(), b"outside-logs");
    assert!(fs::read(data.join("var/log/elara.log"))
        .unwrap()
        .starts_with(b"pre-existing log body survives independent process opens\n"));
}

#[test]
fn accounting_task_space_cli_keeps_another_process_live_task_then_observes_release() {
    use elara_os::filesystem::{ProtocolSpace, TaskLeaseSpaceAccounting};
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!(
            "accounting-task-space-cli-{}-{nonce}",
            std::process::id()
        ));
    assert!(!parent.exists());
    fs::create_dir_all(&parent).unwrap();
    let data = parent.join("data");
    let config = parent.join("fixture.env");
    let configuration = format!("ELARA_DATA_ROOT={}\n", data.display());
    fs::write(&config, &configuration).unwrap();
    fs::write(parent.join("sentinel"), b"outside-task-space").unwrap();
    let fresh = run(&config, "fsstat tasks");
    assert!(!fresh.contains("Error:"), "{fresh}");
    let root = DataRoot::open(&data).unwrap();
    let user = elara_os::users::Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    };
    let marker = fs::read(data.join(".elara-root")).unwrap();
    let task = root.begin_task_as(&user).unwrap();
    let TaskLeaseSpaceAccounting::Registered(space) = root
        .accounting_with_task_leases_as(&user)
        .unwrap()
        .task_lease_space
    else {
        panic!("tasks not selected")
    };
    assert_eq!(space.registered_rows, 1);
    assert_eq!(space.held_content_unvalidated.records, 1);
    assert_eq!(space.validated_recoverable, ProtocolSpace::default());
    let expected = [
        format!("task_lease_space_scope: {:?}", space.scope),
        format!("task_lease_registered_rows: {}", space.registered_rows),
        format!(
            "task_lease_validated_recoverable: {:?}",
            space.validated_recoverable
        ),
        format!(
            "task_lease_held_content_unvalidated: {:?}",
            space.held_content_unvalidated
        ),
        format!("task_lease_missing: {}", space.missing),
        format!("task_lease_unconfirmed: {}", space.unconfirmed),
        format!("task_lease_observed_total: {:?}", space.observed_total),
    ];
    let second = run(&config, "fsstat tasks\nfsstat registered 65536 4");
    assert!(!second.contains("Error:"), "{second}");
    for line in &expected {
        assert_eq!(
            second.lines().filter(|value| *value == line).count(),
            2,
            "{second}"
        );
    }
    for field in [
        "log_space_scope:",
        "application_version_space_scope:",
        "transaction_control_space_scope:",
        "open_lease_control_space_scope:",
    ] {
        assert!(second.contains(field), "{second}");
    }
    let TaskLeaseSpaceAccounting::Registered(after) = root
        .accounting_with_task_leases_as(&user)
        .unwrap()
        .task_lease_space
    else {
        panic!("tasks not selected")
    };
    assert_eq!(after, space);
    task.finish().unwrap();
    let third = run(&config, "fsstat tasks\nfsstat registered 65536 4");
    assert!(!third.contains("Error:"), "{third}");
    assert_eq!(
        third
            .lines()
            .filter(|line| *line == "task_lease_registered_rows: 0")
            .count(),
        2,
        "{third}"
    );
    assert_eq!(third.lines().filter(|line| *line == "task_lease_held_content_unvalidated: ProtocolSpace { records: 0, logical_bytes: 0 }").count(), 2, "{third}");
    assert_eq!(fs::read(&config).unwrap(), configuration.as_bytes());
    assert_eq!(fs::read(data.join(".elara-root")).unwrap(), marker);
    assert_eq!(
        fs::read(parent.join("sentinel")).unwrap(),
        b"outside-task-space"
    );
}
