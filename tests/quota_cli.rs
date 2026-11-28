//! Aggregate budgets persist across real default-binary processes.
use elara_os::filesystem::{DataRoot, ResourceKind, ResourceLimits, ResourceUsage, VirtualMode};
use elara_os::users::{self, Account};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{assert, assert_eq, env, format, fs};

fn run(config: &Path, script: &str) -> String {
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
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    text
}

#[test]
fn application_quota_five_processes_enforce_parent_after_local_quota_increase() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!("quota-cli-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&parent).unwrap();
    let parent = parent.canonicalize().unwrap();
    let data = parent.join("data");
    let config = parent.join("fixture.env");
    let config_bytes = format!("ELARA_DATA_ROOT={}\n", data.display());
    fs::write(&config, &config_bytes).unwrap();
    fs::write(parent.join("sentinel"), b"outside").unwrap();
    elara_os::initialization::prepare(&data).unwrap();
    let root = DataRoot::open(&data).unwrap();
    users::ensure_passwd(&root).unwrap();
    let user = Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    };
    let local = ResourceLimits {
        bytes: 64,
        objects: 16,
    };
    root.register_resource_as(&user, "/opt/budget", ResourceKind::Application, local)
        .unwrap();
    for (path, kind) in [
        ("/root/budget-data", ResourceKind::ApplicationData),
        ("/var/cache/budget", ResourceKind::Cache),
    ] {
        root.register_application_location_as(&user, "/opt/budget", path, kind, local)
            .unwrap();
    }
    for (path, bytes) in [
        ("/opt/budget/f", b"old".as_slice()),
        ("/root/budget-data/f", b"abc".as_slice()),
        ("/var/cache/budget/f", b"z".as_slice()),
    ] {
        root.create_owned_file(&user, path, bytes, VirtualMode::new(0o600).unwrap())
            .unwrap();
    }
    drop(root);
    let first = run(
        &config,
        "app budget /opt/budget 8 7\napp budget /opt/budget",
    );
    assert!(
        first.contains("Aggregate(ResourceLimits { bytes: 8, objects: 7 })"),
        "{first}"
    );
    assert!(
        first.contains("total: ResourceUsage { bytes: 7, objects: 6 }"),
        "{first}"
    );
    let rejected = run(
        &config,
        "printf XX >> /root/budget-data/f\napp budget /opt/budget",
    );
    assert_eq!(rejected.matches("quota exceeded").count(), 1, "{rejected}");
    assert!(
        rejected.contains("total: ResourceUsage { bytes: 7, objects: 6 }"),
        "{rejected}"
    );
    let grown = run(
        &config,
        "app quota /opt/budget 8192 32\nprintf X >> /root/budget-data/f\napp budget /opt/budget",
    );
    assert!(!grown.contains("Error:"), "{grown}");
    assert!(
        grown.contains("total: ResourceUsage { bytes: 8, objects: 6 }"),
        "{grown}"
    );
    let rejected = run(
        &config,
        "printf X >> /var/cache/budget/f\napp budget /opt/budget",
    );
    assert_eq!(rejected.matches("quota exceeded").count(), 1, "{rejected}");
    let root = DataRoot::open(&data).unwrap();
    assert_eq!(
        root.application_usage_as(&user, "/opt/budget")
            .unwrap()
            .1
            .total,
        ResourceUsage {
            bytes: 8,
            objects: 6
        }
    );
    assert_eq!(
        root.read_file_as(&user, "/root/budget-data/f", 16).unwrap(),
        b"abcX"
    );
    assert_eq!(
        root.read_file_as(&user, "/var/cache/budget/f", 16).unwrap(),
        b"z"
    );
    drop(root);
    let removed = run(&config, "app uninstall /opt/budget\napp list");
    assert!(!removed.contains("Error:"), "{removed}");
    assert!(!data.join("opt/budget").exists());
    assert!(!data.join("root/budget-data").exists());
    assert!(!data.join("var/cache/budget").exists());
    assert_eq!(fs::read(parent.join("sentinel")).unwrap(), b"outside");
    assert_eq!(fs::read(&config).unwrap(), config_bytes.as_bytes());
}
