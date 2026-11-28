//! Real processes share the durable pressure grant and the namespace quota gate.
use elara_os::filesystem::{
    ApplicationQuota, CachePolicy, DataRoot, ResourceKind, ResourceLimits, VirtualMode,
};
use elara_os::users::{self, Account};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{assert, assert_eq, env, format, fs};

fn launch(config: &Path, script: &str) -> Child {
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
    child
}
fn finish(child: Child) -> String {
    let output = child.wait_with_output().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    text
}
fn fixture() -> (PathBuf, PathBuf, Account) {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!("cache-pressure-cli-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&parent).unwrap();
    let parent = parent.canonicalize().unwrap();
    let data = parent.join("data");
    let config = parent.join("fixture.env");
    fs::write(&config, format!("ELARA_DATA_ROOT={}\n", data.display())).unwrap();
    fs::write(parent.join("sentinel"), b"outside").unwrap();
    elara_os::initialization::prepare(&data).unwrap();
    let root = DataRoot::open(&data).unwrap();
    users::ensure_passwd(&root).unwrap();
    (
        data,
        config,
        Account {
            identity: Default::default(),
            uid: 0,
            name: "root".into(),
            home: "/root".into(),
        },
    )
}
#[test]
fn cache_pressure_three_process_policy_restart_and_real_fd_eviction() {
    let (data, config, user) = fixture();
    let config_bytes = fs::read(&config).unwrap();
    let first = finish(launch(&config, "cache register /var/cache/test 5 5\nprintf abc > /var/cache/test/old\nprintf de > /var/cache/test/keep\ncache policy /var/cache/test pressure\ncache policy /var/cache/test"));
    assert!(!first.contains("Error:"), "{first}");
    assert!(first.contains("Pressure"), "{first}");
    let second = finish(launch(&config, "fd open /var/cache/test/keep rw\nfd writeat 0:1 2 XY\nfd closeall\ncache stat /var/cache/test"));
    assert!(!second.contains("Error:"), "{second}");
    assert!(
        second.contains("ResourceUsage { bytes: 4, objects: 2 }"),
        "{second}"
    );
    assert!(!data.join("var/cache/test/old").exists());
    let third = finish(launch(&config, "cache policy /var/cache/test manual\nprintf ZZ >> /var/cache/test/keep\ncache policy /var/cache/test\ncat /var/cache/test/keep"));
    assert_eq!(third.matches("quota exceeded").count(), 1, "{third}");
    assert!(third.contains("Manual"), "{third}");
    let root = DataRoot::open(&data).unwrap();
    assert_eq!(
        root.read_file_as(&user, "/var/cache/test/keep", 16)
            .unwrap(),
        b"deXY"
    );
    assert_eq!(
        root.resource_info_as(&user, "/var/cache/test")
            .unwrap()
            .0
            .cache_policy,
        CachePolicy::Manual
    );
    assert_eq!(fs::read(&config).unwrap(), config_bytes);
    assert_eq!(
        fs::read(config.parent().unwrap().join("sentinel")).unwrap(),
        b"outside"
    );
}
#[test]
fn cache_pressure_two_processes_compete_without_overdraft_or_stale_catalog_resurrection() {
    let (data, config, user) = fixture();
    let config_bytes = fs::read(&config).unwrap();
    let root = DataRoot::open(&data).unwrap();
    let local = ResourceLimits {
        bytes: 64,
        objects: 16,
    };
    root.register_resource_as(&user, "/opt/race", ResourceKind::Application, local)
        .unwrap();
    root.register_application_location_as(
        &user,
        "/opt/race",
        "/root/race-data",
        ResourceKind::ApplicationData,
        local,
    )
    .unwrap();
    root.register_application_location_as(
        &user,
        "/opt/race",
        "/var/cache/race",
        ResourceKind::Cache,
        local,
    )
    .unwrap();
    for (p, b) in [
        ("/root/race-data/a", b"a".as_slice()),
        ("/root/race-data/b", b"b".as_slice()),
        ("/var/cache/race/f", b"ccc".as_slice()),
    ] {
        root.create_owned_file(&user, p, b, VirtualMode::new(0o600).unwrap())
            .unwrap();
    }
    root.cache_policy_as(&user, "/var/cache/race", CachePolicy::Pressure)
        .unwrap();
    root.application_quota_as(
        &user,
        "/opt/race",
        ApplicationQuota::Aggregate(ResourceLimits {
            bytes: 8,
            objects: 16,
        }),
    )
    .unwrap();
    drop(root);
    let a = launch(&config, "printf XXXX >> /root/race-data/a");
    let b = launch(&config, "printf YYYY >> /root/race-data/b");
    let texts = [finish(a), finish(b)];
    assert_eq!(
        texts
            .iter()
            .map(|s| s.matches("quota exceeded").count())
            .sum::<usize>(),
        1,
        "{texts:?}"
    );
    let root = DataRoot::open(&data).unwrap();
    let lengths = [
        root.read_file_as(&user, "/root/race-data/a", 16)
            .unwrap()
            .len(),
        root.read_file_as(&user, "/root/race-data/b", 16)
            .unwrap()
            .len(),
    ];
    assert!(lengths == [5, 1] || lengths == [1, 5], "{lengths:?}");
    assert_eq!(
        root.application_usage_as(&user, "/opt/race")
            .unwrap()
            .1
            .total
            .bytes,
        6
    );
    assert!(!data.join("var/cache/race/f").exists());
    assert_eq!(fs::read(&config).unwrap(), config_bytes);
    assert_eq!(
        fs::read(config.parent().unwrap().join("sentinel")).unwrap(),
        b"outside"
    );
}
#[test]
fn cache_storage_pressure_cli_persists_explicit_reserve_and_samples_real_host() {
    let (data,config,user)=fixture();
    let config_bytes=fs::read(&config).unwrap();
    let first=finish(launch(&config,"cache register /var/cache/watermark 65536 16\ncache policy /var/cache/watermark storage 1048576\ncache policy /var/cache/watermark\ncache space\nvfs working-set"));
    assert!(!first.contains("Error:"),"{first}");
    assert!(first.contains("StoragePressure { reserve_bytes: 1048576 }"),"{first}");
    assert!(first.contains("available_bytes:"),"{first}");
    assert!(first.contains("allocation_granularity:"),"{first}");
    assert!(first.contains("PoolMemoryUsage { reserved_bytes: 0, limit_bytes: 536870912 }"),"{first}");
    let second=finish(launch(&config,"cache policy /var/cache/watermark\ncache space"));
    assert!(!second.contains("Error:"),"{second}");
    assert!(second.contains("StoragePressure { reserve_bytes: 1048576 }"),"{second}");
    assert_eq!(DataRoot::open(&data).unwrap().resource_info_as(&user,"/var/cache/watermark").unwrap().0.cache_policy,CachePolicy::StoragePressure {reserve_bytes:1048576});
    assert_eq!(fs::read(&config).unwrap(),config_bytes);
    assert_eq!(fs::read(config.parent().unwrap().join("sentinel")).unwrap(),b"outside");
}
