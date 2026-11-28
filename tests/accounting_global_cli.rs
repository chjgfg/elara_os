//! Real simultaneous processes use separate DataRoot families over one ledger.
use elara_os::filesystem::{DataRoot, DurableIoSnapshot, DurableIoState, FileMode, VirtualMode};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::{assert, assert_eq, env, format, fs};
fn admin() -> elara_os::users::Account {
    elara_os::users::Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn snapshot(root: &DataRoot) -> DurableIoSnapshot {
    match root.durable_io_as(&admin()).unwrap() {
        DurableIoState::Synchronized(v) => v,
        s => std::panic!("{s:?}"),
    }
}
fn fixture(label: &str) -> std::path::PathBuf {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!(
            "global-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
    fs::create_dir_all(&p).unwrap();
    p
}
#[test]
#[ignore = "subprocess helper, run only by its parent test with a fixture"]
fn accounting_global_worker() {
    let root = DataRoot::open(Path::new(&env::var_os("ELARA_GLOBAL_TEST_ROOT").unwrap())).unwrap();
    let id = env::var("ELARA_GLOBAL_TEST_ID").unwrap();
    let path = format!("/tmp/worker-{id}");
    for _ in 0..40 {
        root.append_file(&path, b"abc").unwrap();
        root.read_file(&path, 1024).unwrap();
    }
}
#[test]
fn accounting_global_four_simultaneous_processes_survive_restart_without_lost_updates() {
    let parent = fixture("concurrent");
    let data = parent.join("data");
    elara_os::initialization::prepare(&data).unwrap();
    let root = DataRoot::open(&data).unwrap();
    for id in 0..4 {
        root.create_file(&format!("/tmp/worker-{id}")).unwrap();
    }
    let before = snapshot(&root);
    let mut children = Vec::new();
    for id in 0..4 {
        children.push(
            Command::new(env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "accounting_global_worker",
                    "--nocapture",
                ])
                .env("ELARA_GLOBAL_TEST_ROOT", &data)
                .env("ELARA_GLOBAL_TEST_ID", id.to_string())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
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
    let after = snapshot(&root);
    assert_eq!(
        after.channels[0].bytes_written - before.channels[0].bytes_written,
        4 * 40 * 3
    );
    assert_eq!(
        after.channels[0].bytes_read - before.channels[0].bytes_read,
        4 * 3 * (40 * 41 / 2)
    );
    assert_eq!(
        after.channels[9].bytes_read - before.channels[9].bytes_read,
        4 * 19
    );
    assert_eq!(after.in_flight, [0; 10]);
    let reopened = DataRoot::open(&data).unwrap();
    assert_eq!(snapshot(&reopened).channels[0], after.channels[0]);
    std::println!(
        "GLOBAL_IO_REAL_PROCESSES writes={} reads={} pending=0",
        4 * 40 * 3,
        4 * 3 * (40 * 41 / 2)
    );
}
#[test]
fn accounting_global_default_binary_full_and_io_commands_work_after_restart() {
    let parent = fixture("shell");
    let data = parent.join("data");
    let config = parent.join("fixture.env");
    let configuration = format!("ELARA_DATA_ROOT={}\n", data.display());
    fs::write(&config, &configuration).unwrap();
    fs::write(parent.join("sentinel"), b"outside-global").unwrap();
    let mut last = 0;
    for _ in 0..2 {
        let mut child = Command::new(env!("CARGO_BIN_EXE_elara-host"))
            .arg(&config)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"\nfsstat\nfsstat full\nfsstat io\nfsstat pools\nexit 0\n")
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        assert_eq!(out.status.code(), Some(0), "{text}");
        assert!(out.stderr.is_empty());
        assert!(!text.contains("Error:"), "{text}");
        assert!(
            text.contains("host_inventory_scope: AllRootNamesIncludingUnknownAndPrivate"),
            "{text}"
        );
        assert!(text.contains("host_physical_scope: NativeAllocationPerUniqueObject"));
        assert_eq!(text.matches("durable_io_state: Synchronized").count(), 4);
        assert!(text.contains("block_pool_scope: AllCurrentManagedUserDataImageSignatures"));
        assert!(
            text.contains("block_pool_cache_scope: AllDataRootBlockApiStoresClosedAtNamespaceGate")
        );
        for line in text
            .lines()
            .filter_map(|l| l.strip_prefix("durable_io_sequence: "))
        {
            let n = line.parse::<u64>().unwrap();
            assert!(n >= last);
            last = n;
        }
    }
    assert_eq!(fs::read(config).unwrap(), configuration.as_bytes());
    assert_eq!(
        fs::read(parent.join("sentinel")).unwrap(),
        b"outside-global"
    );
}
#[test]
#[ignore = "subprocess holder controlled by parent"]
fn accounting_global_holder() {
    let data = std::path::PathBuf::from(env::var_os("ELARA_GLOBAL_TEST_ROOT").unwrap());
    let root = DataRoot::open(&data).unwrap();
    let file = root
        .open_file_as(&admin(), "/tmp/held", FileMode::READ)
        .unwrap();
    let parent = data.parent().unwrap();
    fs::write(parent.join("ready"), b"ready").unwrap();
    for _ in 0..4800 {
        if parent.join("release").exists() {
            drop(file);
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    std::panic!("holder release timed out");
}
#[test]
fn accounting_global_other_process_old_generation_allocation_remains_visible() {
    let parent = fixture("holder");
    let data = parent.join("data");
    elara_os::initialization::prepare(&data).unwrap();
    let root = DataRoot::open(&data).unwrap();
    root.create_owned_file(
        &admin(),
        "/tmp/held",
        b"retained-old",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    let child = Command::new(env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "accounting_global_holder",
            "--nocapture",
        ])
        .env("ELARA_GLOBAL_TEST_ROOT", &data)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..4800 {
        if parent.join("ready").exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(parent.join("ready").exists());
    root.remove_owned_file(&admin(), "/tmp/held").unwrap();
    let report = root.full_accounting_as(&admin()).unwrap();
    assert!(report
        .inventory
        .entries
        .iter()
        .any(|e| e.path.to_string_lossy().contains("open-")
            && e.path.ends_with("data")
            && e.logical_bytes == 12));
    fs::write(parent.join("release"), b"release").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
