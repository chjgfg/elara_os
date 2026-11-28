//! Dependency locks exercised through Cargo's real elara-host binary.
use elara_os::filesystem::{CreationOptions, DataRoot, Umask, VirtualMode};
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
    assert!(!text.contains("Error:"), "{text}");
    text
}

#[test]
fn dependency_lock_survives_update_restart_and_rollback_without_source_replay() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!("dependency-cli-{}-{nonce}", std::process::id()));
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
    // Independent SHA-256 vectors: directory mode 750, /data mode 640, old/new bytes.
    let old_digest = [
        191, 91, 255, 162, 91, 144, 3, 164, 63, 211, 129, 252, 225, 177, 117, 135, 176, 221, 144,
        236, 97, 34, 240, 75, 73, 87, 115, 148, 35, 97, 74, 79,
    ];
    let new_digest = [
        235, 30, 221, 49, 131, 189, 22, 52, 173, 24, 124, 185, 18, 132, 113, 17, 240, 131, 202, 15,
        64, 253, 94, 99, 28, 170, 68, 238, 173, 221, 18, 170,
    ];
    for (name, bytes, label, digest) in [
        ("v1", b"old".as_slice(), "DEP_OLD", old_digest),
        ("v2", b"new".as_slice(), "DEP_NEW", new_digest),
    ] {
        let base = format!("/root/{name}");
        for path in [
            base.clone(),
            format!("{base}/deps"),
            format!("{base}/deps/x"),
            format!("{base}/deps/x/1.0.0"),
        ] {
            root.create_directory_as(
                &user,
                &path,
                CreationOptions {
                    umask: Umask::new(0o027).unwrap(),
                    scope: None,
                },
            )
            .unwrap();
        }
        root.create_owned_file(
            &user,
            &format!("{base}/main"),
            format!("echo {label}; cat deps/x/1.0.0/data; echo").as_bytes(),
            VirtualMode::new(0o700).unwrap(),
        )
        .unwrap();
        root.create_owned_file(
            &user,
            &format!("{base}/deps/x/1.0.0/data"),
            bytes,
            VirtualMode::new(0o640).unwrap(),
        )
        .unwrap();
        let graph = serde_json::json!({
            "requires": [{"id": "x", "min": [1,0,0], "before": [2,0,0]}],
            "releases": [{"id": "x", "version": [1,0,0], "sha256": digest, "requires": []}],
        });
        let mut manifest = b"ELARA_DEPENDENCY_MANIFEST_V1\n".to_vec();
        serde_json::to_writer(&mut manifest, &graph).unwrap();
        root.create_owned_file(
            &user,
            &format!("{base}/.elara-dependencies.json"),
            &manifest,
            VirtualMode::new(0o600).unwrap(),
        )
        .unwrap();
    }
    drop(root);
    let app = data.join("opt/dependency-cli");
    let install = run(
        &config,
        "app install /root/v1 /opt/dependency-cli 8192 32\napp run /opt/dependency-cli main",
    );
    assert!(install.contains("DEP_OLD"), "{install}");
    let original_lock = fs::read(app.join(".elara-dependencies.lock")).unwrap();
    assert!(original_lock.starts_with(b"ELARA_DEPENDENCY_LOCK_V1\n"));
    assert_eq!(fs::read(app.join("deps/x/1.0.0/data")).unwrap(), b"old");
    let update = run(&config, "vfs catalog-upgrade\napp update /root/v2 /opt/dependency-cli\napp run /opt/dependency-cli main");
    assert!(
        update.contains("active: 2") && update.contains("DEP_NEW"),
        "{update}"
    );
    assert!(fs::read(app.join(".elara-dependencies.lock")).unwrap() != original_lock);
    assert_eq!(fs::read(app.join("deps/x/1.0.0/data")).unwrap(), b"new");
    let restart = run(
        &config,
        "app version /opt/dependency-cli\napp run /opt/dependency-cli main",
    );
    assert!(
        restart.contains("active: 2") && restart.contains("DEP_NEW"),
        "{restart}"
    );
    for name in ["v1", "v2"] {
        fs::write(
            data.join(format!("root/{name}/.elara-dependencies.json")),
            b"invalid",
        )
        .unwrap();
        fs::write(
            data.join(format!("root/{name}/deps/x/1.0.0/data")),
            b"broken",
        )
        .unwrap();
    }
    let rollback = run(
        &config,
        "app rollback /opt/dependency-cli\napp run /opt/dependency-cli main",
    );
    assert!(
        rollback.contains("active: 1") && rollback.contains("DEP_OLD"),
        "{rollback}"
    );
    assert_eq!(
        fs::read(app.join(".elara-dependencies.lock")).unwrap(),
        original_lock
    );
    assert_eq!(fs::read(app.join("deps/x/1.0.0/data")).unwrap(), b"old");
    let uninstall = run(&config, "app uninstall /opt/dependency-cli");
    assert!(uninstall.contains("deferred: 0"), "{uninstall}");
    assert!(!app.exists());
    for entry in fs::read_dir(data.join("var/.elara-objects")).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let name = name.to_str().unwrap();
        assert!(
            !["app-", "stage-app-", "tree-app-", "retired-app-"]
                .iter()
                .any(|prefix| name.starts_with(prefix)),
            "leftover {name}"
        );
    }
    assert_eq!(fs::read(&config).unwrap(), config_bytes.as_bytes());
    assert_eq!(fs::read(parent.join("sentinel")).unwrap(), b"outside");
}
