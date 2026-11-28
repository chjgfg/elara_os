//! Real default binary, fresh explicit configuration, and independent restarts.
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{assert, assert_eq, env, format, fs, writeln};

fn run(config: &Path, script: &str) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_elara-host"))
        .arg(config)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    writeln!(input).unwrap();
    writeln!(input, "{script}").unwrap();
    writeln!(input, "exit 0").unwrap();
    drop(input);
    let output = child.wait_with_output().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    assert!(!text.contains("Error:"), "{text}");
    text
}
#[test]
fn sealed_shared_cli_all_commands_and_independent_restart_preserve_ciphertext() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!("sealed-shared-cli-{}-{nonce}", std::process::id()));
    assert!(!parent.exists());
    fs::create_dir_all(&parent).unwrap();
    let data = parent.join("data");
    let config = parent.join("fixture.env");
    writeln!(
        fs::File::create(&config).unwrap(),
        "ELARA_DATA_ROOT={}",
        data.display()
    )
    .unwrap();
    let original_config = fs::read(&config).unwrap();
    let sentinel = parent.join("sentinel");
    fs::write(&sentinel, b"outside-sealed-shared").unwrap();
    let first = run(
        &config,
        r#"vfs keygen /root/key
vfs mount /mnt/seed 65536 64
printf SEALED_SHARED_BEFORE > /mnt/seed/file
vfs shared-sealed-create /mnt/seed /root/pool /root/key main 128 1
vfs unmount /mnt/seed
vfs shared-sealed-mount /root/pool /root/key main /mnt/live 1
printf SEALED_SHARED_AFTER > /mnt/live/file
vfs shared-sealed-snapshot /root/pool /root/key main base 1
vfs shared-sealed-overlay /root/pool /root/key base work 1
vfs shared-sealed-mount /root/pool /root/key work /mnt/work 1
printf SEALED_SHARED_OVERLAY > /mnt/work/file
vfs unmount /mnt/live
vfs shared-sealed-merge /root/pool /root/key work main 1
vfs shared-sealed-mount /root/pool /root/key main /mnt/live 1
cat /mnt/live/file
vfs shared-sealed-stat /root/pool /root/key 1
vfs unmount /mnt/live
vfs unmount /mnt/work
vfs shared-sealed-remove /root/pool /root/key work 1
vfs shared-sealed-remove /root/pool /root/key base 1
vfs shared-sealed-repair /root/pool /root/key 1"#,
    );
    assert!(first.contains("SEALED_SHARED_OVERLAY"), "{first}");
    assert!(first.contains("generation="), "{first}");
    let raw = fs::read(data.join("root/pool")).unwrap();
    for text in [
        b"SEALED_SHARED_BEFORE".as_slice(),
        b"SEALED_SHARED_AFTER",
        b"SEALED_SHARED_OVERLAY",
    ] {
        assert!(!raw.windows(text.len()).any(|w| w == text));
    }
    assert_eq!(raw.len(), 128 * 8192);
    let marker = fs::read(data.join(".elara-root")).unwrap();
    let second = run(
        &config,
        r#"vfs shared-sealed-mount /root/pool /root/key main /mnt/reopened 1
cat /mnt/reopened/file
vfs shared-sealed-stat /root/pool /root/key 1
vfs unmount /mnt/reopened"#,
    );
    assert!(second.contains("SEALED_SHARED_OVERLAY"), "{second}");
    assert!(second.contains("views: 1"), "{second}");
    assert_eq!(fs::read(data.join("root/pool")).unwrap(), raw);
    assert_eq!(fs::read(data.join(".elara-root")).unwrap(), marker);
    assert_eq!(fs::read(config).unwrap(), original_config);
    assert_eq!(fs::read(sentinel).unwrap(), b"outside-sealed-shared");
}
