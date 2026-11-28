//! Actual executable: owned timer IDs, joined exits, and fresh-process isolation.
use std::{assert, assert_eq, env, format, fs, println, writeln};
use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
fn run(config: &Path, script: &str) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_elara-host"))
        .arg(config)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "\n{script}\nexit 0").unwrap();
    let output = child.wait_with_output().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    text
}
#[test]
fn task_lifecycle_cli_joins_owned_timers_and_preserves_exit_codes_across_wait() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!("task-lifecycle-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
    let base = base.canonicalize().unwrap();
    let config = base.join("fixture.env");
    let config_bytes = format!("ELARA_DATA_ROOT={}\n", base.join("data").display());
    fs::write(&config, &config_bytes).unwrap();
    fs::write(base.join("sentinel"), b"outside-task-lifecycle").unwrap();
    let text=run(&config,"sleep 30 bg\nkill -TERM 1\nwait 1\necho TERM=$?\nsleep 30 bg\nkill -INT 2\nwait 2\necho INT=$?\nps\ncat /proc/jobs/*/status");
    println!("{text}");
    assert!(!text.contains("Error:"), "{text}");
    for expected in [
        "[1] joined: exited 143",
        "TERM=143",
        "[2] joined: exited 130",
        "INT=130",
        "state: TaskExited(143)",
        "state: TaskExited(130)",
    ] {
        assert!(text.contains(expected), "missing {expected}: {text}");
    }
    let reopened = run(&config, "ps\nls /proc/jobs");
    assert!(!reopened.contains("sleep 30"), "{reopened}");
    assert!(!reopened.contains("Error:"), "{reopened}");
    assert_eq!(fs::read(&config).unwrap(), config_bytes.as_bytes());
    assert_eq!(
        fs::read(base.join("sentinel")).unwrap(),
        b"outside-task-lifecycle"
    );
    assert!(!base.join("data/proc/jobs").exists());
}
