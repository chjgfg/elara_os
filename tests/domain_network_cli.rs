//! Default executable: separate server/client roots, real TCP, independent reopen.
use elara_os::{
    filesystem::{DataRoot, VirtualMode},
    users::Account,
};
use std::{assert, assert_eq, env, format, fs, writeln};
use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc,
    thread::{self, JoinHandle},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
fn run(config: &Path, script: &str) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_elara-host"))
        .arg(config)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    writeln!(input, "\n{script}\nexit 0").unwrap();
    drop(input);
    let output = child.wait_with_output().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    assert!(!text.contains("Error:"), "{text}");
    text
}
struct Server {
    child: Child,
    input: ChildStdin,
    reader: Option<JoinHandle<String>>,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(t) = self.reader.take() {
            let _ = t.join();
        }
    }
}
#[test]
fn domain_network_cli_rotates_shares_serves_writes_cancels_and_reopens() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!("domain-network-cli-{}-{nonce}", std::process::id()));
    assert!(!base.exists());
    fs::create_dir_all(&base).unwrap();
    let server_data = base.join("server");
    let client_data = base.join("client");
    let server_config = base.join("server.env");
    let client_config = base.join("client.env");
    writeln!(
        fs::File::create(&server_config).unwrap(),
        "ELARA_DATA_ROOT={}",
        server_data.display()
    )
    .unwrap();
    writeln!(
        fs::File::create(&client_config).unwrap(),
        "ELARA_DATA_ROOT={}",
        client_data.display()
    )
    .unwrap();
    fs::write(base.join("sentinel"), b"outside-domain-network").unwrap();
    let config_before = fs::read(&server_config).unwrap();
    let first = run(
        &server_config,
        r#"vfs keygen /root/key
vfs keygen /root/new-key
vfs keygen /root/token
vfs keygen /root/archive-key
vfs mount /mnt/seed 65536 64
printf DOMAIN_CLI_ORIGINAL > /mnt/seed/file
vfs domain-create /root/domain /root/arena /root/key 256
vfs domain-pool-create /root/domain first /mnt/seed
vfs domain-pool-create /root/domain second /mnt/seed
vfs domain-snapshot /root/domain first frozen
vfs domain-clone /root/domain frozen clone
vfs domain-mount /root/domain clone /mnt/clone
printf DOMAIN_CLI_CLONE > /mnt/clone/file
vfs unmount /mnt/clone
vfs domain-remove /root/domain clone
vfs domain-remove /root/domain frozen
vfs domain-rotate /root/domain /root/new-key
vfs domains
vfs domain-stat /root/domain
vfs domain-repair /root/domain
vfs domain-export /root/domain /root/archive-key /root/archive
vfs unmount /mnt/seed"#,
    );
    assert!(first.contains("epoch: 2"), "{first}");
    assert!(first.contains("referenced_bytes:"), "{first}");
    run(&client_config, "vfs root-id");
    let token = fs::read(server_data.join("root/token")).unwrap();
    assert_eq!(token.len(), 32);
    let root = DataRoot::open(&client_data).unwrap();
    let a = Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    };
    root.create_owned_file(&a, "/root/token", &token, VirtualMode::new(0o600).unwrap())
        .unwrap();
    for name in ["archive-key","archive"] {
        let bytes=fs::read(server_data.join("root").join(name)).unwrap();
        root.create_owned_file(&a,&format!("/root/{name}"),&bytes,VirtualMode::new(0o600).unwrap()).unwrap();
    }
    drop(root);
    let imported=run(&client_config,"vfs keygen /root/import-key\nvfs domain-import /root/archive /root/archive-key /root/import-domain /root/import-arena /root/import-key 256\nvfs domain-mount /root/import-domain first /mnt/imported\ncat /mnt/imported/file\nvfs unmount /mnt/imported\nvfs working-set");
    assert!(imported.contains("DOMAIN_CLI_ORIGINAL"),"{imported}");
    assert!(imported.contains("DomainArchiveInfo"),"{imported}");
    let mut child = Command::new(env!("CARGO_BIN_EXE_elara-host"))
        .arg(&server_config)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let input = child.stdin.take().unwrap();
    let output = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader = thread::spawn(move || {
        let mut all = String::new();
        let mut sent = false;
        for line in BufReader::new(output).lines() {
            let line = line.unwrap();
            if !sent && line.contains("address=") && line.contains("identity=") {
                let addr = line
                    .split_whitespace()
                    .find_map(|s| s.strip_prefix("address="))
                    .unwrap()
                    .to_owned();
                let pin = line
                    .split_whitespace()
                    .find_map(|s| s.strip_prefix("identity="))
                    .unwrap()
                    .to_owned();
                tx.send((addr, pin)).unwrap();
                sent = true;
            }
            all.push_str(&line);
            all.push('\n');
        }
        all
    });
    let mut server = Server {
        child,
        input,
        reader: Some(reader),
    };
    writeln!(
        server.input,
        "\nvfs net-serve-at /root/domain first /root/token 127.0.0.1:0 127.0.0.1"
    )
    .unwrap();
    server.input.flush().unwrap();
    let (address, identity) = rx
        .recv_timeout(Duration::from_secs(120))
        .expect("server did not publish its real address and pin");
    let client=run(&client_config,&format!("vfs net-mount-at {address} {identity} /root/token /mnt/net\nprintf DOMAIN_NETWORK_REMOTE > /mnt/net/file\ncat /mnt/net/file\nvfs net-cancel /mnt/net\nvfs unmount /mnt/net\nvfs domain-mount /root/import-domain first /mnt/imported\ncat /mnt/imported/file\nvfs unmount /mnt/imported"));
    assert!(client.contains("DOMAIN_NETWORK_REMOTE"), "{client}");
    assert!(client.contains("DOMAIN_CLI_ORIGINAL"), "{client}");
    assert_ne!(fs::read(server_data.join("root/arena")).unwrap(),fs::read(client_data.join("root/import-arena")).unwrap());
    let port: std::net::SocketAddr = address.parse().unwrap();
    writeln!(server.input, "vfs net-stop {}\nexit 0", port.port()).unwrap();
    server.input.flush().unwrap();
    assert_eq!(server.child.wait().unwrap().code(), Some(0));
    let output = server.reader.take().unwrap().join().unwrap();
    assert!(!output.contains("Error:"), "{output}");
    drop(server);
    let reopened = run(
        &server_config,
        r#"vfs domain-mount /root/domain first /mnt/first
cat /mnt/first/file
vfs domain-mount /root/domain second /mnt/second
cat /mnt/second/file
vfs unmount /mnt/first
vfs unmount /mnt/second
vfs domains"#,
    );
    assert!(reopened.contains("DOMAIN_NETWORK_REMOTE"), "{reopened}");
    assert!(reopened.contains("DOMAIN_CLI_ORIGINAL"), "{reopened}");
    let arena = fs::read(server_data.join("root/arena")).unwrap();
    for plain in [
        b"DOMAIN_NETWORK_REMOTE".as_slice(),
        b"DOMAIN_CLI_ORIGINAL",
        b"DOMAIN_CLI_CLONE",
    ] {
        assert!(!arena.windows(plain.len()).any(|w| w == plain));
    }
    assert_eq!(
        fs::read(base.join("sentinel")).unwrap(),
        b"outside-domain-network"
    );
    assert_eq!(fs::read(server_config).unwrap(), config_before);
}
