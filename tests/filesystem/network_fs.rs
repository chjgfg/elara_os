use crate::{
    filesystem::{vfs, *},
    users::Account,
};
use std::{assert, assert_eq, assert_ne, vec};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{mpsc, Arc},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
fn actor() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn fixture() -> (
    std::path::PathBuf,
    DataRoot,
    Arc<SecureDomain>,
    NetworkServer,
) {
    let base = crate::test_support::marked_root("network-fs");
    let root = DataRoot::open(&base).unwrap();
    let a = actor();
    root.create_image_key_as(&a, "/root/key").unwrap();
    root.create_secure_domain_as(&a, "/root/domain", "/root/arena", "/root/key", 256)
        .unwrap();
    root.mount_memory_as(
        &a,
        "/mnt/seed",
        vfs::Limits {
            bytes: 65536,
            inodes: 64,
        },
    )
    .unwrap();
    root.create_owned_file(
        &a,
        "/mnt/seed/file",
        b"NETWORK-OLD",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    let domain = root
        .open_secure_domain_as(&a, "/root/domain", None)
        .unwrap();
    root.create_domain_pool_as(&a, &domain, "main", "/mnt/seed")
        .unwrap();
    let server = NetworkServer::bind(
        domain.clone(),
        "main",
        Zeroizing::new(vec![42; 32]),
        SocketAddr::from(([127, 0, 0, 1], 0)),
    )
    .unwrap();
    (base, root, domain, server)
}
fn client(server: &NetworkServer) -> Arc<NetworkClient> {
    NetworkClient::new(
        server.address(),
        server.identity(),
        Zeroizing::new(vec![42; 32]),
    )
    .unwrap()
}
#[test]
fn network_fs_explicit_numeric_peer_preserves_default_and_enforces_allowlist() {
    let (_base, _root, domain, server) = fixture();
    let remote: SocketAddr = "192.0.2.1:1234".parse().unwrap();
    assert!(NetworkClient::new(remote, server.identity(), Zeroizing::new(vec![42;32])).is_err());
    assert!(NetworkClient::new_with_peer(remote, server.identity(), Zeroizing::new(vec![42;32]), NetworkPeer::Exact(remote.ip())).is_ok());
    let localhost = server.address().ip();
    drop(server);
    let explicit = NetworkServer::bind_with_peer(domain.clone(), "main", Zeroizing::new(vec![42;32]), SocketAddr::from(([127,0,0,1],0)), NetworkPeer::Exact(localhost)).unwrap();
    assert!(client(&explicit).snapshot().is_ok());
    drop(explicit);
    let denied = NetworkServer::bind_with_peer(domain, "main", Zeroizing::new(vec![42;32]), SocketAddr::from(([127,0,0,1],0)), NetworkPeer::Exact("192.0.2.1".parse().unwrap())).unwrap();
    assert!(client(&denied).snapshot().is_err());
}
fn credentials() -> Credentials {
    Credentials {
        uid: 0,
        gid: 0,
        groups: std::collections::BTreeSet::from([0]),
    }
}
#[test]
fn network_fs_real_transport_pinned_identity_auth_and_stale_revision() {
    let (_base, root, domain, server) = fixture();
    let c = client(&server);
    let v = c.mount().unwrap();
    let stale = client(&server).mount().unwrap();
    v.replace(&credentials(), "/file", b"NETWORK-NEW").unwrap();
    assert_eq!(
        stale.replace(&credentials(), "/file", b"LOST-UPDATE"),
        Err(vfs::Error::StaleRevision)
    );
    let (_, records, _) = c.snapshot().unwrap();
    let restored = vfs::Volume::load_block_records(&records, false).unwrap();
    assert_eq!(
        restored
            .open(
                &credentials(),
                "/file",
                FileMode::READ,
                vfs::ShareMode::Shared
            )
            .unwrap()
            .read(64)
            .unwrap(),
        b"NETWORK-NEW"
    );
    let wrong = NetworkClient::new(
        server.address(),
        server.identity(),
        Zeroizing::new(vec![43; 32]),
    )
    .unwrap();
    assert!(wrong.snapshot().is_err());
    let mut identity = server.identity();
    identity.root.1 ^= 1;
    assert!(
        NetworkClient::new(server.address(), identity, Zeroizing::new(vec![42; 32]))
            .unwrap()
            .snapshot()
            .is_err()
    );
    assert_eq!(domain.stats().unwrap().pools[0].revision, 2);
    assert_eq!(
        server
            .identity()
            .to_string()
            .parse::<NetworkIdentity>()
            .unwrap(),
        server.identity()
    );
    assert!("bad".parse::<NetworkIdentity>().is_err());
    assert_ne!(root.root_identity().unwrap(), RootIdentity(0, 0));
}
fn frame(from: &mut TcpStream, to: Option<&mut TcpStream>) -> Vec<u8> {
    let mut len = [0; 4];
    from.read_exact(&mut len).unwrap();
    let n = u32::from_be_bytes(len) as usize;
    assert!(n <= 8 * 1024 * 1024);
    let mut bytes = vec![0; n];
    from.read_exact(&mut bytes).unwrap();
    if let Some(to) = to {
        to.write_all(&len).unwrap();
        to.write_all(&bytes).unwrap();
    }
    bytes
}
#[test]
fn network_fs_lost_commit_ack_reconnects_once_without_duplicate_or_plaintext() {
    let (base, root, domain, server) = fixture();
    let real = server.address();
    let identity = server.identity();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = listener.local_addr().unwrap();
    let relay = thread::spawn(move || {
        let mut observed = Vec::new();
        for attempt in 0..2 {
            let (mut downstream, _) = listener.accept().unwrap();
            let mut upstream = TcpStream::connect(real).unwrap();
            for s in [&downstream, &upstream] {
                s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            }
            let mut challenge = [0; 32];
            upstream.read_exact(&mut challenge).unwrap();
            downstream.write_all(&challenge).unwrap();
            let mut nonce = [0; 32];
            downstream.read_exact(&mut nonce).unwrap();
            upstream.write_all(&nonce).unwrap();
            observed.extend(frame(&mut downstream, Some(&mut upstream)));
            frame(
                &mut upstream,
                if attempt == 0 {
                    None
                } else {
                    Some(&mut downstream)
                },
            );
        }
        observed
    });
    let c = NetworkClient::new(proxy, identity, Zeroizing::new(vec![42; 32])).unwrap();
    let (info, records) = domain.read_pool(identity.pool).unwrap();
    let v = vfs::Volume::load_block_records(&records, false).unwrap();
    v.replace(&credentials(), "/file", b"NETWORK-SECRET-PERSISTED")
        .unwrap();
    let records = v.block_records(&credentials()).unwrap();
    assert_eq!(
        c.commit(info.revision, [9; 16], &records).unwrap().revision,
        2
    );
    let observed = relay.join().unwrap();
    assert!(!observed
        .windows(b"NETWORK-SECRET-PERSISTED".len())
        .any(|b| b == b"NETWORK-SECRET-PERSISTED"));
    assert_eq!(domain.stats().unwrap().pools[0].revision, 2);
    drop(c);
    drop(server);
    drop(domain);
    drop(root);
    let root = DataRoot::open(&base).unwrap();
    let domain = root
        .open_secure_domain_as(&actor(), "/root/domain", None)
        .unwrap();
    assert_eq!(
        domain
            .commit_pool(identity.pool, info.revision, [9; 16], &records)
            .unwrap()
            .revision,
        2
    );
}
#[test]
fn network_fs_cancellation_wakes_stalled_handshake_and_presend_is_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (ready_rx, ready_tx) = (mpsc::channel(), mpsc::channel());
    let (connected_tx, connected_rx) = ready_rx;
    let (release_tx, release_rx) = ready_tx;
    let peer = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        connected_tx.send(()).unwrap();
        release_rx.recv().unwrap();
        drop(stream);
    });
    let id = NetworkIdentity {
        root: RootIdentity(1, 2),
        domain: [3; 16],
        pool: 1,
    };
    let c = NetworkClient::new(address, id, Zeroizing::new(vec![42; 32])).unwrap();
    let worker = c.clone();
    let (done_tx, done_rx) = mpsc::channel();
    let task = thread::spawn(move || {
        done_tx.send(worker.snapshot().map(|_| ())).unwrap();
    });
    connected_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let started = Instant::now();
    c.cancel();
    let result = done_rx.recv_timeout(Duration::from_secs(2));
    release_tx.send(()).unwrap();
    peer.join().unwrap();
    task.join().unwrap();
    assert_eq!(result.unwrap(), Err(NetworkError::Cancelled));
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(
        c.commit(1, [1; 16], &Default::default()),
        Err(NetworkError::Cancelled)
    );
}
#[test]
fn network_fs_cross_root_mount_ordinary_writes_fd_and_cancel() {
    let (_base, _root, domain, server) = fixture();
    let other = crate::test_support::marked_root("network-client");
    let dest = DataRoot::open(&other).unwrap();
    let a = actor();
    dest.create_owned_file(
        &a,
        "/root/token",
        &[42; 32],
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    dest.mount_network_as(
        &a,
        server.address(),
        server.identity(),
        "/root/token",
        "/mnt/net",
    )
    .unwrap();
    let identity_before = dest.network_inode_as(&a, "/mnt/net/file").unwrap();
    assert_eq!(identity_before.filesystem, server.identity());
    dest.replace_owned_file(&a, "/mnt/net/file", b"remote write")
        .unwrap();
    let fd = dest
        .open_file_as(
            &a,
            "/mnt/net/file",
            FileMode::new(
                FileAccess::ReadWrite,
                FileCreation::Existing,
                FileBehavior::Append,
            )
            .unwrap(),
        )
        .unwrap();
    fd.write(b"!").unwrap();
    drop(fd);
    assert_eq!(domain.stats().unwrap().pools[0].revision, 3);
    dest.unmount_as(&a, "/mnt/net").unwrap();
    dest.mount_network_as(
        &a,
        server.address(),
        server.identity(),
        "/root/token",
        "/mnt/net",
    )
    .unwrap();
    assert_eq!(
        dest.read_file_as(&a, "/mnt/net/file", 64).unwrap(),
        b"remote write!"
    );
    assert_eq!(
        dest.network_inode_as(&a, "/mnt/net/file").unwrap(),
        identity_before
    );
    dest.cancel_network_mount_as(&a, "/mnt/net").unwrap();
    assert!(dest
        .replace_owned_file(&a, "/mnt/net/file", b"not sent")
        .is_err());
    assert_eq!(domain.stats().unwrap().pools[0].revision, 3);
    assert!(NetworkClient::new(
        "192.0.2.1:80".parse().unwrap(),
        server.identity(),
        Zeroizing::new(vec![42; 32])
    )
    .is_err());
}
