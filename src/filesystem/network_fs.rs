//! Encrypted transport for a pinned root/domain/pool capability; loopback by
//! default, with an explicit numeric endpoint and peer grant for remote use.
//! A checkout reads one revision; writes use CAS and durable retry receipts.
use super::{
    secure_domain,
    vfs::{self, block_store::Records, domain_store::PoolInfo},
    *,
};
use crate::users::Account;
use ring::{
    aead, hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard, Weak,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use std::{matches, vec, write};
use zeroize::Zeroizing;

const MAX_FRAME: usize = 8 * 1024 * 1024;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkIdentity {
    pub root: RootIdentity,
    pub domain: [u8; 16],
    pub pool: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkInodeIdentity {
    pub filesystem: NetworkIdentity,
    pub inode: u64,
}
impl std::fmt::Display for NetworkIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:016x}{:016x}:", self.root.0, self.root.1)?;
        for b in self.domain {
            write!(f, "{b:02x}")?;
        }
        write!(f, ":{:016x}", self.pool)
    }
}
impl std::str::FromStr for NetworkIdentity {
    type Err = NetworkError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() != 82 || !s.is_ascii() || &s[32..33] != ":" || &s[65..66] != ":" {
            return Err(NetworkError::Protocol);
        }
        let parse = |s: &str| u64::from_str_radix(s, 16).map_err(|_| NetworkError::Protocol);
        let mut domain = [0; 16];
        for (i, b) in domain.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[33 + i * 2..35 + i * 2], 16)
                .map_err(|_| NetworkError::Protocol)?;
        }
        let id = Self {
            root: RootIdentity(parse(&s[..16])?, parse(&s[16..32])?),
            domain,
            pool: parse(&s[66..])?,
        };
        if id.to_string() != s || id.pool == 0 {
            return Err(NetworkError::Protocol);
        }
        Ok(id)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkError {
    Io(io::ErrorKind),
    Cancelled,
    Authentication,
    Protocol,
    Remote(vfs::Error),
    Unconfirmed,
}
impl std::fmt::Display for NetworkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "network filesystem: {self:?}")
    }
}
impl std::error::Error for NetworkError {}
impl From<io::Error> for NetworkError {
    fn from(e: io::Error) -> Self {
        Self::Io(e.kind())
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Request {
    Read,
    Commit {
        expected: u64,
        request: [u8; 16],
        records: Vec<(super::vfs::block_store::Key, Vec<u8>)>,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Response {
    Snapshot {
        info: PoolInfo,
        records: Vec<(super::vfs::block_store::Key, Vec<u8>)>,
        clean: bool,
    },
    Committed(PoolInfo),
    Failed(Fault),
}
#[derive(Serialize, Deserialize)]
enum Fault {
    Stale,
    ReadOnly,
    NotFound,
    NoSpace,
    Invalid,
    Busy,
    Unconfirmed,
}
fn fault(e: FsError) -> Fault {
    match e {
        FsError::Vfs(vfs::Error::ReadOnly) => Fault::ReadOnly,
        FsError::SharedStore(e) => match *e {
            vfs::shared_store::Error::Stale { .. } => Fault::Stale,
            vfs::shared_store::Error::ReadOnly => Fault::ReadOnly,
            vfs::shared_store::Error::NotFound => Fault::NotFound,
            vfs::shared_store::Error::WorkingSet { .. } => Fault::Busy,
            vfs::shared_store::Error::Storage(vfs::block_store::Error::NoSpace) => Fault::NoSpace,
            vfs::shared_store::Error::Storage(vfs::block_store::Error::Io(_)) => Fault::Unconfirmed,
            _ => Fault::Invalid,
        },
        _ => Fault::Busy,
    }
}
fn remote(f: Fault) -> NetworkError {
    NetworkError::Remote(match f {
        Fault::Stale => vfs::Error::StaleRevision,
        Fault::ReadOnly => vfs::Error::ReadOnly,
        Fault::NotFound => vfs::Error::NotFound,
        Fault::NoSpace => vfs::Error::NoSpace,
        Fault::Invalid => vfs::Error::InvalidImage,
        Fault::Busy => vfs::Error::Busy,
        Fault::Unconfirmed => return NetworkError::Unconfirmed,
    })
}
fn random<const N: usize>() -> Result<[u8; N], NetworkError> {
    let mut b = [0; N];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| NetworkError::Authentication)?;
    Ok(b)
}
fn transfer(
    stream: &mut TcpStream,
    bytes: &mut [u8],
    writing: bool,
    cancel: &AtomicBool,
    deadline: Instant,
) -> Result<(), NetworkError> {
    let mut n = 0;
    while n < bytes.len() {
        if cancel.load(Ordering::Acquire) {
            return Err(NetworkError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(NetworkError::Io(io::ErrorKind::TimedOut));
        }
        let result = if writing {
            stream.write(&bytes[n..])
        } else {
            stream.read(&mut bytes[n..])
        };
        match result {
            Ok(0) => return Err(NetworkError::Io(io::ErrorKind::UnexpectedEof)),
            Ok(count) => n += count,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
struct Channel<'a> {
    stream: TcpStream,
    send: aead::LessSafeKey,
    receive: aead::LessSafeKey,
    tx: u64,
    rx: u64,
    cancel: &'a AtomicBool,
    deadline: Instant,
}
impl<'a> Channel<'a> {
    fn connect(
        mut stream: TcpStream,
        secret: &[u8],
        identity: NetworkIdentity,
        server: bool,
        cancel: &'a AtomicBool,
    ) -> Result<Self, NetworkError> {
        stream.set_read_timeout(Some(Duration::from_millis(50)))?;
        stream.set_write_timeout(Some(Duration::from_millis(50)))?;
        stream.set_nodelay(true)?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let (mut challenge, mut client) = ([0; 32], [0; 32]);
        if server {
            challenge = random()?;
            transfer(&mut stream, &mut challenge, true, cancel, deadline)?;
            transfer(&mut stream, &mut client, false, cancel, deadline)?;
        } else {
            transfer(&mut stream, &mut challenge, false, cancel, deadline)?;
            client = random()?;
            transfer(&mut stream, &mut client, true, cancel, deadline)?;
        }
        let derive = |label: &[u8]| -> Result<aead::LessSafeKey, NetworkError> {
            let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
            let mut c = hmac::Context::with_key(&key);
            c.update(b"ELARA_NETWORK_FS_V1");
            c.update(label);
            c.update(&challenge);
            c.update(&client);
            c.update(identity.to_string().as_bytes());
            let key = c.sign();
            Ok(aead::LessSafeKey::new(
                aead::UnboundKey::new(&aead::CHACHA20_POLY1305, key.as_ref())
                    .map_err(|_| NetworkError::Authentication)?,
            ))
        };
        let (send, receive) = if server {
            (derive(b"server")?, derive(b"client")?)
        } else {
            (derive(b"client")?, derive(b"server")?)
        };
        Ok(Self {
            stream,
            send,
            receive,
            tx: 0,
            rx: 0,
            cancel,
            deadline,
        })
    }
    fn nonce(n: u64) -> aead::Nonce {
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&n.to_le_bytes());
        aead::Nonce::assume_unique_for_key(nonce)
    }
    fn send<T: Serialize>(&mut self, value: &T) -> Result<(), NetworkError> {
        let mut bytes =
            Zeroizing::new(serde_json::to_vec(value).map_err(|_| NetworkError::Protocol)?);
        if bytes.len() > MAX_FRAME - 16 {
            return Err(NetworkError::Protocol);
        }
        self.send
            .seal_in_place_append_tag(
                Self::nonce(self.tx),
                aead::Aad::from(b"ELARANF1"),
                &mut *bytes,
            )
            .map_err(|_| NetworkError::Authentication)?;
        self.tx = self.tx.checked_add(1).ok_or(NetworkError::Protocol)?;
        let mut length = (bytes.len() as u32).to_be_bytes();
        transfer(
            &mut self.stream,
            &mut length,
            true,
            self.cancel,
            self.deadline,
        )?;
        transfer(
            &mut self.stream,
            &mut bytes,
            true,
            self.cancel,
            self.deadline,
        )
    }
    fn receive<T: serde::de::DeserializeOwned>(&mut self) -> Result<T, NetworkError> {
        let mut length = [0; 4];
        transfer(
            &mut self.stream,
            &mut length,
            false,
            self.cancel,
            self.deadline,
        )?;
        let len = u32::from_be_bytes(length) as usize;
        if !(16..=MAX_FRAME).contains(&len) {
            return Err(NetworkError::Protocol);
        }
        let mut bytes = Zeroizing::new(vec![0; len]);
        transfer(
            &mut self.stream,
            &mut bytes,
            false,
            self.cancel,
            self.deadline,
        )?;
        let plain = self
            .receive
            .open_in_place(
                Self::nonce(self.rx),
                aead::Aad::from(b"ELARANF1"),
                &mut bytes,
            )
            .map_err(|_| NetworkError::Authentication)?;
        self.rx = self.rx.checked_add(1).ok_or(NetworkError::Protocol)?;
        serde_json::from_slice(plain).map_err(|_| NetworkError::Protocol)
    }
}
fn records(wire: Vec<(super::vfs::block_store::Key, Vec<u8>)>) -> Result<Records, NetworkError> {
    if wire.len() > 32768
        || wire.windows(2).any(|w| w[0].0 >= w[1].0)
        || wire.iter().any(|(_, b)| b.is_empty() || b.len() > 4096)
    {
        return Err(NetworkError::Protocol);
    }
    Ok(wire.into_iter().collect())
}
pub struct NetworkServer {
    address: SocketAddr,
    identity: NetworkIdentity,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}
/// Remote exposure is explicit and admits exactly one numeric peer address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkPeer {
    Loopback,
    Exact(std::net::IpAddr),
}
impl NetworkPeer {
    fn permits(self, address: std::net::IpAddr) -> bool {
        match self { Self::Loopback => address.is_loopback(), Self::Exact(peer) => peer == address }
    }
    fn valid(self) -> bool {
        match self { Self::Loopback => true, Self::Exact(peer) => !peer.is_unspecified() && !peer.is_multicast() }
    }
}
impl NetworkServer {
    pub fn bind(
        domain: Arc<SecureDomain>,
        pool: &str,
        secret: Zeroizing<Vec<u8>>,
        address: SocketAddr,
    ) -> Result<Self, NetworkError> {
        Self::bind_with_peer(domain, pool, secret, address, NetworkPeer::Loopback)
    }
    pub fn bind_with_peer(
        domain: Arc<SecureDomain>, pool: &str, secret: Zeroizing<Vec<u8>>,
        address: SocketAddr, peer: NetworkPeer,
    ) -> Result<Self, NetworkError> {
        if !peer.valid() || address.ip().is_unspecified() || address.ip().is_multicast()
            || peer == NetworkPeer::Loopback && !address.ip().is_loopback() || secret.len() != 32 {
            return Err(NetworkError::Protocol);
        }
        let (info, pin) = domain.mount_with_info(pool).map_err(|e| remote(fault(e)))?;
        let identity = NetworkIdentity {
            root: domain.root_identity(),
            domain: domain.id(),
            pool: info.id,
        };
        let listener = TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let signal = stop.clone();
        let thread = thread::Builder::new()
            .name("elara-net-fs".into())
            .spawn(move || {
                let _pin = pin;
                while !signal.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, remote)) if peer.permits(remote.ip()) => {
                            let _ = serve(stream, &domain, identity, &secret, &signal);
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10))
                        }
                        Err(_) => break,
                    }
                }
            })?;
        Ok(Self {
            address,
            identity,
            stop,
            thread: Some(thread),
        })
    }
    pub fn address(&self) -> SocketAddr {
        self.address
    }
    pub fn identity(&self) -> NetworkIdentity {
        self.identity
    }
}
impl Drop for NetworkServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
fn serve(
    stream: TcpStream,
    domain: &SecureDomain,
    id: NetworkIdentity,
    secret: &[u8],
    cancel: &AtomicBool,
) -> Result<(), NetworkError> {
    let mut c = Channel::connect(stream, secret, id, true, cancel)?;
    let request: Request = c.receive()?;
    let response = match request {
        Request::Read => match domain.pool_snapshot(id.pool) {
            Ok((info, r, clean)) => Response::Snapshot {
                info,
                records: r.into_iter().collect(),
                clean,
            },
            Err(e) => Response::Failed(fault(e)),
        },
        Request::Commit {
            expected,
            request,
            records: r,
        } => {
            let r = records(r)?;
            match domain.commit_pool(id.pool, expected, request, &r) {
                Ok(info) => Response::Committed(info),
                Err(e) => Response::Failed(fault(e)),
            }
        }
    };
    c.send(&response)
}
pub struct NetworkClient {
    address: SocketAddr,
    identity: NetworkIdentity,
    secret: Zeroizing<Vec<u8>>,
    cancel: AtomicBool,
}
impl NetworkClient {
    pub fn new(
        address: SocketAddr,
        identity: NetworkIdentity,
        secret: Zeroizing<Vec<u8>>,
    ) -> Result<Arc<Self>, NetworkError> {
        Self::new_with_peer(address, identity, secret, NetworkPeer::Loopback)
    }
    pub fn new_with_peer(
        address: SocketAddr, identity: NetworkIdentity, secret: Zeroizing<Vec<u8>>, peer: NetworkPeer,
    ) -> Result<Arc<Self>, NetworkError> {
        if !peer.valid() || !peer.permits(address.ip()) || secret.len() != 32 || identity.pool == 0 {
            return Err(NetworkError::Protocol);
        }
        Ok(Arc::new(Self {
            address,
            identity,
            secret,
            cancel: AtomicBool::new(false),
        }))
    }
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }
    fn exchange(&self, request: &Request) -> Result<Response, NetworkError> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(NetworkError::Cancelled);
        }
        let stream = TcpStream::connect_timeout(&self.address, Duration::from_secs(2))?;
        let mut c = Channel::connect(stream, &self.secret, self.identity, false, &self.cancel)?;
        c.send(request)?;
        match c.receive()? {
            Response::Failed(f) => Err(remote(f)),
            r => Ok(r),
        }
    }
    pub fn snapshot(&self) -> Result<(PoolInfo, Records, bool), NetworkError> {
        let mut result = self.exchange(&Request::Read);
        if matches!(result, Err(NetworkError::Io(_))) {
            result = self.exchange(&Request::Read);
        }
        match result? {
            Response::Snapshot {
                info,
                records: r,
                clean,
            } if info.id == self.identity.pool => Ok((info, records(r)?, clean)),
            _ => Err(NetworkError::Protocol),
        }
    }
    pub fn commit(
        &self,
        expected: u64,
        request: [u8; 16],
        records: &Records,
    ) -> Result<PoolInfo, NetworkError> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(NetworkError::Cancelled);
        }
        let request = Request::Commit {
            expected,
            request,
            records: records.iter().map(|(k, b)| (*k, b.clone())).collect(),
        };
        let mut result = self.exchange(&request);
        let uncertain = matches!(result, Err(NetworkError::Io(_)));
        if uncertain {
            result = self.exchange(&request);
        }
        match result {
            Ok(Response::Committed(info)) if info.id == self.identity.pool => Ok(info),
            Ok(_) => Err(NetworkError::Protocol),
            Err(_) if uncertain => Err(NetworkError::Unconfirmed),
            Err(NetworkError::Io(_) | NetworkError::Cancelled) => Err(NetworkError::Unconfirmed),
            Err(e) => Err(e),
        }
    }
    pub fn mount(self: &Arc<Self>) -> Result<Arc<vfs::Volume>, NetworkError> {
        let (info, records, clean) = self.snapshot()?;
        let access = match (info.frozen, clean) {
            (false, true) => vfs::VolumeAccess::ReadWrite,
            (true, true) => vfs::VolumeAccess::FrozenSnapshot,
            (false, false) => vfs::VolumeAccess::RecoveryReadOnly,
            (true, false) => vfs::VolumeAccess::FrozenRecoveredReadOnly,
        };
        vfs::Volume::load_persistent_records(
            &records,
            access,
            Arc::new(RemoteMount {
                client: self.clone(),
                revision: Mutex::new(info.revision),
            }),
        )
        .map_err(NetworkError::Remote)
    }
}
struct RemoteMount {
    client: Arc<NetworkClient>,
    revision: Mutex<u64>,
}
struct RemotePublication<'a> {
    mount: &'a RemoteMount,
    revision: MutexGuard<'a, u64>,
}
impl vfs::persistence::Persistence for RemoteMount {
    fn begin(&self) -> Result<Box<dyn vfs::persistence::Publication + '_>, vfs::Error> {
        if self.client.cancel.load(Ordering::Acquire) {
            return Err(vfs::Error::Busy);
        }
        Ok(Box::new(RemotePublication {
            mount: self,
            revision: self.revision.lock().map_err(|_| vfs::Error::Busy)?,
        }))
    }
}
impl vfs::persistence::Publication for RemotePublication<'_> {
    fn commit(&mut self, records: &Records) -> Result<(), vfs::persistence::CommitFailure> {
        use vfs::persistence::CommitFailure;
        let request = secure_domain::request_id().map_err(CommitFailure::Refused)?;
        match self.mount.client.commit(*self.revision, request, records) {
            Ok(info) => {
                *self.revision = info.revision;
                Ok(())
            }
            Err(NetworkError::Remote(e)) => Err(CommitFailure::Refused(e)),
            Err(NetworkError::Cancelled) => Err(CommitFailure::Refused(vfs::Error::Busy)),
            Err(NetworkError::Unconfirmed) => Err(CommitFailure::Unconfirmed),
            Err(_) => Err(CommitFailure::Unconfirmed),
        }
    }
}
#[derive(Default)]
pub(super) struct Registry {
    servers: BTreeMap<u16, NetworkServer>,
    clients: BTreeMap<String, Weak<NetworkClient>>,
}
impl DataRoot {
    pub fn network_inode_as(
        &self,
        actor: &Account,
        path: &str,
    ) -> Result<NetworkInodeIdentity, FsError> {
        let guard = self.namespace_guard()?;
        let resolved = self.resolve_namespace_locked(
            actor,
            path,
            crate::permissions::Access::Read,
            true,
            &guard,
        )?;
        let vfs::Route::Mounted {
            volume,
            path,
            mount,
        } = resolved.route
        else {
            return Err(vfs::Error::Unsupported.into());
        };
        let client = self
            .network_services
            .lock()
            .map_err(|_| vfs::Error::Busy)?
            .clients
            .get(&mount)
            .and_then(Weak::upgrade)
            .ok_or(vfs::Error::Unsupported)?;
        let stat = volume.stat(
            &self.load_access_catalog()?.actor_credentials(actor),
            &path,
            false,
        )?;
        Ok(NetworkInodeIdentity {
            filesystem: client.identity,
            inode: stat.inode,
        })
    }
    pub fn serve_domain_as(
        &self,
        actor: &Account,
        descriptor: &str,
        pool: &str,
        token_file: &str,
        port: u16,
    ) -> Result<(SocketAddr, NetworkIdentity), FsError> {
        self.serve_domain_at_as(actor, descriptor, pool, token_file, SocketAddr::from(([127, 0, 0, 1], port)), NetworkPeer::Loopback)
    }
    pub fn serve_domain_at_as(
        &self, actor: &Account, descriptor: &str, pool: &str, token_file: &str,
        address: SocketAddr, peer: NetworkPeer,
    ) -> Result<(SocketAddr, NetworkIdentity), FsError> {
        let domain = self.open_secure_domain_as(actor, descriptor, None)?;
        let secret = self.image_key_as(actor, token_file)?;
        let server = NetworkServer::bind_with_peer(
            domain,
            pool,
            secret,
            address, peer,
        )
        .map_err(|e| FsError::Io(io::Error::other(e)))?;
        let result = (server.address(), server.identity());
        let mut registry = self.network_services
            .lock()
            .map_err(|_| vfs::Error::Busy)?;
        if registry.servers.contains_key(&result.0.port()) { return Err(FsError::AlreadyExists); }
        registry.servers.insert(result.0.port(), server);
        Ok(result)
    }
    pub fn stop_network_server_as(&self, actor: &Account, port: u16) -> Result<(), FsError> {
        if !actor.is_admin() {
            return Err(FsError::OwnershipDenied);
        }
        let server = self
            .network_services
            .lock()
            .map_err(|_| vfs::Error::Busy)?
            .servers
            .remove(&port)
            .ok_or(vfs::Error::NotFound)?;
        drop(server);
        Ok(())
    }
    pub fn mount_network_as(
        &self,
        actor: &Account,
        address: SocketAddr,
        identity: NetworkIdentity,
        token_file: &str,
        point: &str,
    ) -> Result<(), FsError> {
        self.mount_network_with_peer_as(actor, address, identity, token_file, point, NetworkPeer::Loopback)
    }
    pub fn mount_network_with_peer_as(
        &self, actor: &Account, address: SocketAddr, identity: NetworkIdentity,
        token_file: &str, point: &str, peer: NetworkPeer,
    ) -> Result<(), FsError> {
        let secret = self.image_key_as(actor, token_file)?;
        let client = NetworkClient::new_with_peer(address, identity, secret, peer)
            .map_err(|e| FsError::Io(io::Error::other(e)))?;
        let volume = client
            .mount()
            .map_err(|e| FsError::Io(io::Error::other(e)))?;
        self.attach_volume_as(actor, point, volume)?;
        let mut registry = self.network_services.lock().map_err(|_| vfs::Error::Busy)?;
        registry.clients.retain(|_, c| c.strong_count() > 0);
        registry
            .clients
            .insert(point.to_owned(), Arc::downgrade(&client));
        Ok(())
    }
    pub fn cancel_network_mount_as(&self, actor: &Account, point: &str) -> Result<(), FsError> {
        if !actor.is_admin() {
            return Err(FsError::OwnershipDenied);
        }
        let client = self
            .network_services
            .lock()
            .map_err(|_| vfs::Error::Busy)?
            .clients
            .get(point)
            .and_then(Weak::upgrade)
            .ok_or(vfs::Error::NotFound)?;
        client.cancel();
        Ok(())
    }
}
